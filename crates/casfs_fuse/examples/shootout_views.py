"""Private-namespace lifecycle of one explicitly owned shootout workspace."""
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import uuid


def command(argv, timeout=30):
    child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, errors="replace", start_new_session=True)
    try:
        out, err = child.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        # Only the process group created above is signalled. Give it time to exit.
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            child.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.communicate(timeout=3)
        raise
    if child.returncode:
        raise subprocess.CalledProcessError(child.returncode, argv, output=out, stderr=err)
    return out.strip()


def _decode(raw):
    return os.fsdecode(re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), raw))


def mount_record(point):
    """Return the exact visible mount, including a disconnected FUSE mount."""
    point = os.path.abspath(point)
    try:
        fd = os.open(point, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        mid = next(int(s.split()[1]) for s in Path(f"/proc/self/fdinfo/{fd}").read_bytes().splitlines()
                   if s.startswith(b"mnt_id:"))
        for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
            left, right = line.split(b" - ", 1)
            fields, details = left.split(), right.split()
            if int(fields[0]) == mid:
                if _decode(fields[4]) != point:
                    return None
                return {"mount_id": mid, "filesystem": os.fsdecode(details[0]),
                        "device": os.fsdecode(fields[2]), "source": _decode(details[1]),
                        "record": os.fsdecode(line)}
        raise RuntimeError(f"pinned mount {mid} is no longer listed")
    finally:
        os.close(fd)


def _identity(record):
    return tuple(record[k] for k in ("mount_id", "filesystem", "device", "source"))


class View:
    def __init__(self, binary, mode, point, upper, source, store, generation):
        if mode not in ("copy", "reflink", "overlay", "casfs"):
            raise ValueError(f"unknown shootout mode {mode}")
        self.binary, self.mode = Path(binary).absolute(), mode
        requested = Path(point)
        self.point = requested.parent.resolve(strict=True) / requested.name
        self.upper = Path(upper).absolute() if upper is not None else None
        self.process = self.mount = self.mount_ns = self.prepare_ns = None
        self.closed = False
        self._log = self._work = self._overlay_source = None
        self._generation = str(generation)
        self._upper_created = False
        started = time.monotonic_ns()
        self.point.mkdir(mode=0o700)
        try:
            if mode in ("copy", "reflink"):
                option = "always" if mode == "reflink" else "never"
                command(["cp", "--archive", f"--reflink={option}", "--", str(Path(source).absolute()) + "/.", self.point])
            else:
                try:
                    self.upper.mkdir(mode=0o700)
                    self._upper_created = True
                except FileExistsError:
                    st = self.upper.lstat()
                    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or any(self.upper.iterdir()):
                        raise ValueError("upper is not an owned, empty, real directory")
                if mode == "overlay":
                    work = self.upper.with_name(self.upper.name + ".work")
                    work.mkdir(mode=0o700)
                    self._work = work
                    paths = [Path(source).absolute(), self.upper, work]
                    if any(any(c in str(p) for c in ",:\\") for p in paths):
                        raise ValueError("shootout overlay option paths contain a delimiter")
                    options = f"nosuid,nodev,userxattr,lowerdir={paths[0]},upperdir={paths[1]},workdir={paths[2]}"
                    self._overlay_source = "casfs-shootout-" + uuid.uuid4().hex
                    mounting = time.monotonic_ns()
                    command(["mount", "-t", "overlay", "-o", options, self._overlay_source, self.point])
                    self.mount = self._owned_mount()
                    if not self.mount:
                        raise RuntimeError("overlay mount missing after mount command")
                else:
                    self._log = tempfile.TemporaryFile()
                    mounting = time.monotonic_ns()
                    self.process = subprocess.Popen([self.binary, "mount", store, generation, self.point, self.upper],
                                                    stdout=self._log, stderr=self._log, start_new_session=True)
                    deadline = time.monotonic() + 15
                    while True:
                        if self.process.poll() is not None:
                            self._log.seek(max(0, self._log.seek(0, 2) - 2048))
                            raise RuntimeError(f"mount exited {self.process.returncode}: {self._log.read()!r}")
                        if (self.upper / ".casfs-control.sock").is_socket():
                            current = self._owned_mount()
                            if current:
                                status = json.loads(command([self.binary, "status", self.point, self.upper], 3))
                                if (status.get("responsive") and status["daemon_pid"] == self.process.pid
                                        and status["generation"] == self._generation
                                        and status["mount_id"] == current["mount_id"]):
                                    self.mount = current
                                    break
                                raise RuntimeError("control status did not identify the started mount")
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"mount not ready at {self.point}")
                        time.sleep(0.02)
                self.mount_ns = time.monotonic_ns() - mounting
            self.prepare_ns = time.monotonic_ns() - started
        except BaseException:
            self.close()
            # These paths were created exclusively by this failed constructor.
            shutil.rmtree(self.point)
            if self._work: shutil.rmtree(self._work)
            if self._upper_created: shutil.rmtree(self.upper)
            raise

    def _owned_mount(self):
        current = mount_record(self.point)
        if current is None:
            return None
        if self.mount and _identity(self.mount) == _identity(current):
            return current
        if self.mount is None and self.mode == "overlay":
            if current["filesystem"] == "overlay" and current["source"] == self._overlay_source:
                return current
        if self.mount is None and self.mode == "casfs" and self.process is not None:
            try:
                marker = (self.upper / ".casfs-session").read_text().splitlines()
            except OSError as error:
                raise RuntimeError(f"unverified mount at {self.point}, owned daemon PID {self.process.pid}") from error
            upper = self.upper.stat()
            namespace = os.stat("/proc/self/ns/mnt")
            if (len(marker) == 9 and marker[0] == "CASFS_SESSION_1" and current["filesystem"] == "fuse.casfs-cow"
                    and [int(n) for n in marker[1:6]] == [current["mount_id"], namespace.st_dev, namespace.st_ino, upper.st_dev, upper.st_ino]
                    and re.fullmatch(r"casfs-cow:[0-9a-f]{32}", current["source"]) and marker[7] == current["source"]
                    and marker[6] == os.fsencode(self.point).hex() and marker[8] == self._generation):
                return current
        raise RuntimeError(f"unrelated or unverified mount at {self.point}; preserving it")

    def close(self):
        if self.closed:
            return
        current = self._owned_mount()
        if current:
            if self.mode == "casfs":
                command([self.binary, "unmount", self.point])
            elif self.mode == "overlay":
                command(["umount", "--", self.point])
            else:
                raise RuntimeError("unexpected mount on copied workspace")
        if self.process is not None:
            if self.process.poll() is None and not current:
                self.process.terminate()
            code = self.process.wait(timeout=10)
            if self.mount and code:
                raise RuntimeError(f"owned daemon exited {code}")
        if mount_record(self.point) is not None:
            raise RuntimeError(f"mount remained at {self.point}")
        if self._log is not None:
            self._log.close()
        self.closed = True
