#!/usr/bin/env python3
"""Qualify read-only mount diagnostics on disposable Linux kernel mounts."""
import contextlib
import errno
import hashlib
import json
import os
import re
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback


def run(*args, rc=0):
    p = subprocess.run(list(map(str, args)), capture_output=True, timeout=5)
    if rc is not None and p.returncode != rc:
        raise AssertionError((args, p.returncode, p.stdout[-1024:], p.stderr[-1024:]))
    return p


def mount_record(path):
    raw = os.fsencode(path)
    # Private mkdtemp names are ASCII without kernel mountinfo escapes.
    hits = []
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = line.split(b" - ", 1)
        words = left.split()
        if words[4] == raw:
            hits.append((int(words[0]), *[s.decode() for s in right.split()[:2]]))
    assert len(hits) <= 1, hits
    return hits[0] if hits else None


def upper_inventory(upper):
    rows = {}
    for p in sorted(upper.rglob("*")):
        s = p.lstat()
        row = {"ino": s.st_ino, "mode": s.st_mode, "bytes": s.st_size}
        if p.is_file() and not p.is_symlink():
            row["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
        rows[str(p.relative_to(upper))] = row
    return rows


def wait_for(fn, timeout=7):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        last = fn()
        if last:
            return last
        time.sleep(0.025)
    raise TimeoutError(repr(last))


class Session:
    def __init__(self, binary, store, generation, view, upper):
        self.binary, self.view, self.upper = binary, view, upper
        self.command = [str(binary), "mount", str(store), generation, str(view), str(upper)]
        self.worker = None
        self.original = None

    def start(self):
        assert mount_record(self.view) is None
        self.worker = subprocess.Popen(self.command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        def mounted():
            if self.worker.poll() is not None:
                raise RuntimeError(self.worker.communicate())
            return mount_record(self.view)
        self.original = wait_for(mounted)
        assert self.original[1] == "fuse.casfs-cow"
        assert re.fullmatch(r"casfs-cow:[0-9a-f]{32}", self.original[2])
        wait_for(lambda: (self.upper / ".casfs-control.sock").is_socket())

    def status(self):
        result = run(self.binary, "status", self.view, self.upper, rc=None)
        return result.returncode, json.loads(result.stderr if result.returncode == 2 else result.stdout)

    def stop(self):
        if self.worker and self.worker.poll() is None:
            self.worker.terminate()
            try:
                self.worker.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.worker.kill()
                self.worker.wait(timeout=4)
        if self.original and mount_record(self.view) == self.original:
            run("fusermount3", "-u", "--", self.view)
        assert mount_record(self.view) is None


def exercise(binary, root, report, cases):
    store, source = root / "store", root / "source"
    source.mkdir()
    (source / "data").write_bytes(b"shared seed")
    run(binary, "init", store)
    generation = run(binary, "snapshot", store, source).stdout.decode().strip()
    scratch = root / "upper-tier"
    scratch.mkdir(mode=0o700)
    assert mount_record(scratch) is None
    run("mount", "-t", "tmpfs", "-o", "size=32m,mode=0700", "casfs-diag-test", scratch)
    tier = mount_record(scratch)
    assert tier and tier[1:] == ("tmpfs", "casfs-diag-test")
    try:
        with contextlib.ExitStack() as owned:
            sessions = []
            for label in ("subject", "sentinel"):
                view = root / label
                upper = scratch / label
                view.mkdir(mode=0o700)
                upper.mkdir(mode=0o700)
                s = Session(binary, store, generation, view, upper)
                owned.callback(s.stop)
                s.start()
                sessions.append(s)
            a, b = sessions
            cases(a, b, report, generation)
    finally:
        if mount_record(scratch) == tier:
            run("umount", "--", scratch)
        assert mount_record(scratch) is None
    report["residual_mounts"] = [str(p) for p in (a.view, b.view, scratch) if mount_record(p)]


def main(binary, mode="status"):
    report = {"schema": "casfs.session-diagnostics.test.v1", "passed": False}
    try:
        with tempfile.TemporaryDirectory(prefix="casfs-diag-") as root:
            report["mode"] = mode
            exercise(binary.resolve(), Path(root), report, {"status": run_cases, "reap": run_reap}[mode])
        report["passed"] = True
    except Exception:
        report["error"] = traceback.format_exc()
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report["passed"] else 1


def run_cases(a, b, report, generation):
    report["subject_id"], report["sentinel_id"] = a.original[0], b.original[0]
    healthy_rc, initial = a.status()
    assert healthy_rc == 0
    report["healthy"] = initial
    cross = run(a.binary, "status", a.view, b.upper, rc=None)
    report["mismatched_rc"] = cross.returncode
    report["mismatched"] = json.loads(cross.stderr if cross.returncode == 2 else cross.stdout)
    assert mount_record(a.view) == a.original and mount_record(b.view) == b.original
    # A second start on either the live mountpoint or its leased upper must exit.
    upper2 = a.upper.parent / "unused"
    spare = a.view.parent / "unused"
    upper2.mkdir(mode=0o700)
    spare.mkdir(mode=0o700)
    for cmd in (a.command, [*a.command[:-1], str(upper2)],
                [*a.command[:-2], str(spare), str(a.upper)]):
        duplicate = run(*cmd, rc=None)
        assert duplicate.returncode != 0
        assert a.worker.poll() is None and mount_record(a.view) == a.original
        assert mount_record(spare) is None and not list(upper2.iterdir())
    report["double_start_rejected"] = True

    with contextlib.ExitStack() as opened:
        def descriptor(path, flags):
            fd = os.open(path, flags)
            opened.callback(os.close, fd)
            return fd

        reader = descriptor(a.view / "data", os.O_RDONLY)
        writer = descriptor(a.view / "data", os.O_RDWR)
        directory = descriptor(a.view, os.O_RDONLY | os.O_DIRECTORY)
        os.listdir(directory)
        os.pwrite(writer, b"private", 0)
        (a.view / "data").unlink()
        report["held_rc"], report["held"] = a.status()
        assert report["held_rc"] == 0
        refused = run(a.binary, "unmount", a.view, rc=None)
        assert refused.returncode != 0
        assert os.pread(reader, 7, 0) == b"private"
        assert mount_record(a.view) == a.original
        assert (b.view / "data").read_bytes() == b"shared seed"
    report["busy_unmount_refused"] = True
    # Preserve a surviving upper payload as independent postmortem evidence.
    (a.view / "retained").write_bytes(b"unpublished payload")
    preserved = upper_inventory(a.upper)
    assert any("sha256" in item for item in preserved.values())
    with (a.view / "retained").open("rb") as retained:
        assert retained.read(1) == b"u"
        a.worker.kill()
        assert a.worker.wait(timeout=5) == -signal.SIGKILL
        assert mount_record(a.view) == a.original
        try:
            (a.view / "unqueried-after-death").stat()
        except OSError as error:
            assert error.errno == errno.ENOTCONN
            report["kernel_errno"] = error.errno
        else:
            raise AssertionError("kernel accepted lookup on disconnected mount")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            report["socket_errno"] = probe.connect_ex(str(a.upper / ".casfs-control.sock"))
        report["killed_rc"], report["killed"] = a.status()
        assert mount_record(a.view) == a.original
        assert upper_inventory(a.upper) == preserved
        blocked = run(a.binary, "unmount", a.view, rc=None)
        assert blocked.returncode != 0 and mount_record(a.view) == a.original
        report["disconnected_open_fd_blocked_unmount"] = True

    # Only the explicitly identified disconnected CASFS mount is detached.
    first = json.loads(run(a.binary, "unmount", a.view, "--if-mounted").stdout)
    assert first["changed"] is True
    assert mount_record(a.view) is None
    second = json.loads(run(a.binary, "unmount", a.view, "--if-mounted").stdout)
    assert second["changed"] is False
    report["detached_rc"], report["detached"] = a.status()
    assert upper_inventory(a.upper) == preserved
    assert b.worker.poll() is None and mount_record(b.view) == b.original
    assert (b.view / "data").read_bytes() == b"shared seed"
    report["preserved_upper"] = preserved
    report["sentinel_intact"] = True
    for key in ("healthy", "held"):
        status = report[key]
        assert status["schema"] == "casfs.mount.status.v2"
        assert status["mounted"] is True and status["responsive"] is True
        assert status["mount_id"] == a.original[0] and status["generation"] == generation
        assert status["daemon_pid"] == a.worker.pid
    assert initial["open_handles"] == {"read_only": 0, "writable": 0, "directories": 0}
    assert report["held"]["open_handles"] == {"read_only": 1, "writable": 1, "directories": 1}
    assert report["mismatched_rc"] == 2 and report["mismatched"]["schema"] == "casfs.error.v1"
    assert report["killed_rc"] == 2 and report["killed"]["schema"] == "casfs.error.v1"
    assert report["socket_errno"] == errno.ECONNREFUSED
    assert report["killed"]["errno"] in (report["socket_errno"], report["kernel_errno"])
    assert report["detached_rc"] == 1 and report["detached"]["mounted"] is False


def run_reap(a, b, report, generation):
    def reap(point, upper, success):
        result = run(a.binary, "reap", point, upper, rc=0 if success else 2)
        return json.loads(result.stdout if success else result.stderr)

    marker = a.upper / ".casfs-session"
    assert marker.is_file() and marker.stat().st_mode & 0o777 == 0o600
    assert 0 < marker.stat().st_size <= 4096
    namespace = Path("/proc/self/ns/mnt").stat()
    meta = a.upper.stat()
    assert marker.read_bytes().splitlines() == [str(x).encode() for x in [
        "CASFS_SESSION_1", a.original[0], namespace.st_dev, namespace.st_ino,
        meta.st_dev, meta.st_ino, os.fsencode(a.view).hex(), a.original[2], generation]]
    (a.view / "unpublished").write_bytes(b"private tree")
    before = upper_inventory(a.upper)
    report["live_refusal"] = reap(a.view, a.upper, False)
    assert mount_record(a.view) == a.original and a.worker.poll() is None
    assert upper_inventory(a.upper) == before
    other = upper_inventory(b.upper)
    with (a.view / "unpublished").open("rb") as retained:
        assert os.fstat(retained.fileno()).st_size == len(b"private tree")
        a.worker.kill()
        assert a.worker.wait(timeout=5) == -signal.SIGKILL
        assert mount_record(a.view) == a.original
        assert upper_inventory(a.upper) == before
        report["wrong_session_refusal"] = reap(b.view, a.upper, False)
        assert mount_record(b.view) == b.original
        assert upper_inventory(a.upper) == before and upper_inventory(b.upper) == other
        for kind, sentinel in [("unknown", a.upper / "preserve-me"),
                               ("symlink", a.upper / ".casfs-data" / "inode-ffffffffffffffff")]:
            if kind == "symlink":
                sentinel.symlink_to(b.upper / ".casfs-session")
            else:
                sentinel.write_bytes(b"owned sentinel")
            protected = upper_inventory(a.upper)
            report[kind + "_refusal"] = reap(a.view, a.upper, False)
            assert mount_record(a.view) == a.original
            assert upper_inventory(a.upper) == protected and upper_inventory(b.upper) == other
            sentinel.unlink()
        report["reaped"] = reap(a.view, a.upper, True)
        assert mount_record(a.view) is None and not list(a.upper.iterdir())
        report["repeat"] = reap(a.view, a.upper, True)
        assert mount_record(a.view) is None and not list(a.upper.iterdir())
        replacement = Session(a.binary, Path(a.command[2]), generation, a.view, a.upper)
        try:
            replacement.start()
            assert replacement.original[2] != a.original[2]
            path = a.view / "unpublished"
            path.write_bytes(b"new session")
            # SETATTR must reach the daemon, even with hot pages in the old fd.
            try:
                os.fchmod(retained.fileno(), 0o711)
            except OSError as error:
                assert error.errno == errno.ENOTCONN
                report["old_fd_errno"] = error.errno
            else:
                raise AssertionError("old descriptor accepted a metadata update")
            assert path.read_bytes() == b"new session" and path.stat().st_mode & 0o777 != 0o711
            report["replacement_id"] = replacement.original[0]
        finally:
            replacement.stop()
    assert b.worker.poll() is None and mount_record(b.view) == b.original
    assert (b.view / "data").read_bytes() == b"shared seed"
    assert upper_inventory(b.upper) == other
    report["dead_mount_id"], report["live_sentinel_id"] = a.original[0], b.original[0]
    report["preserved_session"] = True


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--reap"):
        sys.exit("usage: session_diagnostics.py /path/to/casfs [--reap]")
    mode = "reap" if len(sys.argv) == 3 else "status"
    binary = Path(sys.argv[1]).resolve(strict=True)
    runner = "import runpy,sys,pathlib;sys.exit(runpy.run_path(sys.argv[1])['main'](pathlib.Path(sys.argv[2]),sys.argv[3]))"
    os.execvp("unshare", ["unshare", "-Urnm", "--propagation", "private",
                          sys.executable, "-B", "-c", runner, os.path.abspath(__file__), str(binary), mode])
