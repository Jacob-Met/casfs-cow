"""Point-in-time verification of one independently formatted workload artifact."""
import hashlib
import os
from pathlib import Path
import re
import runpy
import stat
import time


def identity(st):
    return (st.st_dev, st.st_ino)


def version(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_blocks,
            st.st_nlink, st.st_ctime_ns, st.st_mtime_ns)


class GeneratedReport:
    """Observe the controlled Rust test's index.report. Other outputs remain unknown."""

    def __init__(self, spec, roots, lower, guard_fd=None, native=False):
        self.tier = spec["tier"]
        self.digest = spec.get("sha256")
        self.native = native
        self.guard_fd = guard_fd
        self.census = runpy.run_path(str(Path(__file__).with_name("gauntlet_census.py"))) if native or guard_fd is not None else None
        self.root = roots[self.tier][0]
        self.root_id = identity(os.stat(self.root))
        self.empty = not os.listdir(self.root)
        self.lower = lower
        self.attempts = 0
        self.events = []

    def observe(self, pid, fd, op, count, before, after, extent):
        if (before["tier"] != self.tier or before["path_hex"] != b"index.report".hex()
                or op not in ("write", "writev", "pwrite64") or count <= 0):
            return None
        self.attempts += 1
        if self.attempts > 64:
            return None
        row = {"tier": self.tier, "path_hex": before["path_hex"], "pid": pid, "fd": fd,
               "operation": op, "observed_ns": time.monotonic_ns(), "observed_generated_bytes": 0}
        try:
            self.measure(row, before, after, extent, count)
        except (OSError, ValueError) as exc:
            row["reason"] = str(exc)
        self.events.append(row)
        return row

    def measure(self, row, before, after, extent, count):
        if not self.empty or not self.lower or self.digest in self.lower:
            raise ValueError("nonempty origin, missing input inventory, or exact immutable input")
        if (after is None or before["ino"] != after["ino"] or before["dev"] != after["dev"]
                or after["path_hex"] != before["path_hex"] or before["size"] != 0
                or after["size"] != count or extent != [0, count] or count > 65536
                or before["nlink"] != 1 or after["nlink"] != 1):
            raise ValueError("no single complete write to a bounded empty inode")
        pid, fd = row["pid"], row["fd"]
        executable = os.readlink(os.fsencode(f"/proc/{pid}/exe"))
        prefix = self.root + b"/debug/"
        row["writer_path_hex"] = executable.hex()
        relative = executable[len(prefix):] if executable.startswith(prefix) else b""
        normal = re.fullmatch(rb"deps/index_policy-[0-9a-f]{16}", relative)
        worker = re.fullmatch(rb"build/index-policy/([0-9a-f]{16})/out/index_policy-([0-9a-f]{16})", relative)
        if not (normal or (worker and worker[1] == worker[2])):
            raise ValueError("writer is not the controlled slot's Rust policy test")
        root_fd = os.open(self.root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            if identity(os.fstat(root_fd)) != self.root_id:
                raise ValueError("slot directory changed")
            out = os.open("index.report", os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_NONBLOCK,
                          dir_fd=root_fd)
            try:
                if self.guard_fd is not None:
                    row["inode_watch"] = self.census["register_inode"](self.guard_fd, out)
                if self.census:
                    row.update(self.census["producer_identity"](pid))
                self.sample_fd(out, row, f"/proc/{pid}/fd/{fd}", after, count)
            finally:
                os.close(out)
        finally:
            os.close(root_fd)

    def sample_fd(self, out, row, peer_fd, after, size):
        first = os.fstat(out)
        if (not stat.S_ISREG(first.st_mode) or first.st_nlink != 1 or first.st_size != size
                or identity(first) != (after["dev"], after["ino"])
                or not os.path.samestat(first, os.stat(peer_fd))):
            raise ValueError("named output and open descriptor differ")
        lines = Path(f"/proc/self/fdinfo/{out}").read_text().splitlines()
        mount = next((v.split()[1] for v in lines if v.startswith("mnt_id:")), None)
        records = [v for v in Path("/proc/self/mountinfo").read_text().splitlines()
                   if v.split()[0] == mount]
        if len(records) != 1 or records[0].split(" - ", 1)[1].split()[0] != "tmpfs":
            raise ValueError("output allocation is not on a verified tmpfs")
        unit, allocated = os.fstatvfs(out).f_frsize, first.st_blocks * 512
        data = os.pread(out, size, 0)
        actual = hashlib.sha256(data).hexdigest()
        row.update(dev=first.st_dev, ino=first.st_ino, size=size, mount_id=int(mount),
                   blocks_bytes=allocated, sha256=actual)
        if len(data) != size or (not self.native and actual != self.digest) or actual in self.lower:
            raise ValueError("bytes differ from independent output or match immutable input")
        if not (0 < size <= unit and allocated == unit and os.lseek(out, 0, os.SEEK_DATA) == 0
                and os.lseek(out, 0, os.SEEK_HOLE) == size):
            raise ValueError("single dense tmpfs data allocation not proven")
        if version(first) != version(os.fstat(out)) or version(first) != version(os.stat(peer_fd)):
            raise ValueError("file changed during block and byte inspection")
        row.update(observed_generated_bytes=allocated, finished_ns=time.monotonic_ns(),
                   version=list(version(first)))

    def receipt(self):
        return {"expected_sha256": self.digest, "empty_at_start": self.empty,
                "observations": self.events, "attempts": self.attempts,
                "credited_peak_bytes": 0,
                "scope": "Independent policy report only, at the measured write stop. No interval or peak credit."}
