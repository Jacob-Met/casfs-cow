"""Linux allocation evidence and bounded concurrency for the mounted gauntlet.

Allocation is measured on the backing tiers supplied by the launcher. Only the
observed high-water marks are reported; allocations between observations and
shared physical extents on unknown filesystems need independent evidence.
"""
import concurrent.futures
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import threading
import time


def _unescape(raw):
    return re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m.group(1), 8)]), raw)


def _mount_index():
    result = {}
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = line.split(b" - ", 1)
        fields = left.split()
        result[int(fields[0])] = (os.fsdecode(_unescape(fields[4])),
                                   right.split()[0].decode("ascii"),
                                   line.decode("ascii", "backslashreplace"))
    return result


_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_RACES = {errno.ENOENT, errno.ENOTDIR, errno.ESTALE, errno.ELOOP}


def _space(fd):
    v = os.fstatvfs(fd)
    unit = v.f_frsize or v.f_bsize
    return {"used_bytes": (v.f_blocks - v.f_bfree) * unit, "free_bytes": v.f_bfree * unit,
            "available_bytes": v.f_bavail * unit, "capacity_bytes": v.f_blocks * unit,
            "inodes_used": v.f_files - v.f_ffree}


def _sync(roots):
    libc = ctypes.CDLL(None, use_errno=True)
    for path in roots.values():
        fd = os.open(path, _DIR)
        try:
            if libc.syncfs(fd) != 0:
                n = ctypes.get_errno()
                raise OSError(n, os.strerror(n), str(path))
        finally:
            os.close(fd)


def _scan(path, index):
    path = Path(os.path.abspath(path))
    fd = os.open(path, _DIR)
    try:
        mount_id = next(int(line.split()[1]) for line in
                        Path(f"/proc/self/fdinfo/{fd}").read_bytes().splitlines()
                        if line.startswith(b"mnt_id:"))
        mount_path, fs_type, record = index[mount_id]
        nested = {os.fsencode(p) for p, _, _ in index.values() if p != mount_path and
                  os.path.commonpath([str(path), p]) == str(path)}
        root = os.fstat(fd)
        seen = set()
        raced = errors = data = total = file_count = 0
        excluded = []
        error_examples = []

        def account(st):
            nonlocal data, total, file_count
            key = (st.st_dev, st.st_ino)
            if key in seen:
                return False
            seen.add(key)
            amount = st.st_blocks * 512
            total += amount
            if stat.S_ISREG(st.st_mode):
                file_count += 1
                data += amount
            return True

        def visit(directory, prefix):
            nonlocal raced, errors
            with os.scandir(directory) as entries:
                for entry in entries:
                    name = os.fsencode(entry.name)
                    child_path = prefix + b"/" + name
                    try:
                        if child_path in nested:
                            excluded.append(os.fsdecode(child_path))
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if st.st_dev != root.st_dev:
                            excluded.append(os.fsdecode(child_path))
                            continue
                        if not stat.S_ISDIR(st.st_mode):
                            account(st)
                            continue
                        child = os.open(name, _DIR, dir_fd=directory)
                        try:
                            current = os.fstat(child)
                            if not os.path.samestat(st, current):
                                raced += 1
                            elif account(current):
                                visit(child, child_path)
                        finally:
                            os.close(child)
                    except OSError as exc:
                        if exc.errno in _RACES:
                            raced += 1
                        else:
                            errors += 1
                            if len(error_examples) < 8:
                                error_examples.append([child_path.hex(), exc.errno])

        start = time.monotonic_ns()
        account(root)
        visit(fd, os.fsencode(path).rstrip(b"/"))
        return dict(_space(fd), device=root.st_dev, mount_id=mount_id, filesystem=fs_type,
                    mountinfo=record, mount_root=(str(path) == mount_path),
                    data_bytes=data, total_bytes=total, unique_inodes=len(seen), files=file_count,
                    races=raced, errors=errors, error_examples=error_examples,
                    excluded_mounts=excluded, started_ns=start, ended_ns=time.monotonic_ns())
    finally:
        os.close(fd)


def sample(roots):
    """Return raw per-tier observations, each with unique-inode and statvfs bytes."""
    index = _mount_index()
    return {label: _scan(path, index) for label, path in roots.items()}


def score(baseline_bytes, excess_bytes, proven_new_bytes=0):
    """Strict <1% calculation. Only independently proven new allocations may be excluded."""
    if min(baseline_bytes, excess_bytes, proven_new_bytes) < 0:
        raise ValueError("negative allocation")
    valid = baseline_bytes > 0 and proven_new_bytes <= excess_bytes
    unexplained = excess_bytes - proven_new_bytes if valid else None
    return {"baseline_bytes": baseline_bytes, "excess_bytes": excess_bytes,
            "proven_new_bytes": proven_new_bytes, "unexplained_bytes": unexplained,
            "ratio": unexplained / baseline_bytes if valid else None,
            "conclusive": valid, "passed": valid and 100 * unexplained < baseline_bytes}


class Sampler:
    """Statvfs samples run independently of potentially slower inode scans."""
    def __init__(self, roots, interval=0.05):
        if not roots or interval <= 0:
            raise ValueError("nonempty tiers and positive interval required")
        self.roots = dict(roots)
        self.interval = interval
        self.stop_event = threading.Event()
        self.threads = []
        self.scans = []
        self.spaces = []
        self.errors = []

    def _scan_row(self, snapshot):
        self.scans.append([[v[k] for k in ("started_ns", "ended_ns", "data_bytes",
                           "total_bytes", "races", "errors")] for v in snapshot.values()])

    def _space_row(self):
        row = []
        start = time.monotonic_ns()
        for root in self.roots.values():
            v = os.statvfs(root)
            unit = v.f_frsize or v.f_bsize
            row.append([(v.f_blocks-v.f_bfree)*unit, v.f_bfree*unit])
        self.spaces.append([start, time.monotonic_ns(), row])

    def _loop(self, action):
        try:
            while not self.stop_event.wait(self.interval):
                action()
        except Exception as exc:
            self.errors.append(repr(exc))
            self.stop_event.set()

    def start(self):
        if self.threads:
            raise RuntimeError("sampler already started")
        _sync(self.roots)
        self.baseline = sample(self.roots)
        self._scan_row(self.baseline)
        self._space_row()
        for action in [self._space_row, lambda: self._scan_row(sample(self.roots))]:
            thread = threading.Thread(target=self._loop, args=(action,), daemon=True)
            thread.start()
            self.threads.append(thread)
        return self

    def stop(self):
        self.stop_event.set()
        for thread in self.threads:
            thread.join()
        _sync(self.roots)
        last = sample(self.roots)
        self._scan_row(last)
        self._space_row()
        peak = {}
        for i, key in enumerate(self.roots):
            peak[key] = {"data_bytes": max(s[i][2] for s in self.scans),
                         "total_bytes": max(s[i][3] for s in self.scans),
                         "used_bytes": max(s[2][i][0] for s in self.spaces),
                         "free_bytes": min(s[2][i][1] for s in self.spaces)}
        return {"baseline": self.baseline, "last": last, "peak": peak, "samples": len(self.scans),
                "space_samples": len(self.spaces), "interval_seconds": self.interval,
                "observer_errors": self.errors, "scan_errors": sum(r[5] for s in self.scans for r in s),
                "scan_races": sum(r[4] for s in self.scans for r in s),
                "max_space_gap_ns": max((b[0]-a[0] for a,b in zip(self.spaces,self.spaces[1:])),default=0),
                "observed": {"tiers": list(self.roots), "clock":"monotonic_ns",
                    "space_format":"[start,end,[[used_bytes,free_bytes] per tier]]",
                    "inode_format":"[[start,end,data_bytes,total_bytes,races,errors] per tier]",
                    "space": self.spaces, "inodes": self.scans}}


def run_clients(jobs, max_workers=8):
    """A common start gate for a bounded pool; each callable owns its subprocess timeouts."""
    gate = threading.Event()
    def one(slot, job):
        gate.wait()
        start = time.monotonic_ns()
        receipt = {"slot": slot, "started_ns": start}
        try:
            result = job()
            receipt.update(ok=not isinstance(result, dict) or result.get("ok", True), result=result)
        except Exception as exc:
            error = {"type": type(exc).__name__, "message": str(exc)}
            for key in ("cmd", "returncode", "stdout", "stderr", "timeout", "receipt"):
                if hasattr(exc, key):
                    value = getattr(exc, key)
                    error[key] = value.decode("utf8", "backslashreplace") if isinstance(value, bytes) else value
            receipt.update(ok=False, error=error)
        end = time.monotonic_ns()
        receipt.update(ended_ns=end, elapsed_ns=end-start)
        return receipt
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        try:
            pending = [pool.submit(one, i, job) for i, job in enumerate(jobs)]
        finally:
            gate.set()
        return [task.result() for task in pending]


def sharing_controls(input_files, control_root, count=100):
    """Replace a single consumer's aliases with real copies; either state uses score()."""
    import shutil
    if count < 1:
        raise ValueError("positive consumer count required")
    control = Path(control_root)
    control.mkdir(mode=0o700)
    roots = {"control": control}

    def copy(source, destination):
        with open(source, "rb") as src, open(destination, "xb") as dst:
            shutil.copyfileobj(src, dst, length=256 * 1024)
            dst.flush()
            os.fsync(dst.fileno())

    def measure():
        _sync(roots)
        return sample(roots)["control"]

    def evaluate(row, base):
        lower = base["data_bytes"]
        total_excess = max(0, row["total_bytes"]-base["total_bytes"], row["used_bytes"]-base["used_bytes"])
        return {"data": score(lower, max(0,row["data_bytes"]-lower)),
                "total": score(lower,total_excess), "observation":row}

    try:
        seeds = []
        original_inodes = set()
        for source in map(Path,input_files):
            st = source.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("control input must be regular")
            inode = (st.st_dev,st.st_ino)
            if inode in original_inodes:
                continue
            original_inodes.add(inode)
            dest = control / f"source-{len(seeds)}"
            copy(source,dest)
            seeds.append(dest)
        baseline = measure()
        if baseline["data_bytes"] <= 0:
            raise ValueError("control requires a physically allocated lower")
        for slot in range(count):
            for i, seed in enumerate(seeds):
                os.link(seed,control / f"view-{slot}-{i}")
        shared = measure()
        positive = evaluate(shared,baseline)
        for i, seed in enumerate(seeds):
            dest = control / f"view-{count-1}-{i}"
            if not os.path.samestat(dest.stat(),seed.stat()):
                raise AssertionError("positive control did not share its lower inode")
            dest.unlink()
            copy(seed,dest)
            if os.path.samestat(dest.stat(),seed.stat()):
                raise AssertionError("negative control did not obtain a separate inode")
        copied = measure()
        negative = evaluate(copied,baseline)
        resolved = (baseline["filesystem"] == "tmpfs" and positive["data"]["passed"]
                    and positive["total"]["passed"] and not negative["data"]["passed"]
                    and not negative["total"]["passed"])
        return {"baseline":baseline,"positive":positive,"negative":negative,
                "count":count,"materialized_consumers":1,"input_files":len(seeds),
                "passed":resolved,"filesystem":baseline["filesystem"]}
    finally:
        shutil.rmtree(control)
