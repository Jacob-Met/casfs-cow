"""Manage the harness's own CASFS daemons inside its private mount namespace.

A mount-table observation and fusermount3's path lookup are separate operations.
The receipt records that limitation. The harness must own the namespace and roots.
"""
import base64
import concurrent.futures
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time


IDENTITY_FIELDS = ("id", "device", "filesystem", "source")
LOG_LIMIT = 64 * 1024
START_SECONDS = 25
CLEANUP_SECONDS = 12
MAX_HELPERS = 8


def valid_mount(record):
    return (isinstance(record, dict) and type(record.get("id")) is int and record["id"] > 0
            and isinstance(record.get("device"), str) and re.fullmatch(r"[0-9]+:[0-9]+", record["device"]) is not None
            and record.get("filesystem") == "fuse.casfs-cow" and isinstance(record.get("source"), str)
            and re.fullmatch(r"casfs-cow(?::[0-9a-f]{32})?", record["source"]) is not None)


def mount_matches(expected, observed):
    """Compare a complete CASFS mount identity from the same private namespace."""
    return (valid_mount(expected) and valid_mount(observed)
            and all(expected[k] == observed[k] for k in IDENTITY_FIELDS))


class Sessions:
    def __init__(self, binary, store, generation, points, uppers, count, *,
                 mount_table, run_command, evidence_root=None):
        self.binary, self.store, self.generation = binary, store, generation
        self.points, self.uppers, self.count = Path(points), Path(uppers), count
        self.mount_table, self.run_command = mount_table, run_command
        self.processes = []
        self._observed = [None] * count
        self._ready = [None] * count
        self._log_ids = {}
        self._spool_parent = Path(evidence_root) if evidence_root is not None else self.uppers
        self._spool = None
        self._receipts = None

    def _log_path(self, slot, name):
        return self._spool / f"{slot}.{name}"

    def _open_log(self, slot, name):
        path = self._log_path(slot, name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            self._log_ids[slot, name] = info.st_dev, info.st_ino
            return os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise

    def _capture(self, slot, name):
        path = self._log_path(slot, name)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or (before.st_dev, before.st_ino) != self._log_ids[slot, name]:
                raise ValueError("daemon log identity changed")
            raw = stream.read(LOG_LIMIT)
            after = os.fstat(stream.fileno())
        complete = (len(raw) == before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns
                    and before.st_ctime_ns == after.st_ctime_ns)
        digest = hashlib.sha256(raw).hexdigest()
        metadata = {"bytes": after.st_size, "captured_bytes": len(raw), "complete": complete,
                    "sha256": digest if complete else None, "captured_sha256": digest}
        try:
            value = raw.decode("utf-8")
        except UnicodeDecodeError:
            value = raw.decode("utf-8", "replace")
            metadata["captured_base64"] = base64.b64encode(raw).decode("ascii")
        return value, metadata

    def start(self):
        if self._spool is not None:
            raise RuntimeError("sessions already started")
        self._spool = Path(tempfile.mkdtemp(prefix="casfs-daemon-logs-", dir=self._spool_parent))
        deadline = time.monotonic() + START_SECONDS
        for slot in range(self.count):
            if time.monotonic() >= deadline:
                raise TimeoutError(f"daemon launch deadline at slot {slot}")
            point, upper = self.points / str(slot), self.uppers / str(slot)
            point.mkdir(mode=0o700)
            upper.mkdir(mode=0o700)
            with self._open_log(slot, "stdout") as out, self._open_log(slot, "stderr") as err:
                process = subprocess.Popen([str(self.binary), "mount", str(self.store), self.generation,
                                            str(point), str(upper)], stdout=out, stderr=err)
                self.processes.append(process)
        while True:
            table = self.mount_table()
            for slot, process in enumerate(self.processes):
                if process.poll() is not None:
                    raise RuntimeError({"slot": slot, "mount_rc": process.returncode,
                                        "stdout": self._capture(slot, "stdout")[0],
                                        "stderr": self._capture(slot, "stderr")[0]})
                point = self.points / str(slot)
                observed = table.get(str(point))
                if self._observed[slot] is not None:
                    if not mount_matches(self._observed[slot], observed):
                        raise RuntimeError(f"slot {slot} mount changed after observation")
                elif observed is not None:
                    if not valid_mount(observed):
                        raise RuntimeError(f"slot {slot} unexpected mount identity")
                    self._observed[slot] = dict(observed)
                if (self._ready[slot] is None and self._observed[slot] is not None and
                        (self.uppers / str(slot) / ".casfs-control.sock").is_socket()):
                    self._ready[slot] = dict(self._observed[slot])
            ready = [r for r in self._ready if r is not None]
            if len({r["id"] for r in ready}) != len(ready):
                raise RuntimeError("duplicate mount ID in readiness barrier")
            if len(ready) == self.count:
                return {"monotonic_ns": time.monotonic_ns(), "mounts": [dict(r) for r in ready],
                        "live_count": len(ready), "pids": [p.pid for p in self.processes]}
            if time.monotonic() >= deadline:
                raise TimeoutError(f"only {len(ready)}/{self.count} kernel mounts became ready")
            time.sleep(0.02)

    def live(self):
        table = self.mount_table()
        current = []
        for slot, expected in enumerate(self._ready):
            observed = table.get(str(self.points / str(slot)))
            if not mount_matches(expected, observed) or self.processes[slot].poll() is not None:
                raise RuntimeError(f"slot {slot} is not the ready daemon and mount")
            current.append(dict(observed))
        return current

    def stop(self):
        if self._receipts is not None:
            return self._receipts
        started = time.monotonic()
        deadline = started + CLEANUP_SECONDS
        regular_end = started + CLEANUP_SECONDS * 0.55
        lazy_end = started + CLEANUP_SECONDS * 0.90
        errors = [[] for _ in range(self.count)]
        denied = set()
        attempted = [[] for _ in range(self.count)]
        observations = [None] * self.count

        def issue(slot, option, end):
            point = self.points / str(slot)
            observed = self.mount_table().get(str(point))
            observations[slot] = observed
            if observed is None:
                return
            if slot in denied:
                return
            if not mount_matches(self._ready[slot], observed):
                denied.add(slot)
                errors[slot].append("refused to unmount unbound or changed mount identity")
                return
            available = end - time.monotonic()
            if available <= 0:
                errors[slot].append(f"cleanup deadline before {option}")
                return
            attempted[slot].append(option)
            self.run_command("fusermount3", option, "--", point, timeout=min(2.0, available))

        def attempt(slot, option, end):
            try:
                issue(slot, option, end)
            except Exception as exc:
                errors[slot].append(f"{option}: {exc!r}")

        def wait_children(end):
            remaining = set(range(len(self.processes)))
            while remaining:
                for slot in tuple(remaining):
                    try:
                        if self.processes[slot].poll() is not None:
                            remaining.remove(slot)
                    except Exception as exc:
                        remaining.remove(slot)
                        errors[slot].append(f"wait: {exc!r}")
                delay = min(0.02, end - time.monotonic())
                if not remaining or delay <= 0:
                    break
                time.sleep(delay)

        # All workers use the same phase deadlines, including tasks still queued.
        slots = range(len(self.processes))
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_HELPERS) as pool:
            list(pool.map(lambda slot: attempt(slot, "-u", regular_end), slots))
            wait_children(min(regular_end, time.monotonic() + 0.5))
            for slot, process in enumerate(self.processes):
                try:
                    if process.poll() is None:
                        errors[slot].append("daemon did not exit after normal unmount")
                        process.kill()  # Only the original unreaped Popen child.
                except Exception as exc:
                    errors[slot].append(f"kill: {exc!r}")
            list(pool.map(lambda slot: attempt(slot, "-uz", lazy_end), slots))
        wait_children(deadline)
        try:
            final_table = self.mount_table()
        except Exception as exc:
            final_table = None
            for slot in range(self.count):
                errors[slot].append(f"final mount table: {exc!r}")
        receipts = []
        for slot in range(self.count):
            point = self.points / str(slot)
            observed = None if final_table is None else final_table.get(str(point))
            receipt = {"slot": slot, "rc": None, "stdout": "", "stderr": "", "error": None,
                       "residual_mount": None if final_table is None else observed is not None,
                       "upper_entries": None, "identity_check_atomic": False, "mount_expected": self._ready[slot],
                       "mount_last_checked": observations[slot], "mount_final": observed,
                       "unmount_attempts": attempted[slot]}
            if observed is not None:
                errors[slot].append("mount remains after cleanup")
            if slot >= len(self.processes):
                errors[slot].append("daemon not launched")
            else:
                process = self.processes[slot]
                try:
                    receipt["rc"] = process.poll()
                    if receipt["rc"] is None:
                        errors[slot].append("owned daemon not reaped before cleanup deadline")
                except Exception as exc:
                    errors[slot].append(f"poll: {exc!r}")
                for name in ("stdout", "stderr"):
                    try:
                        value, meta = self._capture(slot, name)
                        if receipt["rc"] is None:
                            meta.update(complete=False, sha256=None)
                        receipt[name], receipt[name + "_log"] = value, meta
                        if not meta["complete"]:
                            errors[slot].append(f"incomplete {name} capture")
                    except Exception as exc:
                        receipt[name + "_log"] = {"complete": False}
                        errors[slot].append(f"{name}: {exc!r}")
            try:
                with os.scandir(self.uppers / str(slot)) as entries:
                    receipt["upper_entries"] = sum(1 for _ in entries)
            except Exception as exc:
                errors[slot].append(f"upper inventory: {exc!r}")
            receipt["error"] = "; ".join(errors[slot]) or None
            receipts.append(receipt)
        self._receipts = receipts
        return receipts
