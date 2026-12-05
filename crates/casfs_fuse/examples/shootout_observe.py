"""Read-only observations of explicitly supplied Linux shootout resources."""
from collections import deque
import math
import os
from pathlib import Path
import platform
import stat
import threading
import time


_DIRECTORY = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW


def hardware():
    """Describe this guest and the CPUs available to this process."""
    result = {"cpu_model": None, "epyc": None, "cpu_count": None,
              "logical_cpu_count": os.cpu_count(), "kernel": platform.release(),
              "physical_epyc_verified": False, "identity_scope": "guest-visible",
              "mem_available_bytes": None, "errors": []}
    try:
        result["cpu_count"] = len(os.sched_getaffinity(0))
    except OSError as exc:
        result["errors"].append(str(exc))
    try:
        models = {}
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            name, split, value = line.partition(":")
            if split and name.strip() in ("model name", "Hardware", "Processor"):
                models.setdefault(name.strip(), value.strip())
        model = models.get("model name") or models.get("Hardware") or models.get("Processor")
        if not model:
            raise ValueError("CPU model not reported")
        result.update(cpu_model=model, epyc="EPYC" in model.upper())
    except (OSError, ValueError) as exc:
        result["errors"].append(str(exc))
    try:
        line = next((s for s in Path("/proc/meminfo").read_text().splitlines()
                     if s.startswith("MemAvailable:")), "")
        fields = line.split()
        if len(fields) != 3 or fields[2] != "kB":
            raise ValueError("MemAvailable missing or not expressed in KiB")
        result["mem_available_bytes"] = int(fields[1]) * 1024
    except (OSError, ValueError) as exc:
        result["errors"].append(str(exc))
    return result


def _mount_id(fd):
    for row in Path(f"/proc/self/fdinfo/{fd}").read_bytes().splitlines():
        if row.startswith(b"mnt_id:"):
            return int(row.split()[1])
    raise ValueError("directory descriptor has no mount ID")


def _parent(path):
    """Anchor the request without traversing a symlink in an ancestor directory."""
    absolute = Path(os.path.abspath(path))
    current = os.open("/", _DIRECTORY)
    try:
        for component in absolute.parts[1:-1]:
            child = os.open(component, _DIRECTORY, dir_fd=current)
            os.close(current)
            current = child
        return current, os.fsencode(absolute.name) or b"."
    except BaseException:
        os.close(current)
        raise


def named_inventory(roots):
    """Count named allocations once per inode at a caller-supplied closed endpoint.

    entries counts observed path names including the operands. A directory already
    scanned through a prior operand is not traversed twice. Distinct hardlink names
    count as entries; their inode's logical and allocated bytes count only once.
    An unexpected nested mount or traversal error makes exact totals unknown.
    """
    started = time.monotonic_ns()
    inodes, directories = set(), set()
    total = logical = entries = 0
    errors = []

    def visit(parent, name, display, root_mount):
        nonlocal total, logical, entries
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            key = (info.st_dev, info.st_ino)
            entries += 1
            if key not in inodes:
                inodes.add(key)
                total += info.st_blocks * 512
                if stat.S_ISREG(info.st_mode):
                    logical += info.st_size
            if not stat.S_ISDIR(info.st_mode):
                return
            fd = os.open(name, _DIRECTORY, dir_fd=parent)
            try:
                if not os.path.samestat(info, os.fstat(fd)):
                    raise ValueError("directory changed during open")
                mount = _mount_id(fd)
                if root_mount is not None and mount != root_mount:
                    raise ValueError("nested mount outside this root")
                if (mount, key) in directories:
                    return
                directories.add((mount, key))
                for child in os.listdir(fd):
                    raw = os.fsencode(child)
                    visit(fd, raw, os.path.join(display, raw), mount)
            finally:
                os.close(fd)
        except (OSError, ValueError, RecursionError) as exc:
            errors.append({"path_hex": display.hex(), "detail": str(exc)})

    for root in roots:
        display = os.fsencode(os.path.abspath(root))
        try:
            parent, name = _parent(root)
            try:
                visit(parent, name, display, None)
            finally:
                os.close(parent)
        except (OSError, ValueError) as exc:
            errors.append({"path_hex": display.hex(), "detail": str(exc)})
    return {"scope": "named closed endpoints only", "complete": not errors, "errors": errors,
            "total_bytes": total if not errors else None,
            "logical_file_bytes": logical if not errors else None,
            "unique_inodes": len(inodes) if not errors else None,
            "entries": entries if not errors else None,
            "observed_total_bytes": total, "observed_logical_file_bytes": logical,
            "observed_unique_inodes": len(inodes), "observed_entries": entries,
            "extent_sharing_verified": False, "held_unlinked_inodes_included": False,
            "continuous_peak_verified": False, "started_ns": started, "ended_ns": time.monotonic_ns()}


def _read_at(parent, name):
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=parent)
    with os.fdopen(fd, "rb") as source:
        return source.read()


def _start_ticks(proc):
    # Linux stat field 22; the parenthesized comm may itself contain ')'.
    return int(_read_at(proc, "stat").rsplit(b") ", 1)[1].split()[19])


def _memory_row(pid):
    return {"pid": pid, "rss_bytes": None, "pss_bytes": None, "vmhwm_bytes": None,
            "vmhwm_error": None, "start_ticks_before": None, "start_ticks_after": None,
            "complete": False, "errors": [], "started_ns": time.monotonic_ns()}


def _kib_fields(raw, wanted):
    fields = {}
    for line in raw.splitlines():
        parts = line.split()
        if parts and parts[0] in wanted:
            key = parts[0]
            if len(parts) != 3 or parts[2] != b"kB" or key in fields or not parts[1].isdigit():
                raise ValueError(f"invalid or repeated {key.decode()} field")
            fields[key] = int(parts[1]) * 1024
    if fields.keys() != wanted:
        raise ValueError("missing " + ", ".join(k.decode() for k in sorted(wanted - fields.keys())))
    return fields


def _measure_fd(row, fd, expected=None):
    before = row["start_ticks_before"] = _start_ticks(fd)
    if expected is not None and before != expected:
        raise ValueError("process start ticks differ from pinned identity")
    try:
        values = _kib_fields(_read_at(fd, "smaps_rollup"), {b"Rss:", b"Pss:"})
        try:
            hwm = _kib_fields(_read_at(fd, "status"), {b"VmHWM:"})[b"VmHWM:"]
        except (OSError, ValueError) as error:
            # Existing callers use complete for the RSS/PSS pair.
            hwm = None
            row["vmhwm_error"] = str(error)
    finally:
        row["start_ticks_after"] = _start_ticks(fd)
    if row["start_ticks_after"] != before:
        raise ValueError("process identity changed")
    row.update(rss_bytes=values[b"Rss:"], pss_bytes=values[b"Pss:"],
               vmhwm_bytes=hwm, complete=True)


def memory(pid):
    """Read exactly one process and publish values only for a stable identity."""
    row = _memory_row(pid)
    try:
        if type(pid) is not int or pid <= 0:
            raise ValueError("expected positive PID")
        fd = os.open(f"/proc/{pid}", _DIRECTORY)
        try:
            _measure_fd(row, fd)
        finally:
            os.close(fd)
    except (OSError, ValueError, IndexError) as error:
        row["errors"].append(str(error))
    row["ended_ns"] = time.monotonic_ns()
    return row


class MemorySampler:
    """Sample only the process directories pinned by start().

    max_samples limits individual PID records across all sweeps. Counters and
    maxima also include evicted records. Each sweep visits PIDs sequentially.
    """

    def __init__(self, pids, interval=0.05, max_samples=512):
        self.pids = tuple(pids)
        if any(type(pid) is not int or pid <= 0 for pid in self.pids):
            raise ValueError("expected positive integer PIDs")
        if len(set(self.pids)) != len(self.pids):
            raise ValueError("duplicate PID")
        if not math.isfinite(interval) or interval <= 0:
            raise ValueError("expected a positive finite sample interval")
        if type(max_samples) is not int or max_samples < 0:
            raise ValueError("expected a nonnegative sample limit")
        self.interval = interval
        self.samples = deque(maxlen=max_samples)
        self.errors = deque(maxlen=min(max_samples, 32))
        self.error_count = self.sample_count = self.sweep_count = 0
        self.last_sweep_ns = None
        self.max_sweep_gap_ns = self.max_sweep_duration_ns = 0
        self.fds = {}
        self.processes = {}
        self.stop_event = threading.Event()
        self.lifecycle = threading.Lock()
        self.thread = self.started_ns = self.report = None
        self.thread_error = None

    def _close(self):
        for fd in self.fds.values():
            os.close(fd)
        self.fds.clear()

    def start(self):
        with self.lifecycle:
            if self.started_ns is not None:
                raise RuntimeError("sampler already started")
            self.started_ns = time.monotonic_ns()
            try:
                for pid in self.pids:
                    record = {"pid": pid, "start_ticks": None, "pin_error": None, "attempts": 0,
                              "complete_samples": 0, "incomplete_samples": 0,
                              "observed_peak_rss_bytes": None, "observed_peak_pss_bytes": None,
                              "max_vmhwm_bytes": None,
                              "peak_samples": {"rss_bytes": None, "pss_bytes": None, "vmhwm_bytes": None},
                              "last_attempt_ns": None,
                              "last_complete_ns": None, "max_attempt_gap_ns": None,
                              "max_complete_gap_ns": None}
                    self.processes[pid] = record
                    try:
                        fd = os.open(f"/proc/{pid}", _DIRECTORY)
                        self.fds[pid] = fd
                        record["start_ticks"] = _start_ticks(fd)
                    except (OSError, ValueError, IndexError) as error:
                        record["pin_error"] = str(error)
                if self.pids:
                    self._sweep()
                    self.thread = threading.Thread(target=self._run, name="casfs-memory-sampler",
                                                   daemon=True)
                    self.thread.start()
                return self
            except BaseException:
                self._close()
                raise

    def _run(self):
        try:
            while not self.stop_event.wait(self.interval):
                self._sweep()
        except Exception as error:
            self.thread_error = f"{type(error).__name__}: {error}"

    def _sweep(self):
        start = time.monotonic_ns()
        if self.last_sweep_ns is not None:
            self.max_sweep_gap_ns = max(self.max_sweep_gap_ns, start - self.last_sweep_ns)
        self.last_sweep_ns = start
        self.sweep_count += 1
        for pid, record in self.processes.items():
            row = _memory_row(pid)
            if record["pin_error"] is None:
                try:
                    _measure_fd(row, self.fds[pid], record["start_ticks"])
                except (OSError, ValueError, IndexError) as error:
                    row["errors"].append(str(error))
            else:
                row["errors"].append(record["pin_error"])
            row["ended_ns"] = time.monotonic_ns()
            self._record(record, row)
        self.max_sweep_duration_ns = max(self.max_sweep_duration_ns, time.monotonic_ns() - start)

    def _record(self, record, row):
        self.sample_count += 1
        record["attempts"] += 1
        row["sweep"] = self.sweep_count
        now = row["started_ns"]
        if record["last_attempt_ns"] is not None:
            record["max_attempt_gap_ns"] = max(record["max_attempt_gap_ns"] or 0,
                                               now - record["last_attempt_ns"])
        record["last_attempt_ns"] = now
        row["all_fields_complete"] = row["complete"] and row["vmhwm_bytes"] is not None
        for value, peak in (("rss_bytes", "observed_peak_rss_bytes"),
                            ("pss_bytes", "observed_peak_pss_bytes"),
                            ("vmhwm_bytes", "max_vmhwm_bytes")):
            if row[value] is not None and (record[peak] is None or row[value] > record[peak]):
                record[peak] = row[value]
                # Preserve the first witness to each maximum after deque eviction.
                record["peak_samples"][value] = row
        if row["all_fields_complete"]:
            record["complete_samples"] += 1
            if record["last_complete_ns"] is not None:
                record["max_complete_gap_ns"] = max(record["max_complete_gap_ns"] or 0,
                                                    now - record["last_complete_ns"])
            record["last_complete_ns"] = now
        else:
            record["incomplete_samples"] += 1
            self.error_count += 1
            self.errors.append({"pid": row["pid"], "at_ns": now,
                                "detail": row["errors"] or [row["vmhwm_error"]]})
        self.samples.append(row)

    def stop(self):
        with self.lifecycle:
            if self.started_ns is None:
                raise RuntimeError("sampler has not started")
            if self.report is not None:
                return self.report
            self.stop_event.set()
            try:
                if self.thread is not None:
                    self.thread.join()
                    self._sweep()
            except Exception as error:
                self.thread_error = f"{type(error).__name__}: {error}"
            finally:
                self._close()
            self.report = {"schema": "casfs.daemon-memory.v1",
                           "started_ns": self.started_ns, "ended_ns": time.monotonic_ns(),
                           "interval_seconds": self.interval, "sweeps": self.sweep_count,
                           "max_sweep_start_gap_ns": self.max_sweep_gap_ns,
                           "max_sweep_duration_ns": self.max_sweep_duration_ns,
                           "sample_count": self.sample_count, "samples": list(self.samples),
                           "sample_limit": self.samples.maxlen,
                           "samples_dropped": self.sample_count - len(self.samples),
                           "all_samples_retained": self.sample_count == len(self.samples),
                           "incomplete_samples": self.error_count, "errors": list(self.errors),
                           "errors_dropped": self.error_count - len(self.errors),
                           "thread_error": self.thread_error, "processes": list(self.processes.values()),
                           "complete": bool(self.pids) and self.error_count == 0 and self.thread_error is None,
                           "continuous_peak_verified": False,
                           "scope": "Sequential measurements of pinned daemon PIDs. VmHWM is the kernel's "
                                    "per-process lifetime RSS high-water value; RSS and PSS peaks are sampled."}
            return self.report


def peak(records, start_key, end_key):
    """Maximum simultaneous observed half-open intervals; an empty interval counts zero."""
    events = []
    for record in records:
        start, end = record[start_key], record[end_key]
        if type(start) is not int or type(end) is not int or end < start:
            raise ValueError("expected an observed nondecreasing pair of integer timestamps")
        if start < end:
            events.extend(((start, 1), (end, -1)))
    active = maximum = 0
    for _, change in sorted(events):
        active += change
        maximum = max(maximum, active)
    return maximum
