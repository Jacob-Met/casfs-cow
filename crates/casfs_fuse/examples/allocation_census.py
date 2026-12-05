"""Linux quiescent allocation census for explicit roots, owner tokens and local FDs.

The caller owns the barrier and the process set. A stable double observation is
a point measurement, never a bound on transients or evidence about other tasks.
"""
import contextlib
import os
from pathlib import Path
import stat
import time

DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
PIN = os.O_PATH | os.O_CLOEXEC
MAX_DETAIL = 320


def _read_at(dfd, name):
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=dfd)
    with os.fdopen(fd, "rb") as stream:
        return stream.read()


def _start(dfd):
    # comm may contain spaces, ')' or newlines. The fixed suffix starts at state.
    return int(_read_at(dfd, "stat").rsplit(b") ", 1)[1].split()[19])


def owner(pid):
    """Capture (pid,starttime) at launch; retain the token across the barrier."""
    if type(pid) is not int or pid <= 0:
        raise ValueError("expected a positive PID")
    dfd = os.open(f"/proc/{pid}", DIR)
    try:
        return (pid, _start(dfd))
    finally:
        os.close(dfd)


def _mount(fd):
    for line in Path(f"/proc/self/fdinfo/{fd}").read_bytes().splitlines():
        if line.startswith(b"mnt_id:"):
            return int(line.split()[1])
    raise ValueError("fdinfo omitted mount ID")


def _usage(fd):
    s = os.fstatvfs(fd)
    return {"blocks": s.f_blocks, "free_blocks": s.f_bfree,
            "fragment_bytes": s.f_frsize, "available_blocks": s.f_bavail,
            "used_bytes": (s.f_blocks - s.f_bfree) * s.f_frsize,
            "files": s.f_files, "free_files": s.f_ffree, "fsid": s.f_fsid}


def _open_root(path):
    fd = os.open("/", DIR)
    try:
        for name in Path(os.path.abspath(path)).parts[1:]:
            child = os.open(name, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


class _Pass:
    def __init__(self, roots):
        self.roots = roots
        self.allowed = {r["mount"] for r in roots.values()}
        self.devices = {r["dev"] for r in roots.values()}
        self.rows = {}
        self.gaps = []
        self.tasks = set()

    def gap(self, kind, where, exc=None):
        gap = {"kind": kind, "location": where}
        if exc is not None:
            gap["detail"] = str(exc)[:MAX_DETAIL]
            if isinstance(exc, OSError):
                gap["errno"] = exc.errno
        self.gaps.append(gap)

    def record(self, s, mount, source, ref):
        key = (s.st_dev, s.st_ino)
        info = {"dev": s.st_dev, "ino": s.st_ino, "mode": s.st_mode,
                "size": s.st_size, "links": s.st_nlink,
                "allocated_bytes": s.st_blocks * 512, "mtime_ns": s.st_mtime_ns,
                "ctime_ns": s.st_ctime_ns}
        row = self.rows.get(key)
        if row is None:
            row = self.rows[key] = {**info, "mount_ids": [], "paths": [], "fds": [], "maps": []}
        elif any(row[k] != v for k, v in info.items()):
            self.gap("inode_changed", list(key))
        if mount is not None and mount not in row["mount_ids"]:
            row["mount_ids"].append(mount)
        row[source].append(ref)

    def walk(self, label, parent, root_mount, rel=b"", ancestors=frozenset()):
        here = os.fstat(parent)
        key = (here.st_dev, here.st_ino)
        self.record(here, root_mount, "paths", [label, rel.hex()])
        if key in ancestors:
            self.gap("directory_cycle", [label, rel.hex()])
            return
        for name in sorted(map(os.fsencode, os.listdir(parent))):
            path = rel + (b"/" if rel else b"") + name
            ref = [label, path.hex()]
            try:
                pin = os.open(name, PIN | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    s, mount = os.fstat(pin), _mount(pin)
                    if mount != root_mount:
                        self.gap("nested_mount_boundary", [*ref, mount])
                    elif stat.S_ISDIR(s.st_mode):
                        # Reopen the pinned directory, never a reassigned path.
                        child = os.open(".", DIR, dir_fd=pin)
                        try:
                            self.walk(label, child, root_mount, path, ancestors | {key})
                        finally:
                            os.close(child)
                    else:
                        self.record(s, mount, "paths", ref)
                finally:
                    os.close(pin)
            except (OSError, ValueError, RecursionError) as exc:
                self.gap("walk_entry", ref, exc)

    def fd(self, fd, ref):
        s, mount = os.fstat(fd), _mount(fd)
        if s.st_dev not in self.devices:
            return
        if mount not in self.allowed:
            # A bind mount of the same superblock can retain an unlinked inode.
            # Count the allocation while retaining the unregistered mount alias.
            self.gap("same_device_other_mount", [*ref, mount])
        self.record(s, mount, "fds", ref)

    def process(self, pid, ticks, pfd):
        if _start(pfd) != ticks:
            self.gap("owner_identity_changed", [pid, ticks])
            return
        if pid == os.getpid():
            self.gap("observer_process_requires_explicit_fds", [pid, ticks])
            return
        taskdir = os.open("task", DIR, dir_fd=pfd)
        try:
            for tid in sorted(os.listdir(taskdir), key=int):
                try:
                    tfd = os.open(tid, DIR, dir_fd=taskdir)
                    try:
                        thread_ticks = _start(tfd)
                        self.tasks.add((pid, ticks, int(tid), thread_ticks))
                        self.thread_fds(tfd, pid, ticks, int(tid), thread_ticks)
                    finally:
                        os.close(tfd)
                except (OSError, ValueError, IndexError) as exc:
                    self.gap("owner_thread_unreadable", [pid, ticks, int(tid)], exc)
        finally:
            os.close(taskdir)
        # maps provides dev/ino even for an unlinked mapping with no descriptor.
        # map_files is permission gated; don't substitute a pathname from maps.
        for raw in _read_at(pfd, "maps").splitlines():
            fields = raw.split(None, 5)
            if len(fields) < 5:
                raise ValueError("malformed proc maps")
            area, perms, start, device, inode = fields[:5]
            dev = os.makedev(*(int(n, 16) for n in device.split(b":")))
            if dev not in self.devices:
                continue
            if not int(inode):
                self.gap("mapping_without_inode", [pid, ticks, area.decode(), dev])
                continue
            key = (dev, int(inode))
            ref = [pid, ticks, area.decode(), perms.decode(), int(start, 16)]
            if key in self.rows:
                self.rows[key]["maps"].append(ref)
                continue
            try:
                fd = os.open(b"map_files/" + area, PIN, dir_fd=pfd)
                try:
                    s, mount = os.fstat(fd), _mount(fd)
                    if key != (s.st_dev, s.st_ino):
                        self.gap("mapping_identity_changed", [*ref, *key])
                    else:
                        self.record(s, mount, "maps", ref)
                        if mount not in self.allowed:
                            self.gap("same_device_other_mapping_mount", [*ref, mount])
                finally:
                    os.close(fd)
            except (OSError, ValueError) as exc:
                self.gap("mapping_without_stat", [*ref, *key], exc)
        if _start(pfd) != ticks:
            self.gap("owner_identity_changed", [pid, ticks])

    def thread_fds(self, tfd, pid, ticks, tid, thread_ticks):
        # Linux threads may have distinct descriptor tables after unshare.
        table = os.open("fd", DIR, dir_fd=tfd)
        try:
            for number in sorted(os.listdir(table), key=int):
                ref = [pid, ticks, tid, thread_ticks, int(number)]
                try:
                    fd = os.open(number, PIN, dir_fd=table)
                    try:
                        self.fd(fd, ref)
                    finally:
                        os.close(fd)
                except (OSError, ValueError) as exc:
                    self.gap("owner_fd_inaccessible", ref, exc)
        finally:
            os.close(table)

    def scan(self, local, procs):
        for label, root in self.roots.items():
            try:
                self.walk(label, root["fd"], root["mount"])
            except (OSError, ValueError, RecursionError) as exc:
                self.gap("walk_root", label, exc)
        for source, pin in local:
            try:
                # Dup keeps the first inode alive; confirm the caller's descriptor
                # still refers to that inode/mount in this observation.
                if (not os.path.samestat(os.fstat(source), os.fstat(pin))
                        or _mount(source) != _mount(pin)):
                    self.gap("owned_fd_reassigned", source)
                self.fd(pin, ["self", source])
            except (OSError, ValueError) as exc:
                self.gap("owned_fd_changed", source, exc)
        for pid, ticks, pfd in procs:
            try:
                self.process(pid, ticks, pfd)
            except (OSError, ValueError, IndexError) as exc:
                self.gap("owner_unreadable", [pid, ticks], exc)
        for row in self.rows.values():
            for field in ("paths", "mount_ids", "maps"):
                row[field].sort()
            row["fds"].sort(key=str)


def census(roots, *, owned_fds=(), owners=(), verify=None):
    """Inspect explicitly named filesystem roots and holders after caller quiescence.

    Each filesystem is reconciled once by device, even with several root labels.
    Named roots may be subdirectories. Filesystem metadata, unknown holders and
    shared blocks can yield a signed residual; it never supplies sharing credit.
    verify({caller_fd: private_dup}) can collect evidence via pread between the
    two inventories. The duplicates stay pinned until the final statvfs sample.
    The callback borrows them and must leave them open and unmodified.
    """
    if not roots:
        raise ValueError("at least one named root is required")
    started = time.monotonic_ns()
    gaps, points, local, procs, usage, access = [], {}, [], [], {}, {}
    with contextlib.ExitStack() as stack:
        def hold(fd):
            stack.callback(os.close, fd)
            return fd
        for label, path in sorted(roots.items()):
            try:
                fd = hold(_open_root(path))
                s, mount = os.fstat(fd), _mount(fd)
                points[label] = {"fd": fd, "mount": mount, "dev": s.st_dev,
                                 "ino": s.st_ino, "path": os.fsencode(os.path.abspath(path)).hex()}
                if s.st_dev not in usage:
                    usage[s.st_dev] = {"before": _usage(fd)}
                    access[s.st_dev] = fd
            except (OSError, ValueError) as exc:
                gaps.append({"kind": "open_root", "location": label, "detail": str(exc)})
        for source in owned_fds:
            if type(source) is not int:
                raise ValueError("owned_fds expects integer descriptors")
            try:
                local.append((source, hold(os.dup(source))))
            except OSError as exc:
                gaps.append({"kind": "invalid_owned_fd", "location": source, "errno": exc.errno})
        for pid, ticks in sorted(set(owners)):
            if type(pid) is not int or type(ticks) is not int or pid <= 0 or ticks < 0:
                raise ValueError("expected (positive pid, start_ticks) owner token")
            try:
                fd = hold(os.open(f"/proc/{pid}", DIR))
                if _start(fd) != ticks:
                    raise ValueError("owner starttime mismatch")
                procs.append((pid, ticks, fd))
            except (OSError, ValueError, IndexError) as exc:
                gaps.append({"kind": "owner_unbound", "location": [pid, ticks], "detail": str(exc)})
        first, last = _Pass(points), _Pass(points)
        first.scan(local, procs)
        verification = None
        if verify is not None:
            try:
                verification = verify(dict(local))
            except Exception as exc:
                gaps.append({"kind": "verification_failed", "detail": str(exc)[:MAX_DETAIL]})
        last.scan(local, procs)
        for label, point in points.items():
            try:
                check = _open_root(os.fsdecode(bytes.fromhex(point["path"])))
                try:
                    if not os.path.samestat(os.fstat(check), os.fstat(point["fd"])) or _mount(check) != point["mount"]:
                        gaps.append({"kind": "root_replaced", "location": label})
                finally:
                    os.close(check)
            except OSError as exc:
                gaps.append({"kind": "root_reopen", "location": label, "errno": exc.errno})
        gaps.extend(first.gaps)
        gaps.extend(last.gaps)
        changed = [list(k) for k in sorted(first.rows.keys() | last.rows.keys())
                   if first.rows.get(k) != last.rows.get(k)]
        if changed:
            gaps.append({"kind": "inventory_changed_between_passes", "inodes": changed})
        if first.tasks != last.tasks:
            gaps.append({"kind": "owner_thread_set_changed", "tasks": sorted(first.tasks ^ last.tasks)})
        filesystems = []
        fsids = {}
        stable = not gaps
        for dev, totals in sorted(usage.items()):
            rows = [r for r in last.rows.values() if r["dev"] == dev]
            regular = sum(r["allocated_bytes"] for r in rows if stat.S_ISREG(r["mode"]))
            other = sum(r["allocated_bytes"] for r in rows if not stat.S_ISREG(r["mode"]))
            try:
                end = _usage(access[dev])
            except OSError as exc:
                gaps.append({"kind": "ending_statvfs_unavailable", "dev": dev, "errno": exc.errno})
                stable = False
                filesystems.append({"dev": dev, **totals, "after": None, "regular_bytes": regular,
                                    "other_inode_bytes": other, "residual_bytes": None})
                continue
            previous_dev = fsids.setdefault(end["fsid"], dev)
            if previous_dev != dev:
                gaps.append({"kind": "possible_shared_filesystem_domain", "devices": [previous_dev, dev]})
            residual = end["used_bytes"] - regular - other
            if totals["before"] != end:
                gaps.append({"kind": "statvfs_changed", "dev": dev})
                stable = False
            if residual:
                gaps.append({"kind": "statvfs_unreconciled", "dev": dev, "bytes": residual})
            filesystems.append({"dev": dev, **totals, "after": end, "regular_bytes": regular,
                                "other_inode_bytes": other, "residual_bytes": residual})
        ended = time.monotonic_ns()
    return {"schema": "casfs.allocation-census.v1", "started_ns": started, "ended_ns": ended,
            "duration_ns": ended - started, "scope": "supplied roots, descriptor and process owners only",
            "external_holders_checked": False, "peak_bound": False, "sharing_credit_bytes": 0,
            "scoped_observations_stable": stable, "point_reconciled": not gaps,
            "roots": {label: {k: v for k, v in p.items() if k != "fd"} for label, p in points.items()},
            "verification": verification, "owners": [[p, t] for p, t, _ in procs], "filesystems": filesystems,
            "files": [last.rows[k] for k in sorted(last.rows)], "gaps": gaps}
