#!/usr/bin/env python3
"""Account for quiesced Linux regular files, conservatively charging unknown extents.

measure(baseline, candidates) accepts explicit regular file paths and owned integer FDs.
Only inode identity or shared, aligned FIEMAP addresses in a known address domain
earn credit. Sparse ranges, equal content, and distinct mount IDs alone earn none.
st_blocks covers file allocations. statvfs separately observes the whole filesystem.
"""
import argparse
import contextlib
import errno
import fcntl
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import tempfile

# Linux UAPI linux/fiemap.h and linux/fs.h, asm-generic 64-bit ioctl ABI.
HEADER = struct.Struct("=QQIIII")
EXTENT = struct.Struct("=QQQQQIIII")
FS_IOC_FIEMAP = 0xC020660B
FS_IOC_FSGETXATTR = 0x801C581F
FICLONE = 0x40049409
LAST, SHARED = 1, 0x2000
UNSUPPORTED = {errno.ENOTTY, errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL}
MAX_RANGES = 32768


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_blocks,
            info.st_mtime_ns, info.st_ctime_ns, info.st_mode, info.st_nlink)


def _filesystem(fd):
    line = next(line for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
                if line.startswith("mnt_id:"))
    mount_id = int(line.split()[1])
    for raw in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = raw.split(b" - ", 1)
        if int(left.split()[0]) == mount_id:
            return mount_id, os.fsdecode(right.split()[0])
    return mount_id, "unknown"


def _vfs(fd):
    v = os.fstatvfs(fd)
    return {"fragment_bytes": v.f_frsize, "blocks": v.f_blocks,
            "free_blocks": v.f_bfree, "available_blocks": v.f_bavail,
            "used_bytes": (v.f_blocks - v.f_bfree) * v.f_frsize}


def _data_ranges(fd, size):
    result = []
    offset = 0
    try:
        while offset < size:
            try:
                start = os.lseek(fd, offset, os.SEEK_DATA)
            except OSError as exc:
                if exc.errno == errno.ENXIO:
                    break
                raise
            end = min(size, os.lseek(fd, start, os.SEEK_HOLE))
            if not offset <= start < end:
                raise ValueError("non-progressing SEEK_DATA/HOLE")
            result.append([start, end])
            if len(result) > MAX_RANGES:
                return {"status": "range_limit"}
            offset = end
    except OSError as exc:
        if exc.errno in UNSUPPORTED:
            return {"status": "unsupported", "errno": exc.errno}
        raise
    return {"status": "reported", "data": result,
            "hole_bytes": size - sum(b - a for a, b in result)}


def _fiemap(fd):
    result = []
    offset = 0
    batch = 128
    while True:
        buf = bytearray(HEADER.size + batch * EXTENT.size)
        HEADER.pack_into(buf, 0, offset, 2**64 - 1 - offset, 1, 0, batch, 0)
        try:
            fcntl.ioctl(fd, FS_IOC_FIEMAP, buf, True)
        except OSError as exc:
            if exc.errno in UNSUPPORTED or exc.errno in (errno.EPERM, errno.EACCES, errno.EBADR):
                return {"status": "unavailable", "errno": exc.errno}
            raise
        mapped = HEADER.unpack_from(buf)[3]
        if mapped > batch:
            raise ValueError("invalid FIEMAP count")
        if not mapped:
            break
        for i in range(mapped):
            logical, physical, n, _, _, flags, _, _, _ = EXTENT.unpack_from(
                buf, HEADER.size + i * EXTENT.size)
            if logical < offset or not n or logical + n > 2**64-1:
                raise ValueError("invalid FIEMAP extent")
            result.append([logical, physical, n, flags])
            offset = logical + n
        if len(result) > MAX_RANGES:
            return {"status": "range_limit"}
        if result[-1][3] & LAST or offset == 2**64-1:
            break
    return {"status": "reported", "extents": result}


def _domain(fd, fstype):
    if fstype == "ext4":
        return "ext4-data"
    if fstype == "xfs":
        # XFS realtime files can have a different physical address space.
        attrs = bytearray(28)
        try:
            fcntl.ioctl(fd, FS_IOC_FSGETXATTR, attrs, True)
        except OSError:
            return None
        if not struct.unpack_from("=I", attrs)[0] & 1:
            return "xfs-data"
    return None


def _eligible(row):
    info = row["fiemap"]
    if row["domain"] is None or info["status"] != "reported":
        return []
    ranges = []
    unit = row["vfs"]["fragment_bytes"]
    for logical, physical, length, flags in info["extents"]:
        if (unit and physical and flags & SHARED and not flags & ~(LAST | SHARED)
                and not any(value % unit for value in (logical, physical, length))):
            ranges.append((physical, physical + length))
    if sum(b - a for a, b in ranges) > row["allocated_bytes"]:
        return []
    return ranges


def _credit(files):
    events = {}
    for index, row in enumerate(files):
        for begin, end in _eligible(row):
            domain = (row["dev"], row["domain"])
            boundaries = events.setdefault(domain, {})
            boundaries.setdefault(begin, []).append((index, 1))
            boundaries.setdefault(end, []).append((index, -1))
    credit = 0
    for boundaries in events.values():
        active, prev = {}, None
        for at, changes in sorted(boundaries.items()):
            if prev is not None and active:
                lower = any(files[i]["baseline"] for i in active)
                upper = sum(not files[i]["baseline"] for i in active)
                credit += (at - prev) * (upper if lower else max(0, upper - 1))
            for index, direction in changes:
                count = active.get(index, 0) + direction
                if count:
                    active[index] = count
                else:
                    del active[index]
            prev = at
    return credit


def measure(baseline, candidates):
    with contextlib.ExitStack() as pins:
        return _measure(baseline, candidates, pins)


def _measure(baseline, candidates, pins):
    rows, aliases, mounts = {}, [], {}
    for role, sources in (("baseline", baseline), ("candidate", candidates)):
        for source in sources:
            by_fd = type(source) is int
            if by_fd:
                # Keep a private reference until final validation, even if the
                # caller closes or reuses its descriptor number in the meantime.
                fd = os.dup(source)
                pins.callback(os.close, fd)
                identifier = source
            else:
                path = os.path.abspath(source)
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                identifier = os.fsencode(path).hex()
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError(f"expected regular file: {source!r}")
                key = (info.st_dev, info.st_ino)
                aliases.append((os.fstat if by_fd else os.lstat, fd if by_fd else path,
                                _fingerprint(info)))
                group = "fds" if by_fd else "paths"
                if key in rows:
                    rows[key][group].append([role, identifier])
                    continue
                mount_id, fstype = _filesystem(fd)
                device = f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"
                vfs = _vfs(fd)
                mounts[str(mount_id)] = {"dev": device, "fs": fstype, "statvfs": vfs}
                # dup shares the original file offset. SEEK_DATA/HOLE must
                # operate on a different open file description. Only this
                # private, pinned FD may be reopened through procfs.
                with contextlib.ExitStack() as queries:
                    query = fd
                    if by_fd:
                        try:
                            query = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_NONBLOCK)
                        except OSError as exc:
                            if exc.errno not in (errno.EACCES, errno.EPERM, errno.ENOENT):
                                raise
                            sparse = fiemap = {"status": "unavailable", "errno": exc.errno}
                            query = None
                        else:
                            queries.callback(os.close, query)
                            if not os.path.samestat(info, os.fstat(query)):
                                raise RuntimeError("reopened descriptor identity changed")
                    if query is not None:
                        sparse = _data_ranges(query, info.st_size)
                        fiemap = _fiemap(query)
                    domain = _domain(query, fstype) if query is not None else None
                row = {"fds": [], "paths": [], "baseline": role == "baseline",
                       "dev": device, "ino": info.st_ino, "mount_id": mount_id,
                       "domain": domain, "size": info.st_size, "nlink": info.st_nlink,
                       "st_blocks": info.st_blocks, "allocated_bytes": info.st_blocks * 512,
                       "vfs": vfs, "sparse": sparse, "fiemap": fiemap}
                row[group].append([role, identifier])
                rows[key] = row
            finally:
                if not by_fd:
                    os.close(fd)
    for inspect, target, before in aliases:
        if _fingerprint(inspect(target)) != before:
            raise RuntimeError(f"file changed during extent measurement: {target!r}")
    files = list(rows.values())
    charge = sum(r["allocated_bytes"] for r in files if not r["baseline"])
    credit = _credit(files)
    return {"schema": "casfs.extent-accounting.v1", "files": files, "mounts": mounts,
            "distinct_candidate_allocated_bytes": charge, "proven_shared_extent_bytes": credit,
            "conservative_additional_bytes": charge - credit}


def _retained_control(root, source):
    """Keep an actual unlinked inode open until after both alias observations."""
    path, link = root / "retained", root / "retained-link"
    with contextlib.ExitStack() as scope:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        scope.callback(os.close, directory)
        before = _vfs(directory)
        with path.open("x+b") as live, open(source, "rb") as src:
            shutil.copyfileobj(src, live)
            live.flush()
            os.fsync(live.fileno())
            os.link(path, link)
            offset = live.seek(1)
            with os.fdopen(os.dup(live.fileno()), "rb", buffering=0) as duplicate:
                aliases = measure([link], [path, live.fileno(), duplicate.fileno()])
                if (len(aliases["files"]) != 1 or len(aliases["files"][0]["fds"]) != 2
                        or aliases["conservative_additional_bytes"] != 0):
                    raise AssertionError("hardlink and duplicated FD identity lost")
                path.unlink()
                link.unlink()
                held = measure([], [live.fileno(), duplicate.fileno()])
                charged = os.fstat(live.fileno()).st_blocks * 512
                if (not charged or len(held["files"]) != 1 or held["files"][0]["nlink"] != 0
                        or held["conservative_additional_bytes"] != charged):
                    raise AssertionError("retained unlinked allocation was lost or counted twice")
                if os.lseek(duplicate.fileno(), 0, os.SEEK_CUR) != offset:
                    raise AssertionError("descriptor scan changed the caller's offset")
                while_held = _vfs(directory)
            one_left = _vfs(directory)
        closed = _vfs(directory)
    return {"aliases": aliases, "unlinked": held, "before": before, "two_fds": while_held,
            "one_fd": one_left, "after_last_close": closed,
            "last_close_released_bytes": one_left["used_bytes"] - closed["used_bytes"]}


def calibrate(parent, source):
    """Independent real-byte copy, hardlink, sparse write and optional real FICLONE."""
    with tempfile.TemporaryDirectory(dir=parent, prefix="casfs-extents-") as scratch:
        root = Path(scratch)
        base, copy, link, sparse, clone = [root / s for s in ("base", "copy", "link", "sparse", "clone")]
        for target in (base, copy):
            with open(source, "rb") as src, target.open("xb") as dest:
                shutil.copyfileobj(src, dest)
                dest.flush()
                os.fsync(dest.fileno())
        if not base.stat().st_blocks or not base.stat().st_size:
            raise ValueError("calibration requires a nonempty allocated file")
        os.link(base, link)
        with sparse.open("xb") as dest, base.open("rb") as src:
            dest.seek(1024 * 1024)
            dest.write(src.read(1))
            dest.flush()
            os.fsync(dest.fileno())
        hard = measure([base], [link])
        independent = measure([base], [copy])
        holes = measure([], [sparse])
        if hard["conservative_additional_bytes"] != 0 or len(hard["files"]) != 1:
            raise AssertionError("hardlink control failed")
        if independent["conservative_additional_bytes"] != copy.stat().st_blocks * 512:
            raise AssertionError("independent copy control was credited")
        if holes["conservative_additional_bytes"] != sparse.stat().st_blocks * 512:
            raise AssertionError("sparse allocation control failed")
        sparse_row = holes["files"][0]
        holes["physically_sparse"] = sparse_row["allocated_bytes"] < sparse_row["size"]
        with base.open("rb") as src, clone.open("xb") as dest:
            try:
                fcntl.ioctl(dest.fileno(), FICLONE, src.fileno())
            except OSError as exc:
                if exc.errno not in UNSUPPORTED | {errno.EXDEV, errno.EPERM, errno.EACCES}:
                    raise
                reflink = {"status": "unavailable", "errno": exc.errno}
            else:
                os.fsync(dest.fileno())
                reflink = {"status": "cloned"}
        if reflink["status"] == "cloned":
            with clone.open("rb") as actual, base.open("rb") as expected:
                while True:
                    a, b = actual.read(65536), expected.read(65536)
                    if a != b:
                        raise AssertionError("clone contents differ")
                    if not a:
                        break
            reflink["measurement"] = measure([base], [clone])
        return {"hardlink": hard, "independent": independent, "sparse": holes, "reflink": reflink,
                "retained": _retained_control(root, source)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    files = modes.add_parser("measure")
    files.add_argument("--baseline", nargs="*", default=[])
    files.add_argument("--candidate", nargs="+", required=True)
    control = modes.add_parser("calibrate")
    control.add_argument("parent")
    control.add_argument("source")
    args = parser.parse_args()
    result = (measure(args.baseline, args.candidate) if args.mode == "measure"
              else calibrate(args.parent, args.source))
    print(json.dumps(result, sort_keys=True))
