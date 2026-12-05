#!/usr/bin/env python3
"""Compare MAP_SHARED and live file-status flags on native Linux and a CASFS mount."""
import contextlib
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import sys
import tempfile

# Reuse the author harness for mounting, mountinfo checks and unmount cleanup.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "casfs_fuse" / "examples"))
from mount_smoke import mounted, run


def digest(data):
    return hashlib.sha256(data).hexdigest()


def seed(root, data):
    root.mkdir()
    (root / "blob").write_bytes(data)
    os.link(root / "blob", root / "alias")


def history(root):
    events = []
    with contextlib.ExitStack() as stack:
        def descriptor(path, flags):
            fd = os.open(root / path, flags)
            stack.callback(os.close, fd)
            return fd

        reader = descriptor("blob", os.O_RDONLY)
        writer = descriptor("alias", os.O_RDWR)
        duplicate = os.dup(writer)
        stack.callback(os.close, duplicate)
        window = stack.enter_context(mmap.mmap(reader, 0, access=mmap.ACCESS_READ))
        writable = stack.enter_context(mmap.mmap(writer, 0, flags=mmap.MAP_SHARED,
                                                prot=mmap.PROT_READ | mmap.PROT_WRITE))
        length = len(window)
        page = mmap.PAGESIZE
        events.append(("initial", length, digest(window[:]),
                       os.fstat(reader).st_ino == os.fstat(writer).st_ino))
        n = os.pwrite(writer, b"descriptor-write", page - 4)
        events.append(("pwrite-vs-map", n, digest(window[:]), digest(writable[:])))
        writable[page - 3:page + 2] = b"map!!"
        events.append(("dirty-map-vs-pread", digest(os.pread(reader, length, 0)), digest(window[:])))
        writable.flush()
        os.fsync(writer)
        events.append(("flushed", digest(os.pread(reader, length, 0))))

        initial_flags = fcntl.fcntl(writer, fcntl.F_GETFL)
        fcntl.fcntl(duplicate, fcntl.F_SETFL, initial_flags | os.O_APPEND)
        os.lseek(writer, 0, os.SEEK_SET)
        n = os.write(duplicate, b"appended")
        events.append(("set-append", n, os.fstat(reader).st_size,
                       os.pread(reader, 32, length).hex(),
                       bool(fcntl.fcntl(writer, fcntl.F_GETFL) & os.O_APPEND)))
        # Linux appends even explicit pwrite offsets on an O_APPEND description.
        n = os.pwrite(writer, b"also-end", 1)
        events.append(("append-pwrite", n, os.fstat(reader).st_size,
                       os.pread(reader, 32, length).hex()))
        fcntl.fcntl(writer, fcntl.F_SETFL, initial_flags & ~os.O_APPEND)
        n = os.pwrite(duplicate, b"start", 1)
        events.append(("clear-append", n, os.fstat(reader).st_size, window[:12].hex()))

        appended = descriptor("blob", os.O_RDWR | os.O_APPEND)
        # A MAP_SHARED store updates its addressed page even if opened O_APPEND.
        mapped = stack.enter_context(mmap.mmap(appended, length, flags=mmap.MAP_SHARED,
                                              prot=mmap.PROT_READ | mmap.PROT_WRITE))
        mapped[page + 10:page + 15] = b"mmap!"
        mapped.flush()
        os.fsync(appended)
        events.append(("append-fd-map", os.fstat(reader).st_size,
                       os.pread(reader, 5, page + 10).hex()))
        flags = fcntl.fcntl(appended, fcntl.F_GETFL)
        fcntl.fcntl(appended, fcntl.F_SETFL, flags & ~os.O_APPEND)
        n = os.write(appended, b"head")
        os.fsync(appended)
        events.append(("clear-original-append", n, os.fstat(reader).st_size, window[:12].hex()))
    events.append(("after-close", digest((root / "blob").read_bytes()),
                   digest((root / "alias").read_bytes())))
    return events

def main(binary):
    with tempfile.TemporaryDirectory(prefix="casfs-mapped-io-", dir="/tmp") as d:
        base = Path(d)
        source, native, store = base / "source", base / "native", base / "store"
        data = hashlib.shake_256(b"casfs mapped pages and mutable flags").digest(3 * mmap.PAGESIZE)
        seed(source, data)
        seed(native, data)
        expected = history(native)
        run(binary, "init", store)
        tree = run(binary, "snapshot", store, source)
        point, upper = base / "point", base / "upper"
        point.mkdir(mode=0o700)
        upper.mkdir(mode=0o700)
        run("mount", "-t", "tmpfs", "-o", "size=16m,mode=0700,nodev,nosuid", "tmpfs", upper)
        try:
            with mounted(binary, store, tree, point, upper):
                actual = history(point)
                for left, right in zip(expected, actual, strict=True):
                    if left != right:
                        raise AssertionError(json.dumps({"native": left, "mounted": right}))
                if (source / "blob").read_bytes() != data:
                    raise AssertionError("source changed")
            print(json.dumps({"tree": tree, "fixture": digest(data), "events": actual, "passed": True}))
        finally:
            run("umount", upper)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 mounted_io.py /absolute/path/to/casfs")
    binary = os.path.abspath(sys.argv[1])
    if os.environ.get("CASFS_IO_SELF_NAMESPACE") != "1":
        env = dict(os.environ, CASFS_IO_SELF_NAMESPACE="1", PYTHONDONTWRITEBYTECODE="1")
        os.execvpe("unshare", ["unshare", "-Urnm", "--propagation", "private",
                              sys.executable, os.path.abspath(__file__), binary], env)
    main(binary)
