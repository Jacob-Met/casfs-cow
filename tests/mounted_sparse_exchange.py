#!/usr/bin/env python3
"""Compare open-file and directory exchange and sparse I/O with a native tmpfs."""
import ctypes
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


LIBC = ctypes.CDLL(None, use_errno=True)


def checked(rc):
    if rc < 0:
        value = ctypes.get_errno()
        raise OSError(value, os.strerror(value))


def exchange(left, right):
    checked(LIBC.renameat2(-100, os.fsencode(left), -100, os.fsencode(right), 2))


def renamed(root):
    left, right = root / "left", root / "right"
    left.mkdir()
    right.mkdir()
    plain, folder = left / "one", right / "two"
    plain.write_bytes(b"original\0inode")
    os.link(plain, root / "alias")
    folder.mkdir()
    (folder / "child").write_bytes(b"deep")
    with plain.open("r+b") as handle:
        exchange(plain, folder)
        handle.seek(0, 2)
        handle.write(b"x")
        handle.flush()
        facts = [folder.read_bytes().hex(), plain.is_dir(), (plain / "child").read_bytes().hex(),
                 folder.samefile(root / "alias"), folder.stat().st_nlink,
                 os.fstat(handle.fileno()).st_ino == folder.stat().st_ino]
        try:
            exchange(plain, plain / "child")
        except OSError as err:
            facts.append(err.errno)
        else:
            facts.append(0)
        return facts


def sparse(root):
    size = 4096
    path = root / "sparse"
    with path.open("w+b", buffering=0) as handle:
        fd = handle.fileno()
        os.ftruncate(fd, size * 14 + 1)
        os.pwrite(fd, b"L" * size, size)
        os.pwrite(fd, b"R" * size, size * 11)
        checked(LIBC.fallocate(fd, 0, ctypes.c_longlong(size * 3), ctypes.c_longlong(size * 4)))
        checked(LIBC.fallocate(fd, 3, ctypes.c_longlong(size * 4), ctypes.c_longlong(size * 2)))
        os.fsync(fd)
        extents = []
        for offset in (0, size, size * 2, size * 3, size * 4, size * 6, size * 11,
                       size * 12, size * 14 + 1):
            for mode in (os.SEEK_DATA, os.SEEK_HOLE):
                try:
                    value = os.lseek(fd, offset, mode)
                except OSError as err:
                    value = -err.errno
                extents.append([offset, mode, value])
        os.lseek(fd, 0, os.SEEK_SET)
        return [os.fstat(fd).st_size, hashlib.sha256(handle.read()).hexdigest(), extents]


def main():
    cli = Path(sys.argv[1]).resolve(strict=True)
    if os.readlink("/proc/self/ns/mnt") == sys.argv[2]:
        raise RuntimeError("requires disposable private mount namespace")
    with tempfile.TemporaryDirectory() as tmp:
        w = Path(tmp)
        fixture, point, upper, native, store = (w / s for s in ("tree", "mnt", "upper", "native", "store"))
        for directory in (fixture, point, upper, native):
            directory.mkdir(mode=0o700)
        for directory in (upper, native):
            subprocess.run(["mount", "-t", "tmpfs", "-o", "size=32M,mode=0700", "tmpfs", directory], check=True)
        subprocess.run([cli, "init", store], check=True)
        root = subprocess.check_output([cli, "snapshot", store, fixture], text=True).strip()
        proc = subprocess.Popen([cli, "mount", store, root, point, upper])
        try:
            for _ in range(100):
                if os.path.ismount(point):
                    break
                if proc.poll() is not None:
                    raise RuntimeError(f"mount exited {proc.returncode}")
                time.sleep(.05)
            if not os.path.ismount(point):
                raise RuntimeError("mount readiness timeout")
            print(subprocess.check_output([cli, "status", point], text=True), flush=True)
            failures = []
            for name, scenario in (("exchange", renamed), ("sparse", sparse)):
                expected = scenario(native)
                try:
                    actual = scenario(point)
                except OSError as error:
                    actual = {"errno": error.errno, "operation": str(error)}
                print(json.dumps({"case": name, "native": expected, "casfs": actual}), flush=True)
                if actual != expected:
                    failures.append(name)
            if failures:
                raise AssertionError(f"native differential failed {failures}")
        finally:
            if os.path.ismount(point):
                subprocess.run([cli, "unmount", point], check=True)
            proc.wait(timeout=6)
            for directory in (upper, native):
                subprocess.run(["umount", directory], check=True)


if __name__ == "__main__":
    main()
