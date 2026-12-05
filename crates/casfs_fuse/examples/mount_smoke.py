#!/usr/bin/env python3
"""Author smoke against an installed casfs binary in a disposable mount namespace."""
import contextlib
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time


def run(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()


def records(point):
    """Retain the kernel's mount type and source, independently of CLI status."""
    expected = os.fsencode(point)
    matches = []
    for entry in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = entry.split(b" - ", 1)
        if left.split()[4] == expected:
            matches.append(right.decode().split()[:2])
    return matches


@contextlib.contextmanager
def mounted(binary, store, tree, point, upper, *, daemon_env=None, pass_fds=()):
    process = subprocess.Popen([binary, "mount", store, tree, point, upper],
                               env=daemon_env, pass_fds=pass_fds)
    try:
        deadline = time.monotonic() + 10
        # The mount becomes visible before its ready callback finishes. The
        # control socket is bound only after the identity record is complete.
        while not records(point) or not (Path(upper) / ".casfs-control.sock").is_socket():
            code = process.poll()
            if code is not None:
                raise RuntimeError(f"mount exited early with code {code}")
            if time.monotonic() >= deadline:
                raise TimeoutError(f"mount did not appear at {point}")
            time.sleep(0.025)
        actual = records(point)
        assert len(actual) == 1 and actual[0][0] == "fuse.casfs-cow", actual
        source = actual[0][1]
        assert re.fullmatch(r"casfs-cow:[0-9a-f]{32}", source), source
        status = json.loads(run(binary, "status", point))
        assert status["mounted"] and status["source"] == source
        marker = (Path(upper) / ".casfs-session").read_text().splitlines()
        assert len(marker) == 9 and marker[0] == "CASFS_SESSION_1"
        assert int(marker[1]) == status["mount_id"] and marker[7] == source
        assert marker[6] == os.fsencode(os.path.realpath(point)).hex() and marker[8] == tree
        yield
        run(binary, "unmount", point)
        assert process.wait(timeout=5) == 0
        assert not records(point)
        assert not list(upper.iterdir()), "upper was not cleared"
    finally:
        if records(point):
            subprocess.run(["fusermount3", "-u", "--", point], timeout=5, check=False)
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def exercise(left, right, data):
    # Manifest timestamps begin at the epoch. Mount-local changes propagate
    # through aliases and open descriptors without changing another mount.
    initial = os.stat(left / "blob")
    assert (initial.st_mtime_ns, initial.st_ctime_ns) == (0, 0)
    # Pin the lower inode before writing through a separate hardlink.
    with open(left / "blob", "rb", buffering=0) as reader:
        assert reader.read() == data
        with open(left / "alias", "r+b", buffering=0) as writer:
            writer.seek(4096)
            writer.write(b"upper")
            os.fsync(writer.fileno())
            updated = os.fstat(reader.fileno())
            assert updated.st_mtime_ns > 0 and updated.st_ctime_ns > 0
            assert os.stat(left / "alias").st_mtime_ns == updated.st_mtime_ns
            assert os.stat(right / "blob").st_mtime_ns == 0
            changed = data[:4096] + b"upper" + data[4101:]
            reader.seek(0)
            assert reader.read() == changed
            assert (right / "blob").read_bytes() == data
            assert os.fstat(reader.fileno()).st_ino == os.stat(left / "alias").st_ino
            os.unlink(left / "alias")
            os.unlink(left / "blob")
            assert os.fstat(reader.fileno()).st_nlink == 0
            explicit = (-123456789, 1_500_000_000_123_456_789)
            os.utime(writer.fileno(), ns=explicit)
            observed = os.fstat(reader.fileno())
            assert (observed.st_atime_ns, observed.st_mtime_ns) == explicit
            os.fchmod(writer.fileno(), 0o640)
            mode_changed = os.fstat(writer.fileno())
            assert stat.S_IMODE(mode_changed.st_mode) == 0o640
            assert mode_changed.st_mtime_ns == explicit[1]
            assert mode_changed.st_ctime_ns > observed.st_ctime_ns
            os.utime(writer.fileno(), None)
            current = os.fstat(reader.fileno())
            assert current.st_atime_ns > explicit[1] and current.st_mtime_ns > explicit[1]
            os.ftruncate(writer.fileno(), 17)
            os.fsync(writer.fileno())
            reader.seek(0)
            assert reader.read() == data[:17]
    assert not (left / "alias").exists()
    assert (right / "alias").read_bytes() == data
    d = left / "empty"
    dirfd = os.open(d, os.O_DIRECTORY | os.O_RDONLY)
    try:
        original = os.fstat(dirfd).st_ino
        newdir = left / "moved"
        os.rename(d, newdir)
        os.fchmod(dirfd, 0o751)
        assert stat.S_IMODE(newdir.stat().st_mode) == 0o751
        assert os.fstat(dirfd).st_ino == original
        os.rmdir(newdir)
        assert os.fstat(dirfd).st_nlink == 0
    finally:
        os.close(dirfd)


def main(binary):
    with tempfile.TemporaryDirectory(prefix="casfs-author-", dir="/tmp") as tmp:
        root = Path(tmp)
        ram = root / "ram"
        ram.mkdir()
        run("mount", "-t", "tmpfs", "-o", "size=32m,mode=0700,nodev,nosuid", "tmpfs", ram)
        try:
            assert records(ram) == [["tmpfs", "tmpfs"]]
            src, store = root / "src", root / "store"
            src.mkdir()
            (src / "empty").mkdir()
            data = hashlib.shake_256(b"casfs author smoke").digest(1024 * 1024)
            (src / "blob").write_bytes(data)
            os.link(src / "blob", src / "alias")
            run(binary, "init", store)
            tree = run(binary, "snapshot", store, src)
            a, b, ua, ub = root / "a", root / "b", ram / "ua", ram / "ub"
            for directory in (a, b, ua, ub):
                directory.mkdir(mode=0o700)
            with mounted(binary, store, tree, a, ua), mounted(binary, store, tree, b, ub):
                exercise(a, b, data)
                assert not list(ub.joinpath(".casfs-data").iterdir())
            expected = hashlib.sha256(data).hexdigest()
            assert json.loads(run(binary, "verify", store, expected))["bytes"] == len(data)
            print(json.dumps({"tree": tree, "lower": expected, "mounts": 2, "status": "passed"}))
        finally:
            run("umount", ram)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 mount_smoke.py /path/to/casfs")
    binary = os.path.abspath(sys.argv[1])
    if os.environ.get("CASFS_SMOKE_SELF_NAMESPACE") != "1":
        env = dict(os.environ, CASFS_SMOKE_SELF_NAMESPACE="1")
        os.execvpe("unshare", ["unshare", "-Urnm", "--propagation", "private",
                              sys.executable, os.path.abspath(__file__), binary], env)
    main(binary)
