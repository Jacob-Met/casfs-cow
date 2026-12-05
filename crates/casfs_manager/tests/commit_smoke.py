#!/usr/bin/env python3
"""Author end-to-end generation test; each invocation owns its mount namespace."""
import contextlib
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

def run(*args, code=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
    assert result.returncode == code, (args, result.returncode, result.stdout, result.stderr)
    return result

def value(*args, code=0):
    return json.loads(run(*args, code=code).stdout)

def main(binary):
    helper = Path(__file__).parents[2] / "casfs_fuse/examples/mount_smoke.py"
    spec = importlib.util.spec_from_file_location("mount_author", helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with tempfile.TemporaryDirectory(prefix="casfs-commit-") as tmp:
        root = Path(tmp)
        ram, source, store = root / "ram", root / "source", root / "store"
        ram.mkdir(mode=0o700)
        source.mkdir(mode=0o700)
        data = hashlib.shake_256(b"commit author fixture").digest(1024 * 1024)
        (source / "base").write_bytes(data)
        os.link(source / "base", source / "alias")
        (source / "equal").write_bytes(data)
        (source / "gone").write_bytes(b"removed")
        os.symlink("base", source / "sym")
        run(binary, "init", store)
        parent = run(binary, "snapshot", store, source).stdout.strip()
        assert value(binary, "ref", store, "work", code=1)["root"] is None
        assert value(binary, "publish", store, "work", "-", parent)["root"] == parent
        run("mount", "-t", "tmpfs", "-o", "size=32m,mode=0700", "tmpfs", ram)
        try:
            a, b, c = root / "a", root / "b", root / "c"
            ua, ub, uc = ram / "ua", ram / "ub", ram / "uc"
            for path in (a, b, c, ua, ub, uc):
                path.mkdir(mode=0o700)
            with module.mounted(binary, store, parent, a, ua), module.mounted(binary, store, parent, b, ub):
                writer = os.open(a / "alias", os.O_RDWR)
                try:
                    os.pwrite(writer, b"new", 7)
                    busy = run(binary, "commit", a, ua, "work", parent, code=2)
                    assert json.loads(busy.stderr)["errno"] == errno.EBUSY
                    assert value(binary, "ref", store, "work")["root"] == parent
                finally:
                    os.close(writer)
                os.rename(a / "base", a / "renamed")
                os.unlink(a / "gone")
                os.unlink(a / "sym")
                os.symlink("renamed", a / "sym")
                run("mount", "--bind", b, a)
                try:
                    wrong = run(binary, "commit", a, ua, "work", parent, code=2)
                    assert "identity changed" in json.loads(wrong.stderr)["message"]
                    assert value(binary, "ref", store, "work")["root"] == parent
                finally:
                    run("umount", a)
                expected = data[:7] + b"new" + data[10:]
                first = value(binary, "commit", a, ua, "work", parent)
                assert first["committed"] and first["root"] != parent
                generation = first["root"]
                checkpoint = run(binary, "checkpoint", store, generation).stdout.strip()
                assert (store / "objects" / checkpoint).read_bytes().startswith(b"CASFSM\x00\x01")
                assert (b / "base").read_bytes() == data
                assert (store / "objects" / generation).read_bytes().startswith(b"CASFSD\x00\x01")
                with open(b / "base", "r+b", buffering=0) as stream:
                    stream.write(b"competing")
                lost = value(binary, "commit", b, ub, "work", parent, code=1)
                assert lost["root"] == generation and lost["prepared"] != generation
                assert value(binary, "ref", store, "work")["root"] == generation
                with module.mounted(binary, store, generation, c, uc):
                    assert (c / "renamed").read_bytes() == expected
                    assert (c / "equal").read_bytes() == data
                    assert not (c / "gone").exists()
                    assert os.readlink(c / "sym") == "renamed"
                    assert os.stat(c / "renamed").st_ino == os.stat(c / "alias").st_ino
                    assert os.stat(c / "equal").st_ino != os.stat(c / "alias").st_ino
                    restored = root / "checkpoint-tree"
                    run(binary, "checkout", store, checkpoint, restored)
                    assert (restored / "renamed").read_bytes() == expected
                    assert os.stat(restored / "alias").st_ino == os.stat(restored / "renamed").st_ino
                    before = set((store / "objects").iterdir())
                    same = value(binary, "commit", c, uc, "work", generation)
                    assert same["unchanged"] and same["root"] == generation
                    assert set((store / "objects").iterdir()) == before
                # An abandoned two-phase request must thaw without publishing.
                connection = socket.socket(socket.AF_UNIX)
                connection.connect(str(ua / ".casfs-control.sock"))
                connection.sendall(f"COMMIT work {generation}\n".encode())
                assert connection.recv(4096).startswith(b"READY ")
                try:
                    os.open(a / "forbidden", os.O_WRONLY | os.O_CREAT, 0o600)
                    raise AssertionError("frozen namespace accepted a mutation")
                except OSError as error:
                    assert error.errno == errno.EBUSY
                connection.close()
                deadline = time.monotonic() + 3
                while True:
                    try:
                        (a / "after-abort").write_bytes(b"thawed")
                        break
                    except OSError as error:
                        assert error.errno == errno.EBUSY and time.monotonic() < deadline
                        time.sleep(0.01)
                assert value(binary, "ref", store, "work")["root"] == generation
                print(json.dumps({"parent": parent, "root": generation, "busy_writer_rejected": True,
                                  "conflict_inspectable": True, "new_mount_roundtrip": True,
                                  "unchanged_no_new_objects": True, "abandoned_request_thawed": True}))
        finally:
            run("umount", ram)

if __name__ == "__main__":
    binary = os.path.abspath(sys.argv[1])
    if os.environ.get("CASFS_COMMIT_NAMESPACE") != "1":
        os.execvpe("unshare", ["unshare", "-Urnm", "--propagation", "private", sys.executable,
                              os.path.abspath(__file__), binary], dict(os.environ, CASFS_COMMIT_NAMESPACE="1"))
    main(binary)
