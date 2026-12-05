#!/usr/bin/env python3
"""Exercise real mount ownership and foreground termination in a private namespace."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def command(*args, expected=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=15)
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    return result.stdout.strip()


def start(binary, store, tree, view, upper):
    process = subprocess.Popen([binary, "mount", str(store), tree, str(view), str(upper)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(("early mount exit", process.returncode, process.communicate()))
        probe = subprocess.run([binary, "status", str(view)], capture_output=True, text=True, timeout=2)
        if probe.returncode == 0:
            assert json.loads(probe.stdout)["mounted"]
            return process
        time.sleep(0.025)
    process.kill()
    process.wait()
    raise TimeoutError("mount readiness")


def main(binary):
    with tempfile.TemporaryDirectory(prefix="casfs-lifecycle-") as tmp:
        root = Path(tmp)
        source, view, upper = root / "source", root / "view", root / "upper"
        for path in (source, view, upper):
            path.mkdir(mode=0o700)
        (source / "original").write_bytes(b"lower data")
        store = root / "store"
        command(binary, "init", store)
        tree = command(binary, "snapshot", store, source)
        command("mount", "-t", "tmpfs", "-o", "size=16m,mode=0700", "tmpfs", upper)
        process = None
        overmounted = False
        try:
            process = start(binary, store, tree, view, upper)
            original_device = view.stat().st_dev
            command("mount", "-t", "tmpfs", "-o", "size=1m,mode=0700", "sentinel", view)
            overmounted = True
            assert view.stat().st_dev != original_device
            (view / "sentinel").write_bytes(b"do not detach this filesystem")
            status = json.loads(command(binary, "status", view, expected=1))
            assert status["filesystem"] == "tmpfs" and status["mounted"] is False
            command(binary, "unmount", view, expected=2)
            assert (view / "sentinel").read_bytes() == b"do not detach this filesystem"
            command("umount", view)
            overmounted = False
            assert view.stat().st_dev == original_device
            assert (view / "original").read_bytes() == b"lower data"
            command(binary, "unmount", view)
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == 0, (stdout, stderr)
            assert not list(upper.iterdir())
            process = start(binary, store, tree, view, upper)
            process.terminate()
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == 0, (stdout, stderr)
            assert json.loads(command(binary, "status", view, expected=1))["mounted"] is False
            assert not list(upper.iterdir())
            print(json.dumps({"overmount_preserved": True, "normal_unmount": True, "sigterm_cleanup": True}))
        finally:
            if overmounted:
                subprocess.run(["umount", str(view)], check=False, timeout=5)
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            subprocess.run(["fusermount3", "-u", str(view)], capture_output=True, timeout=5)
            command("umount", upper)


if __name__ == "__main__":
    binary = os.path.abspath(sys.argv[1])
    if os.environ.get("CASFS_LIFECYCLE_NAMESPACE") != "1":
        environment = dict(os.environ, CASFS_LIFECYCLE_NAMESPACE="1")
        os.execvpe("unshare", ["unshare", "-Urnm", "--propagation", "private",
                              sys.executable, os.path.abspath(__file__), binary], environment)
    main(binary)
