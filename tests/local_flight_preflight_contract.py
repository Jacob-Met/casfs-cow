"""CASFS mount option and local coordination-directory preflight checks."""

import argparse
import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def inventory(root):
    rows = {}
    for path in (root, *sorted(root.rglob("*"))):
        info = path.lstat()
        value = None
        if stat.S_ISREG(info.st_mode):
            value = hashlib.sha256(path.read_bytes()).hexdigest()
        elif stat.S_ISLNK(info.st_mode):
            value = os.readlink(path)
        rows[str(path.relative_to(root))] = (info.st_mode, info.st_dev, info.st_ino, value)
    return rows


@contextlib.contextmanager
def watch_names(root):
    # Watch the owned paths for even temporary file creations or renames.
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify_init1")
    try:
        for path in (root, *root.rglob("*")):
            if stat.S_ISDIR(path.lstat().st_mode):
                # ATTRIB, CLOSE_WRITE, MOVED_FROM/TO, CREATE, DELETE, DELETE_SELF, MOVE_SELF
                if libc.inotify_add_watch(fd, os.fsencode(path), 0x0FCC) < 0:
                    raise OSError(ctypes.get_errno(), f"inotify_add_watch {path}")
        yield fd
    finally:
        os.close(fd)


def invoke(binary, args):
    return subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=12, cwd=binary.parent)


def prepare(binary, *args):
    proc = invoke(binary, args)
    require(proc.returncode == 0, f"setup {args[0]} failed: {proc.stderr!r}")
    return proc.stdout


def rejected(binary, args, root, before):
    with watch_names(root) as fd:
        proc = invoke(binary, args)
        try:
            events = os.read(fd, 65536)
        except BlockingIOError:
            events = b""
        require(not events, "preflight changed a watched path")
    require(inventory(root) == before, "directory inventory changed")
    require(proc.returncode == 2, f"expected CLI rejection; rc={proc.returncode}, stderr={proc.stderr!r}")
    error = json.loads(proc.stderr)
    require(isinstance(error, dict) and error.get("schema") == "casfs.error.v1"
            and isinstance(error.get("message"), str), "missing CLI error receipt")
    return error["message"]


def run(binary, root, results):
    origin, cache, fixture = (root / name for name in ("origin", "cache", "fixture"))
    point, upper, coord = (root / name for name in ("point", "upper", "coord"))
    for path in (fixture, point, upper, coord):
        path.mkdir(mode=0o700)
    (fixture / "input").write_bytes(b"local preflight\n")
    (point / "occupied").write_text("Prevents any valid mount request reaching FUSE.\n")
    tree = None
    for store in (origin, cache):
        prepare(binary, "init", store)
        (store / "objects").chmod(0o700)
        row = prepare(binary, "snapshot", store, fixture).decode().strip()
        require(re.fullmatch(r"[a-f0-9]{64}", row), "snapshot did not return a tree ID")
        require(tree in (None, row), "input generations differ")
        tree = row

    link = root / "coord-link"
    link.symlink_to(coord, target_is_directory=True)
    public = root / "coord-mode-0755"
    public.mkdir()
    public.chmod(0o755)
    before = inventory(root)
    mount = ["mount", cache, tree, point, upper]
    origin_flags = ["--origin-store", origin]
    coord_flag = "--origin-coordination-dir"

    # This downstream error distinguishes option rejection from silently ignoring it.
    destination_error = rejected(binary, mount + origin_flags, root, before)
    require("empty" in destination_error.lower(), "ordinary origin mount did not reach occupied-point check")
    control = rejected(binary, mount + origin_flags + [coord_flag, coord], root, before)
    require(control == destination_error, "valid coordination placement did not reach the same preflight stage")
    results.append({"case": "valid-placement-occupied-point", "error": control})

    invalid_options = {
        "coord-without-origin": [coord_flag, coord],
        "duplicate-coordination": origin_flags + [coord_flag, coord, coord_flag, coord],
        "duplicate-origin": origin_flags + origin_flags + [coord_flag, coord],
        "unknown-option": origin_flags + ["--unrecognized-local-option", coord],
        "missing-coordination-value": origin_flags + [coord_flag],
        "missing-origin-value": [coord_flag, coord, "--origin-store"],
    }
    for label, flags in invalid_options.items():
        message = rejected(binary, mount + flags, root, before)
        require(message != destination_error, f"{label}: option was accepted")
        require(any(word in message.lower() for word in ("option", "argument", "flag", "value",
                    "origin", "unknown", "duplicate", "mount", "usage")), f"{label}: unrelated error: {message}")
        results.append({"case": label, "error": message})

    placements = {"final-symlink": link, "mode-0755": public,
                  "cache-objects": cache / "objects", "origin-objects": origin / "objects"}
    for label, placement in placements.items():
        message = rejected(binary, mount + origin_flags + [coord_flag, placement], root, before)
        require(message != destination_error, f"{label}: invalid placement was accepted")
        results.append({"case": label, "error": message})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    receipt = {"scope": "local CLI preflight only", "passed": False, "cases": []}
    try:
        binary = args.binary.resolve(strict=True)
        receipt["binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory(prefix="casfs-coordination-preflight-") as temporary:
            run(binary, Path(temporary), receipt["cases"])
        receipt["passed"] = True
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        receipt["error"] = str(error)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
