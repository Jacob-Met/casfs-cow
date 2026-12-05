"""Compare ordinary native and CASFS namespace operations in an isolated Linux mount namespace."""

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from metadata_cli_contract import kernel_mount


NAMES = [b"\xff", b"aa", b"\x80", b"a", b".hidden", b"\x01"]


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def command(binary, *args):
    return subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=12)


def checked(binary, *args):
    result = command(binary, *args)
    need(result.returncode == 0, f"{args[0]} exited {result.returncode}: {result.stderr!r}")
    return result.stdout


def prepare(root):
    root.mkdir(mode=0o700)
    for name in ("seed", "equal"):
        (root / name).write_bytes(b"initial")
    folder = root / "names"
    folder.mkdir()
    for name in NAMES:
        with open(os.path.join(os.fsencode(folder), name), "xb") as out:
            out.write(name)
    (root / "dir").mkdir()
    (root / "dir" / "child").write_bytes(b"child")


def key(info):
    return info.st_dev, info.st_ino


def observe(root, require_sorted):
    ordered = os.listdir(os.fsencode(root / "names"))
    need(sorted(ordered) == sorted(NAMES), "raw directory names differ")
    if require_sorted:
        need(ordered == sorted(NAMES), "mounted directory did not enumerate in raw-byte order")
    # Absence precedes creation. There is no public stat before the first binding.
    fresh = root / "fresh"
    need(not fresh.exists(), "fresh name already exists")
    with fresh.open("xb") as opened:
        fresh_links = [os.fstat(opened.fileno()).st_nlink]
        os.link(fresh, root / "fresh-alias")
        fresh_links.append(os.fstat(opened.fileno()).st_nlink)
        fresh.unlink()
        fresh_links.append(os.fstat(opened.fileno()).st_nlink)
        (root / "fresh-alias").unlink()
        fresh_links.append(os.fstat(opened.fileno()).st_nlink)
        need(fresh_links == [1, 2, 1, 0], "fresh inode link transitions differ")
    counts = []
    with contextlib.ExitStack() as files:
        primary = files.enter_context((root / "seed").open("r+b", buffering=0))
        equal = files.enter_context((root / "equal").open("rb", buffering=0))

        def state(stream):
            return os.fstat(stream.fileno())

        def primary_links(expected):
            actual = state(primary).st_nlink
            need(actual == expected, f"expected {expected} links, saw {actual}")
            counts.append(actual)

        initial_primary = key(state(primary))
        need(initial_primary != key(state(equal)), "equal bytes collapsed two inodes")
        need(primary.read() == equal.read() == b"initial", "fixture data mismatch")
        primary_links(1)
        for name, n in (("alias1", 2), ("alias2", 3)):
            os.link(root / "seed", root / name)
            need(key((root / name).stat()) == initial_primary, "hard link changed inode")
            primary_links(n)
        (root / "alias2").write_bytes(b"changed")
        need(os.pread(equal.fileno(), 7, 0) == b"initial", "same-content independent file changed")
        (root / "seed").unlink()
        primary_links(2)
        os.replace(root / "alias1", root / "equal")
        need(state(equal).st_nlink == 0 and os.pread(equal.fileno(), 7, 0) == b"initial",
             "open destination did not retain its unlinked inode")
        need(key((root / "equal").stat()) == initial_primary, "rename replacement lost source identity")
        primary_links(2)
        (root / "alias2").unlink()
        primary_links(1)
        (root / "equal").unlink()
        primary_links(0)
        need(os.pread(primary.fileno(), 7, 0) == b"changed", "last unlink lost held data")
        with (root / "equal").open("xb") as replacement:
            need(os.fstat(replacement.fileno()).st_nlink == 1 and
                 key(os.fstat(replacement.fileno())) not in (initial_primary, key(state(equal))),
                 "recreated name reused a still-live inode")
            replacement.write(b"new")

    fd = os.open(root / "dir", os.O_RDONLY | os.O_DIRECTORY)
    try:
        prior = key(os.fstat(fd))
        os.rename(root / "dir", root / "renamed")
        need(not (root / "dir").exists() and key((root / "renamed").stat()) == prior,
             "directory rename changed inode")
        child_fd = os.open(b"child", os.O_RDONLY, dir_fd=fd)
        with os.fdopen(child_fd, "rb") as child:
            os.unlink(b"child", dir_fd=fd)
            os.rmdir(root / "renamed")
            need(key(os.fstat(fd)) == prior and not (root / "renamed").exists(),
                 "open directory descriptor lost identity after rmdir")
            need(os.fstat(child.fileno()).st_nlink == 0 and child.read() == b"child",
                 "held child failed after directory rename and removal")
    finally:
        os.close(fd)
    return {"raw_names": [n.hex() for n in ordered], "links": counts, "fresh_links": fresh_links,
            "final_names": sorted(os.listdir(root)), "replacement": (root / "equal").read_bytes().hex()}


def run(binary, upper_parent, result):
    work = Path(tempfile.mkdtemp(prefix="casfs-bindings-"))
    upper = Path(tempfile.mkdtemp(prefix="casfs-bindings-upper-", dir=upper_parent))
    point, native, store = (work / name for name in ("point", "native", "store"))
    process = owned = None
    try:
        point.mkdir(mode=0o700)
        prepare(native)
        checked(binary, "init", store)
        generation = checked(binary, "snapshot", store, native).decode().strip()
        result["generation"] = generation
        result["native"] = observe(native, False)
        with (work / "stdout").open("xb") as out, (work / "stderr").open("xb") as err:
            process = subprocess.Popen([binary, "mount", store, generation, point, upper],
                                       stdout=out, stderr=err, stdin=subprocess.DEVNULL)
        result["daemon_pid"] = process.pid
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and process.poll() is None:
            mount = kernel_mount(point)
            if mount:
                need(mount[1] == b"fuse.casfs-cow" and owned in (None, mount), "mount identity changed")
                owned = mount
                reply = command(binary, "status", point, upper)
                if reply.returncode == 0:
                    state = json.loads(reply.stdout)
                    if state.get("responsive") is True:
                        need(state["mounted"] is True and state["mount_id"] == owned[0]
                             and state["daemon_pid"] == process.pid and state["generation"] == generation,
                             "ready status differs from owned runtime")
                        result["mount_id"] = owned[0]
                        break
            time.sleep(.025)
        else:
            raise RuntimeError("owned responsive mount unavailable")
        result["mounted"] = observe(point, True)
        for name in ("links", "fresh_links", "final_names", "replacement"):
            need(result["native"][name] == result["mounted"][name], f"native mismatch: {name}")
        need(kernel_mount(point) == owned, "end mount identity changed")
    finally:
        cleanup = result["cleanup"] = {"complete": False}
        if process is not None:
            current = kernel_mount(point)
            if owned is not None and current == owned:
                checked(binary, "unmount", point, "--if-mounted")
            cleanup["daemon_exit"] = process.wait(timeout=6)
        cleanup["residual_mount"] = kernel_mount(point) is not None
        cleanup["upper_entries"] = len(list(upper.iterdir()))
        if cleanup["residual_mount"] or cleanup["upper_entries"] or cleanup.get("daemon_exit", 0) != 0:
            cleanup["retained_paths"] = [str(work), str(upper)]
            raise RuntimeError("incomplete owned teardown")
        shutil.rmtree(work)
        upper.rmdir()
        cleanup["complete"] = not work.exists() and not upper.exists()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--upper-parent", type=Path, required=True, help="existing private tmpfs directory")
    args = parser.parse_args()
    receipt = {"schema": "casfs.binding-equivalence.v1", "passed": False,
               "scope": "one native tree and one owned FUSE mount; no physical allocation measurement"}
    try:
        binary = args.binary.resolve(strict=True)
        receipt["binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
        run(binary, args.upper_parent, receipt)
        need(receipt["cleanup"]["complete"], "cleanup not confirmed")
        receipt["passed"] = True
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        receipt["error"] = str(exc)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
