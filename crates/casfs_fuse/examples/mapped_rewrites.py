#!/usr/bin/env python3
"""Compare native and mounted writable mappings during complete CAS-hit writes."""
import argparse
import contextlib
import hashlib
import json
import mmap
import os
from pathlib import Path
import shutil
import sys
import tempfile
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "casfs_manager/tests"))
from hundred_mounts import Sessions, capped, command


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fixture(root):
    root.mkdir()
    # Each full pwrite fits within a single page and a single FUSE request.
    size = mmap.PAGESIZE // 2
    for name, length in (("file", size), ("donor-exact", size), ("donor-grow", size + size // 2)):
        (root / name).write_bytes(hashlib.shake_256(name.encode()).digest(length))
    os.link(root / "file", root / "alias")


def allocation(upper):
    payloads = {}
    for path in sorted((upper / ".casfs-data").iterdir()):
        info = path.stat()
        payloads[path.name] = {"inode": info.st_ino, "dev": info.st_dev, "size": info.st_size,
                               "sha256": digest(path.read_bytes()), "st_blocks": info.st_blocks}
    v = os.statvfs(upper)
    return {"payloads": payloads,
            "allocated_bytes": sum(p["st_blocks"] * 512 for p in payloads.values()),
            "statvfs_used_bytes": (v.f_blocks - v.f_bfree) * v.f_frsize}


def exercise(root, checkpoint):
    original = (root / "file").read_bytes()
    exact = (root / "donor-exact").read_bytes()
    growing = (root / "donor-grow").read_bytes()
    events = []
    with contextlib.ExitStack() as stack:
        writer = stack.enter_context((root / "alias").open("r+b", buffering=0))
        reader = stack.enter_context((root / "file").open("rb", buffering=0))
        mapped = stack.enter_context(mmap.mmap(writer.fileno(), len(original),
                                               flags=mmap.MAP_SHARED,
                                               prot=mmap.PROT_READ | mmap.PROT_WRITE))
        def check(phase, expected):
            alias_stats = [os.fstat(f.fileno()) for f in (writer, reader)]
            alias_stats += [(root / name).stat() for name in ("file", "alias")]
            assert len({(st.st_dev, st.st_ino) for st in alias_stats}) == 1
            assert all(st.st_size == len(expected) and st.st_nlink == 2 for st in alias_stats)
            assert os.pread(reader.fileno(), len(expected) + 1, 0) == expected
            assert os.pread(writer.fileno(), len(expected) + 1, 0) == expected
            assert mapped[:] == expected[:len(mapped)]
            assert (root / "file").read_bytes() == expected
            events.append({"phase": phase, "size": len(expected), "bytes_sha256": digest(expected),
                           "mapped_prefix_sha256": digest(mapped[:])})
            checkpoint(phase, expected)

        check("initial", original)
        private = bytes([original[0] ^ 255]) + original[1:]
        assert os.pwrite(writer.fileno(), private[:1], 0) == 1
        os.fsync(writer.fileno())
        check("private", private)
        for phase, payload in (("exact", exact), ("growing", growing)):
            assert os.pwrite(writer.fileno(), payload, 0) == len(payload)
            os.fsync(writer.fileno())
            check(phase, payload)
        dirty = bytearray(growing)
        dirty[11:16] = b"dirty"
        mapped[11:16] = b"dirty"
        mapped.flush()
        os.fsync(writer.fileno())
        check("dirty_flushed", bytes(dirty))
    return events


def run(binary):
    report = {"schema": "casfs.mapped-rewrite.v1", "functional": False, "reuse": False,
              "checkpoints": {}}
    try:
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as mounts:
            root = Path(temporary)
            upper = mounts.enter_context(capped(root, "upper", 32))
            backing = mounts.enter_context(capped(root, "backing", 32))
            source, native, store = (backing / k for k in ("source", "native", "store"))
            fixture(source)
            fixture(native)
            original = (source / "file").read_bytes()
            immutable = {digest(p.read_bytes()): p.read_bytes() for p in source.iterdir()}
            report["native"] = exercise(native, lambda phase, expected: None)
            command(binary, "init", store)
            generation = command(binary, "snapshot", store, source)
            report["generation"] = generation
            shutil.rmtree(native)
            shutil.rmtree(source)
            points = root / "views"
            points.mkdir()
            sessions = Sessions(binary, store, generation, points, upper, 2)
            try:
                report["barrier"] = sessions.start()
                def observe(phase, expected):
                    other = points / "1"
                    for name in ("file", "alias"):
                        assert (other / name).read_bytes() == original
                    for ident, data in immutable.items():
                        assert (store / "objects" / ident).read_bytes() == data
                    for name in ("donor-exact", "donor-grow"):
                        data = (other / name).read_bytes()
                        assert digest(data) in immutable and (points / "0" / name).read_bytes() == data
                    report["checkpoints"][phase] = {
                        "writer": allocation(upper / "0"), "other_mount": allocation(upper / "1")}
                report["mounted"] = exercise(points / "0", observe)
                assert report["mounted"] == report["native"]
                end = sessions.live()
                assert [r["id"] for r in end] == [r["id"] for r in report["barrier"]["mounts"]]
            finally:
                report["teardown"] = sessions.stop()
            assert all(t["rc"] == 0 and not t["error"] and not t["residual_mount"]
                       and t["upper_entries"] == 0 for t in report["teardown"])
            checks = report["checkpoints"]
            counts = {phase: fact["writer"]["allocated_bytes"] for phase, fact in checks.items()}
            assert counts["private"] > 0 and counts["dirty_flushed"] > 0
            assert all(fact["other_mount"]["allocated_bytes"] == 0 for fact in checks.values())
            report["reuse"] = counts["exact"] == counts["growing"] == counts["initial"] == 0
        report["functional"] = True
    except Exception:
        report["error"] = traceback.format_exc()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--require-reuse", action="store_true")
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.inside:
        os.execvp("unshare", ["unshare", "-Urnm", "--propagation", "private",
                              sys.executable, __file__, "--inside", *sys.argv[1:]])
    result = run(args.binary.resolve())
    print(json.dumps(result, sort_keys=True), flush=True)
    sys.exit(0 if result["functional"] and (result["reuse"] or not args.require_reuse) else 1)
