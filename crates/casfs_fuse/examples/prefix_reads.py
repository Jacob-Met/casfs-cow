#!/usr/bin/env python3
"""Observe logical EOF and storage for an arbitrary one-byte-short immutable donor."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from mount_smoke import mounted, run


def usage(upper):
    files = []
    for path in sorted((upper / ".casfs-data").iterdir()):
        info = path.stat()
        files.append({"ino": info.st_ino, "size": info.st_size, "blocks": info.st_blocks})
    return {"files": files, "allocated_bytes": sum(f["blocks"] * 512 for f in files)}


def exercise(binary, a, b, upper, store, tree):
    prefix = hashlib.shake_256(b"arbitrary immutable prefix").digest(40)
    suffix = bytes([0xe3])
    original = b"old"
    objects = store / "objects"
    before = sorted(p.name for p in objects.iterdir())
    observations = {}
    with (a / "alias").open("rb", buffering=0) as reader:
        def check(expected):
            assert os.fstat(reader.fileno()).st_size == len(expected)
            assert os.pread(reader.fileno(), 4096, 0) == expected
            assert os.pread(reader.fileno(), 128, len(expected)-1) == expected[-1:]
            assert os.pread(reader.fileno(), 4096, len(expected)) == b""
            assert (b / "target").read_bytes() == original
            assert (a / "donor").read_bytes() == prefix + suffix

        with (a / "target").open("r+b", buffering=0) as writer:
            assert os.pwrite(writer.fileno(), prefix, 0) == len(prefix)
            os.fsync(writer.fileno())
        check(prefix)
        observations["prefix"] = usage(upper)
        assert observations["prefix"]["allocated_bytes"] == 0, observations
        assert sorted(p.name for p in objects.iterdir()) == before
        with (a / "target").open("ab", buffering=0) as writer:
            assert writer.write(suffix) == 1
        check(prefix + suffix)
        observations["matching_append"] = usage(upper)
        assert observations["matching_append"]["allocated_bytes"] == 0
        with (a / "target").open("wb", buffering=0) as writer:
            assert writer.write(prefix) == len(prefix)
            writer.truncate(len(prefix) + 5)
        check(prefix + bytes(5))
        with (a / "target").open("wb", buffering=0) as writer:
            assert writer.write(prefix) == len(prefix)
            os.fsync(writer.fileno())
        check(prefix)
        observations["before_commit"] = usage(upper)
        assert observations["before_commit"]["allocated_bytes"] == 0
        assert sorted(p.name for p in objects.iterdir()) == before
        result = json.loads(run(binary, "commit", a, upper, "work", tree))
        generation = result["root"]
        restored = a.parent / "restored"
        run(binary, "checkout", store, generation, restored)
        assert (restored/"target").read_bytes() == prefix
        assert (restored/"alias").samefile(restored/"target")
        assert (objects/hashlib.sha256(prefix).hexdigest()).read_bytes() == prefix
        (a / "target").unlink()
        (a / "alias").unlink()
        assert os.fstat(reader.fileno()).st_nlink == 0
        check(prefix)
    return {"parent": tree, "committed": generation, "prefix_sha256": hashlib.sha256(prefix).hexdigest(),
            "checkpoints": observations, "visible_bytes": len(prefix), "donor_bytes": len(prefix)+1}


def main(binary):
    with tempfile.TemporaryDirectory() as t:
        root = Path(t)
        source, upper, store, a, b = [root / n for n in ("source", "upper", "store", "a", "b")]
        for path in (source, upper, a, b):
            path.mkdir(mode=0o700)
        (source/"target").write_bytes(b"old")
        os.link(source/"target", source/"alias")
        (source/"donor").write_bytes(hashlib.shake_256(b"arbitrary immutable prefix").digest(40) + bytes([0xe3]))
        run(binary, "init", store)
        tree = run(binary, "snapshot", store, source)
        run(binary, "publish", store, "work", "-", tree)
        run("mount", "-t", "tmpfs", "-o", "size=16m,mode=0700", "tmpfs", upper)
        try:
            ua, ub = upper/"a", upper/"b"
            ua.mkdir(mode=0o700)
            ub.mkdir(mode=0o700)
            with mounted(binary, store, tree, a, ua), mounted(binary, store, tree, b, ub):
                result = exercise(binary, a, b, ua, store, tree)
                assert usage(ub)["allocated_bytes"] == 0
        finally:
            run("umount", upper)
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: prefix_reads.py /path/to/casfs")
    if os.environ.get("CASFS_PREFIX_NAMESPACE") != "1":
        os.execvpe("unshare", ["unshare", "-Urnm", "--propagation", "private", sys.executable,
                              "-B", os.path.abspath(__file__), os.path.abspath(sys.argv[1])],
                   dict(os.environ, CASFS_PREFIX_NAMESPACE="1"))
    main(sys.argv[1])
