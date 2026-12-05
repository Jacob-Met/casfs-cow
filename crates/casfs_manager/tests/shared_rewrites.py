#!/usr/bin/env python3
"""Real native/FUSE checks for complete writes matching immutable input objects.

Focused diagnostic only: these checkpoints do not qualify the 100-mount peak.
"""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import traceback

FIRST = b"f7af912757108ce829c2a5d50794b68f6d1fc8b9\n"
SECOND = b"327a7758a46ee3e97e514b35156b1b71676e4d46\n"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def upper_files(path):
    rows = []
    for file in sorted((path / ".casfs-data").iterdir()):
        with file.open("rb") as stream:
            info = os.fstat(stream.fileno())
            assert stat.S_ISREG(info.st_mode)
            rows.append({"name": file.name, "device": info.st_dev, "inode": info.st_ino,
                         "bytes": info.st_size, "physical_bytes": info.st_blocks * 512,
                         "sha256": hashlib.file_digest(stream, "sha256").hexdigest()})
    return {"files": rows, "physical_bytes": sum(row["physical_bytes"] for row in rows)}


def workload(root, slot, checkpoint):
    receipts = []
    with contextlib.ExitStack() as descriptors:
        def opened(path, flags, mode=0o644):
            fd = os.open(root / path, flags, mode)
            descriptors.callback(os.close, fd)
            return fd

        reader = opened("seed-a", os.O_RDONLY)
        writer = opened("alias-a", os.O_RDWR)
        assert os.pwrite(writer, SECOND, 0) == len(SECOND)
        fresh = opened("new-ref", os.O_CREAT | os.O_EXCL | os.O_RDWR)
        assert os.write(fresh, FIRST) == len(FIRST)
        os.fsync(writer)
        os.fsync(fresh)
        assert os.pread(reader, 100, 0) == SECOND
        assert os.pread(fresh, 100, 0) == FIRST
        receipts.append({"phase": "complete-rewrites", "reader": os.pread(reader, 100, 0).hex(),
                         "fresh": os.pread(fresh, 100, 0).hex(),
                         "alias": (root / "alias-a").read_bytes().hex()})
        checkpoint("complete-rewrites")
        os.rename(root / "new-ref", root / "renamed-ref")
        held = opened("renamed-ref", os.O_RDONLY)
        os.unlink(root / "renamed-ref")
        assert os.pread(held, 100, 0) == FIRST
        receipts.append({"phase": "retained-orphan", "bytes": os.pread(held, 100, 0).hex(),
                         "links": os.fstat(held).st_nlink,
                         "absent": not (root / "renamed-ref").exists()})
        checkpoint("retained-orphan")
        delta = f"slot{slot:02d}".encode()
        assert os.pwrite(writer, delta, 5) == len(delta)
        changed = SECOND[:5] + delta + SECOND[5 + len(delta):]
        assert os.pread(reader, 100, 0) == changed
        assert (root / "alias-a").read_bytes() == changed
        receipts.append({"phase": "private-partial-write", "bytes": changed.hex(),
                         "alias_same_inode": (root / "seed-a").stat().st_ino ==
                                             (root / "alias-a").stat().st_ino})
        checkpoint("private-partial-write")
        os.ftruncate(writer, 0)
        assert os.pwrite(writer, SECOND, 0) == len(SECOND)
        os.fsync(writer)
        assert os.pread(reader, 100, 0) == SECOND
        checkpoint("rewrite-after-truncate")
        append = opened("seed-a", os.O_WRONLY | os.O_APPEND)
        suffix = f":{slot}\n".encode()
        assert os.write(append, suffix) == len(suffix)
        assert os.pread(reader, 100, 0) == SECOND + suffix
        receipts.append({"phase": "append", "bytes": os.pread(reader, 100, 0).hex(),
                         "mode": stat.S_IMODE((root / "seed-a").stat().st_mode),
                         "links": (root / "seed-a").stat().st_nlink})
    return receipts


def main(binary):
    binary = Path(binary).resolve()
    repo = Path(__file__).resolve().parents[3]
    harness = load("rewrite_harness", Path(__file__).with_name("hundred_mounts.py"))
    sampler = load("rewrite_sampler", repo / "crates/casfs_cli/tests/gauntlet_sampler.py")
    report = {"schema": "casfs.shared-rewrites.v1", "passed": False,
              "scope": "Exact-input rewrite checkpoints; not peak or 100-mount qualification."}
    sessions = None
    try:
        with tempfile.TemporaryDirectory(prefix="casfs-rewrites-", dir="/tmp") as temporary:
            root = Path(temporary)
            with contextlib.ExitStack() as stack:
                roots = {name: stack.enter_context(harness.capped(root, name, 16))
                         for name in ("cas", "upper", "fixtures")}
                def teardown():
                    nonlocal sessions
                    if sessions is not None:
                        report["teardown"] = sessions.stop()
                        sessions = None
                stack.callback(teardown)
                source = roots["fixtures"] / "source"
                source.mkdir()
                (source / "seed-a").write_bytes(FIRST)
                (source / "seed-b").write_bytes(SECOND)
                os.link(source / "seed-a", source / "alias-a")
                native = []
                for slot in range(2):
                    reference = roots["fixtures"] / f"native-{slot}"
                    harness.command("cp", "-a", "--", source, reference)
                    native.append(workload(reference, slot, lambda phase: None))
                store = roots["cas"] / "store"
                harness.command(binary, "init", store)
                generation = harness.command(binary, "snapshot", store, source)
                report["baseline"] = harness.object_baseline(binary, store, generation)
                points = root / "views"
                points.mkdir()
                sessions = harness.Sessions(binary, store, generation, points, roots["upper"], 2)
                report["barrier"] = sessions.start()
                report["before"] = sampler.sample(roots)
                observations, actual = [], []
                for slot in range(2):
                    assert (points / str(slot) / "seed-a").read_bytes() == FIRST
                    def checkpoint(phase):
                        observations.append({"slot": slot, "phase": phase,
                                             "upper": upper_files(roots["upper"] / str(slot)),
                                             "tiers": sampler.sample(roots)})
                    actual.append(workload(points / str(slot), slot, checkpoint))
                report["semantics"] = actual
                report["native_equal"] = actual == native
                assert report["native_equal"]
                report["observations"] = observations
                report["same_input_rewrites_shared"] = all(
                    row["upper"]["physical_bytes"] == 0 for row in observations
                    if row["phase"] != "private-partial-write")
                assert harness.object_baseline(binary, store, generation) == report["baseline"]
                sessions.live()
                teardown()
                assert all(row["rc"] == 0 and not row["error"] and not row["residual_mount"]
                           and row["upper_entries"] == 0 for row in report["teardown"])
                report["after_unmount"] = sampler.sample(roots)
        report["functional_passed"] = True
        report["passed"] = report["same_input_rewrites_shared"]
    except Exception as error:
        report.update(passed=False, functional_passed=False, error=repr(error),
                      traceback=traceback.format_exc())
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: shared_rewrites.py /path/to/casfs")
    runner = "import runpy,sys;sys.exit(runpy.run_path(sys.argv[1])['main'](sys.argv[2]))"
    os.execvp("unshare", ["unshare", "-Urnm", "--propagation", "private", sys.executable,
                          "-c", runner, os.path.abspath(__file__), os.path.abspath(sys.argv[1])])
