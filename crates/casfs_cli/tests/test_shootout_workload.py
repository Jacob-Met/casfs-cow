"""Exercise ordinary native Git and Cargo independently in two disposable trees."""

from concurrent.futures import ThreadPoolExecutor
import contextlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
import unittest
from unittest.mock import patch

from shootout_workload import build_environment, prepare_fixture, run_workspace


class NativeFixtureTests(unittest.TestCase):
    def test_native_pair_builds_identical_nonempty_artifacts(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            parent = Path(directory)
            source = parent / "source"
            with patch.dict(os.environ, {"GIT_DIR": str(parent / "unrelated"), "CARGO_INCREMENTAL": "1"}):
                fixture = prepare_fixture(source)
                paths = [parent / "native reference", parent / "other workspace"]
                env = build_environment(paths)
            self.assertNotIn("GIT_DIR", env)
            self.assertEqual(env["CARGO_INCREMENTAL"], "0")
            self.assertEqual(len(env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")), 2)
            self.assertNotEqual(fixture["before"], fixture["after"])
            repeated = prepare_fixture(parent / "independent source")
            self.assertEqual(repeated, fixture)
            for path in paths:
                shutil.copytree(source, path)
            start = threading.Event()
            pool = stack.enter_context(ThreadPoolExecutor(max_workers=2))
            futures = [pool.submit(run_workspace, p, fixture, env, 2, 3, start) for p in paths]
            start.set()
            a, b = [f.result(timeout=90) for f in futures]
            self.assertEqual(len(a), 2)
            self.assertEqual(len(b), 2)
            for left, right in zip(a, b):
                self.assertEqual(left["artifacts"], right["artifacts"])
                self.assertEqual(len(left["stat_ns"]), 3)
                self.assertEqual(len(right["read_ns"]), 3)
                self.assertTrue(left["oracles_passed"] and right["oracles_passed"])
                self.assertLessEqual(left["start_ns"], left["checkout_start_ns"])
                self.assertLessEqual(left["checkout_end_ns"], left["build_start_ns"])
                self.assertLessEqual(left["build_end_ns"], left["end_ns"])
                self.assertGreater(left["build_ns"], 0)
                self.assertGreater(left["checkout_ns"], 0)
                for item in left["artifacts"]:
                    self.assertEqual(item["target"], "casfs_shootout_fixture")
                    self.assertEqual(item["kind"], ["lib"])
                    for file in item["files"]:
                        self.assertGreater(file["bytes"], 0)
                        self.assertRegex(file["sha256"], r"^[0-9a-f]{64}$")
                        self.assertTrue(file["path"].endswith(".rmeta"))
                        self.assertFalse(Path(file["path"]).is_absolute())
            print(json.dumps({"before": fixture["before"], "after": fixture["after"],
                              "native_workspaces": 2, "rounds": 2, "artifacts": a[0]["artifacts"],
                              "paired_artifacts_equal": True}, sort_keys=True))
            with self.assertRaises(FileExistsError):
                run_workspace(paths[0], fixture, env)


if __name__ == "__main__":
    unittest.main()
