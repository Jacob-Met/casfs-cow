"""Check slot identity receipts. --native also checks cleanup of ordinary child processes."""

import os
from pathlib import Path
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/casfs_fuse/examples"))
from mount_sessions import Sessions, mount_matches


NATIVE = "--native" in sys.argv


class MountIdentityContract(unittest.TestCase):
    def setUp(self):
        self.first = {"id": 33, "device": "0:17", "filesystem": "fuse.casfs-cow",
                      "source": "casfs-cow:" + "a" * 32}

    def test_same_identity_and_different_slot_bindings(self):
        self.assertTrue(mount_matches(self.first, self.first.copy()))
        second = {**self.first, "id": 34}
        before = [self.first, second]
        after = [second, self.first]
        self.assertEqual({m["id"] for m in before}, {m["id"] for m in after})
        for owned, current in zip(before, after):
            self.assertFalse(mount_matches(owned, current))

    def test_individual_changes_and_wrong_filesystem(self):
        for field, value in (("id", 35), ("device", "0:18"), ("filesystem", "tmpfs"),
                             ("source", "casfs-cow:" + "b" * 32)):
            with self.subTest(field=field):
                self.assertFalse(mount_matches(self.first, {**self.first, field: value}))
        other_fs = {**self.first, "filesystem": "fuse.other"}
        self.assertFalse(mount_matches(other_fs, other_fs.copy()))

    def test_missing_identity_fields_in_either_or_both_records(self):
        for field in self.first:
            absent = self.first.copy()
            del absent[field]
            for incomplete in (absent, {**self.first, field: None}):
                for owned, current in ((incomplete, self.first), (self.first, incomplete),
                                       (incomplete, incomplete.copy())):
                    with self.subTest(field=field, owned=owned, current=current):
                        self.assertFalse(mount_matches(owned, current))
        self.assertFalse(mount_matches(self.first, None))


def native_mount_table():
    result = {}
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = line.split(b" - ", 1)
        fields, fs = left.split(), right.split()
        point = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), fields[4])
        result[os.fsdecode(point)] = {"id": int(fields[0]), "device": fields[2].decode(),
                                     "filesystem": os.fsdecode(fs[0]), "source": os.fsdecode(fs[1])}
    return result


@unittest.skipUnless(NATIVE, "ordinary child cleanup requires --native")
class NativeTeardownContract(unittest.TestCase):
    def test_one_missing_upper_preserves_all_owned_child_receipts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            points, uppers, evidence = (root / name for name in ("points", "uppers", "evidence"))
            for path in (points, uppers, evidence):
                path.mkdir()
            mount_calls = []

            def reject_mount_command(*args, **kwargs):
                mount_calls.append(args)
                raise AssertionError("ordinary directory prompted a mount command")

            # /bin/true exits immediately. Sessions.start creates each child's log files.
            sessions = Sessions(Path("/bin/true"), root / "unused-store", "unused-generation",
                                points, uppers, 3, mount_table=native_mount_table,
                                run_command=reject_mount_command, evidence_root=evidence)
            try:
                with self.assertRaises(RuntimeError):
                    sessions.start()
                self.assertEqual(len(sessions.processes), 3)
                for child in sessions.processes:
                    self.assertEqual(child.wait(timeout=5), 0)
                (uppers / "1").rmdir()
                (uppers / "2" / "ordinary-file").touch()
            finally:
                receipts = sessions.stop()
            self.assertEqual(mount_calls, [])
            self.assertEqual(sorted(row["slot"] for row in receipts), [0, 1, 2])
            by_slot = {row["slot"]: row for row in receipts}
            for row in receipts:
                self.assertEqual(row["rc"], 0)
                self.assertIs(row["residual_mount"], False)
                self.assertIn("upper_entries", row)
                for stream in ("stdout_log", "stderr_log"):
                    self.assertIs(row[stream]["complete"], True)
            for slot, count in ((0, 0), (2, 1)):
                self.assertFalse(by_slot[slot]["error"])
                self.assertEqual(by_slot[slot]["upper_entries"], count)
            self.assertIn("upper inventory", by_slot[1]["error"])
            self.assertIsNone(by_slot[1]["upper_entries"])
            self.assertTrue(all(child.returncode == 0 for child in sessions.processes))


if __name__ == "__main__":
    if NATIVE:
        sys.argv.remove("--native")
    unittest.main()
