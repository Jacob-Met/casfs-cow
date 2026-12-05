"""Pure validation cases for allocation receipts. Fixtures are synthetic."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/casfs_cli/tests"))
from gauntlet_census import summarize_allocation_tiers


EXPECTED_DEVICES = {"cas": 10, "upper": 20, "targets": 30}
BLOCK = 4096


def physical_receipt():
    roots = {}
    filesystems = []
    for index, (label, dev) in enumerate(EXPECTED_DEVICES.items(), start=1):
        blocks_used = index + 1
        sample = {"blocks": 128, "free_blocks": 128 - blocks_used,
                  "fragment_bytes": BLOCK, "available_blocks": 128 - blocks_used,
                  "used_bytes": blocks_used * BLOCK, "files": 64, "free_files": 62,
                  "fsid": dev}
        roots[label] = {"dev": dev, "ino": 1}
        filesystems.append({"dev": dev, "before": sample.copy(), "after": sample.copy(),
                            "regular_bytes": index * BLOCK, "other_inode_bytes": BLOCK,
                            "residual_bytes": 0})
    return {"roots": roots, "filesystems": filesystems, "gaps": [],
            "point_reconciled": True, "scoped_observations_stable": True}


class ReportCensusContract(unittest.TestCase):
    def assert_incomplete(self, physical, credit=BLOCK):
        result = summarize_allocation_tiers(EXPECTED_DEVICES.copy(), physical, credit)
        self.assertIs(result["complete"], False)
        self.assertIsNone(result["charged_bytes"])
        self.assertEqual(result["point_credit_bytes"], 0)
        self.assertEqual(result["peak_credit_bytes"], 0)

    def test_complete_point_charges_every_tier_once(self):
        for credit in (0, BLOCK):
            with self.subTest(credit=credit):
                result = summarize_allocation_tiers(EXPECTED_DEVICES.copy(), physical_receipt(), credit)
                self.assertIs(result["complete"], True)
                self.assertEqual(result["charged_bytes"], 9 * BLOCK - credit)
                self.assertEqual(result["point_credit_bytes"], credit)
                self.assertEqual(result["peak_credit_bytes"], 0)

    def test_missing_tier_even_if_producer_flags_are_true(self):
        for label, dev in EXPECTED_DEVICES.items():
            for missing in ("root", "filesystem", "both"):
                with self.subTest(tier=label, missing=missing):
                    physical = physical_receipt()
                    if missing in ("root", "both"):
                        del physical["roots"][label]
                    if missing in ("filesystem", "both"):
                        physical["filesystems"] = [fs for fs in physical["filesystems"] if fs["dev"] != dev]
                    self.assert_incomplete(physical)

    def test_missing_closing_reading_in_any_tier(self):
        for index, label in enumerate(EXPECTED_DEVICES):
            with self.subTest(tier=label):
                physical = physical_receipt()
                physical["filesystems"][index]["after"] = None
                self.assert_incomplete(physical)

    def test_duplicate_or_reassigned_device(self):
        physical = physical_receipt()
        physical["filesystems"].append(physical["filesystems"][0].copy())
        self.assert_incomplete(physical)

        physical = physical_receipt()
        physical["roots"]["upper"]["dev"] = EXPECTED_DEVICES["cas"]
        self.assert_incomplete(physical)

        physical = physical_receipt()
        physical["roots"]["cas"], physical["roots"]["upper"] = (
            physical["roots"]["upper"], physical["roots"]["cas"])
        self.assert_incomplete(physical)

    def test_invalid_allocation_observations(self):
        for key in ("regular_bytes", "other_inode_bytes", "used_bytes"):
            for value in (-1, None, True):
                with self.subTest(field=key, value=value):
                    physical = physical_receipt()
                    fs = physical["filesystems"][0]
                    target = fs["after"] if key == "used_bytes" else fs
                    target[key] = value
                    self.assert_incomplete(physical)

    def test_reconciliation_stability_and_credit_bound(self):
        for flag in ("point_reconciled", "scoped_observations_stable"):
            with self.subTest(flag=flag):
                physical = physical_receipt()
                physical[flag] = False
                self.assert_incomplete(physical)
        self.assert_incomplete(physical_receipt(), credit=4 * BLOCK + 1)


if __name__ == "__main__":
    unittest.main()
