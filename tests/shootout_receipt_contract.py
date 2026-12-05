"""Unit tests for aggregation of synthetic shootout receipts."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from shootout import finish_report


FOUR_MODES = ("casfs", "copy", "reflink", "overlay")


def receipt(requested=FOUR_MODES, observed=None):
    return {
        "recipe": {"modes": list(requested)},
        "modes": [
            {"mode": name, "status": "passed", "oracles": {"passed": True},
             "cleanup": {"complete": True}}
            for name in (requested if observed is None else observed)
        ],
        "source_unchanged": True,
        "cleanup": {"complete": True},
    }


class ShootoutReceiptContract(unittest.TestCase):
    def assert_outcome(self, report, *, selected, all_requested):
        finish_report(report)
        self.assertIs(report["all_modes_requested"], all_requested)
        self.assertIs(report["selected_modes_complete"], selected)
        self.assertIs(report["functional_passed"], selected)
        self.assertIs(report["comparison_complete"], selected and all_requested)

    def test_completed_subset_and_four_mode_comparison(self):
        self.assert_outcome(receipt(("copy",)), selected=True, all_requested=False)
        self.assert_outcome(receipt(), selected=True, all_requested=True)

    def test_rows_must_match_requested_modes_exactly_once(self):
        requested = ("casfs", "copy")
        for observed in [(), ("copy",), ("casfs", "copy", "copy"), ("casfs", "copy", "overlay")]:
            with self.subTest(observed=observed):
                self.assert_outcome(receipt(requested, observed), selected=False, all_requested=False)

    def test_one_blocked_or_failed_mode_defeats_a_full_request(self):
        for status in ("blocked", "failed"):
            with self.subTest(status=status):
                report = receipt()
                report["modes"][0]["status"] = status
                self.assert_outcome(report, selected=False, all_requested=True)

    def test_source_must_be_confirmed_unchanged(self):
        for source_changed in (True, False):
            with self.subTest(source_changed=source_changed):
                report = receipt()
                if source_changed:
                    report["source_unchanged"] = False
                else:
                    del report["source_unchanged"]
                self.assert_outcome(report, selected=False, all_requested=True)

    def test_global_and_mode_cleanup_and_mode_oracle_are_required(self):
        for section, key in (("global", "complete"), ("cleanup", "complete"), ("oracles", "passed")):
            with self.subTest(section=section):
                report = receipt()
                target = report["cleanup"] if section == "global" else report["modes"][0][section]
                target[key] = False
                self.assert_outcome(report, selected=False, all_requested=True)


if __name__ == "__main__":
    unittest.main()
