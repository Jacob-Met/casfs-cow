"""Synthetic endpoint accounting receipts for the pure component ledger."""

import copy
import stat
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/casfs_fuse/examples"))
from allocation_components import component_ledger


ROOTS = {"targets": b"/historical/\xff/targets", "upper": b"/historical/\xff/upper"}
DEV, MOUNT = 31, 93


def alias(tier, relative):
    return [tier, relative.hex()]


def inode(ino, blocks, *paths, mode=stat.S_IFREG | 0o600, links=1):
    return {"dev": DEV, "ino": ino, "mode": mode, "size": blocks * 512,
            "links": links, "allocated_bytes": blocks * 512, "mtime_ns": 1, "ctime_ns": 2,
            "mount_ids": [MOUNT], "paths": list(paths), "fds": [], "maps": []}


def receipt():
    targets = inode(1, 0, alias("targets", b""), mode=stat.S_IFDIR | 0o700)
    upper = inode(2, 0, alias("upper", b""), mode=stat.S_IFDIR | 0o700)
    first = alias("targets", b"mounted/7/\xff")
    other = alias("targets", b"mounted/7/\xfe")
    a = inode(10, 8, first, links=2)
    also_a = inode(10, 8, other, links=2)
    across = inode(11, 16, alias("targets", b"mounted/7/one"),
                   alias("upper", b"7/.casfs-data/two"), links=2)
    anonymous_fd = inode(12, 8, links=0)
    anonymous_fd["fds"] = [["self", 9]]
    anonymous_map = inode(13, 8, links=0)
    anonymous_map["fds"] = [[813, 36, 10]]
    anonymous_map["maps"] = [[813, 36, "1000-2000", "r--p", 0]]
    private = inode(14, 8, alias("upper", b"7/.casfs-data/output"))
    roots = {label: {"dev": DEV, "ino": i, "mount": MOUNT, "path": path.hex()}
             for i, (label, path) in enumerate(ROOTS.items(), 1)}
    # Five distinct allocated inodes: 4 + 8 + 4 + 4 + 4 KiB.
    sample = {"blocks": 100, "free_blocks": 94, "available_blocks": 94,
              "fragment_bytes": 4096, "files": 100, "free_files": 93,
              "used_bytes": 24576, "fsid": 403}
    fs = {"dev": DEV, "regular_bytes": 24576, "other_inode_bytes": 0,
          "before": sample.copy(), "after": sample.copy(), "residual_bytes": 0}
    return {"schema": "casfs.allocation-census.v1", "gaps": [], "point_reconciled": True,
            "scoped_observations_stable": True, "peak_bound": False, "sharing_credit_bytes": 0,
            "roots": roots, "files": [targets, upper, private, a, across, anonymous_fd, anonymous_map, also_a],
            "filesystems": [fs]}


class ComponentContract(unittest.TestCase):
    def ledger(self, census):
        result = component_ledger(census, ROOTS.copy())
        self.assertEqual(result["schema"], "casfs.allocation-components.v1")
        self.assertIs(result["peak_membership_verified"], False)
        self.assertEqual(result["sharing_credit_bytes"], 0)
        return result

    def incomplete(self, census):
        result = self.ledger(census)
        self.assertIs(result["complete"], False)
        self.assertTrue(result["gaps"])
        self.assertIsNone(result["total_allocated_bytes"])
        return result

    def test_global_inode_charges_and_raw_aliases(self):
        result = self.ledger(receipt())
        self.assertIs(result["complete"], True, result["gaps"])
        self.assertEqual(result["known_allocated_bytes"], 24576)
        self.assertEqual(result["total_allocated_bytes"], 24576)
        self.assertEqual(sum(g["known_allocated_bytes"] for g in result["groups"]), 24576)
        self.assertEqual(sum(g["inode_count"] for g in result["groups"]), 7)
        self.assertEqual([(r["dev"], r["ino"]) for r in result["inodes"]],
                         [(DEV, n) for n in (1, 2, 10, 11, 12, 13, 14)])
        rows = {r["ino"]: r for r in result["inodes"]}
        a = rows[10]
        self.assertEqual((a["bucket"], a["tier"], a["slot"], a["component"]),
                         ("named", "targets", 7, "mounted-target"))
        self.assertCountEqual(a["paths"], [alias("targets", b"mounted/7/\xff"),
                                           alias("targets", b"mounted/7/\xfe")])
        self.assertEqual((rows[11]["bucket"], rows[11]["allocated_bytes"]), ("cross-component", 8192))
        self.assertIsNone(rows[11]["slot"])
        self.assertEqual(rows[12]["bucket"], "fd-only")
        self.assertEqual(rows[13]["bucket"], "mapped-only")
        self.assertEqual((rows[14]["tier"], rows[14]["slot"], rows[14]["component"]),
                         ("upper", 7, "upper-backing"))

    def test_bad_alias_unknown_and_conflicting_allocation(self):
        census = receipt()
        census["files"][2]["paths"].append(["upper", "not-hex"])
        result = self.ledger(census)
        private = next(row for row in result["inodes"] if row["ino"] == 14)
        self.assertEqual((private["bucket"], private["allocated_bytes"]), ("unknown", 4096))

        census = receipt()
        duplicate = copy.deepcopy(census["files"][2])
        duplicate["allocated_bytes"] += 512
        census["files"].append(duplicate)
        result = self.incomplete(census)
        private = [r for r in result["inodes"] if r["ino"] == 14]
        self.assertEqual(len(private), 1)
        self.assertIsNone(private[0]["allocated_bytes"])
        self.assertEqual(result["known_allocated_bytes"], 20480)

    def test_missing_root_and_source_gap_never_complete(self):
        self.incomplete(None)
        census = receipt()
        del census["roots"]["upper"]
        self.incomplete(census)
        census = receipt()
        census["gaps"].append({"kind": "owner_unreadable", "location": 813})
        self.incomplete(census)

    def test_signed_residual_recomputed_independently(self):
        for difference in (-4096, 4096):
            with self.subTest(difference=difference):
                census = receipt()
                fs = census["filesystems"][0]
                for when in ("before", "after"):
                    fs[when]["used_bytes"] += difference
                    for key in ("free_blocks", "available_blocks"):
                        fs[when][key] -= difference // 4096
                # The source still advertises reconciliation and a zero residual.
                result = self.incomplete(census)
                self.assertEqual(result["devices"][0]["residual_bytes"], difference)


if __name__ == "__main__":
    unittest.main()
