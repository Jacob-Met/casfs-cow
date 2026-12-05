#!/usr/bin/env python3
"""Summarize a retained endpoint allocation census without consulting the live filesystem.

Component names describe directory placement. Identical bytes and compiler output names
do not establish physical sharing or identify the writer. All allocations stay charged.
"""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import stat
import sys


def uint(value):
    return type(value) is int and value >= 0


def raw_path(value, *, absolute):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2})*", value):
        raise ValueError("invalid raw path hex")
    path = bytes.fromhex(value)
    if absolute != path.startswith(b"/") or b"\0" in path:
        raise ValueError("incorrect path form")
    if path not in (b"", b"/") and any(
            part in (b"", b".", b"..") for part in (path[1:] if absolute else path).split(b"/")):
        raise ValueError("noncanonical path component")
    return path


def requested_roots(expected, observed, gaps):
    result = {}
    if not isinstance(expected, dict) or not expected:
        gaps.append("no explicit tier roots")
        return result
    if not isinstance(observed, dict):
        gaps.append("census root registry missing")
        observed = {}
    if set(expected) != set(observed):
        gaps.append("requested and observed root labels differ")
    for tier, location in expected.items():
        row = observed.get(tier)
        try:
            if not isinstance(tier, str) or not tier or not isinstance(row, dict):
                raise ValueError("missing root identity")
            path = raw_path(row.get("path"), absolute=True)
            if path != os.fsencode(location):
                raise ValueError("requested root path differs from census")
            if not all(uint(row.get(k)) for k in ("dev", "ino", "mount")):
                raise ValueError("invalid root device, inode or mount")
            result[tier] = row
        except (TypeError, ValueError) as exc:
            gaps.append(f"root {tier!r}: {exc}")
    return result


def placement(tier, path):
    """Return the path-defined component and slot, or None for an unknown layout."""
    if not path:
        return "tier-root", None
    parts = path.split(b"/")
    if tier in ("targets", "evidence") and parts[0] in (b"mounted", b"native"):
        phase = parts[0].decode("ascii")
        if len(parts) == 1:
            return phase + "-directory", None
        slot = slot_number(parts[1])
        if slot is not None:
            return phase + ("-target" if tier == "targets" else "-evidence"), slot
    if tier == "upper":
        slot = slot_number(parts[0])
        if slot is not None:
            if len(parts) == 1:
                return "upper-slot", slot
            if parts[1] == b".casfs-data":
                return "upper-backing", slot
            if parts[1] == b".casfs-control.sock" and len(parts) == 2:
                return "upper-control", slot
    if tier == "cas" and parts[0] == b"store":
        if len(parts) == 1:
            return "store-directory", None
        if parts[1] in (b"objects", b"manifests", b"cache", b"journal", b"metadata"):
            return "store-" + parts[1].decode("ascii"), None
    if tier == "fixtures" and parts[0] in (b"source", b"native"):
        return "fixture-" + parts[0].decode("ascii"), None
    return None


def slot_number(value):
    # The workload uses canonical decimal directory names, rendered from usize.
    if re.fullmatch(rb"0|[1-9][0-9]{0,19}", value):
        n = int(value)
        if n < 2**64:
            return n
    return None


def inode_record(key, records, roots, gaps):
    dev, ino = key
    aliases, components, mounts, named_paths = set(), set(), set(), set()
    fd_refs, map_refs = set(), set()
    invalid_alias = unknown_component = False
    fields = {}
    for name in ("allocated_bytes", "mode"):
        values = [r.get(name) for r in records]
        if all(uint(n) and n == values[0] for n in values):
            fields[name] = values[0]
        else:
            gaps.append(f"inode {key}: missing or conflicting {name}")
            fields[name] = None
    if fields["mode"] is not None and stat.S_IFMT(fields["mode"]) not in (
            stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK, stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFBLK):
        gaps.append(f"inode {key}: unknown file type")
        fields["mode"] = None
    for name in ("size", "links", "mtime_ns", "ctime_ns"):
        if any(r.get(name) != records[0].get(name) for r in records[1:]):
            gaps.append(f"inode {key}: conflicting {name}")
            invalid_alias = True
    for row in records:
        for name, target in (("fds", fd_refs), ("maps", map_refs)):
            refs = row.get(name)
            if not isinstance(refs, list):
                gaps.append(f"inode {key}: missing {name}")
                invalid_alias = True
            else:
                target.update(json.dumps(r, sort_keys=True) for r in refs)
        ids = row.get("mount_ids")
        if not isinstance(ids, list) or not all(uint(n) for n in ids):
            gaps.append(f"inode {key}: invalid mount IDs")
            ids = []
            invalid_alias = True
        mounts.update(ids)
        paths = row.get("paths")
        if not isinstance(paths, list):
            gaps.append(f"inode {key}: missing aliases")
            invalid_alias = True
            continue
        for alias in paths:
            try:
                if not isinstance(alias, list) or len(alias) != 2 or not all(isinstance(v, str) for v in alias):
                    raise ValueError("invalid path reference")
                tier, encoded = alias
                aliases.add((tier, encoded))
                path = raw_path(encoded, absolute=False)
                root = roots.get(tier)
                if root is None or dev != root["dev"] or root["mount"] not in ids:
                    raise ValueError("path tier, device or mount disagrees with declared root")
                if not path and (ino != root["ino"] or fields["mode"] is None or not stat.S_ISDIR(fields["mode"])):
                    raise ValueError("root inode or type differs")
                named_paths.add(os.path.join(bytes.fromhex(root["path"]), path) if path else bytes.fromhex(root["path"]))
                component = placement(tier, path)
                if component is None:
                    unknown_component = True
                else:
                    components.add((tier, *component))
            except (TypeError, ValueError) as exc:
                gaps.append(f"inode {key}: {exc}")
                invalid_alias = True
    # Directory nlink also counts subdirectories. For other types, a larger
    # link count means that some pathname owners are outside the observed aliases.
    links = records[0].get("links")
    if (aliases and fields["mode"] is not None and not stat.S_ISDIR(fields["mode"]) and
            uint(links) and links > len(named_paths)):
        unknown_component = True
    tier = component = slot = None
    bucket = "unknown"
    if not invalid_alias and fields["mode"] is not None and fields["allocated_bytes"] is not None:
        if len(components) > 1:
            bucket = "cross-component"
        elif not unknown_component and components:
            bucket = "named"
            tier, component, slot = next(iter(components))
        elif not aliases and map_refs:
            bucket = "mapped-only"
        elif not aliases and fd_refs:
            bucket = "fd-only"
    return {"dev": dev, "ino": ino, **fields, "paths": [list(a) for a in sorted(aliases)],
            "mount_ids": sorted(mounts), "fd_count": len(fd_refs), "map_count": len(map_refs),
            "tier": tier, "slot": slot, "component": component, "bucket": bucket}


def device_records(census, rows, roots, inventory_known, gaps):
    by_dev = defaultdict(list)
    for row in rows:
        by_dev[row["dev"]].append(row)
    budgets = defaultdict(list)
    fs_rows = census.get("filesystems")
    if not isinstance(fs_rows, list):
        gaps.append("filesystem inventory missing")
        fs_rows = []
    for fs in fs_rows:
        if isinstance(fs, dict) and uint(fs.get("dev")):
            budgets[fs["dev"]].append(fs)
        else:
            gaps.append("invalid filesystem identity")
    expected = {root["dev"] for root in roots.values()}
    if set(budgets) != expected or set(by_dev) - expected:
        gaps.append("filesystem device coverage differs from requested roots")
    result = []
    for dev in sorted(expected | set(by_dev) | set(budgets)):
        files = by_dev[dev]
        regular = other = used = residual = None
        if inventory_known and all(r["mode"] is not None and r["allocated_bytes"] is not None for r in files):
            regular = sum(r["allocated_bytes"] for r in files if stat.S_ISREG(r["mode"]))
            other = sum(r["allocated_bytes"] for r in files if not stat.S_ISREG(r["mode"]))
        if len(budgets[dev]) != 1:
            gaps.append(f"device {dev}: missing or duplicate filesystem inventory")
        else:
            fs = budgets[dev][0]
            if "before" in fs and fs["before"] != fs.get("after"):
                gaps.append(f"device {dev}: statvfs changed during census")
            after = fs.get("after")
            if isinstance(after, dict) and uint(after.get("used_bytes")):
                used = after["used_bytes"]
            else:
                gaps.append(f"device {dev}: missing used_bytes")
            if used is not None and regular is not None:
                residual = used - regular - other
            for name, value in (("regular_bytes", regular), ("other_inode_bytes", other), ("residual_bytes", residual)):
                if value is None or type(fs.get(name)) is not int or fs[name] != value:
                    gaps.append(f"device {dev}: unreconciled {name}")
            if residual:
                gaps.append(f"device {dev}: signed residual {residual}")
        result.append({"dev": dev, "regular_bytes": regular, "other_inode_bytes": other,
                       "used_bytes": used, "residual_bytes": residual})
    return result


def component_ledger(census, expected_roots):
    """Partition observed unique inode charges at the endpoint; never credit sampled peaks."""
    gaps = []
    if not isinstance(census, dict) or census.get("schema") != "casfs.allocation-census.v1":
        gaps.append("missing or unsupported physical census")
        census = {}
    for field in ("scoped_observations_stable", "point_reconciled"):
        if census.get(field) is not True:
            gaps.append(f"physical census lacks {field}")
    if not isinstance(census.get("gaps"), list):
        gaps.append("source gaps missing")
    else:
        gaps.extend("source: " + json.dumps(g, sort_keys=True) for g in census["gaps"])
    roots = requested_roots(expected_roots, census.get("roots"), gaps)
    by_inode = defaultdict(list)
    inventory_known = isinstance(census.get("files"), list)
    if inventory_known:
        for i, record in enumerate(census["files"]):
            if not isinstance(record, dict) or not all(uint(record.get(k)) for k in ("dev", "ino")):
                gaps.append(f"inode row {i}: invalid identity")
                inventory_known = False
                continue
            by_inode[(record["dev"], record["ino"])].append(record)
    else:
        gaps.append("inode inventory missing")
    rows = [inode_record(k, by_inode[k], roots, gaps) for k in sorted(by_inode)]
    alias_roots = {tier for row in rows for tier, path in row["paths"]
                   if path == "" and tier in roots and roots[tier]["dev"] == row["dev"]
                   and roots[tier]["ino"] == row["ino"] and roots[tier]["mount"] in row["mount_ids"]}
    if alias_roots != set(roots):
        gaps.append("registered root inode missing from inventory")
    alias_owners = defaultdict(list)
    for row in rows:
        for alias in row["paths"]:
            alias_owners[tuple(alias)].append(row)
    for alias, owners in alias_owners.items():
        if len(owners) > 1:
            gaps.append(f"path with conflicting inode identities: {alias!r}")
            for row in owners:
                row.update(bucket="unknown", tier=None, slot=None, component=None)
    grouped = {}
    for row in rows:
        key = tuple(row[k] for k in ("bucket", "tier", "slot", "component"))
        group = grouped.setdefault(key, dict(zip(("bucket", "tier", "slot", "component"), key),
                                            inode_count=0, known_allocated_bytes=0, unknown_allocations=0))
        group["inode_count"] += 1
        if row["allocated_bytes"] is None:
            group["unknown_allocations"] += 1
        else:
            group["known_allocated_bytes"] += row["allocated_bytes"]
    devices = device_records(census, rows, roots, inventory_known, gaps)
    known = sum(group["known_allocated_bytes"] for group in grouped.values())
    return {"schema": "casfs.allocation-components.v1", "complete": not gaps, "gaps": gaps,
            "started_ns": census.get("started_ns"), "ended_ns": census.get("ended_ns"),
            "scoped_observations_stable": census.get("scoped_observations_stable"),
            "point_reconciled": census.get("point_reconciled"),
            "expected_tiers": sorted(t for t in expected_roots if isinstance(t, str)) if isinstance(expected_roots, dict) else [],
            "validated_roots": roots,
            "peak_membership_verified": False, "sharing_credit_bytes": 0, "inodes": rows,
            "groups": list(grouped.values()), "devices": devices, "known_allocated_bytes": known,
            "total_allocated_bytes": None if gaps else known}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="raw physical census or hundred-mount JSON report")
    parser.add_argument("--root", action="append", required=True, metavar="TIER=/HISTORICAL/PATH")
    args = parser.parse_args()
    roots = {}
    for entry in args.root:
        tier, sep, path = entry.partition("=")
        if not tier or not sep or not path.startswith("/") or tier in roots:
            parser.error("each --root must name a distinct tier and an absolute historical path")
        roots[tier] = path
    try:
        with args.report.open("rb") as source:
            data = json.load(source)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if isinstance(data, dict) and "quiescent_census" in data:
        data = data["quiescent_census"]
        if isinstance(data, dict) and data.get("schema") == "casfs.report-census.v1":
            data = data.get("physical")
    report = component_ledger(data, roots)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
