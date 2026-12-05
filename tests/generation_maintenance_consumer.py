#!/usr/bin/env python3
"""Validate ordinary generation maintenance against two byte-preserving native directories."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fixture(root, version):
    root.mkdir(mode=0o755)
    root.chmod(0o755 if version == 1 else 0o750)
    base = os.fsencode(root)
    nested = os.path.join(base, b"notes-\xff")
    os.mkdir(nested, 0o750)
    os.chmod(nested, 0o750)
    def regular(name, data, mode=0o644):
        path = os.path.join(base, name)
        with open(path, "xb") as handle:
            handle.write(data)
        os.chmod(path, mode)
    regular(b"notes-\xff/record-\xfe", b"draft\n" if version == 1 else b"published\x00\n")
    regular(b"mode-only", b"same bytes\n", 0o640 if version == 1 else 0o600)
    regular(b"anchor", b"lineage fixture\n")
    regular(b"equal-but-distinct", b"lineage fixture\n")
    if version == 1:
        os.link(os.path.join(base, b"anchor"), os.path.join(base, b"alias"))
        regular(b"removed-\xfd", b"initial only\n")
        os.symlink(b"notes-\xff/record-\xfe", os.path.join(base, b"pointer"))
    else:
        regular(b"alias", b"lineage fixture\n")
        os.link(os.path.join(base, b"anchor"), os.path.join(base, b"fresh-alias"))
        regular(b"added-\xfc", b"successor only\n")
        os.symlink(b"added-\xfc", os.path.join(base, b"pointer"))


def native_tree(root):
    base = os.fsencode(root)
    nodes, groups = {}, {}
    def visit(path, rel):
        info = os.lstat(path)
        entry = {"mode": stat.S_IMODE(info.st_mode)}
        nodes[rel.hex()] = entry
        if stat.S_ISDIR(info.st_mode):
            entry["type"] = "directory"
            for name in sorted(os.listdir(path)):
                visit(os.path.join(path, name), os.path.join(rel, name))
        else:
            key = (info.st_dev, info.st_ino)
            groups.setdefault(key, []).append(rel.hex())
            if stat.S_ISREG(info.st_mode):
                with open(path, "rb") as stream:
                    data = stream.read()
                entry.update(type="regular", object=sha(data), size=len(data))
            elif stat.S_ISLNK(info.st_mode):
                entry.update(type="symlink", target_hex=os.readlink(path).hex())
            else:
                raise ValueError("unexpected fixture file type")
    visit(base, b"")
    for names in groups.values():
        peers = sorted(names)
        for name in names:
            nodes[name]["links"] = peers
    return nodes


def expected_changes(left, right):
    changes = {}
    for name in sorted(left.keys() | right.keys()):
        if name not in left:
            changes[name] = {"added"}
        elif name not in right:
            changes[name] = {"removed"}
        else:
            a, b = left[name], right[name]
            kinds = {kind for field, kind in (("type", "type"), ("mode", "mode"), ("object", "content"),
                                              ("target_hex", "target"), ("links", "links"))
                     if a.get(field) != b.get(field)}
            if kinds:
                changes[name] = kinds
    return changes


def inventory(root):
    items = {}
    for path in (root, *sorted(root.rglob("*"))):
        info = path.lstat()
        row = [info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_blocks * 512]
        if path.is_file():
            row.append(sha(path.read_bytes()))
        items[os.fsencode(path.relative_to(root)).hex()] = row
    return items


def inventory_digest(items):
    return sha(json.dumps(items, sort_keys=True, separators=(",", ":")).encode())


def cli(binary, *args):
    result = subprocess.run([binary, *args], capture_output=True, timeout=30)
    require(result.returncode == 0, f"{args[0]} exited {result.returncode}: " +
            result.stderr.decode(errors="replace")[-600:])
    return result.stdout


def json_cli(binary, *args):
    return json.loads(cli(binary, *args))


def root_id(binary, store, src):
    value = cli(binary, "snapshot", store, src).decode().strip()
    require(re.fullmatch("[0-9a-f]{64}", value), "invalid snapshot generation ID")
    return value



def check_diff(doc, left_root, right_root, left, right):
    require(doc["schema"] == "casfs.diff.v1" and doc["left"] == left_root and doc["right"] == right_root,
            "diff identified the wrong generations")
    expected = expected_changes(left, right)
    rows = doc["changes"]
    require(len({r["path_hex"] for r in rows}) == len(rows), "diff repeated a path")
    actual = {row["path_hex"]: set(row["kinds"]) for row in rows}
    require(actual == expected, f"diff differs from native paths: expected {expected!r}, observed {actual!r}")
    classes = doc["link_classes"]
    for row in rows:
        name = row["path_hex"]
        for side, source in (("before", left), ("after", right)):
            node, native = row[side], source.get(name)
            require((node is None) == (native is None), "missing or unexpected diff entry")
            if native is None:
                continue
            for key in ("type", "mode", "object", "target_hex"):
                require(node.get(key) == native.get(key), f"wrong {key} at {name} in {side}")
            members = native.get("links", [])
            index = node["link_class"]
            if len(members) > 1:
                require(type(index) is int and 0 <= index < len(classes) and
                        sorted(classes[index]) == members, "wrong hardlink group")
            else:
                require(index is None, "singleton recorded as a hardlink group")
    return {"paths_changed": len(rows),
            "kinds_by_path_hex": {k: sorted(v) for k, v in expected.items()},
            "referenced_link_classes": len(classes)}


def reference(binary, store, name, expected):
    response = json_cli(binary, "ref", store, name)
    require(response["name"] == name and response["root"] == expected, f"wrong branch head: {name}")


def publish(binary, store, name, previous, next_root):
    response = json_cli(binary, "publish", store, name, previous or "-", next_root)
    require(response["published"] and response["previous"] == previous and response["root"] == next_root,
            f"ordinary publication did not move {name} as expected")
    return response


def check_readonly(binary, store, *args):
    before = inventory(store)
    response = json_cli(binary, *args)
    after = inventory(store)
    require(before == after, f"{args[0]} changed observable store metadata or bytes")
    return response, inventory_digest(before)


def doctor(binary, store, roots, payloads, verify_data):
    args = ["doctor", store]
    for generation in roots:
        args.extend(["--root", generation])
    if verify_data:
        args.append("--verify-data")
    doc, inventory_hash = check_readonly(binary, store, *args)
    require(doc["schema"] == "casfs.doctor.v1" and doc["healthy"] is True and
            doc["read_only"] is True and doc["safe_to_delete"] is False,
            "doctor did not report a healthy read-only store")
    closure = doc["closure"]
    require(closure["complete"] is True and closure["data_verified"] is verify_data and not closure["issues"],
            "generation closure was incomplete or verification mode differed")
    require(set(closure["roots"]) == set(roots) and len(closure["roots"]) == len(roots),
            "doctor root set differs from the explicit generation set")
    require(closure["metadata_objects"] == len(roots) and closure["payload_objects"] == len(payloads),
            "doctor object counts differ from the two full manifests and independent native digests")
    if verify_data:
        require(closure["verified_payload_bytes"] == sum(payloads.values()),
                "doctor verified byte count differs from distinct native regular payloads")
    return {"closure": closure, "inventory": doc["inventory"], "references": doc["references"],
            "observed_store_inventory_sha256": inventory_hash}



def exercise(binary, work, report):
    store = work / "store"
    sources = (work / "native-v1", work / "native-v2")
    for version, directory in enumerate(sources, start=1):
        fixture(directory, version)
    trees = [native_tree(directory) for directory in sources]
    cli(binary, "init", store)
    roots = [root_id(binary, store, directory) for directory in sources]
    first, second = roots
    require(first != second, "distinct native generations returned the same digest")
    report.update(generations=roots, fixture_entries=[len(tree) - 1 for tree in trees])
    objects_before = inventory(store / "objects")
    report["immutable_object_inventory_before"] = inventory_digest(objects_before)
    native_only = [{row["object"]: row["size"] for row in tree.values() if row["type"] == "regular"}
                   for tree in trees]
    for name, a, b, left, right in (("forward", first, second, trees[0], trees[1]),
                                    ("reverse", second, first, trees[1], trees[0]),
                                    ("identity", second, second, trees[1], trees[1])):
        diff, _ = check_readonly(binary, store, "diff", store, a, b)
        report.setdefault("diff", {})[name] = check_diff(diff, a, b, left, right)

    report["initial_publication"] = publish(binary, store, "main", None, first)
    fork = json_cli(binary, "fork", store, "main", "working")
    require(fork["schema"] == "casfs.fork.v1" and fork["forked"] is True and
            fork["source"] == "main" and fork["name"] == "working" and
            fork["source_root"] == fork["root"] == first, "fork used an unexpected source or destination")
    report["fork"] = fork
    reference(binary, store, "main", first)
    reference(binary, store, "working", first)
    report["advance"] = publish(binary, store, "working", first, second)
    reference(binary, store, "main", first)
    reference(binary, store, "working", second)
    all_payloads = {**native_only[0], **native_only[1]}
    report["doctor_metadata"] = doctor(binary, store, roots, all_payloads, False)
    report["doctor_verified"] = doctor(binary, store, roots, all_payloads, True)
    rollback = json_cli(binary, "rollback", store, "working", second, first)
    require(rollback["schema"] == "casfs.rollback.v1" and rollback["name"] == "working" and
            rollback["rolled_back"] is True and rollback["previous"] == second and rollback["root"] == first,
            "rollback did not restore the expected sealed head")
    report["rollback"] = rollback
    reference(binary, store, "main", first)
    reference(binary, store, "working", first)
    report["doctor_after_rollback"] = doctor(binary, store, roots, all_payloads, True)

    for i, source in enumerate(sources):
        destination = work / f"checkout-{i + 1}"
        cli(binary, "checkout", store, roots[i], destination)
        require(native_tree(destination) == trees[i], "checkout differs from the matching native generation")
        require(native_tree(source) == trees[i], "native fixture changed")
    objects_after = inventory(store / "objects")
    require(objects_after == objects_before, "branch maintenance changed immutable object files")
    report["immutable_object_inventory_after"] = inventory_digest(objects_after)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--work-parent", type=Path, default=Path(tempfile.gettempdir()))
    args = parser.parse_args()
    report = {"schema": "casfs.generation-maintenance-consumer.v1",
              "scope": "Ordinary successful offline CLI operations on two full-generation snapshots. "
                       "No runtime crash, interrupted publication, mount, GC deletion or durability evidence."}
    try:
        binary = args.binary.resolve(strict=True)
        report["binary_sha256"] = sha(binary.read_bytes())
        with tempfile.TemporaryDirectory(prefix="casfs-generation-consumer-", dir=args.work_parent) as storage:
            exercise(binary, Path(storage), report)
        report["cleanup_complete"] = not Path(storage).exists()
        report["functional_passed"] = report["cleanup_complete"]
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        report.update(functional_passed=False, error=str(error))
    print(json.dumps(report, sort_keys=True))
    return int(not report["functional_passed"])


if __name__ == "__main__":
    sys.exit(main())
