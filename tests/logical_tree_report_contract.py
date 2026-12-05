"""Replay saved logical-tree benchmark JSON. This checks report evidence without running CASFS."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys


COUNTERS = ("origin_gets", "fetched_bytes", "cache_hits", "cache_misses", "joined_waiters",
            "coordination_waits", "coordination_reuses")
MASK = (1 << 64) - 1


def need(value, why):
    if not value:
        raise ValueError(why)


def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, f"duplicate JSON key {key}")
        result[key] = value
    return result


def load(text):
    return json.loads(text, object_pairs_hook=pairs)


def number(row, key, minimum=0):
    value = row[key]
    need(type(value) is int and value >= minimum, f"invalid {key}")
    return value


def equals(row, key, expected):
    need(type(row[key]) is type(expected) and row[key] == expected, f"mismatched {key}")


def payload_id(index, size):
    # The first word identifies the object. Subsequent words use SplitMix64.
    raw = bytearray(struct.pack("<Q", index))
    state = index
    while len(raw) < size:
        state = (state + 0x9e3779b97f4a7c15) & MASK
        word = ((state ^ (state >> 30)) * 0xbf58476d1ce4e5b9) & MASK
        word = ((word ^ (word >> 27)) * 0x94d049bb133111eb) & MASK
        raw.extend(struct.pack("<Q", word ^ (word >> 31)))
    return hashlib.sha256(raw[:size]).digest()


def fixture_spec(files, unique, size):
    dirs = (files + 255) // 256
    ids = [payload_id(i, size) for i in range(unique)]
    encoded = bytearray(b"CASFSM\0\x01" + struct.pack(">HQ", 0o755, files + dirs))

    def add(name, data):
        raw = name.encode("ascii")
        encoded.extend(struct.pack(">I", len(raw)) + raw + data)

    for slot in range(files):
        group = f"d{slot // 256:05}"
        if slot % 256 == 0:
            add(group, struct.pack(">BH", 1, 0o755))
        path = f"{group}/f{slot % 256:03}"
        add(path, struct.pack(">BH", 2, 0o444) + ids[slot % unique])
        if slot == files // 2:
            probe_path = path
    manifest_bytes = 18 + 13 * dirs + 50 * files
    need(len(encoded) == manifest_bytes, "fixture encoding arithmetic")
    recipe = dict(regular_files=files, directories=dirs, manifest_entries=files+dirs,
                  unique_payload_objects=unique, payload_bytes=size, logical_file_bytes=files*size,
                  planned_unique_payload_bytes=unique*size, v1_entry_limit=131072)
    observed = dict(manifest_encoded_bytes=manifest_bytes, generation=hashlib.sha256(encoded).hexdigest(),
                    probe_path=probe_path, probe_payload_sha256=ids[(files//2) % unique].hex(),
                    materialized_origin_payload_bytes=unique*size)
    return recipe, observed


def status(raw, phase, gen):
    s = load(raw)
    for key, expected in (("mounted", True), ("responsive", True), ("generation", gen),
                          ("daemon_pid", phase["daemon_pid"]), ("mount_id", phase["mount_id"])):
        equals(s, key, expected)
    h = s["hydration"]
    for key, expected in (("enabled", True), ("transport", "local-object"), ("range_fetch", False)):
        equals(h, key, expected)
    return {key: number(h, key) for key in COUNTERS}


def startup(phase, fixture):
    equals(phase, "startup_metadata_available", True)
    events = [load(line) for line in phase["daemon_stdout"].splitlines() if line.strip()]
    starts = [r for r in events if r.get("schema") == "casfs.mount.startup.v1"]
    need(len(starts) == 1, "missing or repeated startup receipt")
    event = starts[0]
    for key, expected in (("generation", fixture["generation"]), ("daemon_pid", phase["daemon_pid"]),
                          ("phase", "ready")):
        equals(event, key, expected)
    handler = number(event, "elapsed_ns", 1)
    equals(phase, "daemon_startup_elapsed_ns", handler)
    for meta in (event["metadata"], phase["startup_metadata"]):
        for key, expected in (("objects", 1), ("entries", fixture["manifest_entries"]),
                              ("encoded_bytes", fixture["manifest_encoded_bytes"]),
                              ("eager", True), ("regular_payloads_requested", False),
                              ("max_object_bytes", 64 << 20), ("max_history_bytes", 128 << 20)):
            equals(meta, key, expected)
        need(number(meta, "elapsed_ns", 1) <= handler, "metadata timing exceeds handler timing")
    equals(phase["startup_metadata"], "elapsed_ns", event["metadata"]["elapsed_ns"])
    need(any(r.get("state") == "stopped" for r in events), "missing stopped event")


def check_phase(phase, fixture, name, ordered_ops):
    need("error" not in phase, f"{name}: recorded failure")
    visible = number(phase, "kernel_visible_ns", 1)
    ready = number(phase, "ready_ns", 1)
    need(visible <= ready, f"{name}: kernel visibility after readiness")
    number(phase, "mount_id", 1)
    number(phase, "daemon_pid", 1)
    seed = load(phase["seed"])
    for k, v in (("schema", "casfs.cache-seed.v1"), ("payload_prefetch", False),
                 ("generation", fixture["generation"]), ("metadata_objects", 1),
                 ("metadata_bytes", fixture["manifest_encoded_bytes"]), ("entries", fixture["manifest_entries"])):
        equals(seed, k, v)
    seed_dest = bytes.fromhex(seed["destination_hex"])
    need(seed_dest.startswith(b"/"), "unidentified seeded cache")
    prev = status(phase["status_at_ready"], phase, fixture["generation"])
    need(prev["origin_gets"] == prev["fetched_bytes"] == 0, "ready status already fetched payloads")
    startup(phase, fixture)
    ops = phase["operations"]
    need(set(ops) == set(ordered_ops), "unexpected operation set")
    prev_objects = 1
    prev_bytes = fixture["manifest_encoded_bytes"]
    size = fixture["payload_bytes"]
    for key in ordered_ops:
        op = ops[key]
        elapsed = number(op, "elapsed_ns", 1)
        current = status(op["status"], phase, fixture["generation"])
        need(all(current[k] >= prev[k] for k in COUNTERS), "cumulative counter regressed")
        for k in ("origin_gets", "fetched_bytes"):
            equals(op, k, current[k])
        objects = number(op, "cache_objects", prev_objects)
        cache_bytes = number(op, "cache_bytes", prev_bytes)
        need(objects <= 1 + fixture["unique_payload_objects"] and
             cache_bytes == fixture["manifest_encoded_bytes"] + (objects-1) * size,
             "cache object and byte inventories disagree")
        if key == "root_readdir":
            equals(op, "names", fixture["directories"])
        elif key == "shard_readdir":
            files = fixture["regular_files"]
            equals(op, "names", min(256, files - ((files//2)//256)*256))
        elif key == "regular_stat":
            equals(op, "size", size)
        else:
            need(number(op, "open_ns", 1) <= number(op, "demand_to_first_byte_ns", 1) <= elapsed,
                 "invalid open/first-byte/read timings")
            equals(op, "content_matches", True)
            equals(op, "verified_bytes", size)
            need(objects >= 2 and current["fetched_bytes"] >= size, "verified read lacks a fetched object")
            if name == "direct":
                need(objects == 2 and current["origin_gets"] == 1 and current["fetched_bytes"] == size,
                     "unexpected cold direct transfer")
        prev, prev_objects, prev_bytes = current, objects, cache_bytes
    for key, expected in (("daemon_exit", 0), ("residual_mount", False), ("upper_entries_remaining", 0)):
        equals(phase, key, expected)
    return seed_dest, {"ready_ns": ready, "kernel_visible_ns": visible, "under_50_ms_observed": ready < 50_000_000,
                       "demand_to_first_byte_ns": ops["read"]["demand_to_first_byte_ns"]}


def measured(report, recipe, revision, contract):
    parameters, derived = fixture_spec(*recipe)
    for key, expected in (("schema", "casfs.logical-tree-benchmark.v1"), ("revision", revision),
                          ("measurement_attempted", True), ("functional_passed", True), ("cleanup_complete", True)):
        equals(report, key, expected)
    need("error" not in report and re.fullmatch(r"[0-9a-f]{64}", report["binary_sha256"]), "invalid run")
    equals(load(report["binary_version"]), "revision", revision)
    fixture = report["fixture"]
    for k, v in parameters.items():
        equals(report["recipe"], k, v)
        equals(fixture, k, v)
    for k, v in derived.items():
        equals(fixture, k, v)
    blocks = number(fixture, "origin_named_allocated_bytes", 1)
    need(blocks % 512 == 0, "named allocation must be expressed as allocated bytes")
    wire = contract["wire"]
    need(set(report["phases"]) == set(wire["phases"]), "incomplete phase pair")
    caches, results = set(), {}
    for name in wire["phases"]:
        dest, item = check_phase(report["phases"][name], fixture, name, wire["operations"][name])
        need(dest not in caches, "seed destination reused across phases")
        caches.add(dest)
        results[name] = item
    return {"files": recipe[0], "generation": derived["generation"], "manifest_bytes": derived["manifest_encoded_bytes"],
            "logical_bytes": parameters["logical_file_bytes"], "unique_bytes": derived["materialized_origin_payload_bytes"],
            "phases": results, "binary_sha256": report["binary_sha256"]}


def rejection(report):
    equals(report, "schema", "casfs.logical-tree-benchmark.v1")
    equals(report, "functional_passed", False)
    need(report.get("measurement_attempted") is not True and "fixture" not in report and "phases" not in report,
         "cap rejection contains measurements")
    need("131072" in report["error"] and "cap" in report["error"].lower(), "wrong rejection reason")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("small", "large", "rejected"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--rejection-receipt", type=Path,
                        help="optional external command receipt with argv and exit fields")
    args = parser.parse_args()
    receipt = {"report_checks_passed": False, "scope": "offline report and deterministic fixture replay"}
    try:
        need(re.fullmatch(r"[0-9a-f]{40}", args.revision), "invalid revision")
        contract = load(Path(__file__).with_name("logical_tree_mount_expectations.json").read_bytes())
        eq = contract["cases"][0]["input"]
        recipes = [(eq["files"], eq["unique"], eq["payload_bytes"]), (40960, 8, 262144)]
        raw = [p.read_bytes() for p in (args.small, args.large, args.rejected)]
        receipt["raw_sha256"] = [hashlib.sha256(data).hexdigest() for data in raw]
        results = [measured(load(data), recipe, args.revision, contract) for data, recipe in zip(raw, recipes)]
        need(results[0]["binary_sha256"] == results[1]["binary_sha256"], "different runtime binaries")
        rejection(load(raw[2]))
        receipt.update(measured=results, entry_cap_rejected=True, rejection_argv_verified=False)
        if args.rejection_receipt:
            command = load(args.rejection_receipt.read_bytes())
            argv = command["argv"]
            need(len(argv) == 11 and Path(argv[0]).name == "logical_tree_bench" and
                 argv[2:] == ["--revision", args.revision, "--files", "130562", "--unique", "1",
                              "--payload-bytes", "4096", "--plan"], "wrong rejection command")
            equals(command, "exit", 1)
            equals(command, "stdout_sha256", receipt["raw_sha256"][2])
            receipt["rejection_argv_verified"] = True
        receipt["report_checks_passed"] = True
    except (OSError, KeyError, ValueError, TypeError, IndexError) as exc:
        receipt["error"] = str(exc)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["report_checks_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
