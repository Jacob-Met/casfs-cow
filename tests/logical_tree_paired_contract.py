"""Replay paired logical-tree worker frames. INPUT is exact stdout or a directory of FRAME.json files."""

import argparse
import hashlib
from pathlib import Path
import re
import sys
import json

from logical_tree_report_contract import equals, load, measured, need, number


BASE = "0a17b752de32086edf57e2a94c24b6168381334a"
ORDER = [["baseline", "candidate"], ["candidate", "baseline"]]
RECIPES = {"small": (257, 3, 4096), "logical10GiB": (40960, 8, 262144),
           "maxV1": (130561, 8, 262144)}
COMPONENTS = ("mount_preflight_ns", "overlay_construct_ns", "fuse_control_ready_ns")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(raw):
    # Field 2 (comm) can include spaces and right parentheses. Field 22 is starttime.
    if not isinstance(raw, str):
        return None
    left, sep, tail = raw.rpartition(") ")
    pid, opener, _ = left.partition(" (")
    fields = tail.split()
    if not sep or not opener or len(fields) < 20 or not re.fullmatch("[0-9]+", pid):
        return None
    if not re.fullmatch("[0-9]+", fields[19]) or int(pid) == 0:
        return None
    return {"pid": int(pid), "starttime_ticks": int(fields[19])}


def check_identity(row, raw_key, structured_key):
    actual = identity(row.get(raw_key))
    claimed = row.get(structured_key)
    if actual is None:
        need(claimed is None or (isinstance(claimed, dict) and "error" in claimed
                                 and "pid" not in claimed and "starttime_ticks" not in claimed),
             f"{structured_key} has no matching raw stat")
    else:
        for key, value in actual.items():
            equals(claimed, key, value)
    return actual


def sample(row, pid, bound):
    equals(row, "expected_pid", pid)
    need(number(row, "started_ns_since_spawn") <= number(row, "ended_ns_since_spawn"),
         "reversed proc sample window")
    before = check_identity(row, "proc_stat_before", "identity_before")
    after = check_identity(row, "proc_stat_after", "identity_after")
    if bound is None:
        need(row.get("expected_starttime_ticks") is None, "unbound starttime")
    else:
        equals(row, "expected_starttime_ticks", bound["starttime_ticks"])
    if row.get("complete") is False:
        equals(row, "vm_rss_bytes", None)
        equals(row, "vm_hwm_bytes", None)
        return [None, None]
    equals(row, "complete", True)
    need(bound and before == after == bound, "daemon identity missing or changed")
    values = {}
    for line in row["proc_status_lines"].splitlines():
        match = re.fullmatch(r"(Pid|VmRSS|VmHWM):[ \t]*([0-9]+)(?:[ \t]+(kB))?[ \t]*", line)
        need(match, "invalid retained status line")
        key, value, unit = match.groups()
        need(key not in values and (unit == "kB") == (key != "Pid"), "duplicate or wrong status units")
        values[key] = int(value) * (1024 if unit else 1)
    need(values["Pid"] == pid, "status for a different process")
    equals(row, "vm_rss_bytes", values["VmRSS"])
    equals(row, "vm_hwm_bytes", values["VmHWM"])
    return [values["VmRSS"], values["VmHWM"]]


def startup_components(phase, variant):
    events = [load(line) for line in phase["daemon_stdout"].splitlines() if line.strip()]
    starts = [event for event in events if event.get("schema") == "casfs.mount.startup.v1"]
    need(len(starts) == 1, "expected one daemon startup event")
    event = starts[0]
    fields = phase["daemon_startup_components"]
    equals(fields, "available", variant == "candidate")
    total = number(event["metadata"], "elapsed_ns")
    for key in COMPONENTS:
        if variant == "baseline":
            need(event.get(key) is None, "unexpected baseline component")
            equals(fields, key, None)
        else:
            duration = number(event, key)
            equals(fields, key, duration)
            total += duration
    need(total <= number(event, "elapsed_ns"), "four startup intervals exceed handler elapsed")
    return fields


def check_points(phase, operations):
    pid = number(phase, "daemon_pid", 1)
    ready = phase["daemon_memory_at_ready"]
    initial = check_identity(ready, "proc_stat_initial", "initial_identity")
    bound = initial if initial and initial["pid"] == pid else None
    samples = [("ready", ready)] + [(name, phase["operations"][name]["daemon_memory_after"])
                                    for name in operations]
    points = {}
    last_end = 0
    for point, row in samples:
        need(number(row, "started_ns_since_spawn") >= last_end, "overlapping/out-of-order proc samples")
        points[point] = sample(row, pid, bound)
        last_end = row["ended_ns_since_spawn"]
    return points


def frame_reader(source, index):
    equals(index, "schema", "casfs.worker-output-frames.v1")
    length = number(index, "stdout_bytes", 1)
    need(re.fullmatch("[0-9a-f]{64}", index["stdout_sha256"]), "invalid stdout SHA256")
    stream = None if source.is_dir() else source.read_bytes()
    if stream is not None:
        need(len(stream) == length and digest(stream) == index["stdout_sha256"], "stdout differs from index")
    spans = []
    for key, spec in index["raw_frames"].items():
        start = number(spec, "offset")
        end = start + number(spec, "bytes", 1)
        need(end <= length and re.fullmatch("[0-9a-f]{64}", spec["sha256"]), "bad frame descriptor")
        spans.append((start, end, key))
    spans.sort()
    need(all(a[1] == b[0] for a, b in zip(spans, spans[1:])) and spans[-1][1] == length,
         "overlap, gap or unindexed tail")

    def read(key):
        # Callers supply fixed frame names derived from the three frozen recipes.
        spec = index["raw_frames"][key]
        start, size = spec["offset"], spec["bytes"]
        raw = (source / (key + ".json")).read_bytes() if stream is None else stream[start:start + size]
        need(len(raw) == size and digest(raw) == spec["sha256"], f"{key} frame mismatch")
        return load(raw)

    return read


def replay(source, index, candidate):
    need(re.fullmatch("[0-9a-f]{40}", candidate) and candidate != BASE, "candidate revision")
    read = frame_reader(source, index)
    summary, commands = read("paired-summary"), read("commands")
    equals(summary, "schema", "casfs.logical-tree-paired.v1")
    equals(summary, "gate", True)
    equals(summary, "order_per_stage", ORDER)
    for key in ("continuous_peak_verified", "post_cleanup_memory_sampled"):
        equals(summary, key, False)
    need(all(isinstance(summary[k], str) and summary[k].strip() for k in ("worker", "kernel")), "worker or kernel absent")
    need(re.fullmatch("[0-9a-f]{64}", summary["common_benchmark_sha256"]), "measurement executable SHA256 absent")
    for variant, revision in (("baseline", BASE), ("candidate", candidate)):
        ident = summary["identities"][variant]
        equals(ident, "revision", revision)
        equals(ident["version"], "revision", revision)
        equals(ident["version"], "digest_backend", "portable-sha256")
        need(re.fullmatch("[0-9a-f]{40}", ident["tree"]) and re.fullmatch("[0-9a-f]{64}", ident["binary_sha256"]),
             "invalid source tree or binary SHA256")
    contract = load(Path(__file__).with_name("logical_tree_mount_expectations.json").read_bytes())
    need(set(summary["stages"]) == set(RECIPES), "missing or unexpected stage")
    timings, paths, expected_order = {}, {}, []
    complete = True
    for stage, recipe in RECIPES.items():
        group = summary["stages"][stage]
        for key, value in zip(("files", "unique_payloads", "payload_bytes"), recipe):
            equals(group, key, value)
        runs = group["runs"]
        need(len(runs) == 4, "incomplete stage")
        timings[stage] = []
        for i, row in enumerate(runs):
            iteration, variant = i // 2 + 1, ORDER[i // 2][i % 2]
            key = f"{stage}-{iteration}-{variant}"
            expected_order.append(key)
            for field, expected in (("iteration", iteration), ("variant", variant), ("frame", key)):
                equals(row, field, expected)
            ident = summary["identities"][variant]
            report = read(key)
            result = measured(report, recipe, ident["revision"], contract)
            equals(report, "kernel", summary["kernel"])
            equals(report, "binary_sha256", ident["binary_sha256"])
            equals(load(report["binary_version"]), "digest_backend", "portable-sha256")
            equals(row, "generation", result["generation"])
            equals(row, "manifest_encoded_bytes", result["manifest_bytes"])
            argv = commands[key]["argv"]
            need(Path(argv[0]).name == "logical_tree_bench" and Path(argv[1]).name == "casfs", "wrong command")
            need(argv[2:] == ["--revision", ident["revision"], "--files", str(recipe[0]),
                              "--unique", str(recipe[1]), "--payload-bytes", str(recipe[2])], "wrong fixture argv")
            for role, path in (("benchmark", argv[0]), (variant, argv[1])):
                need(paths.setdefault(role, path) == path, "changing executable paths")
            step = summary["steps"][key]
            equals(step, "exit", 0)
            equals(step, "timeout", False)
            binding = commands[key]["stdout"]
            equals(binding, "raw_frame", key)
            for field in ("bytes", "sha256"):
                equals(binding, field, index["raw_frames"][key][field])
            phases = {}
            for name, ops in contract["wire"]["operations"].items():
                phase, saved = report["phases"][name], row["phases"][name]
                points = check_points(phase, ops)
                complete &= all(pair[0] is not None for pair in points.values())
                fields = startup_components(phase, variant)
                for field in ("kernel_visible_ns", "ready_ns"):
                    equals(saved, field, phase[field])
                equals(saved, "first_byte_ns", phase["operations"]["read"]["demand_to_first_byte_ns"])
                equals(saved, "metadata", phase["startup_metadata"])
                # Compare scalar types explicitly so a boolean cannot stand in for a byte count.
                need(set(saved["memory"]) == set(points), "summary memory endpoint set differs")
                for point, observed in points.items():
                    pair = saved["memory"][point]
                    need(isinstance(pair, list) and len(pair) == 2 and
                         all(type(a) is type(b) and a == b for a, b in zip(pair, observed)), "summary memory differs")
                phases[name] = dict(ready_ns=phase["ready_ns"], first_byte_ns=saved["first_byte_ns"],
                                    startup_components=fields, metadata_elapsed_ns=phase["startup_metadata"]["elapsed_ns"],
                                    rss_and_hwm_bytes_by_endpoint=points)
            timings[stage].append(dict(variant=variant, iteration=iteration, frame=key,
                                       frame_sha256=binding["sha256"], phases=phases))
    need(paths["baseline"] != paths["candidate"], "same daemon path for both variants")
    offsets = [index["raw_frames"][name]["offset"] for name in expected_order]
    need(offsets == sorted(offsets), "retained measurement frames differ from AB/BA order")
    return dict(worker=summary["worker"], kernel=summary["kernel"], identities=summary["identities"],
                common_benchmark_sha256=summary["common_benchmark_sha256"], stages=timings,
                memory_evidence_complete=complete, full_stdout_verified=source.is_file())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("index", type=Path)
    parser.add_argument("--candidate", required=True)
    args = parser.parse_args()
    result = dict(receipt_valid=False, scope="Retained worker frames. RSS at named endpoints, kernel VmHWM through each sample before cleanup.")
    try:
        result.update(replay(args.input, load(args.index.read_bytes()), args.candidate))
        result["receipt_valid"] = True
    except (OSError, KeyError, ValueError, TypeError, IndexError, AttributeError) as error:
        result["error"] = str(error)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["receipt_valid"] and result["memory_evidence_complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
