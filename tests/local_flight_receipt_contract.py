"""Check a saved coordinated-origin consumer JSON. Exit 0 verified, 1 invalid, 2 source evidence unavailable."""

import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys


SIZE = 64 << 20
SLOTS = 8
READS = {"read", "readv", "pread64", "preadv", "preadv2"}
PHASES = ("cold_uncoordinated", "cold_coordinated", "warm", "offline")
NUM = r"[0-9]+(?:\.[0-9]+)?"
CALL = re.compile(rf"({NUM})\s+(\w+)\((.*)\)\s+=\s+(-?[0-9]+)(?:\s+.*?)?\s+<({NUM})>")
SIGNAL = re.compile(rf"(?:{NUM}\s+)?--- SIG[A-Z0-9]+(?:\s+.*?)? ---")
EXIT = re.compile(rf"(?:{NUM}\s+)?\+\+\+ (?:exited with [0-9]+|killed by SIG[A-Z0-9]+(?: \(core dumped\))?) \+\+\+")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def uint(value):
    return type(value) is int and value >= 0


def unique(pairs):
    out = {}
    for key, val in pairs:
        need(key not in out, f"duplicate JSON key: {key}")
        out[key] = val
    return out


def capture(row):
    need(type(row["capture_complete"]) is bool and row["limit_bytes"] == 262144,
         "invalid raw capture header")
    text = row["text"]
    if text is None:
        need(row["capture_complete"] is False and row.get("error") and row["bytes"] is None
             and row["sha256"] is None and row["retained_bytes"] == 0, "invalid unreadable capture")
        return False
    need(isinstance(text, str), "invalid retained text")
    raw = text.encode()
    need(uint(row["bytes"]) and uint(row["retained_bytes"]) and
         len(raw) == row["retained_bytes"] <= min(row["bytes"], row["limit_bytes"])
         and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]), "raw capture size or digest invalid")
    need(row["capture_complete"] == (len(raw) == row["bytes"]), "false capture completeness")
    if row["capture_complete"]:
        need(hashlib.sha256(raw).hexdigest() == row["sha256"], "raw capture checksum mismatch")
    return row["capture_complete"]


def captures(value):
    if isinstance(value, dict):
        if "capture_complete" in value:
            yield capture(value)
        else:
            for child in value.values():
                yield from captures(child)
    elif isinstance(value, list):
        for child in value:
            yield from captures(child)


def stdout(row):
    out = row["raw_output"]
    need(capture(out["stdout"]) and capture(out["stderr"]), "incomplete command output")
    return out["stdout"]["text"]


def trace(evidence, path, prefix, daemon=None):
    """Recount successful bytes from the first FD argument; no producer parser is imported."""
    files = evidence["raw_traces"]
    names = [r["name"] for r in files]
    need(len(files) == evidence["trace_files"] and len(set(names)) == len(names)
         and all(re.fullmatch(re.escape(prefix) + r"\.[1-9][0-9]*", n) for n in names),
         "unexpected or duplicate trace filename")
    known = bool(files) and (daemon is None or f"{prefix}.{daemon}" in names)
    aggregate = hashlib.sha256()
    count = positive = 0
    starts, ends = [], []
    whole = True
    for row in sorted(files, key=lambda x: x["name"]):
        if not capture(row):
            known = whole = False
            continue
        aggregate.update(row["text"].encode())
        for line in row["text"].splitlines():
            line = line.strip()
            if not line or SIGNAL.fullmatch(line) or EXIT.fullmatch(line):
                continue
            match = CALL.fullmatch(line)
            if not match:
                known = False
                continue
            start, call, args, returned, elapsed = match.groups()
            size = int(returned)
            if size < 0:
                continue
            if call not in READS or not re.match(r"[0-9]+<" + re.escape(path) + r">,", args):
                known = False
                continue
            if size:
                count += size
                positive += 1
                starts.append(Decimal(start))
                ends.append(Decimal(start) + Decimal(elapsed))
    if whole:
        need(aggregate.hexdigest() == evidence["trace_sha256"], "combined trace checksum mismatch")
    if evidence["gaps"]:
        known = False
    need(evidence["available"] is known and evidence["bytes"] == (count if known else None),
         "source byte claim unsupported by retained trace")
    if known:
        need(evidence["positive_reads"] == positive, "source read count mismatch")
    return (count, (min(starts), max(ends)) if starts else None) if known else (None, None)


def trace_prefix(argv, source):
    options = argv[:argv.index("--")]
    need(options[0] == "strace" and {"-ff", "-qq", "-ttt", "-T", "-yy"} <= set(options),
         "missing per-process trace, FD paths or timing")
    for option in ("-e", "-o", "-P"):
        need(options.count(option) == 1, f"ambiguous {option} trace setting")
    selector = options[options.index("-e") + 1]
    need(selector.startswith("trace=") and set(selector[6:].split(",")) ==
         READS | {"sendfile", "splice", "copy_file_range", "mmap"}, "wrong traced operation set")
    need(options[options.index("-P") + 1] == source, "trace selected another source")
    return PurePosixPath(options[options.index("-o") + 1]).name


def verify_probe(raw, source):
    probe = raw["trace_probe"]
    if probe.get("observed") is None:
        need(probe["available"] is False, "missing source probe")
        return False
    candidates = [c for c in raw["commands"] if c["argv"][0] == "strace" and "-P" in c["argv"]]
    need(len(candidates) == 1, "missing unique source probe command")
    cmd = candidates[0]
    argv = cmd["argv"]
    need(argv[argv.index("-P") + 1] == source and argv[-2] == source
         and argv[-1] != source and cmd["exit"] == probe["exit"], "source probe path or exit mismatch")
    prefix = trace_prefix(argv, source)
    total, _ = trace(probe["observed"], source, prefix)
    ok = cmd["exit"] == 0 and total == 17
    need(probe["available"] is ok and probe["positive_control_bytes"] == 17
         and probe["unrelated_control_bytes"] == 23, "source probe controls disagree")
    return ok


def verify_phase(phase, fixture, source, traced):
    name = phase["name"]
    enabled = name != "offline"
    coordinated = name in ("cold_coordinated", "warm")
    cold = name.startswith("cold_")
    need(phase["cache_payload_before"] is (not cold) and phase["origin_enabled"] is enabled
         and phase["coordinated"] is coordinated and phase["cleanup_errors"] == [], "phase setup/cleanup mismatch")
    daemons, readers = phase["daemons"], phase["reads"]
    for rows, keys in ((daemons, ("daemon_pid", "mount_id")), (readers, ("reader_pid",))):
        need(type(rows) is list and sorted(r["slot"] for r in rows) == list(range(SLOTS)),
             "missing or repeated slot")
        for key in keys:
            need(all(uint(r[key]) and r[key] > 0 for r in rows) and len({r[key] for r in rows}) == SLOTS,
                 f"missing or repeated {key}")
    for r in readers:
        observed = json.loads(stdout(r), object_pairs_hook=unique)
        need(r["exit"] == 0 and not r.get("read_interrupted")
             and observed["bytes"] == r["bytes"] == SIZE
             and observed["sha256"] == r["sha256"] == fixture["payload_sha256"]
             and phase["gate_released_ns"] <= observed["start_ns"] <= observed["end_ns"]
             and all(observed[k] == r[k] for k in ("start_ns", "end_ns")), "reader receipt mismatch")
    counts, windows, points = [], [], set()
    totals = {"origin_gets": 0, "fetched_bytes": 0}
    for r in daemons:
        argv = r["argv"]
        launch = argv[argv.index("--") + 1:] if traced else argv
        point = launch[4]
        need(launch[1] == "mount" and launch[3] == fixture["generation"]
             and PurePosixPath(point).name == str(r["slot"]) and point not in points
             and ("--origin-store" in launch) == enabled and ("--origin-coordination-dir" in launch) == coordinated,
             "mount command identity mismatch")
        points.add(point)
        need(r["daemon_command_exit"] == 0 and not r.get("forced_termination")
             and r["residual_mount"] is False and r["upper_remaining"] == 0 and r["traced"] is traced,
             "daemon teardown or trace mode mismatch")
        events = [json.loads(line, object_pairs_hook=unique) for line in stdout(r).splitlines() if line.strip()]
        need(events == r["events"] and r["log_sha256"] == r["raw_output"]["stdout"]["sha256"]
             and any(e.get("state") == "stopped" for e in events), "daemon lifecycle mismatch")
        hydration = [e for e in events if e.get("schema") == "casfs.hydration.lifecycle.v1"]
        need([e["phase"] for e in hydration] == (["ready", "stopped"] if enabled else [])
             and all(e["daemon_pid"] == r["daemon_pid"] and e["generation"] == fixture["generation"]
                     for e in hydration), "wrong daemon lifecycle identity")
        statuses = [json.loads(stdout(c), object_pairs_hook=unique) for c in r["commands"]
                    if c["argv"][1:4] == ["status", point, launch[5]] and c["exit"] == 0]
        need(len(statuses) >= 2 and r["before"] in statuses[:-1] and r["after"] == statuses[-1],
             "missing before/after status outputs")
        for status in (r["before"], r["after"]):
            need(status["mounted"] is True and status["responsive"] is True and
                 status["daemon_pid"] == r["daemon_pid"] and status["mount_id"] == r["mount_id"]
                 and status["generation"] == fixture["generation"], "slot mount or PID changed")
        need(any(c["argv"][1:] == ["unmount", point, "--if-mounted"] and c["exit"] == 0
                 for c in r["commands"]), "missing successful owned unmount")
        last = (hydration[-1] if enabled else r["after"])["hydration"]
        need(last == r["counters"] and last["enabled"] is enabled and last["coordination_enabled"] is coordinated,
             "final hydration counters unbound")
        for key in totals:
            need(uint(last[key]), "invalid transfer counter")
            totals[key] += last[key]
        if traced:
            prefix = trace_prefix(argv, source)
            need(prefix == f"trace-{r['slot']}", "trace prefix belongs to another slot")
            count, window = trace(r["source_inode_reads"], source, prefix, r["daemon_pid"])
            counts.append(count)
            if window:
                windows.append(window)
    need(all(totals[k] == phase["totals"][k] for k in totals), "derived daemon totals differ")
    gets, fetched = totals["origin_gets"], totals["fetched_bytes"]
    need(fetched == gets * SIZE and (gets >= 1 if name == "cold_uncoordinated" else
         gets == (1 if name == "cold_coordinated" else 0)), "unexpected whole-object transfers")
    available = traced and len(counts) == SLOTS and None not in counts
    oracle = phase["source_inode_oracle"]
    count = sum(counts) if available else None
    overlap = any(max(a, c) < min(b, d) for i, (a, b) in enumerate(windows)
                  for c, d in windows[i + 1:]) if available else None
    need(oracle["source"] == fixture["origin_inode"] and oracle["available"] is available
         and oracle["bytes"] == count and oracle["overlapping_transfer_windows_observed"] is overlap,
         "phase trace aggregate mismatch")
    if available:
        need(count == fetched, "kernel source reads disagree with daemon transfer counters")
    if name == "cold_uncoordinated":
        duplicate = available and count > SIZE and overlap
        need(phase["duplicate_transfer_control"] == ("observed" if duplicate else "inconclusive"),
             "duplicate control not supported")
    return count


def verify(report):
    need(report["schema"] == "casfs.coordinated-origin-consumer.v1" and report["functional_passed"] is True
         and not report.get("error"), "missing functional result")
    cleanup = report["cleanup"]
    need(cleanup["errors"] == [] and cleanup["remaining_mounts"] == [] and cleanup["removed"] is True,
         "incomplete overall cleanup")
    incomplete = sum(not complete for complete in captures(report))
    need(report["incomplete_raw_captures"] == incomplete and report["raw_capture_complete"] is (incomplete == 0),
         "inconsistent capture coverage")
    fixture = report["fixture"]
    payload = hashlib.sha256()
    for i in range(64):
        payload.update(hashlib.shake_256(f"CASFS local-origin block {i}".encode()).digest(1 << 20))
    need(fixture["payload_sha256"] == payload.hexdigest() and fixture["origin_inode"]["bytes"] == SIZE,
         "wrong immutable payload")
    inits = [r["argv"][2] for r in report["commands"] if len(r["argv"]) == 3 and r["argv"][1] == "init"
             and r["exit"] == 0]
    need(len(inits) == 1 and PurePosixPath(inits[0]).is_absolute(), "missing declared origin")
    origin = PurePosixPath(inits[0])
    path = origin / "objects" / payload.hexdigest()
    traced = verify_probe(report, str(path))
    need([p["name"] for p in report["phases"]] == list(PHASES), "missing/extraneous phase")
    totals = {}
    for phase in report["phases"]:
        source = origin.parent / "detached" / "objects" / payload.hexdigest() if phase["name"] == "offline" else path
        totals[phase["name"]] = verify_phase(phase, fixture, str(source), traced)
    trace_complete = all(n is not None for n in totals.values())
    need(report["independent_source_bytes_verified"] is trace_complete, "unsupported source verification claim")
    return {"receipt_valid": True, "source_bytes_verified": trace_complete and not incomplete,
            "source_read_bytes": totals}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        data = args.report.read_bytes()
        result = verify(json.loads(data, object_pairs_hook=unique))
        result["report_sha256"] = hashlib.sha256(data).hexdigest()
    except (KeyError, TypeError, ValueError, IndexError, ArithmeticError, OSError) as exc:
        result = {"receipt_valid": False, "source_bytes_verified": False, "error": str(exc)}
    print(json.dumps(result, sort_keys=True))
    return (0 if result["source_bytes_verified"] else 2) if result["receipt_valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
