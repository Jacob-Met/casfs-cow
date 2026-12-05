#!/usr/bin/env python3
"""Compare cold local-origin demand across eight real FUSE mounts, plus warm/offline remounts."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

EXAMPLES = Path(__file__).resolve().parents[2] / "casfs_fuse/examples"
sys.path.insert(0, str(EXAMPLES))
from shootout_observe import hardware

CAPTURE_LIMIT = 256 * 1024
SLOTS = 8
SIZE = 64 * 1024 * 1024
COUNTERS = ("origin_gets", "fetched_bytes", "cache_hits", "cache_misses", "joined_waiters",
            "coordination_waits", "coordination_reuses")
TRACE_CALLS = "read,readv,pread64,preadv,preadv2,sendfile,splice,copy_file_range,mmap"
READS = {"read", "readv", "pread64", "preadv", "preadv2"}
READER = """
import hashlib, json, os, sys, time
path, gate, ready, slot = sys.argv[1:]
os.write(int(ready), bytes([int(slot)]))
if os.read(int(gate), 1) != b'G':
    raise RuntimeError('read gate closed')
start = time.monotonic_ns()
h = hashlib.sha256()
size = 0
with open(path, 'rb', buffering=0) as f:
    for data in iter(lambda:f.read(1024*1024), b''):
        h.update(data)
        size += len(data)
print(json.dumps(dict(bytes=size, sha256=h.hexdigest(), start_ns=start, end_ns=time.monotonic_ns())))
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def identity(path):
    st = path.stat()
    return {"dev": st.st_dev, "ino": st.st_ino, "bytes": st.st_size, "mtime_ns": st.st_mtime_ns}


def capture_stream(stream, aggregate=None):
    """Hash the entire byte sequence and retain at most CAPTURE_LIMIT exact UTF-8 bytes."""
    h = hashlib.sha256()
    kept = bytearray()
    size = 0
    for chunk in iter(lambda: stream.read(65536), b""):
        h.update(chunk)
        if aggregate is not None:
            aggregate.update(chunk)
        size += len(chunk)
        kept.extend(chunk[:CAPTURE_LIMIT - len(kept)])
    try:
        text = kept.decode("utf-8", errors="strict")
    except UnicodeDecodeError as e:
        text = kept[:e.start].decode("utf-8")
    retained = len(text.encode("utf-8"))
    return {"text": text, "sha256": h.hexdigest(), "bytes": size, "retained_bytes": retained,
            "limit_bytes": CAPTURE_LIMIT, "capture_complete": retained == size}


def capture_file(path, aggregate=None):
    try:
        with path.open("rb") as stream:
            return capture_stream(stream, aggregate)
    except OSError as e:
        return {"text": None, "sha256": None, "bytes": None, "retained_bytes": 0,
                "limit_bytes": CAPTURE_LIMIT, "capture_complete": False, "error": str(e)}


def capture_output(stdout, stderr):
    return {"stdout": capture_stream(io.BytesIO(stdout)), "stderr": capture_stream(io.BytesIO(stderr))}


def complete_output(row):
    return all(row["raw_output"][name]["capture_complete"] for name in ("stdout", "stderr"))


def command(args, log, check=True, timeout=15):
    row = {"argv": list(map(str, args)), "timeout_seconds": timeout, "exit": None}
    log.append(row)
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        row.update(timed_out=True, raw_output=capture_output(e.stdout or b"", e.stderr or b""))
        raise
    row.update(exit=r.returncode, raw_output=capture_output(r.stdout, r.stderr))
    require(complete_output(row), f"incomplete command output: {args[0]}")
    if check:
        require(r.returncode == 0, f"{args[0]} exit {r.returncode}: {row['raw_output']['stderr']['text'][:500]}")
    return r


def read_barrier(points, expected, result):
    gate, release = os.pipe()
    ready, announce = os.pipe()
    clients = []
    try:
        for slot, point in enumerate(points):
            clients.append(subprocess.Popen([sys.executable, "-c", READER, point / "payload", str(gate),
                                              str(announce), str(slot)], pass_fds=(gate, announce),
                                             stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        limit = time.monotonic() + 12
        waiting = []
        while len(waiting) < len(points):
            timeout = max(0, limit - time.monotonic())
            require(select.select([ready], [], [], timeout)[0], "reader barrier startup timed out")
            waiting.extend(os.read(ready, len(points) - len(waiting)))
        require(sorted(waiting) == list(range(SLOTS)), "reader identities missing")
        result["gate_released_ns"] = time.monotonic_ns()
        os.write(release, b"G" * SLOTS)
        limit = time.monotonic() + 35
        for slot, child in enumerate(clients):
            out, err = child.communicate(timeout=max(0.05, limit-time.monotonic()))
            row = {"slot": slot, "reader_pid": child.pid, "exit": child.returncode,
                   "raw_output": capture_output(out, err)}
            result["reads"].append(row)
            require(child.returncode == 0 and complete_output(row), f"reader slot {slot} failed or output incomplete")
            row.update(json.loads(out))
            require(row["sha256"] == expected and row["bytes"] == SIZE, "mounted content differs from fixture")
    finally:
        for fd in (gate, release, ready, announce):
            os.close(fd)
        recorded = {row["reader_pid"] for row in result["reads"]}
        for slot, child in enumerate(clients):
            if child.pid in recorded:
                continue
            if child.poll() is None:
                child.kill()
            out, err = child.communicate()
            result["reads"].append({"slot": slot, "reader_pid": child.pid, "exit": child.returncode,
                                    "read_interrupted": True, "raw_output": capture_output(out, err)})


def trace_args(source, output):
    return ["strace", "-ff", "-qq", "-ttt", "-T", "-yy", "-s", "0", "-e", "trace=" + TRACE_CALLS,
            "-P", str(source), "-o", str(output), "--"]


def source_reads(prefix, source):
    """Count successful read returns on this inode's pinned path only. Unsupported paths stay unknown."""
    paths = sorted(prefix.parent.glob(prefix.name + ".*"))
    total = calls = 0
    first = last = None
    gaps = []
    digest = hashlib.sha256()
    captures = []
    for path in paths:
        capture = capture_file(path, digest)
        captures.append({"name": path.name, **capture})
        if not capture["capture_complete"]:
            gaps.append("raw trace incomplete: " + path.name)
            continue
        for line in capture["text"].splitlines():
            line = line.strip()
            if not line or re.search(r" (?:--- |\+\+\+ )", line):
                continue
            match = re.fullmatch(r"([\d.]+) (\w+)\((.*)\)\s+=\s+(-?\d+)(?:\s+.*?)?\s+<([\d.]+)>", line)
            if not match:
                gaps.append("unparsed trace line")
                continue
            start, call, args, count, elapsed = match.groups()
            if int(count) < 0:
                continue
            if call not in READS or not re.match(r"\d+<" + re.escape(str(source)) + r">,", args):
                gaps.append("unclassified source syscall " + call)
                continue
            if int(count):
                total += int(count)
                calls += 1
                begin = float(start)
                first = begin if first is None else min(first, begin)
                end = begin + float(elapsed)
                last = end if last is None else max(last, end)
    if not paths:
        gaps.append("no owned trace files")
    return {"available": not gaps, "bytes": total if not gaps else None,
            "positive_reads": calls, "first_read_epoch_s": first, "last_read_end_epoch_s": last,
            "trace_files": len(paths), "raw_traces": captures,
            "trace_sha256": digest.hexdigest() if all(c["sha256"] for c in captures) else None,
            "gaps": sorted(set(gaps))}


def trace_probe(work, source, commands):
    if not shutil.which("strace"):
        return {"available": False, "reason": "strace unavailable", "observed": None}
    probe = work / "trace-probe"
    other = work / "probe-other"
    other.write_bytes(b"x" * 23)
    # Reopen through procfs, as the daemon does. A read of an unrelated inode must be excluded.
    script = ("import os,sys; f=os.open(sys.argv[1],os.O_PATH); "
              "a=open('/proc/self/fd/'+str(f),'rb',buffering=0); assert len(a.read(17))==17; "
              "assert len(open(sys.argv[2],'rb',buffering=0).read(23))==23")
    run = command(trace_args(source, probe)+[sys.executable, "-c", script, str(source), str(other)],
                  commands, check=False)
    evidence = source_reads(probe, source)
    return {"available": run.returncode == 0 and evidence["available"] and evidence["bytes"] == 17,
            "exit": run.returncode, "positive_control_bytes": 17, "unrelated_control_bytes": 23,
            "observed": evidence}


def mounted_id(point):
    # The generated paths have no mountinfo escapes.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        fields = left.split()
        if fields[4] == str(point):
            require(right.split()[0] == "fuse.casfs-cow", "mountpoint occupied by unexpected filesystem")
            return int(fields[0])
    return None


def check_stats(snapshot, enabled, coordinated):
    stats = snapshot["hydration"]
    require(stats.get("enabled") is enabled and stats.get("coordination_enabled") is coordinated
            and stats.get("transport") == "local-object" and stats.get("range_fetch") is False,
            "unexpected mount transport")
    require(all(type(stats.get(k)) is int and stats[k] >= 0 for k in COUNTERS), "invalid process counters")
    return stats


def finish_mount(binary, process, row, point, log, traced):
    try:
        current = mounted_id(point)
        if current is not None:
            require(row.get("mount_id", current) == current, "mount ID changed before unmount")
            command([binary, "unmount", point, "--if-mounted"], row["commands"])
        row["daemon_command_exit"] = process.wait(timeout=5)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            row["forced_termination"] = True
            process.wait(timeout=3)
        row["daemon_command_exit"] = process.returncode
        row["residual_mount"] = os.path.ismount(point)
        row["raw_output"] = {"stdout": capture_file(log), "stderr": capture_file(log.with_suffix(".err"))}
        require(complete_output(row), f"slot {row['slot']} daemon output incomplete")
        row["events"] = [json.loads(line) for line in row["raw_output"]["stdout"]["text"].splitlines()
                         if line.strip()]
        row["log_sha256"] = row["raw_output"]["stdout"]["sha256"]
        row["traced"] = traced


def run_phase(binary, work, uppers, cache, generation, source, origin, locks, expected, tracer, phase):
    enabled, coordinated = origin is not None, locks is not None
    phase.update(daemons=[], reads=[], origin_enabled=enabled, coordinated=coordinated,
                 cache_payload_before=(cache / "objects" / expected).exists())
    directory = work / phase["name"]
    directory.mkdir()
    points, jobs = [], []
    try:
        for slot in range(SLOTS):
            point = directory / str(slot)
            point.mkdir(mode=0o700)
            upper = uppers / f"{phase['name']}-{slot}"
            upper.mkdir(mode=0o700)
            output = directory / f"log-{slot}"
            argv = [binary, "mount", cache, generation, point, upper]
            if enabled:
                argv.extend(["--origin-store", origin])
            if coordinated:
                argv.extend(["--origin-coordination-dir", locks])
            trace = directory / f"trace-{slot}"
            if tracer:
                argv = trace_args(source, trace) + argv
            with output.open("wb") as out, output.with_suffix(".err").open("wb") as err:
                child = subprocess.Popen(argv, stdout=out, stderr=err, start_new_session=True)
            row = {"slot": slot, "launcher_pid": child.pid, "commands": [], "argv": list(map(str, argv))}
            phase["daemons"].append(row)
            points.append(point)
            jobs.append((child, row, point, output, upper, trace))

        for child, row, point, _, upper, _ in jobs:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline and child.poll() is None:
                if mounted_id(point) is not None:
                    result = command([binary, "status", point, upper], row["commands"], check=False, timeout=2)
                    if result.returncode == 0:
                        status = json.loads(result.stdout)
                        if status.get("responsive") is True:
                            break
                time.sleep(.02)
            else:
                raise RuntimeError(f"slot {row['slot']} did not become responsive")
            row.update(before=status, mount_id=mounted_id(point), daemon_pid=status["daemon_pid"])
            require(status["mount_id"] == row["mount_id"] and status["generation"] == generation
                    and status["responsive"] is True and status["mounted"] is True, "ready status identity mismatch")
            check_stats(status, enabled, coordinated)
        require(len({r["daemon_pid"] for r in phase["daemons"]}) == SLOTS and
                len({r["mount_id"] for r in phase["daemons"]}) == SLOTS, "non-distinct mounts")
        require((cache/"objects"/expected).exists() == phase["cache_payload_before"], "payload prefetched before gate")
        read_barrier(points, expected, phase)
        for _, row, point, _, upper, _ in jobs:
            status = json.loads(command([binary, "status", point, upper], row["commands"]).stdout)
            require(status["mount_id"] == row["mount_id"] == mounted_id(point) and
                    status["daemon_pid"] == row["daemon_pid"], "mount/daemon identity changed")
            row["after"] = status
            check_stats(status, enabled, coordinated)
    finally:
        failures = []
        for child, row, point, output, upper, trace in jobs:
            try:
                finish_mount(binary, child, row, point, output, tracer)
                row["upper_remaining"] = len(list(upper.iterdir()))
            except Exception as e:
                failures.append(f"slot {row['slot']}: {e}")
            finally:
                if tracer:
                    observed = source_reads(trace, source)
                    tracee = row.get("daemon_pid")
                    if tracee is None or not (trace.parent / f"{trace.name}.{tracee}").is_file():
                        observed["available"] = False
                        observed["bytes"] = None
                        observed["gaps"].append("daemon trace file absent")
                    row["source_inode_reads"] = observed
        phase["cleanup_errors"] = failures
    require(not phase["cleanup_errors"], str(phase["cleanup_errors"]))
    for row in phase["daemons"]:
        require(row["daemon_command_exit"] == 0 and not row["residual_mount"] and row["upper_remaining"] == 0,
                "incomplete daemon teardown")
        events = [e for e in row["events"] if e.get("schema") == "casfs.hydration.lifecycle.v1"]
        require([e["phase"] for e in events] == (["ready", "stopped"] if enabled else []),
                "unexpected hydration lifecycle")
        require(any(e.get("state") == "stopped" for e in row["events"]), "daemon stopped event missing")
        snapshots = [check_stats(s, enabled, coordinated) for s in ([events[0]] if enabled else [])
                     + [row["before"], row["after"]] + ([events[-1]] if enabled else [])]
        for a, b in zip(snapshots, snapshots[1:]):
            require(all(a[k] <= b[k] for k in COUNTERS), "non-monotone lifecycle counters")
        require(all(e["daemon_pid"] == row["daemon_pid"] and e["generation"] == generation for e in events),
                "lifecycle process identity mismatch")
        row["counters"] = snapshots[-1]
    phase["totals"] = {k: sum(r["counters"][k] for r in phase["daemons"]) for k in COUNTERS}
    readings = [row.get("source_inode_reads", {}) for row in phase["daemons"]]
    available = all(r.get("available") for r in readings)
    intervals = [(r["first_read_epoch_s"], r["last_read_end_epoch_s"]) for r in readings if r.get("bytes")]
    phase["source_inode_oracle"] = {"available": available, "bytes": sum(r["bytes"] for r in readings)
                                    if available else None, "source": identity(source),
                                    "overlapping_transfer_windows_observed":
                                    any(max(a,c) < min(b,d) for i,(a,b) in enumerate(intervals)
                                        for c,d in intervals[i+1:]) if available else None}
    require(sha(cache / "objects" / expected) == expected, "canonical cache object content mismatch")


def shard_receipts(directory, expected):
    rows = []
    for path in sorted(directory.iterdir()):
        info = path.lstat()
        require(re.fullmatch(r"flight-[0-3][0-9a-f]\.lock", path.name) and stat.S_ISREG(info.st_mode)
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and info.st_size == 0
                and info.st_uid == os.geteuid(), "unexpected persistent shard")
        rows.append({"name": path.name, **identity(path)})
    require(any(r["name"] == f"flight-{int(expected[:2],16) & 63:02x}.lock" for r in rows),
            "expected payload shard missing")
    return rows


def exercise(binary, revision, root, backing, upper, report):
    commands = report["commands"]
    version = json.loads(command([binary, "--version"], commands).stdout)
    require(version["revision"] == revision, "binary revision mismatch")
    report.update(binary={"sha256": sha(binary), "identity": version}, hardware=hardware())
    native = root / "native"
    native.mkdir()
    origin = root / "origin"
    # 64 deterministic, distinct 1 MiB blocks. No compression/deduplication claims.
    with (native / "payload").open("wb") as stream:
        for i in range(64):
            stream.write(hashlib.shake_256(f"CASFS local-origin block {i}".encode()).digest(1 << 20))
    expected = sha(native / "payload")
    command([binary, "init", origin], commands)
    generation = command([binary, "snapshot", origin, native], commands, timeout=30).stdout.decode().strip()
    require(re.fullmatch(r"[a-f0-9]{64}", generation), "invalid generation")
    source = origin / "objects" / expected
    initial = identity(source)
    require(initial["bytes"] == SIZE and sha(source) == expected, "origin did not preserve payload")
    report["fixture"] = {"payload_sha256": expected, "generation": generation, "origin_inode": initial}
    probe = trace_probe(root, source, commands)
    report["trace_probe"] = probe

    for label in ("uncoordinated", "coordinated"):
        cache = backing / (label + "-cache")
        receipt = json.loads(command([binary, "cache-seed", origin, generation, cache], commands).stdout)
        report.setdefault("seeds", {})[label] = receipt
        require(receipt["generation"] == generation and receipt["payload_prefetch"] is False
                and not (cache / "objects" / expected).exists(), "cache is not metadata-only")
        coords = backing / "locks" if label == "coordinated" else None
        if coords is not None:
            coords.mkdir(mode=0o700)
            require(coords.stat().st_dev == (cache / "objects").stat().st_dev and not list(coords.iterdir()),
                    "coordination directory must start empty on cache device")
        phase = {"name": "cold_" + label}
        report["phases"].append(phase)
        run_phase(binary, root, upper, cache, generation, source, origin, coords, expected, probe["available"], phase)
        totals = phase["totals"]
        require(totals["origin_gets"] >= 1 and totals["fetched_bytes"] == totals["origin_gets"] * SIZE,
                "cold process totals inconsistent with whole-object transport")
        oracle = phase["source_inode_oracle"]
        if oracle["available"]:
            require(oracle["bytes"] == totals["fetched_bytes"], "source-inode reads differ from process counters")
        if coords is None:
            require(totals["coordination_waits"] == totals["coordination_reuses"] == 0, "opt-out coordinated")
            phase["duplicate_transfer_control"] = ("observed" if oracle["available"] and oracle["bytes"] > SIZE
                                                   and oracle["overlapping_transfer_windows_observed"]
                                                   else "inconclusive")
        else:
            require(totals["origin_gets"] == 1 and totals["fetched_bytes"] == SIZE,
                    "coordinated cold demand transferred multiple payloads")
            phase["shards"] = shard_receipts(coords, expected)

    persistent = phase["shards"]
    for label in ("warm", "offline"):
        if label == "offline":
            detached = root / "detached"
            origin.rename(detached)
            source = detached / "objects" / expected
        phase = {"name": label}
        report["phases"].append(phase)
        run_phase(binary, root, upper, cache, generation, source, origin if label == "warm" else None,
                  coords if label == "warm" else None, expected, probe["available"], phase)
        require(phase["cache_payload_before"] and phase["totals"]["origin_gets"] == 0
                and phase["totals"]["fetched_bytes"] == 0, "warm/offline process reported origin traffic")
        oracle = phase["source_inode_oracle"]
        if oracle["available"]:
            require(oracle["bytes"] == 0, "warm/offline process read origin payload")
        require(shard_receipts(coords, expected) == persistent, "persistent shard identities changed")
    require(identity(source) == initial and sha(source) == expected, "immutable origin changed")
    report["independent_source_bytes_verified"] = all(p["source_inode_oracle"]["available"] for p in report["phases"])
    report["functional_passed"] = True


def namespace_run(binary, revision, parent):
    report = {"schema": "casfs.coordinated-origin-consumer.v1", "revision": revision, "commands": [],
              "scope": "Single host, local immutable loose-object origin, one cache filesystem per comparison.",
              "phases": [], "functional_passed": False, "independent_source_bytes_verified": False}
    root = Path(tempfile.mkdtemp(dir=parent, prefix="o."))
    backing, upper = root / "storage", root / "upper"
    cleanup = report["cleanup"] = {"errors": []}
    try:
        for directory, size in ((backing, 1024), (upper, 32)):
            directory.mkdir(mode=0o700)
            command(["mount", "-t", "tmpfs", "-o", f"size={size}M,mode=0700,nosuid,nodev",
                     "casfs-origin-consumer", directory], report["commands"])
        exercise(binary, revision, root, backing, upper, report)
    except Exception as exc:
        report["error"] = repr(exc)
    finally:
        for directory in (upper, backing):
            if os.path.ismount(directory):
                try:
                    command(["umount", directory], report["commands"])
                except Exception as exc:
                    cleanup["errors"].append(str(exc))
        try:
            mounts = [line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()]
            remaining = [path for path in mounts if path.startswith(str(root) + "/")]
            cleanup["remaining_mounts"] = remaining
            if not remaining:
                shutil.rmtree(root)
            cleanup["removed"] = not root.exists()
        except OSError as exc:
            cleanup["errors"].append(str(exc))
    def incomplete_captures(value):
        if isinstance(value, dict):
            if "capture_complete" in value:
                return int(not value["capture_complete"])
            return sum(incomplete_captures(v) for v in value.values())
        if isinstance(value, list):
            return sum(incomplete_captures(v) for v in value)
        return 0

    report["incomplete_raw_captures"] = incomplete_captures(report)
    report["raw_capture_complete"] = report["incomplete_raw_captures"] == 0
    print(json.dumps(report, sort_keys=True), flush=True)
    return int(not (report["functional_passed"] and report["raw_capture_complete"]
                    and cleanup.get("removed") and not cleanup["errors"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--work-parent", default=Path("/tmp"), type=Path)
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.revision):
        parser.error("--revision must be the full lowercase Git commit ID")
    binary, parent = args.binary.resolve(strict=True), args.work_parent.resolve(strict=True)
    if re.search(r"[\s\\<>]", str(parent)):
        parser.error("--work-parent must support literal mountinfo and strace path annotations")
    # All tmpfs and FUSE mounts live in the child's private mount/user namespaces.
    runner = ("import runpy,sys,pathlib; mod=runpy.run_path(sys.argv[1]); "
              "sys.exit(mod['namespace_run'](pathlib.Path(sys.argv[2]),sys.argv[3],pathlib.Path(sys.argv[4])))")
    os.execvp("unshare", ["unshare","-Urnm","--propagation","private",sys.executable,"-B","-c",runner,
                          str(Path(__file__).resolve()),str(binary),args.revision,str(parent)])


if __name__ == "__main__":
    main()
