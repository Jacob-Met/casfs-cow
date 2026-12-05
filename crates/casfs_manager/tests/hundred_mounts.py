#!/usr/bin/env python3
"""Simultaneous real FUSE mounts, paired native workloads and physical evidence."""
import concurrent.futures
import contextlib
import base64
import gzip
import hashlib
import importlib.util
import json
import os
import resource
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import traceback


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    sys.modules[name] = result
    spec.loader.exec_module(result)
    return result


def command(*argv, timeout=30):
    result = subprocess.run(list(map(str, argv)), capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError({"argv": list(map(str, argv)), "rc": result.returncode,
                            "stdout": result.stdout, "stderr": result.stderr})
    return result.stdout.strip()


def decode_mount_path(raw):
    for code, byte in [(b"\\040", b" "), (b"\\011", b"\t"),
                       (b"\\012", b"\n"), (b"\\134", b"\\")]:
        raw = raw.replace(code, byte)
    return os.fsdecode(raw)


def mounts():
    records = {}
    for raw in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = raw.split(b" - ", 1)
        fields, fs = left.split(), right.split()
        records[decode_mount_path(fields[4])] = {
            "id": int(fields[0]), "device": fields[2].decode(),
            "filesystem": fs[0].decode(), "source": fs[1].decode(),
            "raw": raw.decode("utf-8", "backslashreplace"),
        }
    return records


@contextlib.contextmanager
def capped(parent, name, megabytes):
    path = parent / name
    path.mkdir(mode=0o700)
    command("mount", "-t", "tmpfs", "-o", f"size={megabytes}m,mode=0700,nodev,nosuid",
            f"casfs-gauntlet-{name}", path)
    try:
        record = mounts().get(str(path))
        v = os.statvfs(path)
        assert record and record["filesystem"] == "tmpfs"
        assert record["source"] == f"casfs-gauntlet-{name}"
        assert 0 < v.f_blocks * v.f_frsize <= megabytes * 1024 * 1024
        assert " shared:" not in record["raw"] and " master:" not in record["raw"]
        yield path
    finally:
        command("umount", path)


def files_usage(paths):
    seen, total, regular = set(), 0, 0
    for root in paths:
        for path in [root, *root.rglob("*")]:
            info = path.lstat()
            key = info.st_dev, info.st_ino
            if key in seen:
                continue
            seen.add(key)
            total += info.st_blocks * 512
            if stat.S_ISREG(info.st_mode):
                regular += info.st_blocks * 512
    return {"blocks_bytes": total, "regular_blocks_bytes": regular, "unique_inodes": len(seen)}


def object_baseline(binary, store, generation):
    rows = [json.loads(line) for line in command(binary, "inspect", store, generation).splitlines()]
    ids = sorted({row["object"] for row in rows if row.get("kind") == "regular"})
    facts = []
    for ident in ids:
        path = store / "objects" / ident
        info = path.stat()
        assert hashlib.sha256(path.read_bytes()).hexdigest() == ident
        facts.append({"id": ident, "device": info.st_dev, "inode": info.st_ino,
                      "bytes": info.st_size, "physical_bytes": info.st_blocks * 512})
    baseline = sum(row["physical_bytes"] for row in facts)
    assert baseline > 0
    return {"input_physical_bytes": baseline, "objects": facts,
            "all_objects": files_usage([store / "objects"]), "manifest": generation}



def sharing_scores(sampler, baseline, before, observed):
    # Initial emptiness does not prove that later bytes are new output. Charge
    # every observed tier until independent allocation credits are available.
    peak = observed["peak"]
    charged = tuple(before)
    total = sum(max(0, *(peak[name][key] - before[name][key]
                        for key in ("used_bytes", "total_bytes", "data_bytes")))
                for name in charged)
    data = sum(max(0, peak[name]["data_bytes"] - before[name]["data_bytes"])
               for name in charged)
    lower = baseline["input_physical_bytes"]
    data_score, total_score = sampler.score(lower, data), sampler.score(lower, total)
    observed_pass = bool(data_score["passed"] and total_score["passed"])
    return {"data": data_score, "total": total_score,
            "observed_sample_score_passed": observed_pass,
            "qualification": "inconclusive" if observed_pass else "failed_conservative_bound",
            "unobserved_allocations_bounded": False,
            "observed_inode_data_bytes": data,
            "charged_tiers": list(charged), "excluded_new_output_tiers": [],
            "observer_evidence_scope": "Trace records and compiler outputs remain charged; no automatic output credits.",
            "sampled_peak_upper_bound_bytes": total,
            "sampling_limit": "Observed samples; separate tier peaks are summed conservatively. Unsampled transients remain unqualified."}


def upper_inventory(points, uppers, count, baseline):
    """Inspect real backing files; final hashes do not prove peak attribution."""
    inputs = {row["id"] for row in baseline["objects"]}
    rows = []
    for slot in range(count):
        logical = {}
        for parent, directories, filenames in os.walk(points / str(slot), followlinks=False):
            for name in directories + filenames:
                path = Path(parent) / name
                info = path.lstat()
                logical.setdefault(info.st_ino, []).append(
                    os.fsencode(path.relative_to(points / str(slot))).hex())
        backing = uppers / str(slot) / ".casfs-data"
        for path in sorted(backing.iterdir()):
            with path.open("rb") as file:
                info = os.fstat(file.fileno())
                assert stat.S_ISREG(info.st_mode)
                digest = hashlib.file_digest(file, "sha256").hexdigest()
            inode = int(path.name.removeprefix("inode-"), 16)
            rows.append({"slot": slot, "backing_name": path.name,
                         "device": info.st_dev, "inode": info.st_ino,
                         "mounted_inode": inode, "logical_paths_hex": logical.get(inode, []),
                         "bytes": info.st_size, "physical_bytes": info.st_blocks * 512,
                         "sha256": digest, "exact_input_match": digest in inputs})
    return {"files": rows, "physical_bytes": sum(row["physical_bytes"] for row in rows),
            "exact_input_physical_bytes": sum(row["physical_bytes"] for row in rows
                                               if row["exact_input_match"]),
            "scope": "Post-workload live upper files only; no peak credits or new-output attribution."}


def descriptor_preflight(count, workers, traced):
    """Reserve parent descriptor headroom without claiming an observed maximum."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    with os.scandir("/proc/self/fd") as descriptors:
        current = sum(1 for _ in descriptors)
    # Parent log handles close after launch. This includes process/census pins
    # and, when traced, directory/watch/report descriptors, plus transient I/O.
    per_workspace = 4 if traced else 2
    client_reserve, transient_reserve = 16 * workers, 64
    estimated = current + per_workspace * count + client_reserve + transient_reserve
    return {"current_parent_descriptors": current,
            "soft_limit": None if soft == resource.RLIM_INFINITY else soft,
            "hard_limit": None if hard == resource.RLIM_INFINITY else hard,
            "reserved_per_workspace": per_workspace,
            "reserved_for_clients": client_reserve,
            "reserved_for_transients": transient_reserve,
            "estimated_parent_requirement": estimated,
            "sufficient": soft == resource.RLIM_INFINITY or soft >= estimated,
            "peak_verified": False, "limits_changed": False}


def main(binary, count=100, workers=8):
    # Observer imports must not create unmeasured bytecode files beside source.
    sys.dont_write_bytecode = True
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    binary = Path(binary).resolve()
    count, workers = int(count), int(workers)
    repo = Path(__file__).resolve().parents[3]
    fixture = module("gauntlet_fixture", repo / "crates/casfs_fuse/examples/gauntlet_fixture.py")
    if not 1 <= count <= fixture.MAX_WORKSPACES or not 1 <= workers <= 16:
        raise ValueError(f"expected 1..{fixture.MAX_WORKSPACES} mounted workspaces and 1..16 client workers")
    sampler = module("gauntlet_sampler", repo / "crates/casfs_cli/tests/gauntlet_sampler.py")
    extents = module("extent_accounting", repo / "crates/casfs_fuse/examples/extent_accounting.py")
    allocation = module("allocation_census", repo / "crates/casfs_fuse/examples/allocation_census.py")
    components = module("allocation_components", repo / "crates/casfs_fuse/examples/allocation_components.py")
    session_module = module("mount_sessions", repo / "crates/casfs_fuse/examples/mount_sessions.py")
    memory_probe = module("shootout_observe", repo / "crates/casfs_fuse/examples/shootout_observe.py")
    census_barrier = module("census_barrier", Path(__file__).with_name("census_barrier.py"))
    trace_enabled = os.environ.get("CASFS_TRACE_WORKLOADS") == "1"
    tracer = module("gauntlet_trace", repo / "crates/casfs_cli/tests/gauntlet_trace.py") if trace_enabled else None
    census = module("gauntlet_census", repo / "crates/casfs_cli/tests/gauntlet_census.py") if trace_enabled else None
    report = {"schema": "casfs.hundred-mounts.v1", "count": count, "client_workers": workers,
              "qualification_count": count == 100, "kernel": os.uname().release,
              "workspace_count_limit": fixture.MAX_WORKSPACES,
              "concurrency_scope": "All requested mounts remain live; at most client_workers workloads run at once.",
              "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
              "formal_audit": "unapproved", "passed": False, "trace_enabled": trace_enabled,
              "trace_roots": ["workspace", "target"] if trace_enabled else [],
              "point_observation_policy": "Diagnostic only; no generated-output observations subtract from peak or lifetime allocations."}
    started = time.monotonic()
    sessions = observer = memory_observer = None
    report_guards = {}

    def stop_observer():
        nonlocal observer
        if observer is not None:
            report["allocation_samples"] = observer.stop()
            observer = None

    def stop_memory_observer():
        nonlocal memory_observer
        if memory_observer is not None:
            report["daemon_memory_observations"] = memory_observer.stop()
            memory_observer = None

    def stop_sessions():
        nonlocal sessions
        if sessions is not None:
            report["teardown"] = sessions.stop()
            sessions = None

    def run_workspace(work, slot, target, evidence, upper=None, generated_report=None):
        if not trace_enabled:
            return fixture.run_workspace(work, slot, target)
        argv = [sys.executable, "-B", str(Path(__file__).with_name("traced_workspace.py")),
                str(work), str(slot), str(target)]
        if upper is None:
            target.mkdir(parents=True, exist_ok=False)
        traced = tracer.run_traced(argv, repo, {"workspace": work, "target": target}, 120,
                                  evidence_dir=evidence,
                                  lower_hashes=[row["id"] for row in report["baseline"]["objects"]],
                                  upper_roots={"workspace": upper} if upper else None,
                                  generated_report=generated_report,
                                  report_guard_fd=report_guards[slot].fd if upper else None,
                                  native_producer_tier="target" if upper is None else None)
        events = Path(traced["events_path"])
        raw = events.read_bytes() if events.is_file() else b""
        packed = gzip.compress(raw, mtime=0)
        proof = {key: value for key, value in traced.items() if key not in ("stdout", "stderr")}
        proof.update(events_sha256=hashlib.sha256(raw).hexdigest(), events_bytes=len(raw),
                     events_gzip_sha256=hashlib.sha256(packed).hexdigest(),
                     events_gzip_base64=base64.b64encode(packed).decode(),
                     stderr_hex=traced["stderr"].hex(), observer_output_tier="evidence")
        try:
            result = json.loads(traced["stdout"])
        except Exception as error:
            result = {"ok": False, "error": repr(error), "stdout_hex": traced["stdout"].hex()}
        result["trace"] = proof
        if (traced["returncode"] != 0 or traced["observer_returncode"] != 0
                or traced["timed_out"] or not result.get("ok")):
            failure = RuntimeError("traced workload or observer failed")
            failure.receipt = result
            raise failure
        return result

    try:
        version = json.loads(command(binary, "--version"))
        if not isinstance(version, dict) or not isinstance(version.get("revision"), str):
            raise ValueError("binary did not report its source revision")
        report["binary"] = {"sha256": report["binary_sha256"], "revision": version["revision"],
                            "digest_backend": version.get("digest_backend", "unknown"), "version": version}
        report["hardware"] = memory_probe.hardware()
        report["descriptor_preflight"] = descriptor_preflight(count, workers, trace_enabled)
        if not report["descriptor_preflight"]["sufficient"]:
            raise RuntimeError("parent descriptor limit cannot accommodate the bounded workload estimate")
        with tempfile.TemporaryDirectory(prefix="casfs-hundred-", dir="/tmp") as temporary:
            root = Path(temporary)
            with contextlib.ExitStack() as stack:
                roots = {name: stack.enter_context(capped(root, name, cap)) for name, cap in
                         [("cas", 512), ("upper", 256), ("targets", 1024),
                          ("fixtures", 256), ("evidence", 256)]}
                assert len({path.stat().st_dev for path in roots.values()}) == len(roots)
                # Register cleanup before partial session startup can fail.
                stack.callback(stop_sessions)
                stack.callback(stop_observer)
                stack.callback(stop_memory_observer)
                report["tier_mounts"] = {name: mounts()[str(path)] for name, path in roots.items()}
                source, native = roots["fixtures"] / "source", roots["fixtures"] / "native"
                report["fixture"] = fixture.prepare(source)
                store = roots["cas"] / "store"
                command(binary, "init", store)
                generation = command(binary, "snapshot", store, source)
                report["baseline"] = object_baseline(binary, store, generation)
                input_paths = [store / "objects" / row["id"]
                               for row in report["baseline"]["objects"]]
                calibration_source = next(path for path in input_paths if path.stat().st_blocks)
                report["extent_controls"] = {
                    name: extents.calibrate(roots[name], calibration_source)
                    for name in ("cas", "upper", "fixtures")}
                report["sharing_controls"] = sampler.sharing_controls(
                    [store / "objects" / row["id"] for row in report["baseline"]["objects"]],
                    roots["cas"] / "controls", count=count)
                assert report["sharing_controls"]["passed"], "physical positive/negative control failed"
                native.mkdir(mode=0o700)
                (roots["evidence"] / "native").mkdir(mode=0o700)
                (roots["evidence"] / "mounted").mkdir(mode=0o700)
                report["native_single_input"] = sampler.sample(roots)
                for slot in range(count):
                    command("cp", "-a", "--", source, native / str(slot))
                report["native_input_allocation"] = sampler.sample(roots)
                report["native_copied_lower_score"] = sampler.score(
                    report["baseline"]["input_physical_bytes"],
                    report["native_input_allocation"]["fixtures"]["data_bytes"] -
                    report["native_single_input"]["fixtures"]["data_bytes"])
                assert not report["native_copied_lower_score"]["passed"]
                native_jobs = sampler.run_clients([
                    lambda slot=slot: run_workspace(native / str(slot), slot,
                                                   roots["targets"] / "native" / str(slot),
                                                   roots["evidence"] / "native" / str(slot))
                    for slot in range(count)], max_workers=workers)
                report["native_clients"] = native_jobs
                assert all(row["ok"] for row in native_jobs), "native reference workload failed"
                native_results = [row["result"] for row in native_jobs]
                shutil.rmtree(native)
                shutil.rmtree(source)
                shutil.rmtree(roots["targets"] / "native")
                shutil.rmtree(roots["evidence"] / "native")
                report["before_mounts"] = sampler.sample(roots)
                points = root / "views"
                points.mkdir(mode=0o700)
                (roots["evidence"] / "daemons").mkdir(mode=0o700)
                sessions = session_module.Sessions(
                    binary, store, generation, points, roots["upper"], count,
                    mount_table=mounts, run_command=command, evidence_root=roots["evidence"] / "daemons")
                report["barrier"] = sessions.start()
                daemon_owners = [allocation.owner(process.pid) for process in sessions.processes]
                report["barrier"]["owner_tokens"] = [list(owner) for owner in daemon_owners]
                guard_stack = stack.enter_context(contextlib.ExitStack())
                if trace_enabled:
                    for slot in range(count):
                        target = roots["targets"] / "mounted" / str(slot)
                        target.mkdir(parents=True, exist_ok=False)
                        report_guards[slot] = census.ReportGuard(target)
                        guard_stack.callback(report_guards[slot].close)
                observer = sampler.Sampler(roots, interval=0.05).start()
                memory_observer = memory_probe.MemorySampler(
                    [process.pid for process in sessions.processes], interval=0.05).start()
                report["mounted_cold"] = sampler.sample(roots)
                mounted_jobs = sampler.run_clients([
                    lambda slot=slot: run_workspace(points / str(slot), slot,
                                                   roots["targets"] / "mounted" / str(slot),
                                                   roots["evidence"] / "mounted" / str(slot),
                                                   roots["upper"] / str(slot),
                                                   {"tier": "target", "sha256": native_results[slot]["semantic"]["report_sha256"]})
                    for slot in range(count)], max_workers=workers)
                report["mounted_clients"] = mounted_jobs
                report["live_at_workload_end"] = sessions.live()
                assert {r["id"] for r in report["live_at_workload_end"]} == {
                    r["id"] for r in report["barrier"]["mounts"]}
                stop_memory_observer()
                stop_observer()
                assert not report["allocation_samples"]["observer_errors"]
                assert report["allocation_samples"]["scan_errors"] == 0
                assert all(row["ok"] for row in mounted_jobs), "mounted workload failed"
                mounted_results = [row["result"] for row in mounted_jobs]
                report["semantic_equal"] = all(a["semantic"] == b["semantic"]
                                               for a, b in zip(native_results, mounted_results))
                assert report["semantic_equal"], "native and mounted semantics differ"
                report["after_workloads"] = sampler.sample(roots)
                report["pre_census_sharing"] = sharing_scores(
                    sampler, report["baseline"], report["before_mounts"], report["allocation_samples"])
                if trace_enabled:
                    slots = [{"slot": slot,
                              "target": roots["targets"] / "mounted" / str(slot),
                              "native_digest": native_results[slot]["semantic"]["report_sha256"],
                              "producer_sha256": native_results[slot]["trace"]["coverage"].get("native_producer_sha256"),
                              "native_supervision": native_results[slot]["trace"]["coverage"].get("supervision"),
                              "trace": mounted_results[slot]["trace"],
                              "guard": report_guards[slot]} for slot in range(count)]
                    barrier = census_barrier.collect(
                        roots, report, sessions, mounted_jobs, daemon_owners, mounts,
                        lambda fds: allocation.census(roots, owned_fds=fds, owners=daemon_owners))
                    report["quiescent_barrier"] = {key: value for key, value in barrier.items()
                                                   if key != "physical"}
                    report["quiescent_census"] = census.report_census(
                        roots, slots, report["baseline"], barrier)
                else:
                    report["quiescent_census"] = allocation.census(roots, owners=daemon_owners)
                physical = (report["quiescent_census"].get("physical") if trace_enabled
                            else report["quiescent_census"])
                report["allocation_components"] = components.component_ledger(physical, roots)
                report["component_observation_scope"] = {
                    "phase": "after_all_clients_joined",
                    "roots": {name: os.fsencode(path).hex() for name, path in roots.items()},
                    "source_started_ns": physical.get("started_ns") if physical else None,
                    "source_ended_ns": physical.get("ended_ns") if physical else None,
                    "sampled_peak_membership_captured": False,
                    "sharing_score_unchanged": True,
                }
                guard_stack.close()
                report["upper_inventory"] = upper_inventory(points, roots["upper"], count,
                                                            report["baseline"])
                report["live_extent_measurement"] = extents.measure(input_paths, [
                    roots["upper"] / str(row["slot"]) / ".casfs-data" / row["backing_name"]
                    for row in report["upper_inventory"]["files"]])
                assert object_baseline(binary, store, generation) == report["baseline"]
                stop_sessions()
                assert all(r["rc"] == 0 and not r["error"] and not r["residual_mount"]
                           and r["upper_entries"] == 0 for r in report["teardown"])
                report["after_unmount"] = sampler.sample(roots)
                report["sharing"] = sharing_scores(sampler, report["baseline"],
                                                   report["before_mounts"], report["allocation_samples"])
                assert report["sharing"] == report["pre_census_sharing"], "census changed earlier peak score"
                report["census_peak_isolation_verified"] = True
                shutil.rmtree(roots["targets"] / "mounted")
                shutil.rmtree(roots["evidence"] / "mounted")
                shutil.rmtree(roots["evidence"] / "daemons")
                shutil.rmtree(store)
                report["after_owned_cleanup"] = sampler.sample(roots)
        report["functional_passed"] = True
    except Exception as error:
        report["passed"] = False
        report["functional_passed"] = False
        report["error"] = repr(error)
        report["traceback"] = traceback.format_exc()
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    if not 2 <= len(sys.argv) <= 4:
        sys.exit("usage: python3 hundred_mounts.py /path/to/casfs [count=100] [workers=8]")
    script, binary = os.path.abspath(__file__), os.path.abspath(sys.argv[1])
    count = sys.argv[2] if len(sys.argv) > 2 else "100"
    workers = sys.argv[3] if len(sys.argv) > 3 else "8"
    runner = "import runpy,sys;sys.exit(runpy.run_path(sys.argv[1])['main'](*sys.argv[2:]))"
    os.execvp("unshare", ["unshare", "-Urnm", "--propagation", "private", sys.executable,
                          "-B", "-c", runner, script, binary, count, workers])
