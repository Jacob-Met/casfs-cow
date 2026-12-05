#!/usr/bin/env python3
"""Compare ordinary Git/Cargo workspaces in a private user and mount namespace."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / "crates/casfs_cli/tests"), str(REPO / "crates/casfs_fuse/examples")]
import shootout_observe as observe
import shootout_views as views
import shootout_workload as workload

MODES = ("casfs", "copy", "reflink", "overlay")


def require(value, reason):
    if not value:
        raise RuntimeError(reason)


def contents(root):
    info = root.lstat()
    result = {"": [stat.S_IMODE(info.st_mode), info.st_dev, info.st_ino, info.st_blocks]}
    for parent, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            path = Path(parent) / name
            info = path.lstat()
            value = [stat.S_IMODE(info.st_mode), info.st_dev, info.st_ino, info.st_blocks]
            if path.is_symlink():
                value += ["symlink", os.readlink(path)]
            elif path.is_file():
                value += ["file", info.st_size, hashlib.sha256(path.read_bytes()).hexdigest()]
            else:
                value += ["directory"]
            result[str(path.relative_to(root))] = value
    return result


def error_text(error):
    detail = getattr(error, "stderr", None)
    return str(error) + ("; stderr: " + os.fsdecode(detail[-4096:]) if detail else "")


def backing_mount(path):
    target = os.fsencode(path.resolve())
    matches = []
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = line.split(b" - ", 1)
        fields = left.split()
        point = fields[4]
        for old, new in ((b"\\040", b" "), (b"\\011", b"\t"), (b"\\012", b"\n"), (b"\\134", b"\\")):
            point = point.replace(old, new)
        if target == point or target.startswith(point.rstrip(b"/") + b"/"):
            matches.append((len(point), {"mount_id": int(fields[0]), "device": fields[2].decode(),
                                        "filesystem": right.split()[0].decode(), "point": os.fsdecode(point)}))
    return max(matches, key=lambda item: item[0])[1] if matches else None


def live_snapshot(active):
    snapshot = {}
    observed_ns = time.monotonic_ns()
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = line.split(b" - ", 1)
        fields = left.split()
        snapshot[fields[4]] = (int(fields[0]), right.split()[0].decode())
    records = []
    for view in active:
        key = os.fsencode(view.point).replace(b"\\", b"\\134").replace(b" ", b"\\040").replace(b"\t", b"\\011").replace(b"\n", b"\\012")
        actual = snapshot.get(key)
        require(view.point.is_dir(), "prepared workspace disappeared")
        require((actual is None and view.mount is None) or
                (actual is not None and view.mount is not None and actual[0] == view.mount["mount_id"]),
                "workspace mount identity differs at common observation")
        records.append({"point": str(view.point), "mount_id": actual[0] if actual else None,
                        "filesystem": actual[1] if actual else None})
    return {"observed_ns": observed_ns, "live_workspace_count": len(records),
            "live_mount_count": sum(r["mount_id"] is not None for r in records), "records": records}


def run_mode(args, mode, base, source, store, generation, fixture, environment, reference):
    row = {"mode": mode, "status": "failed", "workspace_count": args.workspaces,
           "prepare_ns": [], "mount_ns": [], "checkout_ns": [], "build_ns": [], "stat_ns": [], "read_ns": [],
           "records": [], "memory": {"daemon_rss_bytes": [], "daemon_pss_bytes": []},
           "oracles": {"passed": False, "artifact_sha256": []}, "cleanup": {"complete": False},
           "live_workspace_count": 0, "live_mount_count": 0,
           "latency_scope": "Python stat and open/read/close operations on a warm small file",
           "concurrency_scope": "workspace operation overlap; Git/Cargo bracket intervals bound child lifetime overlap from above, not simultaneous CPU execution"}
    area, upper = base / mode, base / "upperfs" / mode
    area.mkdir(mode=0o700)
    upper.mkdir(mode=0o700)
    roots = [store, upper] if mode == "casfs" else [source, upper] if mode == "overlay" else [area]
    row["physical"] = {"scope": "named closed endpoints only", "extent_sharing_verified": False,
                       "held_unlinked_inodes_included": False, "continuous_peak_verified": False,
                       "storage_roots": [str(x.relative_to(base)) for x in roots]}
    row["physical"]["backing_mounts"] = [backing_mount(root) for root in roots]
    active, errors = [], []
    memory_observer = None
    try:
        for slot in range(args.workspaces):
            view = views.View(args.binary, mode, area / f"w{slot:03d}", upper / f"w{slot:03d}", source, store, generation)
            active.append(view)
            row["prepare_ns"].append(view.prepare_ns)
            if view.mount_ns is not None:
                row["mount_ns"].append(view.mount_ns)
        row.update(live_workspace_count=len(active), live_mount_count=sum(v.mount is not None for v in active),
                   mounts=[v.mount for v in active if v.mount])
        row["common_start_observation"] = live_snapshot(active)
        before = observe.named_inventory(roots)
        row["physical"].update(setup_named_bytes=before["total_bytes"], setup_inventory=before)
        require(before["complete"], "setup inventory incomplete")
        row["memory"]["setup"] = [observe.memory(v.process.pid) for v in active if v.process]
        daemon_pids = [view.process.pid for view in active if view.process]
        if daemon_pids:
            memory_observer = observe.MemorySampler(daemon_pids, interval=0.05).start()
        event = threading.Event()
        started = time.monotonic_ns()
        with ThreadPoolExecutor(max_workers=args.parallelism) as pool:
            pending = {pool.submit(workload.run_workspace, v.point, fixture, environment, args.rounds, args.samples, event): n
                       for n, v in enumerate(active)}
            event.set()
            for future in as_completed(pending):
                slot = pending[future]
                try:
                    for record in future.result():
                        record["slot"] = slot
                        require(record["oracles_passed"], "tracked-file oracle failed")
                        require(record["artifacts"] == reference[record["round"]]["artifacts"],
                                {"compiled_artifact_mismatch": {"mode": mode, "slot": slot, "round": record["round"]}})
                        row["records"].append(record)
                except Exception as error:
                    errors.append({"slot": slot, "error": str(error)})
        row["workload_wall_ns"] = time.monotonic_ns() - started
        if memory_observer is not None:
            row["memory"]["workload_observations"] = memory_observer.stop()
            memory_observer = None
        row["records"].sort(key=lambda r: (r["slot"], r["round"]))
        # A failed client must not erase timings from completed clients.
        row["expected_records"] = args.workspaces * args.rounds
        row["completed_records"] = len(row["records"])
        row["measurements_complete"] = not errors and row["completed_records"] == row["expected_records"]
        for record in row["records"]:
            for key in ("checkout_ns", "build_ns"):
                row[key].append(record[key])
            for key in ("stat_ns", "read_ns"):
                row[key].extend(record[key])
            row["oracles"]["artifact_sha256"].extend(f["sha256"] for a in record["artifacts"] for f in a["files"])
        for label, start, end in (("workspaces", "start_ns", "end_ns"), ("builds", "build_start_ns", "build_end_ns"),
                                  ("checkouts", "checkout_start_ns", "checkout_end_ns")):
            row["peak_in_flight_" + label] = observe.peak(row["records"], start, end)
        require(not errors, {"workspace_errors": errors})
        require(row["measurements_complete"], "missing workload records")
        memory = [observe.memory(v.process.pid) for v in active if v.process]
        row["memory"]["expected_daemons"] = sum(v.process is not None for v in active)
        row["memory"]["samples_complete"] = bool(memory) and len(memory) == row["memory"]["expected_daemons"] and all(
            old["complete"] and new["complete"] and old["pid"] == new["pid"] and
            old["start_ticks_after"] == new["start_ticks_before"]
            for old, new in zip(row["memory"]["setup"], memory))
        row["memory"].update(after=memory, daemon_rss_bytes=[m["rss_bytes"] for m in memory if m["rss_bytes"] is not None],
                             daemon_pss_bytes=[m["pss_bytes"] for m in memory if m["pss_bytes"] is not None])
        row["common_end_observation"] = live_snapshot(active)
        after = observe.named_inventory(roots)
        row["physical"].update(after_named_bytes=after["total_bytes"], after_inventory=after)
        require(after["complete"], "post-workload inventory incomplete")
        row["oracles"]["passed"] = True
        row["status"] = "passed"
    except Exception as error:
        unsupported = mode in ("overlay", "reflink") and not active and any(
            text in error_text(error).lower() for text in ("not supported", "operation not permitted", "permission denied"))
        row.update(status="blocked" if unsupported else "failed", reason=error_text(error), errors=errors)
    finally:
        failures = []
        if memory_observer is not None:
            try:
                row["memory"]["workload_observations"] = memory_observer.stop()
            except Exception as error:
                failures.append("stop daemon memory observer: " + error_text(error))
        for view in reversed(active):
            try:
                view.close()
            except Exception as error:
                failures.append(str(error))
        remaining = []
        try:
            remaining = [str(point) for point in area.iterdir() if views.mount_record(point)]
        except OSError as error:
            failures.append("mount cleanup observation: " + error_text(error))
        if not failures and not remaining:
            for owned_tree in (area, upper):
                try:
                    shutil.rmtree(owned_tree)
                except OSError as error:
                    failures.append("remove " + str(owned_tree) + ": " + error_text(error))
        row["cleanup"] = {"complete": not failures and not remaining, "errors": failures, "remaining_mounts": remaining,
                          "daemons_reaped": sum(v.process is not None and v.process.poll() is not None for v in active),
                          "scope": "owned mounts removed and direct daemons reaped; not a general FD or memory leak proof"}
        if not row["cleanup"]["complete"]:
            row["status"] = "failed"
            row.setdefault("reason", "owned workspace cleanup incomplete")
    return row


def envelope(args):
    return {"schema": "casfs.shootout.raw.v1", "functional_passed": False, "comparison_complete": False,
              "selected_modes_complete": False, "all_modes_requested": set(args.modes) == set(MODES),
              "goal_qualified": False, "formal_stage_B": "unapproved", "modes": [], "cleanup": {"complete": False},
              "recipe": {"workspaces": args.workspaces, "rounds": args.rounds, "parallelism": args.parallelism,
                         "samples_per_round": args.samples, "modes": args.modes,
                         "fixture": "two-commit dependency-free Rust library; no input padding"},
              "hardware": {}, "binary": {}, "baseline": {"logical_input_bytes": None, "physical_input_bytes": None},
              "scope": {"host_page_cache": "warm or unspecified", "independent_consumer": False,
                        "strict_physical_bound_verified": False, "physical_epyc_verified": False,
                        "artifact_comparison": "nonempty Cargo compiler-artifact files against same-run native reference"}}


def finish_report(report):
    """Derive success from the requested coverage and final cleanup receipt."""
    requested = report["recipe"]["modes"]
    rows = report["modes"]
    observed = [row.get("mode") for row in rows]
    coverage = bool(requested) and len(observed) == len(set(observed)) and set(observed) == set(requested)
    clean = report.get("cleanup", {}).get("complete") is True
    source_intact = report.get("source_unchanged") is True
    selected = coverage and clean and source_intact and all(
        row.get("status") == "passed" and row.get("oracles", {}).get("passed") is True
        and row.get("cleanup", {}).get("complete") is True for row in rows
    )
    report["all_modes_requested"] = set(requested) == set(MODES)
    report["selected_modes_complete"] = selected
    report["functional_passed"] = selected
    report["comparison_complete"] = selected and report["all_modes_requested"]


def execute(args):
    report = envelope(args)
    report["hardware"] = observe.hardware()
    base = Path(tempfile.mkdtemp(prefix="casfs-shootout-", dir=args.work_parent))
    upperfs = base / "upperfs"
    upperfs.mkdir(mode=0o700)
    upper_mount = None
    unsafe_cleanup = False
    points = [base / mode / f"w{i:03d}" for mode in args.modes for i in range(args.workspaces)]
    try:
        report["work_parent_backing"] = backing_mount(base)
        version = json.loads(views.command([args.binary, "--version"]))
        require(isinstance(version, dict) and isinstance(version.get("revision"), str),
                "binary did not report its source revision")
        report["binary"] = {"sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                             "revision": version["revision"], "version": version,
                             "digest_backend": version.get("digest_backend")}
        report["toolchain"] = {name: views.command([name, "--version"]).splitlines()[0] for name in ("rustc", "cargo", "git", "cp")}
        source = base / "source"
        fixture = workload.prepare_fixture(source)
        source_before = contents(source)
        inventory = observe.named_inventory([source])
        require(inventory["complete"], "input baseline incomplete")
        report["baseline"] = {"logical_input_bytes": inventory["logical_file_bytes"],
                              "physical_input_bytes": inventory["total_bytes"], "inventory": inventory,
                              "source_inventory_sha256": hashlib.sha256(json.dumps(source_before, sort_keys=True).encode()).hexdigest(),
                              "copies_in_denominator": 1}
        report["fixture"] = fixture
        store = base / "store"
        started = time.monotonic_ns()
        views.command([args.binary, "init", store])
        generation = views.command([args.binary, "snapshot", store, source])
        report.update(shared_cas_preparation_ns=time.monotonic_ns() - started, generation=generation)
        views.command(["mount", "-t", "tmpfs", "-o", f"size={args.upper_bytes},mode=0700,nodev,nosuid",
                       "casfs-shootout-upper", upperfs])
        upper_mount = views.mount_record(upperfs)
        require(upper_mount and upper_mount["filesystem"] == "tmpfs", "upper backing identity missing")
        report["upper_capacity_bytes"] = os.statvfs(upperfs).f_blocks * os.statvfs(upperfs).f_frsize
        require(report["upper_capacity_bytes"] <= args.upper_bytes, "upper capacity exceeds requested bound")
        oracle = base / "oracle"
        oracle.mkdir(mode=0o700)
        views.command(["cp", "--archive", "--reflink=never", str(source) + "/.", oracle])
        environment = workload.build_environment([oracle, *points])
        report["compiler_flags_sha256"] = hashlib.sha256(os.fsencode(environment["CARGO_ENCODED_RUSTFLAGS"])).hexdigest()
        native = workload.run_workspace(oracle, fixture, environment, args.rounds, args.samples)
        require(len(native) == args.rounds and all(r["oracles_passed"] and r["artifacts"] for r in native),
                "native compiler reference incomplete")
        report["native_reference"] = native
        reference = {r["round"]: r for r in native}
        for mode in args.modes:
            row = run_mode(args, mode, base, source, store, generation, fixture, environment, reference)
            report["modes"].append(row)
            if not row["cleanup"]["complete"]:
                unsafe_cleanup = True
                raise RuntimeError("mode cleanup incomplete; refusing further workspace preparation")
        require(contents(source) == source_before, "immutable fixture changed")
        report["source_unchanged"] = True
    except Exception as error:
        report["error"] = error_text(error)
    finally:
        failures = []
        remaining = []
        try:
            remaining = [str(point) for point in points if views.mount_record(point)]
        except OSError as error:
            failures.append("mount cleanup observation: " + error_text(error))
        if remaining or unsafe_cleanup:
            failures.append("owned mount or daemon cleanup incomplete; retaining fixture")
        elif not failures:
            try:
                current = views.mount_record(upperfs)
                if current or upper_mount:
                    require(current and upper_mount and current["mount_id"] == upper_mount["mount_id"], "upper mount identity changed or was not captured")
                    views.command(["umount", upperfs])
                    require(views.mount_record(upperfs) is None, "upper mount remains")
            except Exception as error:
                failures.append(error_text(error))
        if not failures:
            try:
                shutil.rmtree(base)
            except OSError as error:
                failures.append("remove benchmark tree: " + error_text(error))
        report["cleanup"] = {"complete": not failures and not base.exists(), "errors": failures,
                             "remaining_mounts": remaining, "scope": "owned benchmark tree and mounts only"}
        finish_report(report)
    return report


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--workspaces", type=int, default=4)
    parser.add_argument("--parallelism", type=int)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--samples", type=int, default=8)
    parser.add_argument("--modes", nargs="+", choices=MODES, default=list(MODES))
    parser.add_argument("--upper-bytes", type=int, default=128 * 1024 * 1024)
    parser.add_argument("--work-parent", type=Path, default=Path("/tmp"))
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--entered-fd", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--parent-user-ns", help=argparse.SUPPRESS)
    parser.add_argument("--parent-mount-ns", help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.parallelism = args.workspaces if args.parallelism is None else args.parallelism
    args.binary = args.binary.resolve()
    args.work_parent = args.work_parent.resolve()
    if not (1 <= args.workspaces <= 200 and 1 <= args.parallelism <= args.workspaces and
            1 <= args.rounds <= 3 and 1 <= args.samples <= 100 and
            4 * 1024 * 1024 <= args.upper_bytes <= 1024 * 1024 * 1024):
        parser.error("require 1..200 workspaces, parallelism <= workspaces, 1..3 rounds, 1..100 samples and 4MiB..1GiB upper")
    if len(set(args.modes)) != len(args.modes):
        parser.error("modes must be unique")
    return args


def main():
    args = arguments()
    if not args.inside:
        readfd, writefd = os.pipe()
        argv = ["unshare", "-Urnm", "--propagation", "private", sys.executable, "-B", str(Path(__file__).resolve()),
                *sys.argv[1:], "--inside", "--entered-fd", str(writefd),
                "--parent-user-ns", os.readlink("/proc/self/ns/user"),
                "--parent-mount-ns", os.readlink("/proc/self/ns/mnt")]
        process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=(writefd,))
        os.close(writefd)
        out, err = process.communicate()
        entered = os.read(readfd, 1) == b"1"
        os.close(readfd)
        try:
            report = json.loads(out)
        except Exception:
            report = envelope(args)
            report.update(prerequisite_blocked=not entered and b"unshare:" in err and
                          any(reason in err.lower() for reason in (b"operation not permitted", b"permission denied", b"unshare failed")),
                          error=os.fsdecode(err[-4096:]))
        report["launcher"] = {"child_entered": entered, "child_exit": process.returncode}
        if process.returncode != 0:
            report["functional_passed"] = False
            report["selected_modes_complete"] = False
            report["comparison_complete"] = False
        print(json.dumps(report, sort_keys=True), flush=True)
        return 0 if report.get("functional_passed") else 1
    require(args.entered_fd is not None and stat.S_ISFIFO(os.fstat(args.entered_fd).st_mode), "missing launcher receipt")
    require(os.readlink("/proc/self/ns/user") != args.parent_user_ns and
            os.readlink("/proc/self/ns/mnt") != args.parent_mount_ns, "private namespaces were not entered")
    os.write(args.entered_fd, b"1")
    os.close(args.entered_fd)
    report = execute(args)
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report["functional_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
