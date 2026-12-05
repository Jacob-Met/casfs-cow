"""Ordinary offline tests for the saved shootout report format."""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from shootout_report import MODES, OPERATIONS, PHYSICAL_SCOPE, components_text, prometheus, render


def artifacts():
    return [{"target": "fixture", "kind": ["lib"], "crate_types": ["lib"],
             "files": [{"path": "debug/fixture.rmeta", "bytes": 10, "sha256": "a" * 64}]}]


def inventory(size):
    return {"scope": PHYSICAL_SCOPE, "complete": True, "errors": [], "total_bytes": size,
            "observed_total_bytes": size, "logical_file_bytes": 99}


def memory(name):
    values = [{"pid": n + 10, "start_ticks_before": 100, "start_ticks_after": 100,
               "complete": True, "errors": [], "rss_bytes": 8192, "pss_bytes": 4096}
              for n in range(200) if name == "casfs"]
    return {"expected_daemons": len(values), "samples_complete": bool(values),
            "setup": copy.deepcopy(values), "after": values,
            "daemon_rss_bytes": [r["rss_bytes"] for r in values],
            "daemon_pss_bytes": [r["pss_bytes"] for r in values]}


def invocation():
    return {"schema": "casfs.shootout.raw.v1",
            "functional_passed": True, "comparison_complete": True, "source_unchanged": True,
            "cleanup": {"complete": True}, "launcher": {"child_entered": True, "child_exit": 0},
            "fixture": {"before": "a" * 40, "after": "b" * 40, "expected_tracked": {
                "Cargo.toml": {"sha256": "3" * 64, "mode": 0o644}}},
            "toolchain": {tool: "fixture version" for tool in ("rustc", "cargo", "git", "cp")},
            "compiler_flags_sha256": "4" * 64,
            "native_reference": [{"round": 1, "oracles_passed": True, "artifacts": artifacts()}],
            "recipe": {"workspaces": 200, "rounds": 1, "samples_per_round": 1,
                       "fixture": "tiny", "modes": list(MODES)},
            "binary": {"sha256": "1" * 64, "revision": "2" * 40, "digest_backend": "openssl-evp"},
            "hardware": {"cpu_model": "AMD EPYC 7713", "epyc": True, "cpu_count": 64,
                         "physical_epyc_verified": True, "kernel": "linux"},
            "baseline": {"logical_input_bytes": 99, "physical_input_bytes": 4096,
                         "inventory": inventory(4096), "source_inventory_sha256": "5" * 64, "copies_in_denominator": 1}, "modes": []}


def completed_mode(name):
    fs = {"casfs": "fuse.casfs-cow", "overlay": "overlay"}.get(name)
    records = [{"point": f"/{name}/w{n:03d}", "mount_id": n + 1 if fs else None,
                "filesystem": fs} for n in range(200)]
    snapshot = {"live_workspace_count": 200, "live_mount_count": 200 if fs else 0, "records": records}
    return {"mode": name, "status": "passed", "workspace_count": 200,
            "common_start_observation": {**copy.deepcopy(snapshot), "observed_ns": 0},
            "common_end_observation": {**snapshot, "observed_ns": 10},
            "peak_in_flight_workspaces": 200,
            "records": [{"slot": n, "round": 1, "start_ns": 1, "end_ns": 9,
                         "checkout_start_ns": 2, "checkout_end_ns": 3, "checkout_ns": 1,
                         "build_start_ns": 4, "build_end_ns": 5, "build_ns": 1,
                         "stat_ns": [1], "read_ns": [1], "oracles_passed": True,
                         "artifacts": artifacts()} for n in range(200)],
            **{f"{op}_ns": [1] * 200 if op != "mount" or fs else [] for op in OPERATIONS},
            "memory": memory(name),
            "physical": {"scope": PHYSICAL_SCOPE, "setup_named_bytes": 16384,
                         "setup_inventory": inventory(16384), "after_inventory": inventory(24576),
                         "after_named_bytes": 24576, "extent_sharing_verified": False,
                         "continuous_peak_verified": False},
            "cleanup": {"complete": True},
            "oracles": {"passed": True, "artifact_sha256": ["a" * 64] * 200}}


class ReportTests(unittest.TestCase):
    def test_workload_memory_is_retained_without_a_continuous_peak_claim(self):
        raw = invocation()
        raw["modes"] = [completed_mode(name) for name in MODES]
        observed = {"schema": "casfs.memory-samples.v1", "continuous_peak_verified": False,
                    "processes": [{"pid": 10, "observed_peak_rss_bytes": 12288}],
                    "errors": ["one process reading unavailable"]}
        raw["modes"][0]["memory"]["workload_observations"] = observed
        report = render(raw)
        self.assertEqual(report["modes"][0]["memory_workload_observations"], observed)
        self.assertIn('pid="10",measurement="observed_peak_rss_bytes"} 12288', prometheus(report))
        self.assertFalse(report["goal_qualified"])
        observed["continuous_peak_verified"] = True
        with self.assertRaisesRegex(ValueError, "continuous peak"):
            render(raw)
        del raw["modes"][0]["memory"]["workload_observations"]
        self.assertIsNone(render(raw)["modes"][0]["memory_workload_observations"])

    def test_nearest_rank_and_input_preservation(self):
        raw = invocation()
        mode = completed_mode("casfs")
        mode.update(stat_ns=[91, 0, 10, 3], read_ns=[], build_ns=[2**60 + 1])
        raw["modes"] = [mode]
        before = copy.deepcopy(raw)
        m = render(raw)["modes"][0]
        self.assertEqual(raw, before)
        self.assertEqual(m["latency_ns"]["stat"],
                         {"count": 4, "min": 0, "max": 91, "p50": 3, "p95": 91, "p99": 91})
        self.assertEqual(m["latency_ns"]["read"]["count"], 0)
        self.assertIsNone(m["latency_ns"]["read"]["p50"])
        self.assertEqual(m["latency_ns"]["build"]["p95"], 2**60 + 1)
        self.assertEqual(m["memory"]["daemon_rss_bytes"]["p50"], 8192)

    def test_blocked_and_failed_observations(self):
        raw = invocation()
        mode = completed_mode("copy")
        mode.update(status="failed", reason="artifact mismatch", read_ns=[0])
        mode["oracles"]["passed"] = False
        raw["modes"] = [
            {"mode": "overlay", "status": "blocked", "reason": "unavailable",
             "workspace_count": 200, "read_ns": [0], "cleanup": {"complete": True}}, mode]
        report = render(raw)
        failed, blocked = report["modes"]
        self.assertFalse(failed["oracles"]["passed"])
        self.assertEqual(failed["latency_ns"]["read"]["p50"], 0)
        self.assertIsNone(blocked["workspace_count"])
        self.assertIsNone(blocked["latency_ns"]["read"]["p50"])
        self.assertIsNone(blocked["physical"]["setup_named_bytes"])
        self.assertTrue(blocked["cleanup"]["complete"])
        self.assertEqual(report["coverage"]["missing_modes"], ["casfs", "reflink"])
        metrics = prometheus(report).splitlines()
        self.assertFalse(any("latency_nanoseconds{" in line and 'mode="overlay"' in line
                             for line in metrics))
        self.assertTrue(any('operation="read",quantile="0.50"} 0' in line for line in metrics))
        self.assertTrue(any('endpoint="setup"} 16384' in line for line in metrics))

    def test_full_coverage_requires_observed_concurrency_and_physical_host(self):
        raw = invocation()
        raw["modes"] = [completed_mode(m) for m in MODES]
        self.assertTrue(render(raw)["coverage"]["full_200_epyc_run"])
        for field, wrong in (("workspace_count", 201), ("peak_in_flight_workspaces", 8),
                             ("peak_in_flight_workspaces", None), ("status", "blocked")):
            reduced = copy.deepcopy(raw)
            reduced["modes"][0][field] = wrong
            self.assertFalse(render(reduced)["coverage"]["full_200_epyc_run"])
        raw["hardware"]["physical_epyc_verified"] = False
        self.assertFalse(render(raw)["coverage"]["full_200_epyc_run"])

    def test_interval_evidence_and_requested_modes(self):
        raw = invocation()
        raw["modes"] = [completed_mode(m) for m in MODES]
        raw["recipe"]["modes"].append("unavailable-backend")
        coverage = render(raw)["coverage"]
        self.assertFalse(coverage["full_200_epyc_run"])
        self.assertEqual(coverage["unreported_requested_modes"], ["unavailable-backend"])
        raw["recipe"]["modes"].pop()
        casfs = raw["modes"][0]
        for n, record in enumerate(casfs["records"]):
            record.update(start_ns=2 * n, end_ns=2 * n + 2)
        report = render(raw)
        self.assertFalse(report["coverage"]["full_200_epyc_run"])
        self.assertEqual(report["modes"][0]["peak_in_flight_workspaces"], 1)
        self.assertFalse(report["modes"][0]["client_intervals"]["complete"])
        casfs["records"][0] = dict(casfs["records"][1])
        self.assertIsNone(render(raw)["modes"][0]["peak_in_flight_workspaces"])
        casfs["records"].clear()
        self.assertFalse(render(raw)["coverage"]["full_200_epyc_run"])

    def test_failed_or_blocked_producer_preserves_missing_evidence(self):
        raw = invocation()
        del raw["launcher"]
        raw.update(functional_passed=False, comparison_complete=False, source_unchanged=None,
                   binary={}, hardware={}, baseline={"logical_input_bytes": None, "physical_input_bytes": None},
                   cleanup={"complete": None, "errors": []}, error="unshare failed",
                   prerequisite_blocked=True, child_entered=False, child_exit=1,
                   scope={"measurements": "prerequisite only"})
        report = render(raw)
        for key in ("functional_passed", "comparison_complete", "source_unchanged", "baseline",
                    "cleanup", "error", "prerequisite_blocked", "scope", "child_entered", "child_exit"):
            self.assertEqual(report[key], raw[key])
        self.assertIsNone(report["binary"]["sha256"])
        self.assertEqual(report["coverage"]["unreported_requested_modes"], list(MODES))
        self.assertFalse(report["coverage"]["full_200_epyc_run"])
        metrics = prometheus(report)
        self.assertIn("casfs_shootout_prerequisite_blocked 1", metrics)
        self.assertNotIn("casfs_shootout_logical_input_bytes", metrics)
        self.assertNotIn("casfs_shootout_latency_nanoseconds", metrics)
        self.assertNotIn("casfs_shootout_source_unchanged", metrics)

        raw = invocation()
        raw["modes"] = [completed_mode(m) for m in MODES]
        for change in ({"functional_passed": False}, {"comparison_complete": False},
                       {"source_unchanged": None}, {"cleanup": {"complete": False}},
                       {"error": "immutable fixture changed"}):
            self.assertFalse(render({**raw, **change})["coverage"]["full_200_epyc_run"])

    def test_cleanup_failure_retains_partial_observations_and_os_error(self):
        raw = invocation()
        mode = completed_mode("copy")
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory, "missing")
            with self.assertRaises(FileNotFoundError) as failure:
                missing.rmdir()
        cleanup = {"complete": False, "errors": [str(failure.exception)],
                   "remaining_mounts": [], "daemons_reaped": 0, "scope": "owned mounts and directories"}
        mode.update(status="failed", cleanup=cleanup, expected_records=200, completed_records=199,
                    measurements_complete=False, errors=[{"slot": 9, "error": "client failed"}])
        mode["records"].pop()
        raw["modes"] = [mode]
        result = render(raw)
        row = result["modes"][0]
        self.assertEqual(row["cleanup"], cleanup)
        self.assertIn(str(missing), row["reason"])
        self.assertEqual(row["errors"], mode["errors"])
        self.assertEqual(row["completed_records"], 199)
        self.assertEqual(row["client_intervals"]["records"], 199)
        self.assertFalse(row["client_intervals"]["complete"])
        self.assertFalse(row["measurements_complete"])
        self.assertFalse(result["functional_passed"])
        text = prometheus(result)
        labels = '{mode="copy",status="failed"}'
        for metric, count in (("daemons_reaped", 0), ("cleanup_errors", 1), ("remaining_mounts", 0)):
            self.assertIn(f"casfs_shootout_{metric}{labels} {count}", text)

    def test_cleanup_diagnostics_override_contradictory_success(self):
        raw = invocation()
        raw["recipe"]["modes"] = ["copy"]
        row = completed_mode("copy")
        raw["modes"] = [row]
        for issue in [{"remaining_mounts": ["/copy/w003"]},
                      {"errors": [{"operation": "rmtree", "errno": 2, "path": "/copy/w003"}]}]:
            row["cleanup"] = {"complete": True, **issue}
            result = render(raw)
            mode = result["modes"][0]
            self.assertFalse(result["functional_passed"])
            self.assertFalse(mode["cleanup"]["complete"])
            self.assertTrue(mode["cleanup"]["reported_complete"])
            self.assertIn("/copy/w003", mode["reason"])
        row.update(status="failed", reason="git checkout failed")
        self.assertEqual(render(raw)["modes"][0]["reason"], row["reason"])
        row.update(status="passed", reason=None, cleanup={"complete": True})
        raw["cleanup"] = {"complete": True, "remaining_mounts": ["/upperfs"]}
        self.assertFalse(render(raw)["selected_modes_complete"])
        raw.pop("cleanup")
        self.assertIsNone(render(raw)["cleanup"])
        self.assertNotIn("casfs_shootout_daemons_reaped", prometheus(render(raw)))

    def test_snapshot_controls_refuse_aggregate_only_mount_claim(self):
        raw = invocation()
        raw["modes"] = [completed_mode(name) for name in MODES]
        for edit in [
            lambda m: m.pop("common_end_observation"),
            lambda m: m["common_start_observation"].update(live_mount_count=0),
            lambda m: m["common_start_observation"].update(observed_ns=2),
            lambda m: m["common_end_observation"]["records"][2].update(filesystem="overlay"),
            lambda m: m["common_end_observation"]["records"][2].update(mount_id=1),
            lambda m: m["common_end_observation"]["records"][2].update(point="/casfs/w000"),
            lambda m: m["common_end_observation"]["records"][2].update(mount_id=9999),
        ]:
            mode = copy.deepcopy(raw["modes"][0])
            edit(mode)
            result = render({**raw, "modes": [mode, *raw["modes"][1:]]})
            self.assertFalse(result["modes"][0]["common_observations"]["complete"])
            self.assertFalse(result["coverage"]["full_200_epyc_run"])

    def test_per_round_duration_sample_and_artifact_controls(self):
        raw = invocation()
        raw["modes"] = [completed_mode(name) for name in MODES]
        for edit in [
            lambda m: m["records"][9].update(oracles_passed=False),
            lambda m: m["records"][9].update(build_start_ns=1),
            lambda m: m["records"][9].update(build_ns=7),
            lambda m: m["records"][9].update(read_ns=[]),
            lambda m: m["records"][9].update(artifacts=[]),
            lambda m: m.update(completed_records=199),
            lambda m: m.update(expected_records=201),
            lambda m: m.update(measurements_complete=False),
            lambda m: m["build_ns"].pop(),
            lambda m: m["mount_ns"].pop(),
            lambda m: m["oracles"]["artifact_sha256"].pop(),
        ]:
            mode = copy.deepcopy(raw["modes"][0])
            edit(mode)
            result = render({**raw, "modes": [mode, *raw["modes"][1:]]})
            self.assertFalse(result["modes"][0]["workload_records_complete"])
            self.assertFalse(result["coverage"]["full_200_epyc_run"])
        raw["native_reference"][0]["artifacts"][0]["files"][0]["bytes"] += 1
        self.assertFalse(render(raw)["coverage"]["full_200_epyc_run"])

    def test_memory_and_inventory_fail_closed_but_preserve_observations(self):
        raw = invocation()
        raw["modes"] = [completed_mode(name) for name in MODES]
        for key in ("fixture", "toolchain", "native_reference", "baseline"):
            self.assertEqual(render(raw)[key], raw[key])
        for edit in [
            lambda m: m["memory"]["setup"][1].update(pid=10),
            lambda m: m["memory"]["after"][2].update(start_ticks_after=101),
            lambda m: m["memory"]["daemon_rss_bytes"].pop(),
            lambda m: m["memory"].update(samples_complete=False),
            lambda m: m["physical"]["after_inventory"].update(observed_total_bytes=8192),
            lambda m: m["physical"]["setup_inventory"].update(complete=False),
        ]:
            mode = copy.deepcopy(raw["modes"][0])
            edit(mode)
            report = render({**raw, "modes": [mode, *raw["modes"][1:]]})
            self.assertFalse(report["coverage"]["full_200_epyc_run"])
            self.assertEqual(report["modes"][0]["memory_coverage"]["expected_daemons"], 200)
        for key in ("compiler_flags_sha256", "fixture", "toolchain", "native_reference"):
            incomplete = dict(raw)
            del incomplete[key]
            self.assertFalse(render(incomplete)["coverage"]["full_200_epyc_run"])
        raw["baseline"]["copies_in_denominator"] = 200
        self.assertFalse(render(raw)["coverage"]["full_200_epyc_run"])

    def test_selected_success_is_distinct_from_four_mode_comparison(self):
        raw = invocation()
        raw["recipe"]["modes"] = ["copy"]
        raw.update(modes=[completed_mode("copy")], all_modes_requested=True,
                   selected_modes_complete=True, comparison_complete=True)
        report = render(raw)
        self.assertTrue(report["selected_modes_complete"])
        self.assertTrue(report["functional_passed"])
        self.assertFalse(report["all_modes_requested"])
        self.assertFalse(report["comparison_complete"])
        self.assertTrue(report["producer_status"]["comparison_complete"])
        raw["recipe"]["modes"].append("overlay")
        for overlay in [None, {"mode": "overlay", "status": "blocked"}]:
            if overlay:
                raw["modes"].append(overlay)
            report = render(raw)
            self.assertFalse(report["selected_modes_complete"])
            self.assertFalse(report["functional_passed"])
            self.assertFalse(report["comparison_complete"])

    def test_launcher_status_and_audit_are_fail_closed(self):
        raw = invocation()
        raw.update(modes=[completed_mode(name) for name in MODES], formal_stage_B="approved",
                   goal_qualified=True)
        for launcher in [{}, {"child_entered": False, "child_exit": 0},
                         {"child_entered": True, "child_exit": -9}]:
            report = render({**raw, "launcher": launcher})
            self.assertFalse(report["coverage"]["full_200_epyc_run"])
            self.assertFalse(report["goal_qualified"])
            self.assertEqual(report["formal_stage_B"], "unapproved")
        with self.assertRaisesRegex(ValueError, "conflicting launcher"):
            render({**raw, "child_exit": 1})
        with self.assertRaisesRegex(ValueError, "signed integer"):
            render({**raw, "launcher": {"child_exit": False}})

    def test_endpoint_only_even_with_all_modes_passed(self):
        raw = invocation()
        raw["modes"] = [completed_mode(m) for m in MODES]
        report = render(raw)
        self.assertFalse(report["coverage"]["strict_physical_qualified"])
        self.assertIsNone(report["coverage"]["savings_bytes"])
        self.assertEqual(report["baseline"], raw["baseline"])
        self.assertNotIn("savings", prometheus(report))
        raw["modes"][0]["physical"]["extent_sharing_verified"] = True
        with self.assertRaises(ValueError):
            render(raw)

    def test_rejects_duplicate_modes_invalid_units_and_unscoped_bytes(self):
        for edit in [lambda r: r.update(mount_ns=[True]), lambda r: r.update(read_ns=[-1]),
                     lambda r: r.update(build_ns=[0.5]), lambda r: r.update(peak_in_flight_workspaces=201),
                     lambda r: r["physical"].pop("scope")]:
            raw = invocation()
            raw["modes"] = [completed_mode("copy")]
            edit(raw["modes"][0])
            with self.assertRaises(ValueError):
                render(raw)
        raw["modes"] = [completed_mode("copy"), completed_mode("copy")]
        with self.assertRaisesRegex(ValueError, "duplicate mode"):
            render(raw)

    def test_backend_identity_and_legacy_provenance(self):
        raw = invocation()
        raw["modes"] = [completed_mode(m) for m in MODES]
        binary = raw["binary"]
        for backend in ("openssl-evp", "portable-sha256"):
            binary.update(digest_backend=backend, version={"digest_backend": backend, "revision": binary["revision"]})
            report = render(raw)
            self.assertEqual(report["binary"], binary)
            self.assertTrue(report["coverage"]["provenance_complete"])
            self.assertTrue(report["coverage"]["full_200_epyc_run"])
            metric = f'casfs_shootout_binary_backend_info{{digest_backend="{backend}"}} 1'
            self.assertIn(metric, prometheus(report).splitlines())

        binary["version"]["digest_backend"] = "openssl-evp"
        with self.assertRaisesRegex(ValueError, "conflicts"):
            render(raw)
        binary.update(digest_backend="openssl-evp")
        binary["version"]["revision"] = "3" * 40
        with self.assertRaisesRegex(ValueError, "conflicts"):
            render(raw)
        del binary["version"]
        binary["digest_backend"] = "unrecognized"
        with self.assertRaisesRegex(ValueError, "unsupported binary.digest_backend"):
            render(raw)
        for present in (True, False):
            binary["digest_backend"] = None
            if not present:
                del binary["digest_backend"]
            report = render(raw)
            self.assertEqual(report["binary"]["digest_backend"], "unknown")
            self.assertFalse(report["coverage"]["provenance_complete"])
            self.assertFalse(report["coverage"]["full_200_epyc_run"])
            self.assertIn('casfs_shootout_binary_backend_info{digest_backend="unknown"} 1', prometheus(report))

    def test_gauntlet_endpoint_groups_preserve_partial_charges_and_signed_residuals(self):
        ledger = {
            "schema": "casfs.allocation-components.v1", "complete": False,
            "peak_membership_verified": False, "sharing_credit_bytes": 0,
            "known_allocated_bytes": 12288, "total_allocated_bytes": None,
            "inodes": [{"dev": 7, "ino": 91, "allocated_bytes": 8192, "bucket": "named"},
                       {"dev": 7, "ino": 92, "allocated_bytes": 4096, "bucket": "cross-component"},
                       {"dev": 9, "ino": 31, "allocated_bytes": None, "bucket": "unknown"}],
            "gaps": ["device 7: signed residual -4096", "size unknown"],
            "groups": [
                {"bucket": "named", "tier": "targets", "slot": 3, "component": "mounted-target",
                 "inode_count": 1, "known_allocated_bytes": 8192, "unknown_allocations": 0},
                {"bucket": "cross-component", "tier": None, "slot": None, "component": None,
                 "inode_count": 1, "known_allocated_bytes": 4096, "unknown_allocations": 0},
                {"bucket": "unknown", "tier": None, "slot": None, "component": None,
                 "inode_count": 1, "known_allocated_bytes": 0, "unknown_allocations": 1}],
            "devices": [{"dev": 7, "regular_bytes": 12288, "other_inode_bytes": 0,
                         "used_bytes": 8192, "residual_bytes": -4096},
                        {"dev": 9, "regular_bytes": None, "other_inode_bytes": None,
                         "used_bytes": 4096, "residual_bytes": None}]}
        raw = {"schema": "casfs.hundred-mounts.v1", "count": 200, "client_workers": 8,
               "qualification_count": False, "sharing": {"strict_bound_passed": False},
               "allocation_components": ledger}
        report = render(raw)
        self.assertEqual(report["allocation_components"], ledger)
        self.assertEqual(report["sharing"], raw["sharing"])
        self.assertEqual((report["count"], report["client_workers"], report["qualification_count"]), (200, 8, False))
        self.assertNotIn("full_200_epyc_run", report)
        script = Path(__file__).with_name("shootout_report.py")
        with tempfile.TemporaryDirectory() as parent:
            path = Path(parent) / "gauntlet.json"
            encoded = json.dumps(raw).encode()
            path.write_bytes(encoded)
            cmd = [sys.executable, str(script), str(path), "--format"]
            output = json.loads(subprocess.check_output(cmd + ["json"]))
            self.assertEqual(output["raw_report_sha256"], hashlib.sha256(encoded).hexdigest())
            self.assertEqual(output["allocation_components"], ledger)
            table = subprocess.check_output(cmd + ["components"], text=True)
            self.assertIn("named\ttargets\t3\tmounted-target\t1\t8192\t0", table)
            self.assertIn("cross-component\tunavailable\tunavailable\tunavailable\t1\t4096\t0", table)
            self.assertIn("unknown\tunavailable\tunavailable\tunavailable\t1\t0\t1", table)
            self.assertIn("7\t12288\t0\t8192\t-4096", table)
            self.assertIn("9\tunavailable\tunavailable\t4096\tunavailable", table)
            self.assertIn("Total allocated bytes: unavailable", table)
            self.assertIn("Peak membership unverified", table)
            self.assertIn("Requested mount count: 200", table)
            self.assertIn("Client worker limit: 8", table)
            self.assertIn("Gap: size unknown", table)
            prom = subprocess.check_output(cmd + ["prometheus"], text=True)
            self.assertIn('casfs_allocation_device_residual_bytes{dev="7"} -4096', prom)
            self.assertNotIn('casfs_allocation_device_residual_bytes{dev="9"}', prom)
            self.assertNotIn("casfs_allocation_components_total_allocated_bytes", prom)
        different = copy.deepcopy(raw)
        different["allocation_components"].update(complete=True, gaps=[], known_allocated_bytes=12289,
                                                   total_allocated_bytes=12289)
        with self.assertRaisesRegex(ValueError, "group partition sum"):
            render(different)
        for field, bad in (("unknown_allocations", 2), ("known_allocated_bytes", None),
                           ("inode_count", False)):
            different = copy.deepcopy(raw)
            different["allocation_components"]["groups"][0][field] = bad
            with self.assertRaises(ValueError):
                render(different)
        ledger["devices"][0].update(used_bytes=16384, residual_bytes=4096)
        self.assertIn("16384\t+4096", components_text(render(raw)))
        for key, change in (("peak_membership_verified", True), ("sharing_credit_bytes", 1),
                            ("sharing_credit_bytes", False), ("total_allocated_bytes", 12288)):
            changed = copy.deepcopy(raw)
            changed["allocation_components"][key] = change
            with self.assertRaises(ValueError):
                render(changed)

    def test_absent_component_ledger_is_unavailable_in_both_report_families(self):
        for raw in ({"schema": "casfs.hundred-mounts.v1", "sharing": {"charged_bytes": 514}},
                    invocation()):
            report = render(raw)
            self.assertIsNone(report["allocation_components"])
            self.assertIn("unavailable", components_text(report))
            prom = prometheus(report)
            self.assertIn("casfs_allocation_components_available 0", prom.splitlines())
            self.assertNotIn("casfs_allocation_components_total_allocated_bytes", prom)
            self.assertNotIn("casfs_allocation_components_peak_membership_verified", prom)

    def test_cli_matches_library_and_rejects_unknown_schema(self):
        raw = invocation()
        raw["modes"] = [completed_mode("copy")]
        raw["raw_report_sha256"] = "0" * 64
        expected = render(raw)
        self.assertIsNone(expected["raw_report_sha256"])
        self.assertNotIn("casfs_shootout_raw_report_info", prometheus(expected))
        script = Path(__file__).with_name("shootout_report.py")
        with tempfile.TemporaryDirectory() as parent:
            fixture = Path(parent) / "raw.json"
            cmd = [sys.executable, str(script), str(fixture), "--format"]
            digests = set()
            contents = json.dumps(raw, separators=(",", ":")).encode("utf-8")
            for encoded in (contents, b" \r\n" + contents + b"\r\n"):
                fixture.write_bytes(encoded)
                self.assertEqual(json.loads(encoded), raw)
                fingerprint = hashlib.sha256(encoded).hexdigest()
                expected_file = {**expected, "raw_report_sha256": fingerprint}
                output = subprocess.check_output(cmd + ["json"], text=True)
                report = json.loads(output)
                self.assertEqual(report, expected_file)
                digests.add(report["raw_report_sha256"])
                output = subprocess.check_output(cmd + ["prometheus"], text=True)
                self.assertEqual(output, prometheus(expected_file))
                self.assertIn(f'casfs_shootout_raw_report_info{{raw_report_sha256="{fingerprint}"}} 1', output)
            self.assertEqual(len(digests), 2)
            fixture.write_text('{"schema":"wrong"}', encoding="utf-8")
            result = subprocess.run(cmd + ["json"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
