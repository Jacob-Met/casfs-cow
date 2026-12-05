"""Render a saved shootout or mount gauntlet as JSON, Prometheus, or endpoint allocation tables."""

import argparse
import hashlib
import json
import re
import sys


RAW_SCHEMA = "casfs.shootout.raw.v1"
REPORT_SCHEMA = "casfs.shootout.report.v1"
GAUNTLET_SCHEMA = "casfs.hundred-mounts.v1"
GAUNTLET_REPORT = "casfs.hundred-mounts.report.v1"
COMPONENT_SCHEMA = "casfs.allocation-components.v1"
GROUP_FIELDS = ("bucket", "tier", "slot", "component", "inode_count", "known_allocated_bytes", "unknown_allocations")
DEVICE_FIELDS = ("dev", "regular_bytes", "other_inode_bytes", "used_bytes", "residual_bytes")
MODES = ("casfs", "copy", "reflink", "overlay")
OPERATIONS = ("prepare", "mount", "checkout", "build", "stat", "read")
MEMORY = ("daemon_rss_bytes", "daemon_pss_bytes")
DIGEST_BACKENDS = ("openssl-evp", "portable-sha256")
BASELINE = ("logical_input_bytes", "physical_input_bytes")
ENDPOINTS = ("setup_named_bytes", "after_named_bytes")
PHYSICAL_SCOPE = "named closed endpoints only"
PERCENTILES = (50, 95, 99)


def mapping(value, location):
    if not isinstance(value, dict):
        raise ValueError(f"{location} must be a JSON object")
    return value


def section(row, key):
    value = row.get(key)
    return {} if value is None else mapping(value, key)


def integer(value, name):
    if value is not None and (type(value) is not int or value < 0):
        raise ValueError(f"{name} must be a nonnegative integer or null")
    return value


def boolean(value, name):
    if value is not None and type(value) is not bool:
        raise ValueError(f"{name} must be a boolean or null")
    return value


def digest(value, name):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError(f"{name} must be a lowercase SHA-256 digest")
    return value


def samples(values, name):
    if values is None:
        values = []
    if not isinstance(values, list) or any(type(x) is not int or x < 0 for x in values):
        raise ValueError(f"{name} must be an array of nonnegative integer samples or null")
    ordered = sorted(values)
    n = len(ordered)
    result = {"count": n, "min": ordered[0] if n else None, "max": ordered[-1] if n else None}
    for percentile in PERCENTILES:
        rank = (percentile * n + 99) // 100
        result[f"p{percentile}"] = ordered[rank - 1] if n else None
    return result


def client_intervals(records, count, rounds, reported_peak):
    """Count distinct concurrently running clients using half-open monotonic intervals.

    Reject overlapping rounds from the same slot. An incomplete set of valid
    records may provide a partial observed peak, but cannot qualify the run.
    """
    result = {"records": 0, "observed_peak": None, "reported_peak": reported_peak,
              "complete": False, "reason": None}
    if not records or count is None or rounds is None:
        result["reason"] = "missing client intervals or run dimensions"
        return result
    if not isinstance(records, list):
        raise ValueError("records must be an array or null")
    result["records"] = len(records)
    slots = {}
    for row in records:
        mapping(row, "client interval")
        slot, n, start, end = (row.get(key) for key in ("slot", "round", "start_ns", "end_ns"))
        if (any(type(x) is not int for x in (slot, n, start, end))
                or not 0 <= slot < count or not 1 <= n <= rounds or not 0 <= start < end):
            result["reason"] = "invalid slot, round or client interval"
            return result
        slots.setdefault(slot, []).append((n, start, end))
    endpoints = []
    for intervals in slots.values():
        previous_round, previous_end = 0, 0
        for n, start, end in sorted(intervals):
            if n == previous_round or start < previous_end:
                result["reason"] = "duplicate or overlapping rounds for one workspace"
                return result
            endpoints.extend([(start, 1), (end, -1)])
            previous_round, previous_end = n, end
    active = peak = 0
    for _, change in sorted(endpoints):  # At equal times an ending interval leaves first.
        active += change
        peak = max(peak, active)
    result["observed_peak"] = peak
    if len(records) != count * rounds:
        result["reason"] = "missing workspace rounds"
    elif reported_peak != peak:
        result["reason"] = "reported peak absent or different from the interval peak"
    else:
        result["complete"] = True
    return result


def launcher_status(raw):
    """Decode current nested or legacy flat launcher fields without losing failures."""
    nested = section(raw, "launcher")
    result = {}
    for key in ("child_entered", "child_exit"):
        legacy = raw.get(key)
        if key in raw and key in nested and (type(legacy) != type(nested[key]) or legacy != nested[key]):
            raise ValueError(f"conflicting launcher.{key} and {key}")
        value = nested.get(key, legacy)
        if key == "child_entered":
            boolean(value, key)
        elif value is not None and type(value) is not int:
            raise ValueError("child_exit must be a signed integer or null")
        result[key] = value
    return result


def observed_views(row, mode, count, intervals):
    """Require matching mount identities in common snapshots bracketing every client."""
    fs = {"casfs": "fuse.casfs-cow", "overlay": "overlay"}.get(mode)
    result = {"complete": False, "workspaces": None, "mounts": None, "reason": None}
    ends = []
    for key in ("common_start_observation", "common_end_observation"):
        snapshot = section(row, key)
        stamp = integer(snapshot.get("observed_ns"), f"{key}.observed_ns")
        records = snapshot.get("records")
        if stamp is None or not isinstance(records, list) or count is None or len(records) != count:
            result["reason"] = f"incomplete {key}"
            return result
        identities = {}
        mount_ids = set()
        for view in records:
            mapping(view, f"{key}.records")
            point, mount, actual_fs = (view.get(k) for k in ("point", "mount_id", "filesystem"))
            if not isinstance(point, str) or not point.startswith("/") or point in identities:
                result["reason"] = f"missing or duplicate workspace path in {key}"
                return result
            valid_id = type(mount) is int and mount > 0 and mount not in mount_ids
            if actual_fs != fs or (fs is not None and not valid_id) or (fs is None and mount is not None):
                result["reason"] = f"unexpected filesystem or mount identity in {key}"
                return result
            identities[point] = mount
            if mount is not None:
                mount_ids.add(mount)
        if (integer(snapshot.get("live_workspace_count"), "live_workspace_count") != len(identities)
                or integer(snapshot.get("live_mount_count"), "live_mount_count") != len(mount_ids)):
            result["reason"] = f"snapshot totals disagree with {key} records"
            return result
        ends.append((stamp, identities))
    (before, initial), (after, final) = ends
    if initial != final or before >= after:
        result["reason"] = "workspace identity or snapshot order changed"
    elif (not intervals["complete"]
          or any(r["start_ns"] < before or r["end_ns"] > after for r in row["records"])):
        result["reason"] = "snapshots do not bracket all workspace rounds"
    else:
        result.update(complete=True, workspaces=len(initial), mounts=len(mount_ids))
    return result


def workload_evidence(row, recipe, intervals, references):
    """Reconcile per-slot Git, Cargo, artifact and sample records with mode totals."""
    if not intervals["complete"]:
        return False
    count = row["workspace_count"]
    mounted = row["mode"] in ("casfs", "overlay")
    if any(not isinstance(row.get(key), list) or len(row[key]) != size for key, size in
           (("prepare_ns", count), ("mount_ns", count if mounted else 0))):
        return False
    samples_per_round = integer(recipe.get("samples_per_round"), "recipe.samples_per_round")
    if not samples_per_round or not isinstance(references, dict):
        return False
    observed = {op: [] for op in ("checkout_ns", "build_ns", "stat_ns", "read_ns")}
    checksums = []
    for r in row["records"]:
        cs, ce, bs, be = (r.get(key) for key in
                          ("checkout_start_ns", "checkout_end_ns", "build_start_ns", "build_end_ns"))
        if (any(type(t) is not int for t in (cs, ce, bs, be))
                or not r["start_ns"] <= cs < ce <= bs < be <= r["end_ns"]):
            return False
        for key, elapsed in (("checkout_ns", ce - cs), ("build_ns", be - bs)):
            if type(r.get(key)) is not int or r[key] != elapsed:
                return False
            observed[key].append(elapsed)
        for key in ("stat_ns", "read_ns"):
            values = r.get(key)
            if (not isinstance(values, list) or len(values) != samples_per_round
                    or any(type(x) is not int or x < 0 for x in values)):
                return False
            observed[key].extend(values)
        artifacts = r.get("artifacts")
        if (r.get("oracles_passed") is not True or not isinstance(artifacts, list)
                or not artifacts or artifacts != references.get(r["round"])):
            return False
        for artifact in artifacts:
            files = mapping(artifact, "artifact").get("files")
            if not isinstance(files, list) or not files:
                return False
            for file in files:
                mapping(file, "artifact file")
                if not integer(file.get("bytes"), "artifact bytes") or not file.get("path"):
                    return False
                checksums.append(digest(file.get("sha256"), "artifact file"))
    return (all(row.get(key) == values for key, values in observed.items())
            and section(row, "oracles").get("artifact_sha256") == checksums)


def memory_evidence(memory, count, mode):
    expected = integer(memory.get("expected_daemons"), "expected_daemons")
    reported = boolean(memory.get("samples_complete"), "samples_complete")
    result = {"expected_daemons": expected, "samples_complete": reported, "verified_complete": False}
    if mode != "casfs":
        result["verified_complete"] = (expected == 0 and reported is False
                                       and all(memory.get(key) == [] for key in ("setup", "after", *MEMORY)))
        return result
    if not count or expected != count or reported is not True:
        return result
    endpoints = []
    for endpoint in ("setup", "after"):
        readings = memory.get(endpoint)
        if not isinstance(readings, list) or len(readings) != count:
            return result
        identities = {}
        for reading in readings:
            mapping(reading, "process reading")
            pid, tick = reading.get("pid"), reading.get("start_ticks_before")
            if (type(pid) is not int or pid <= 0 or type(tick) is not int or tick < 0
                    or type(reading.get("start_ticks_after")) is not int or reading["start_ticks_after"] != tick
                    or reading.get("complete") is not True or reading.get("errors") != []
                    or pid in identities or any(integer(reading.get(k), k) is None for k in ("rss_bytes", "pss_bytes"))):
                return result
            identities[pid] = tick
        endpoints.append(identities)
    result["verified_complete"] = (endpoints[0] == endpoints[1] and all(
        memory.get(key) == [r[key.removeprefix("daemon_")] for r in memory["after"]] for key in MEMORY))
    return result


def inventory_matches(inventory, total):
    return (isinstance(inventory, dict) and inventory.get("scope") == PHYSICAL_SCOPE
            and inventory.get("complete") is True and inventory.get("errors") == []
            and integer(inventory.get("total_bytes"), "inventory.total_bytes") == total
            and total is not None and total == integer(inventory.get("observed_total_bytes"), "observed_total_bytes"))


def cleanup_report(row):
    """Carry diagnostic receipts through, and reject a clean claim with live mounts or errors."""
    raw = section(row, "cleanup")
    complete = boolean(raw.get("complete"), "cleanup.complete")
    errors, remaining = raw.get("errors"), raw.get("remaining_mounts")
    if errors is not None and (not isinstance(errors, list)
                               or any(not isinstance(x, (str, dict)) for x in errors)):
        raise ValueError("cleanup.errors must be an array of diagnostic strings or objects")
    if remaining is not None and (not isinstance(remaining, list)
                                  or any(not isinstance(path, str) for path in remaining)):
        raise ValueError("cleanup.remaining_mounts must be an array of paths")
    integer(raw.get("daemons_reaped"), "cleanup.daemons_reaped")
    result = dict(raw)
    if errors or remaining:
        if complete is True:
            result["reported_complete"] = True
        complete = False
    result["complete"] = complete
    return result


def failure_reason(reason, cleanup):
    if reason or cleanup["complete"] is not False:
        return reason
    if cleanup.get("errors"):
        first = cleanup["errors"][0]
        detail = first if isinstance(first, str) else json.dumps(first, sort_keys=True)
        return "cleanup failed: " + detail
    if cleanup.get("remaining_mounts"):
        return "cleanup left a mount at " + cleanup["remaining_mounts"][0]
    return "cleanup incomplete"


def mode_report(row, recipe, references):
    rounds = recipe.get("rounds")
    mapping(row, "mode record")
    mode, status = row.get("mode"), row.get("status")
    if mode not in MODES or status not in ("passed", "failed", "blocked"):
        raise ValueError(f"invalid mode/status pair {mode!r}/{status!r}")
    measured = {} if status == "blocked" else row
    physical = section(measured, "physical")
    memory = section(measured, "memory")
    workload_memory = memory.get("workload_observations")
    if workload_memory is not None:
        mapping(workload_memory, "memory.workload_observations")
        if workload_memory.get("continuous_peak_verified") is not False:
            raise ValueError("sampled memory observations cannot verify a continuous peak")
    oracle = section(measured, "oracles")
    artifacts = oracle.get("artifact_sha256")
    if artifacts is not None:
        if not isinstance(artifacts, list):
            raise ValueError("artifact_sha256 must be an array or null")
        artifacts = [digest(x, "artifact_sha256") for x in artifacts]
    scope = physical.get("scope")
    if scope is not None and scope != PHYSICAL_SCOPE:
        raise ValueError(f"unsupported physical scope {scope!r}")
    for key in ("extent_sharing_verified", "continuous_peak_verified"):
        if boolean(physical.get(key), key):
            raise ValueError(f"raw.v1 endpoint observations cannot verify {key}")
    observed = {key: integer(physical.get(key), key) for key in ENDPOINTS}
    if scope is None and any(x is not None for x in observed.values()):
        raise ValueError("physical observations require an explicit scope")
    count = integer(measured.get("workspace_count"), "workspace_count")
    peak = integer(measured.get("peak_in_flight_workspaces"), "peak_in_flight_workspaces")
    if peak is not None and count is not None and peak > count:
        raise ValueError("observed concurrency exceeds the workspace count")
    intervals = client_intervals(measured.get("records"), count, rounds, peak)
    cleanup = cleanup_report(row)
    reported_counts = {k: integer(row[k], k) for k in ("expected_records", "completed_records") if k in row}
    dimensions = count * rounds if count is not None and rounds is not None else None
    expected_match = reported_counts.get("expected_records", dimensions) == dimensions
    completed_match = reported_counts.get("completed_records", intervals["records"]) == intervals["records"]
    reported_complete = boolean(row.get("measurements_complete"), "measurements_complete")
    retained_consistent = expected_match and completed_match and reported_complete is not False
    return {
        "mode": mode, "status": status, "reason": failure_reason(row.get("reason"), cleanup),
        **reported_counts, **{k: row[k] for k in ("errors", "measurements_complete") if k in row},
        "workspace_count": count, "peak_in_flight_workspaces": intervals["observed_peak"],
        "client_intervals": intervals,
        "common_observations": observed_views(measured, mode, count, intervals),
        "workload_records_complete": retained_consistent and workload_evidence(measured, recipe, intervals, references),
        "latency_ns": {op: samples(measured.get(op + "_ns"), op) for op in OPERATIONS},
        "memory": {key: samples(memory.get(key), key) for key in MEMORY},
        "memory_workload_observations": workload_memory,
        "memory_coverage": memory_evidence(memory, count, mode),
        "physical": {**observed, "scope": scope,
                     "inventories_complete": all(
                         inventory_matches(physical.get(key + "_inventory"), observed[key + "_named_bytes"])
                         for key in ("setup", "after")),
                     **{k: physical[k] for k in ("backing_mounts", "storage_roots") if k in physical},
                     "extent_sharing_verified": False, "continuous_peak_verified": False},
        "oracles": {"passed": boolean(oracle.get("passed"), "oracles.passed"),
                    "artifact_sha256": artifacts},
        "cleanup": cleanup,
    }


def digest_backend(binary):
    backend = binary.get("digest_backend")
    if backend is None or backend == "unknown":
        return "unknown"
    if backend not in DIGEST_BACKENDS:
        raise ValueError(f"unsupported binary.digest_backend {backend!r}")
    version = binary.get("version")
    if version is not None:
        mapping(version, "binary.version")
        if version.get("digest_backend") != backend or version.get("revision") != binary.get("revision"):
            raise ValueError("binary backend or revision conflicts with the recorded --version output")
    return backend


def provenance_complete(raw, backend):
    fixture = section(raw, "fixture")
    toolchain = section(raw, "toolchain")
    binary = section(raw, "binary")
    tracked = fixture.get("expected_tracked")
    if not all(isinstance(toolchain.get(tool), str) and toolchain[tool].strip()
               for tool in ("rustc", "cargo", "git", "cp")):
        return False
    if not isinstance(tracked, dict) or not tracked:
        return False
    for name, entry in tracked.items():
        if (not name or not isinstance(entry, dict) or not isinstance(entry.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
                or type(entry.get("mode")) is not int):
            return False
    revisions = [fixture.get(key) for key in ("before", "after")]
    return (all(isinstance(rev, str) and re.fullmatch(r"[0-9a-f]{40}", rev) for rev in revisions)
            and revisions[0] != revisions[1] and bool(binary.get("sha256")) and backend in DIGEST_BACKENDS
            and isinstance(binary.get("revision"), str) and re.fullmatch(r"[0-9a-f]{40}", binary["revision"]) is not None
            and all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                    for value in (raw.get("compiler_flags_sha256"), section(raw, "baseline").get("source_inventory_sha256"))))


def endpoint_ledger(raw):
    """Retain the producer's endpoint evidence, independent of sampled sharing scores."""
    ledger = raw.get("allocation_components")
    if ledger is None:
        return None
    if mapping(ledger, "allocation_components").get("schema") != COMPONENT_SCHEMA:
        raise ValueError(f"allocation_components must use {COMPONENT_SCHEMA}")
    credit = ledger.get("sharing_credit_bytes")
    if ledger.get("peak_membership_verified") is not False or type(credit) is not int or credit != 0:
        raise ValueError("endpoint ledger cannot verify peak membership or grant sharing credit")
    for key in ("groups", "devices", "inodes", "gaps"):
        if not isinstance(ledger.get(key), list):
            raise ValueError(f"allocation_components.{key} must be an array")
    if type(ledger.get("complete")) is not bool:
        raise ValueError("allocation_components.complete must be a boolean")
    known = integer(ledger.get("known_allocated_bytes"), "known_allocated_bytes")
    total = integer(ledger.get("total_allocated_bytes"), "total_allocated_bytes")
    if ledger["complete"] and (known is None or total != known or ledger["gaps"]):
        raise ValueError("complete allocation ledger requires a known total and no gaps")
    if not ledger["complete"] and total is not None:
        raise ValueError("incomplete allocation ledger cannot provide a total")
    sum_known = 0
    sum_unknown = 0
    for group in ledger["groups"]:
        mapping(group, "component group")
        if group.get("bucket") not in ("named", "cross-component", "mapped-only", "fd-only", "unknown"):
            raise ValueError("unexpected component bucket")
        for key in ("component", "tier"):
            if group.get(key) is not None and not isinstance(group[key], str):
                raise ValueError(f"component group {key} must be a string or null")
        integer(group.get("slot"), "slot")
        for key in ("inode_count", "known_allocated_bytes", "unknown_allocations"):
            if integer(group.get(key), key) is None:
                raise ValueError(f"component group requires {key}")
        if group["unknown_allocations"] > group["inode_count"]:
            raise ValueError("unknown allocations exceed component inode count")
        sum_known += group["known_allocated_bytes"]
        sum_unknown += group["unknown_allocations"]
    if known != sum_known:
        raise ValueError("allocation ledger known bytes differ from group partition sum")
    if ledger["complete"] and sum_unknown:
        raise ValueError("complete allocation ledger contains unknown allocation sizes")
    for device in ledger["devices"]:
        mapping(device, "component device")
        if integer(device.get("dev"), "dev") is None:
            raise ValueError("endpoint device identity missing")
        for key in DEVICE_FIELDS[1:-1]:
            integer(device.get(key), key)
        residual = device.get("residual_bytes")
        if residual is not None and type(residual) is not int:
            raise ValueError("residual_bytes must be a signed integer or null")
    return ledger


def components_text(report):
    """Tab-separated endpoint evidence. Preserve the sign of each device residual."""
    ledger = report.get("allocation_components")
    if ledger is None:
        return "Endpoint component allocations unavailable in this report.\n"
    lines = ["Endpoint component allocations (bytes)",
             "Peak membership unverified. Endpoint sharing credit 0 bytes."]

    def cell(value):
        if value is None:
            return "unavailable"
        if isinstance(value, str):
            return json.dumps(value, ensure_ascii=False)[1:-1]
        return str(value)

    if report["schema"] == GAUNTLET_REPORT:
        lines.extend([f"Requested mount count: {cell(report.get('count'))}",
                      f"Client worker limit: {cell(report.get('client_workers'))}"])
    lines.extend([f"Complete: {ledger['complete']}",
                  f"Known allocated bytes: {cell(ledger.get('known_allocated_bytes'))}",
                  f"Total allocated bytes: {cell(ledger.get('total_allocated_bytes'))}",
                  "", "\t".join(GROUP_FIELDS)])
    for row in ledger["groups"]:
        lines.append("\t".join(cell(row.get(key)) for key in GROUP_FIELDS))
    lines.extend(["", "\t".join(DEVICE_FIELDS)])
    for row in ledger["devices"]:
        values = [cell(row.get(key)) for key in DEVICE_FIELDS[:-1]]
        residual = row.get("residual_bytes")
        lines.append("\t".join(values + [f"{residual:+d}" if residual is not None else "unavailable"]))
    lines.extend(f"Gap: {cell(gap)}" for gap in ledger["gaps"])
    return "\n".join(lines) + "\n"


def render(raw):
    """Summarize one invocation. Failed modes retain measured partial observations."""
    schema = mapping(raw, "raw").get("schema")
    if schema == GAUNTLET_SCHEMA:
        fields = ("count", "client_workers", "qualification_count", "kernel", "binary", "binary_sha256",
                  "hardware", "trace_enabled", "formal_audit", "passed", "functional_passed", "error",
                  "semantic_equal", "sharing", "pre_census_sharing", "census_peak_isolation_verified",
                  "point_observation_policy", "barrier", "live_at_workload_end", "daemon_memory_observations",
                  "teardown", "descriptor_preflight", "workspace_count_limit", "concurrency_scope",
                  "component_observation_scope")
        return {"schema": GAUNTLET_REPORT, "raw_report_sha256": None,
                **{key: raw[key] for key in fields if key in raw},
                "allocation_components": endpoint_ledger(raw)}
    if schema != RAW_SCHEMA:
        raise ValueError(f"input must use {RAW_SCHEMA} or {GAUNTLET_SCHEMA}")
    recipe = mapping(raw.get("recipe"), "recipe")
    hardware = mapping(raw.get("hardware"), "hardware")
    binary = mapping(raw.get("binary"), "binary")
    baseline = mapping(raw.get("baseline"), "baseline")
    workspaces = integer(recipe.get("workspaces"), "recipe.workspaces")
    rounds = integer(recipe.get("rounds"), "recipe.rounds")
    requested = recipe.get("modes")
    if requested is not None and (not isinstance(requested, list)
                                  or any(not isinstance(x, str) for x in requested)
                                  or len(set(requested)) != len(requested)):
        raise ValueError("recipe.modes must be a list of distinct mode names")
    cpus = integer(hardware.get("cpu_count"), "hardware.cpu_count")
    model = hardware.get("cpu_model")
    epyc = (boolean(hardware.get("epyc"), "hardware.epyc") is True
            and boolean(hardware.get("physical_epyc_verified"), "physical_epyc_verified") is True
            and isinstance(model, str) and bool(re.search(r"\bAMD\s+EPYC\b", model, re.I))
            and bool(cpus))
    if binary.get("sha256") is not None:
        digest(binary["sha256"], "binary.sha256")
    if not isinstance(raw.get("modes"), list):
        raise ValueError("modes must be an array")
    launcher = launcher_status(raw)
    references = {}
    native = raw.get("native_reference")
    if isinstance(native, list) and rounds and len(native) == rounds:
        for r in native:
            mapping(r, "native reference")
            n = r.get("round")
            if type(n) is int and 1 <= n <= rounds and r.get("oracles_passed") is True:
                references[n] = r.get("artifacts")
    by_mode = {}
    for raw_mode in raw["modes"]:
        record = mode_report(raw_mode, recipe, references)
        name = record["mode"]
        if name in by_mode:
            raise ValueError(f"duplicate mode {name}")
        by_mode[name] = record
    modes = [by_mode[name] for name in MODES if name in by_mode]
    missing = [name for name in MODES if name not in by_mode]
    run_status = {key: boolean(raw.get(key), key) for key in (
        "functional_passed", "comparison_complete", "source_unchanged", "prerequisite_blocked")}
    cleanup = cleanup_report(raw) if raw.get("cleanup") is not None else None
    cleanup_complete = cleanup["complete"] if cleanup is not None else None
    producer_status = {**run_status, **{key: boolean(raw.get(key), key)
                                        for key in ("all_modes_requested", "selected_modes_complete")}}
    all_requested = set(requested or []) == set(MODES)
    selected = (bool(requested) and set(requested) == set(by_mode)
                and run_status["functional_passed"] is True and run_status["source_unchanged"] is True
                and cleanup_complete is True and run_status["prerequisite_blocked"] is not True
                and raw.get("error") is None and launcher == {"child_entered": True, "child_exit": 0}
                and producer_status["selected_modes_complete"] is not False
                and all(m["status"] == "passed" and m["oracles"]["passed"] is True
                        and m["cleanup"]["complete"] is True for m in modes))
    confirmed = (selected and all_requested and run_status["comparison_complete"] is True
                 and producer_status["all_modes_requested"] is not False)
    run_status.update(all_modes_requested=all_requested, selected_modes_complete=selected,
                      functional_passed=selected, comparison_complete=confirmed)
    baseline_totals = {k: integer(baseline.get(k), k) for k in BASELINE}
    baseline_inventory = section(baseline, "inventory")
    input_complete = (inventory_matches(baseline_inventory, baseline_totals["physical_input_bytes"])
                      and bool(baseline_totals["physical_input_bytes"]) and bool(baseline_totals["logical_input_bytes"])
                      and type(baseline.get("copies_in_denominator")) is int and baseline["copies_in_denominator"] == 1
                      and baseline_inventory.get("logical_file_bytes") == baseline_totals["logical_input_bytes"])
    backend = digest_backend(binary)
    provenance = provenance_complete(raw, backend)
    full = (confirmed and provenance and input_complete and epyc and workspaces == 200 and all(
        m["status"] == "passed" and m["workspace_count"] == 200
        and m["client_intervals"]["complete"] and m["peak_in_flight_workspaces"] == 200
        and m["common_observations"]["complete"] and m["workload_records_complete"]
        and m["memory_coverage"]["verified_complete"] and m["physical"]["inventories_complete"]
        and m["oracles"]["passed"] is True
        and bool(m["oracles"]["artifact_sha256"]) and m["cleanup"]["complete"] is True
        and all(m["latency_ns"][op]["count"] > 0 for op in OPERATIONS
                if op != "mount" or m["mode"] in ("casfs", "overlay"))
        for m in modes))
    return {
        "schema": REPORT_SCHEMA, "raw_report_sha256": None, "recipe": dict(recipe), "hardware": dict(hardware),
        "allocation_components": endpoint_ledger(raw),
        **run_status, "producer_status": producer_status, "cleanup": dict(cleanup) if cleanup is not None else None,
        "error": raw.get("error"), "scope": raw.get("scope"),
        "launcher": launcher, **launcher, "goal_qualified": False, "formal_stage_B": "unapproved",
        "binary": {"sha256": None, "revision": None, **binary, "digest_backend": backend},
        "baseline": {**baseline, **baseline_totals},
        **{key: raw[key] for key in ("fixture", "toolchain", "native_reference", "generation",
                                     "compiler_flags_sha256", "work_parent_backing", "upper_capacity_bytes",
                                     "shared_cas_preparation_ns") if key in raw},
        "quantile_method": "nearest rank", "modes": modes,
        "latency_scope": {"stat": "warm Python Path.stat", "read": "warm Python open/read/close"},
        "coverage": {"missing_modes": missing, "provenance_complete": provenance,
                     "single_input_baseline_complete": input_complete,
                     "unreported_requested_modes": ([m for m in requested if m not in by_mode]
                                                   if requested is not None else None),
                     "full_200_epyc_run": full,
                     "strict_physical_qualified": False, "savings_bytes": None},
    }


def prometheus(report):
    """Render a 0.0.4 text snapshot. Absent readings have no value series."""
    if mapping(report, "report").get("schema") not in (REPORT_SCHEMA, GAUNTLET_REPORT):
        raise ValueError(f"expected {REPORT_SCHEMA} or {GAUNTLET_REPORT}")
    groups = {}

    def gauge(name, help_text, labels, value):
        if value is None:
            return
        if name not in groups:
            groups[name] = [f"# HELP {name} {help_text}", f"# TYPE {name} gauge"]
        def escape(value):
            return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

        dimensions = ",".join(f'{key}="{escape(v)}"' for key, v in labels.items())
        suffix = "{" + dimensions + "}" if dimensions else ""
        groups[name].append(f"{name}{suffix} {int(value)}")

    ledger = report.get("allocation_components")
    gauge("casfs_allocation_components_available", "Endpoint component evidence present.", {}, ledger is not None)
    if ledger is not None:
        for key in ("complete", "known_allocated_bytes", "total_allocated_bytes",
                    "peak_membership_verified", "sharing_credit_bytes"):
            gauge("casfs_allocation_components_" + key, "Endpoint allocation census only.", {}, ledger.get(key))
        for row in ledger["groups"]:
            labels = {key: row[key] for key in GROUP_FIELDS[:4] if row.get(key) is not None}
            for key in GROUP_FIELDS[4:]:
                gauge("casfs_allocation_component_" + key, "Endpoint component group observation.", labels, row.get(key))
        for row in ledger["devices"]:
            for key in DEVICE_FIELDS[1:]:
                gauge("casfs_allocation_device_" + key, "Endpoint device allocation observation.",
                      {"dev": row["dev"]}, row.get(key))
    if report["schema"] == GAUNTLET_REPORT:
        if report.get("raw_report_sha256") is not None:
            gauge("casfs_hundred_mounts_raw_report_info", "SHA-256 of the exact input report bytes.",
                  {"raw_report_sha256": digest(report["raw_report_sha256"], "raw_report_sha256")}, 1)
        return "\n".join(line for lines in groups.values() for line in lines) + "\n"

    gauge("casfs_shootout_binary_backend_info", "Digest backend reported by the measured CASFS binary.",
          {"digest_backend": digest_backend(section(report, "binary"))}, 1)
    raw_hash = report.get("raw_report_sha256")
    if raw_hash is not None:
        gauge("casfs_shootout_raw_report_info", "SHA-256 of the exact input report bytes.",
              {"raw_report_sha256": digest(raw_hash, "raw_report_sha256")}, 1)
    for key in ("all_modes_requested", "selected_modes_complete", "functional_passed", "comparison_complete",
                "source_unchanged", "prerequisite_blocked"):
        gauge("casfs_shootout_" + key, "Recorded shootout run status.", {}, report[key])
    gauge("casfs_shootout_run_cleanup_complete", "Producer-reported overall cleanup completion.",
          {}, section(report, "cleanup").get("complete"))
    for key in BASELINE:
        gauge("casfs_shootout_" + key, "Measured immutable input baseline in bytes.",
              {}, report["baseline"][key])
    for m in report["modes"]:
        labels = {"mode": m["mode"], "status": m["status"]}
        gauge("casfs_shootout_mode_status", "Observed outcome for this mode.", labels, 1)
        gauge("casfs_shootout_workspaces", "Recorded number of workspaces.",
              labels, m["workspace_count"])
        gauge("casfs_shootout_peak_in_flight_workspaces", "Observed concurrent workspace clients.",
              labels, m["peak_in_flight_workspaces"])
        for key, value in m["latency_ns"].items():
            op = {**labels, "operation": key}
            gauge("casfs_shootout_latency_samples", "Number of recorded operation latencies.",
                  op, value["count"])
            for pct in PERCENTILES:
                gauge("casfs_shootout_latency_nanoseconds", "Nearest-rank operation latency.",
                      {**op, "quantile": f"0.{pct}"}, value[f"p{pct}"])
        for key in ("expected_daemons", "samples_complete", "verified_complete"):
            gauge("casfs_shootout_memory_" + key, "Daemon endpoint measurement coverage.",
                  labels, m["memory_coverage"][key])
        for key, value in m["memory"].items():
            measure = {**labels, "measurement": key.removeprefix("daemon_").removesuffix("_bytes")}
            gauge("casfs_shootout_daemon_memory_samples", "Number of daemon memory readings.",
                  measure, value["count"])
            for pct in PERCENTILES:
                gauge("casfs_shootout_daemon_memory_bytes", "Nearest-rank daemon memory reading.",
                      {**measure, "quantile": f"0.{pct}"}, value[f"p{pct}"])
        observations = m.get("memory_workload_observations")
        if observations is not None:
            for key in ("sample_count", "samples_dropped", "incomplete_samples"):
                gauge("casfs_shootout_workload_memory_" + key, "Bounded daemon workload observations.",
                      labels, integer(observations.get(key), key))
            processes = observations.get("processes", [])
            if not isinstance(processes, list):
                raise ValueError("workload memory processes must be an array")
            identities = set()
            for process in processes:
                pid = integer(mapping(process, "workload process").get("pid"), "process.pid")
                if not pid or pid in identities:
                    raise ValueError("workload memory requires distinct positive PIDs")
                identities.add(pid)
                for key in ("observed_peak_rss_bytes", "observed_peak_pss_bytes", "max_vmhwm_bytes"):
                    gauge("casfs_shootout_workload_daemon_memory_bytes",
                          "Sampled per-daemon maximum or kernel-reported lifetime high-water value.",
                          {**labels, "pid": pid, "measurement": key}, integer(process.get(key), key))
        for key in ENDPOINTS:
            gauge("casfs_shootout_named_endpoint_bytes", "Named closed-endpoint storage in bytes.",
                  {**labels, "endpoint": key.removesuffix("_named_bytes")}, m["physical"][key])
        gauge("casfs_shootout_oracle_passed", "Observed result of the artifact oracle.",
              labels, m["oracles"]["passed"])
        cleanup = m["cleanup"]
        gauge("casfs_shootout_cleanup_complete", "Observed cleanup completion.", labels, cleanup["complete"])
        gauge("casfs_shootout_daemons_reaped", "Direct daemons reaped on cleanup.",
              labels, cleanup.get("daemons_reaped"))
        for key, metric, help_text in (
                ("errors", "cleanup_errors", "Number of reported cleanup errors."),
                ("remaining_mounts", "remaining_mounts", "Number of remaining owned mount paths.")):
            if isinstance(cleanup.get(key), list):
                gauge("casfs_shootout_" + metric, help_text, labels, len(cleanup[key]))
    gauge("casfs_shootout_full_200_epyc_run", "Coverage of the four-mode concurrent 200-workspace EPYC run.",
          {}, report["coverage"]["full_200_epyc_run"])
    return "\n".join(line for lines in groups.values() for line in lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rawfile", help="path to a raw shootout or hundred-mounts JSON report")
    parser.add_argument("--format", choices=("json", "prometheus", "components"), default="json")
    args = parser.parse_args()
    try:
        with open(args.rawfile, "rb") as source:
            contents = source.read()
        report = render(json.loads(contents.decode("utf-8")))
        report["raw_report_sha256"] = hashlib.sha256(contents).hexdigest()
    except (ValueError, OSError) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")
    if args.format == "prometheus":
        sys.stdout.write(prometheus(report))
    elif args.format == "components":
        sys.stdout.write(components_text(report))
    else:
        print(json.dumps(report, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
