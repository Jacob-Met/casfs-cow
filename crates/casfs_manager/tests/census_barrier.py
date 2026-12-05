"""Kernel and joined-client evidence for a single owned gauntlet census."""
import os
from pathlib import Path
import stat
import time


def namespace_identity():
    result = {}
    for name in ("mnt", "user"):
        info = Path(f"/proc/self/ns/{name}").stat()
        result[name] = {"dev": info.st_dev, "ino": info.st_ino}
    return result


def mount_record(record, point):
    return {**record, "point_hex": os.fsencode(point).hex()}


def collect(roots, report, sessions, jobs, owners, mount_table, physical):
    """Collect records for validation, without asserting arbitrary writer absence.

    The physical callback receives approved report descriptors that remain
    pinned through the complete physical census and consumer revalidation.
    """
    started = time.monotonic_ns()
    namespace, records, clients = namespace_identity(), mount_table(), []
    for row in jobs:
        trace = row.get("result", {}).get("trace", {})
        clients.append({
            "slot": row["slot"], "ok": row.get("ok") is True,
            "started_ns": row.get("started_ns"), "ended_ns": row.get("ended_ns"),
            "trace_returncode": trace.get("returncode"),
            "observer_returncode": trace.get("observer_returncode"),
            "timed_out": trace.get("timed_out"),
            "supervision": trace.get("coverage", {}).get("supervision"),
        })
    mounted = []
    for slot, (process, token) in enumerate(zip(sessions.processes, owners)):
        point = sessions.points / str(slot)
        before, after = report["barrier"]["mounts"][slot], records.get(str(point))
        mounted.append({
            "slot": slot, "pid": process.pid, "start_ticks": token[1],
            "process_returncode": process.poll(),
            "before": mount_record(before, point),
            "after": mount_record(after, point) if after else None,
        })
    tiers = {}
    for name, path in roots.items():
        info = path.lstat()
        tiers[name] = {
            "path": str(path), "dev": info.st_dev, "ino": info.st_ino,
            "uid": info.st_uid, "mode": stat.S_IMODE(info.st_mode),
            "directory": stat.S_ISDIR(info.st_mode),
            "before_mount": report["tier_mounts"][name],
            "after_mount": records.get(str(path)),
        }
    return {
        "phase": "after_all_clients_joined", "expected_clients": sessions.count,
        "clients": clients, "namespace": namespace, "mounts": mounted,
        "tiers": tiers, "observed_start_ns": started,
        "observed_end_ns": time.monotonic_ns(), "physical": physical,
        "scope": "joined launched clients, explicit mount daemons and private measured tiers",
    }
