#!/usr/bin/env python3
"""Exercise local-origin hydration through the installed casfs CLI as an ordinary user."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def prepare_source(source):
    files = {
        "README.txt": b"Local origin consumer fixture\n",
        "settings/project.ini": b"[project]\nname=casfs\nreaders=6\n",
        "data/primary.bin": hashlib.shake_256(b"casfs local-origin primary v1").digest(98_321),
        "data/concurrent.bin": hashlib.shake_256(b"casfs local-origin concurrent v1").digest(131_081),
    }
    source.mkdir()
    expected = {}
    for name, payload in files.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        expected[name] = {"sha256": file_digest(path), "bytes": path.stat().st_size}
    return expected


def device_usage(path):
    info = os.statvfs(path)
    return {
        "device": path.stat().st_dev,
        "fragment_bytes": info.f_frsize,
        "capacity_bytes": info.f_blocks * info.f_frsize,
        "free_bytes": info.f_bfree * info.f_frsize,
        "available_bytes": info.f_bavail * info.f_frsize,
    }


def named_usage(path):
    # Count each reachable inode once, including directories and store metadata.
    seen = set()
    blocks = 0
    if path.exists():
        for entry in (path, *path.rglob("*")):
            info = entry.lstat()
            identity = (info.st_dev, info.st_ino)
            if identity not in seen:
                seen.add(identity)
                blocks += 512 * info.st_blocks
    return {"unique_named_inodes": len(seen), "allocated_named_bytes": blocks}


def payload_identity(store, digest):
    path = store / "objects" / digest
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    return {"dev": info.st_dev, "ino": info.st_ino, "bytes": info.st_size,
            "allocated_bytes": info.st_blocks * 512, "mtime_ns": info.st_mtime_ns}


def run_cli(binary, *args, check=True):
    run = subprocess.run([binary, *args], capture_output=True, timeout=45)
    if check and run.returncode != 0:
        raise RuntimeError(f"{args[0]} exited {run.returncode}: " +
                           run.stderr.decode(errors="replace")[-900:])
    return run


def read_native_equal(mounted, native, name, expected):
    actual = (mounted / name).read_bytes()
    require(actual == (native / name).read_bytes(), f"mounted bytes differ for {name}")
    observed = hashlib.sha256(actual).hexdigest()
    require(observed == expected[name]["sha256"], f"native fixture digest changed for {name}")
    return {"name": name, "bytes": len(actual), "sha256": observed}


COUNTERS = ("cache_hits", "cache_misses", "origin_gets", "fetched_bytes", "joined_waiters")


def hydration_stats(message, enabled):
    stats = message["hydration"]
    require(stats["enabled"] is enabled and stats["transport"] == "local-object" and
            stats["range_fetch"] is False, "unexpected hydration transport or mode")
    require(all(type(stats[k]) is int and stats[k] >= 0 for k in COUNTERS),
            "hydration counters must be nonnegative integers")
    return stats


def lifecycle(log, generation, pid):
    records = [json.loads(line) for line in log.read_text().splitlines()]
    events = [record for record in records if record.get("schema") == "casfs.hydration.lifecycle.v1"]
    require([event["phase"] for event in events] == ["ready", "stopped"], "unexpected lifecycle phases")
    for event in events:
        require(event["generation"] == generation and event["daemon_pid"] == pid, "unexpected lifecycle identity")
        require(type(event["elapsed_ns"]) is int and event["elapsed_ns"] >= 0, "invalid elapsed_ns")
        hydration_stats(event, True)
    require(events[0]["elapsed_ns"] <= events[1]["elapsed_ns"], "lifecycle clock moved backwards")
    return events


class MountedView:
    def __init__(self, binary, cache, generation, point, upper, log, origin=None):
        self.binary = binary
        self.point = point
        self.upper = upper
        self.log = log
        self.error_log = log.with_suffix(".stderr")
        self.enabled = origin is not None
        self.generation = generation
        self.process = None
        self.argv = [binary, "mount", cache, generation, point, upper]
        if origin is not None:
            self.argv.extend(["--origin-store", origin])

    def __enter__(self):
        self.point.mkdir(mode=0o700)
        self.upper.mkdir(mode=0o700)
        with self.log.open("wb") as stream, self.error_log.open("wb") as errors:
            self.process = subprocess.Popen(self.argv, stdout=stream, stderr=errors)
        try:
            limit = time.monotonic() + 15
            while time.monotonic() < limit:
                if self.process.poll() is not None:
                    raise RuntimeError("mount exited during startup: " +
                                       self.error_log.read_text(errors="replace")[-900:])
                ready = run_cli(self.binary, "status", self.point, self.upper, check=False)
                if ready.returncode == 0 and json.loads(ready.stdout).get("responsive") is True:
                    return self
                time.sleep(0.05)
            raise TimeoutError("mount readiness timed out")
        except BaseException:
            self.close()
            raise

    def status(self):
        message = json.loads(run_cli(self.binary, "status", self.point, self.upper).stdout)
        require(message.get("schema") == "casfs.mount.status.v2" and message.get("mounted") is True and
                message.get("responsive") is True and message["generation"] == self.generation and
                message["daemon_pid"] == self.process.pid, "unexpected live control status")
        hydration_stats(message, self.enabled)
        return message

    def close(self):
        if self.process is None:
            return
        try:
            run_cli(self.binary, "unmount", self.point, "--if-mounted")
        finally:
            if self.process.poll() is None:
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.terminate()
                    self.process.wait(timeout=5)
        require(not os.path.ismount(self.point), "owned mount remains active after unmount")

    def __exit__(self, exc_type, exc, tb):
        self.close()


def concurrent_reads(point, source, name, expected):
    count = 6
    ready = threading.Barrier(count)
    def read_one(_):
        ready.wait(timeout=8)
        return read_native_equal(point, source, name, expected)
    with ThreadPoolExecutor(max_workers=count) as pool:
        return list(pool.map(read_one, range(count)))


def exercise(binary, work, upper_area, report):
    native, origin, cache = (work / name for name in ("source", "origin", "cache"))
    expected = prepare_source(native)
    report["fixture"] = expected
    run_cli(binary, "init", origin)
    generation = run_cli(binary, "snapshot", origin, native).stdout.decode().strip()
    require(re.fullmatch("[0-9a-f]{64}", generation), "snapshot did not return a generation digest")
    report["generation"] = generation
    before = {name: payload_identity(origin, item["sha256"]) for name, item in expected.items()}
    require(all(before.values()), "fixture snapshot lacks an origin payload")
    origin_alloc = named_usage(origin)
    seed = json.loads(run_cli(binary, "cache-seed", origin, generation, cache).stdout)
    metadata = list((cache / "objects").iterdir())
    require(seed["schema"] == "casfs.cache-seed.v1" and seed["generation"] == generation and
            seed["payload_prefetch"] is False and seed["metadata_objects"] == len(metadata) and
            seed["destination_hex"] == os.fsencode(cache).hex(), "unexpected seed receipt")
    require(any(obj.name == generation for obj in metadata), "generation is absent from new cache")
    require(all(obj.is_file() and file_digest(obj) == obj.name for obj in metadata), "invalid seeded metadata")
    require(seed["metadata_bytes"] == sum(obj.stat().st_size for obj in metadata) and
            seed["metadata_object_physical_bytes"] == sum(obj.stat().st_blocks * 512 for obj in metadata),
            "seed receipt differs from the metadata object allocation")
    report["seed"] = seed

    def sample(label):
        payloads = {name: payload_identity(cache, item["sha256"]) for name, item in expected.items()}
        report["samples"][label] = {
            "payloads": payloads,
            "named": {k: named_usage(v) for k, v in (("origin", origin), ("cache", cache), ("uppers", upper_area))},
            "statvfs": {k: device_usage(v) for k, v in (("origin", origin), ("cache", cache), ("uppers", upper_area))},
        }
        return payloads

    require(not any(sample("seeded").values()), "cache-seed copied a regular payload")
    with MountedView(binary, cache, generation, work / "online", upper_area / "online",
                     work / "online.log", origin) as view:
        sample("mount_ready")
        report["status_before_reads"] = view.status()
        cold = sample("before_first_regular_lookup")
        names = ["data/primary.bin", "data/concurrent.bin", "README.txt", "settings/project.ini"]
        missing = [name for name in names if cold[name] is None]
        require(missing, "the mount had no missing payload available for a cold access")
        first = missing[0]
        require((view.point / first).stat().st_size == expected[first]["bytes"], "first stat length differs")
        after_stat = sample("after_first_stat")
        report["cold_read"] = read_native_equal(view.point, native, first, expected)
        hydrated = sample("after_first_read")
        require(hydrated[first] is not None, "successful cold access did not publish the digest in cache")
        report["first_observed_cached"] = "first_stat" if after_stat[first] is not None else "first_read"
        digest = expected[first]["sha256"]
        require(file_digest(cache / "objects" / digest) == digest, "published cache bytes differ")
        first_stats = view.status()["hydration"]
        report["warm_read"] = read_native_equal(view.point, native, first, expected)
        warm_stats = view.status()["hydration"]
        require(all(first_stats[k] == warm_stats[k] for k in ("origin_gets", "fetched_bytes")),
                "immediate warm read used the origin again")
        report["warm_origin_counters"] = {"before": first_stats, "after": warm_stats}
        warm = sample("after_warm_read")
        require(warm == hydrated, "immediate warm read changed canonical payload identities")
        pending = [name for name in names if name != first and warm[name] is None]
        concurrent = pending[0] if pending else next(name for name in names if name != first)
        report["concurrent_initially_missing"] = warm[concurrent] is None
        report["concurrent_reads"] = concurrent_reads(view.point, native, concurrent, expected)
        after_concurrent = sample("after_concurrent_reads")
        require(after_concurrent[concurrent] is not None, "concurrent readers left payload uncached")
        for name in names:
            read_native_equal(view.point, native, name, expected)
        all_local = sample("after_all_online_reads")
        require(all(all_local.values()), "a successfully read payload is missing from cache")
        report["status_after_reads"] = view.status()
        final_stats = report["status_after_reads"]["hydration"]
        payload_lengths = {v["sha256"]: v["bytes"] for v in expected.values()}
        require(final_stats["origin_gets"] == len(payload_lengths) and
                final_stats["fetched_bytes"] == sum(payload_lengths.values()),
                "origin-get count or fetched bytes differ from the unique hydrated payloads")

    events = lifecycle(view.log, generation, view.process.pid)
    report["lifecycle"] = events
    snapshots = [events[0]["hydration"], report["status_before_reads"]["hydration"], first_stats,
                 warm_stats, final_stats, events[1]["hydration"]]
    require(all(previous[k] <= later[k] for previous, later in zip(snapshots, snapshots[1:])
                for k in COUNTERS), "hydration counters moved backwards")

    # A separate process opens the cache without an origin argument, avoiding
    # reliance on the first daemon's open descriptors or cached FUSE pages.
    with MountedView(binary, cache, generation, work / "offline", upper_area / "offline",
                     work / "offline.log") as view:
        report["cached_reads_without_origin"] = [read_native_equal(view.point, native, name, expected)
                                                 for name in sorted(expected)]
        offline_stats = view.status()["hydration"]
        require(offline_stats["origin_gets"] == offline_stats["fetched_bytes"] == 0,
                "cache-only mount reported origin traffic")
        report["offline_hydration"] = offline_stats
    after = sample("both_mounts_closed")
    require(after == all_local, "origin-free remount changed cache payload identities")
    for name, item in expected.items():
        digest = item["sha256"]
        require(payload_identity(origin, digest) == before[name], f"origin object changed for {name}")
        require(file_digest(origin / "objects" / digest) == digest, f"origin digest changed for {name}")
        require(file_digest(cache / "objects" / digest) == digest, f"cached digest changed for {name}")
    require(named_usage(origin) == origin_alloc, "origin named allocation changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--work-parent", type=Path, default=Path(tempfile.gettempdir()))
    parser.add_argument("--upper-parent", type=Path, default=Path("/dev/shm"),
                        help="existing writable tmpfs directory for private upper directories")
    args = parser.parse_args()
    work_parent, upper_parent = args.work_parent.resolve(), args.upper_parent.resolve()
    parents = {"work_parent": work_parent, "upper_parent": upper_parent}
    report = {"schema": "casfs.local_origin_consumer.v1", "samples": {},
              "measurement_scope": "Named st_blocks count allocated bytes once per inode. "
              "statvfs is device-wide; observations on the same device overlap."}
    report["before_setup"] = {k: device_usage(v) for k, v in parents.items()}
    work = Path(tempfile.mkdtemp(prefix="casfs-consumer-", dir=work_parent))
    upper = None
    try:
        upper = Path(tempfile.mkdtemp(prefix="casfs-upper-", dir=upper_parent))
        exercise(args.binary.resolve(strict=True), work, upper, report)
        report["functional_passed"] = True
    except (KeyError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        report.update(functional_passed=False, error=str(error))
    finally:
        # Both paths were exclusively created by this invocation. Preserve
        # them if a mount remains so cleanup never traverses a live workspace.
        live = [str(point) for point in (work / "online", work / "offline") if os.path.ismount(point)]
        if live:
            report["cleanup"] = {"removed": False, "live_mounts": live,
                                 "work": str(work), "upper": str(upper)}
        else:
            try:
                shutil.rmtree(work)
                if upper is not None:
                    shutil.rmtree(upper)
                report["cleanup"] = {"removed": not work.exists() and (upper is None or not upper.exists()),
                                     "named_work": named_usage(work),
                                     "named_uppers": named_usage(upper) if upper is not None else None}
            except OSError as error:
                report["cleanup"] = {"removed": False, "error": str(error)}
        report["after_cleanup"] = {k: device_usage(v) for k, v in parents.items()}
    print(json.dumps(report, sort_keys=True))
    return int(not report.get("functional_passed") or not report["cleanup"]["removed"])


if __name__ == "__main__":
    sys.exit(main())
