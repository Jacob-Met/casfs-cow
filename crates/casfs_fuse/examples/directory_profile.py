#!/usr/bin/env python3
"""Bounded ordinary Linux mounted directory workload; one daemon, no RSS gate."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

from mount_smoke import mounted, run


ALLOC_FIELDS = ("malloc_calls", "malloc_requested_bytes", "calloc_calls",
                "calloc_requested_bytes", "realloc_calls", "realloc_requested_bytes")
ALLOC_LAYOUT = struct.Struct("=7Q")


@contextlib.contextmanager
def allocation_probe(library):
    if library is None:
        yield None, None, ()
        return
    fd = os.memfd_create("casfs-directory-alloc", os.MFD_CLOEXEC)
    try:
        os.ftruncate(fd, ALLOC_LAYOUT.size)
        env = dict(os.environ, LD_PRELOAD=str(library), CASFS_PROFILE_ALLOC_FD=str(fd))
        def sample(pid):
            owner, *counts = ALLOC_LAYOUT.unpack(os.pread(fd, ALLOC_LAYOUT.size, 0))
            if owner != pid:
                raise RuntimeError(f"allocator probe has PID {owner}, expected {pid}")
            return dict(zip(ALLOC_FIELDS, counts))
        yield sample, env, (fd,)
    finally:
        os.close(fd)


def difference(after, before):
    return {key: after[key] - before[key] for key in before}


def fixture_name(i):
    number = f"{i:05d}".encode()
    prefixes = (b"src-", b"cache.entry.", b"changes\t", b"nonutf-\xff-",
                b"objects.index." + b"segment-" * 16, b"build log\n")
    return prefixes[i % len(prefixes)] + number + b".rs"


def memory(pid):
    counters = {}
    for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] in ("Rss:", "Pss:", "Private_Dirty:", "Private_Clean:"):
            assert parts[2] == "kB"
            counters[parts[0][:-1]] = int(parts[1]) * 1024
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        fields = line.split()
        if fields and fields[0] == "VmHWM:":
            if len(fields) != 3 or fields[2] != "kB":
                raise RuntimeError("invalid VmHWM")
            counters["VmHWM"] = int(fields[1]) * 1024
    if not {"Rss", "Pss", "VmHWM"}.issubset(counters):
        raise RuntimeError("missing process RSS, PSS or lifetime RSS high-water mark")
    return counters


def stats(samples):
    ordered = sorted(samples)
    return {"n": len(ordered), "median_ns": int(statistics.median(ordered)),
            "p95_ns": ordered[(len(ordered) * 95 - 1) // 100],
            "p99_ns": ordered[(len(ordered) * 99 - 1) // 100], "max_ns": ordered[-1]}


def names(fd):
    return tuple(sorted(os.fsencode(item) for item in os.listdir(fd)))


def clock(pid):
    # Process CPU (all threads) from proc stat, in native ticks.
    fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b") ", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def mixed_workload(directory, handle, expected, pages):
    # Application-level buffered pread and stat can hit the kernel cache. Do
    # not infer physical reads, latch wait or kernel FUSE request counts.
    gate = threading.Barrier(3, timeout=10)

    def measure(operation):
        gate.wait()
        samples = []
        for i in range(128):
            start = time.monotonic_ns()
            operation(i)
            samples.append(time.monotonic_ns() - start)
        return stats(samples)

    def scan(_):
        assert names(handle) == expected

    def lookup(i):
        name = expected[(i * 17) % len(expected)]
        os.stat(os.path.join(os.fsencode(directory), name), follow_symlinks=False)

    block = bytes(range(256)) * 16
    def read(i):
        page = (i * 131) % 1024
        assert os.pread(pages, len(block), page * len(block)) == block

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as workers:
        tasks = {name: workers.submit(measure, op) for name, op in
                 (("scan", scan), ("lookup", lookup), ("buffered_4k_pread", read))}
        return {name: job.result() for name, job in tasks.items()}


def profile(binary, count, handles, scans, library=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        work = root / "work"
        work.mkdir()
        subprocess.run(["mount", "-t", "tmpfs", "-o", "size=64m,mode=0700,nodev,nosuid",
                        "casfs-directory-profile", work], check=True)
        try:
            src, store, point, upper = [work / s for s in ("src", "store", "point", "upper")]
            for p in (src, point, upper):
                p.mkdir(mode=0o700)
            wide = src / "wide"
            wide.mkdir()
            (src / "data").write_bytes(b"immutable shared file\n")
            (src / "pages").write_bytes(bytes(range(256)) * 16384)
            for i in range(count):
                name = fixture_name(i)
                os.link(src / "data", os.path.join(os.fsencode(wide), name))
            raw = b"raw-\xff\n"
            os.symlink(b"../data", os.path.join(os.fsencode(wide), raw))
            expected = tuple(sorted(os.listdir(os.fsencode(wide))))
            native_hash = hashlib.sha256(b"\0".join(expected)).hexdigest()
            run(binary, "init", store)
            tree = run(binary, "snapshot", store, src)
            with contextlib.ExitStack() as resources:
                sample, env, pass_fds = resources.enter_context(allocation_probe(library))
                resources.enter_context(mounted(binary, store, tree, point, upper,
                                                daemon_env=env, pass_fds=pass_fds))
                pid = json.loads(run(binary, "status", point, upper))["daemon_pid"]
                directory = point / "wide"
                initial = memory(pid)
                with contextlib.ExitStack() as release:
                    fds, open_ns = [], []
                    alloc_before = sample(pid) if sample else None
                    for index in range(handles):
                        started = time.monotonic_ns()
                        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                        open_ns.append(time.monotonic_ns() - started)
                        release.callback(os.close, fd)
                        fds.append(fd)
                        if index == 0:
                            alloc_first = sample(pid) if sample else None
                    alloc_held = sample(pid) if sample else None
                    held = memory(pid)
                    if sample:
                        counts = {"first_opendir": difference(alloc_first, alloc_before),
                                  "additional_opendirs": difference(alloc_held, alloc_first)}
                        if not any(counts["first_opendir"].values()):
                            raise RuntimeError("allocation probe counted no first-open requests")
                        # Validate bytes outside the measured open intervals.
                        for fd in fds:
                            assert names(fd) == expected
                        return {"schema": "casfs.directory-allocations.v1",
                                "pid": pid, "additional_handles": handles - 1,
                                "generation": tree, "native_names_sha256": native_hash,
                                "entries": len(expected), "counts": counts,
                                "scope": "Successful interposed glibc malloc/calloc/realloc requests "
                                         "for all daemon threads during the indicated intervals. "
                                         "Requested bytes include full realloc requests. Live heap, "
                                         "internal glibc allocation and direct mmap are unmeasured."}

                    # Materialize kernel directory pages before measuring steady scans.
                    for fd in fds:
                        assert names(fd) == expected
                    before = clock(pid)
                    scan_ns = []
                    for i in range(scans):
                        start = time.monotonic_ns()
                        actual = names(fds[i % handles])
                        scan_ns.append(time.monotonic_ns() - start)
                        assert actual == expected
                    cpu = clock(pid) - before
                    # Ordinary FUSE lookups across a wide directory. Each alias
                    # resolves to the same lower inode as the native fixture.
                    lookup_ns = []
                    inode = (point / "data").stat().st_ino
                    for name in expected[1:129]:
                        if name == raw:
                            continue
                        start = time.monotonic_ns()
                        info = os.stat(os.path.join(os.fsencode(directory), name))
                        lookup_ns.append(time.monotonic_ns() - start)
                        assert info.st_ino == inode
                    with (point / "pages").open("rb", buffering=0) as pages:
                        mixed = mixed_workload(directory, fds[0], expected, pages.fileno())
                    # Open handles retain their snapshot and resumable cookies
                    # across rename/create; a fresh handle sees the new view.
                    old = expected[0]
                    os.rename(os.path.join(os.fsencode(directory), old), directory / "replacement")
                    (directory / "new").touch()
                    current = tuple(sorted(set(expected) - {old} | {b"replacement", b"new"}))
                    assert names(fds[-1]) == expected
                    check = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        assert names(check) == current
                    finally:
                        os.close(check)
                    after_scans = memory(pid)
                released = memory(pid)
            return {"schema": "casfs.directory-profile.v1", "mounts": 1, "entries": len(expected),
                    "open_directory_handles": handles, "scans": scans, "native_names_sha256": native_hash,
                    "generation": tree, "kernel": platform.release(), "ticks_per_second": os.sysconf("SC_CLK_TCK"),
                    "daemon_scan_cpu_ticks": cpu, "open": stats(open_ns),
                    "first_open_ns": open_ns[0],
                    "additional_open": stats(open_ns[1:]) if handles > 1 else None,
                    "scan": stats(scan_ns),
                    "lookup": stats(lookup_ns), "concurrent": mixed,
                    "hardware": {"cpu": next(line.split(":", 1)[1].strip() for line in
                                  Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name")),
                                 "affinity_vcpus": len(os.sched_getaffinity(0))},
                    "memory": {"baseline": initial, "held": held,
                    "after_scans_and_mutation": after_scans, "released": released},
                    "held_rss_delta": held["Rss"] - initial["Rss"],
                    "held_pss_delta": held["Pss"] - initial["Pss"],
                    "semantics": "full native names, raw bytes, hardlink identity, held and fresh rename views",
                    "scope": "one process; point smaps observations; client timings include name conversion and sorting"}
        finally:
            subprocess.run(["umount", work], check=True)


def binary_identity(binary):
    version = subprocess.run([binary, "--version"], capture_output=True, text=True,
                             errors="replace", timeout=10)
    try:
        document = json.loads(version.stdout)
    except json.JSONDecodeError:
        document = version.stdout
    backend = document.get("digest_backend") if isinstance(document, dict) else None
    return {"binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "version": document, "version_exit_code": version.returncode,
            "version_stderr": version.stderr,
            "digest_backend": backend if version.returncode == 0 and isinstance(backend, str)
                              and backend.strip() else "unknown"}


def compare(baseline, candidate, count, handles, scans):
    binaries = {"baseline": baseline, "candidate": candidate}
    identities = {label: binary_identity(binary) for label, binary in binaries.items()}
    if identities["baseline"]["binary_sha256"] == identities["candidate"]["binary_sha256"]:
        raise ValueError("comparison requires two distinct binary digests")
    results = {}
    with tempfile.TemporaryDirectory(prefix="casfs-directory-probe-") as tmp:
        library = Path(tmp) / "directory_alloc_probe.so"
        source = Path(__file__).with_name("directory_alloc_probe.c")
        subprocess.run(["cc", "-std=c11", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra",
                        "-Werror", str(source), "-o", str(library)], check=True, timeout=20)
        # Ordinary daemons measure latency and RSS. A second pair runs the
        # interposer exclusively for allocation counting, in reverse order.
        for label, binary in binaries.items():
            results[label] = {**identities[label],
                              "ordinary": profile(binary, count, handles, scans)}
        for label in reversed(binaries):
            results[label]["glibc_requests"] = profile(binaries[label], count, handles, scans, library)
    pairs = [entry[phase] for entry in results.values() for phase in ("ordinary", "glibc_requests")]
    for key in ("generation", "native_names_sha256", "entries"):
        if len({record[key] for record in pairs}) != 1:
            raise RuntimeError(f"fixture mismatch across runs: {key}")
    before, after = results["baseline"], results["candidate"]
    deltas = {
        "additional_open_median_ns": (after["ordinary"]["additional_open"]["median_ns"]
                                      - before["ordinary"]["additional_open"]["median_ns"]),
        "held_rss_delta_bytes": after["ordinary"]["held_rss_delta"] - before["ordinary"]["held_rss_delta"],
        "held_pss_delta_bytes": after["ordinary"]["held_pss_delta"] - before["ordinary"]["held_pss_delta"],
        "additional_opendirs_glibc": difference(after["glibc_requests"]["counts"]["additional_opendirs"],
                                               before["glibc_requests"]["counts"]["additional_opendirs"]),
    }
    return {"schema": "casfs.directory-comparison.v1", "runs": results,
            "candidate_minus_baseline": deltas,
            "run_order": ["baseline ordinary", "candidate ordinary", "candidate glibc", "baseline glibc"],
            "scope": "Four sequential, freshly mounted daemons; page cache warm or unspecified. "
                     "RSS and PSS are point observations. VmHWM spans the daemon lifetime. "
                     "Absolute binary differences can include changes outside the directory visitor."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--baseline-binary", type=Path,
                        help="compare distinct old and new binaries on the same generated names")
    parser.add_argument("--entries", type=int, default=3000)
    parser.add_argument("--handles", type=int, default=24)
    parser.add_argument("--scans", type=int, default=96)
    args = parser.parse_args()
    if not (128 <= args.entries <= 8192 and 1 <= args.handles <= 64 and 1 <= args.scans <= 512):
        parser.error("requires 128..8192 entries, 1..64 handles and 1..512 scans")
    if args.baseline_binary and args.handles < 2:
        parser.error("comparison requires at least two open handles")
    if os.environ.get("CASFS_DIR_PROFILE_NAMESPACE") != "1":
        os.execvpe("unshare", ["unshare", "-Urnm", "--propagation", "private", sys.executable, "-B",
                              os.path.abspath(__file__), *sys.argv[1:]],
                   dict(os.environ, CASFS_DIR_PROFILE_NAMESPACE="1"))
    workload = (args.entries, args.handles, args.scans)
    if args.baseline_binary:
        result = compare(args.baseline_binary.resolve(), args.binary.resolve(), *workload)
    else:
        binary = args.binary.resolve()
        result = {**binary_identity(binary), **profile(binary, *workload)}
    print(json.dumps(result, sort_keys=True))
