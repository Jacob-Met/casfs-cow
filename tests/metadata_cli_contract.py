"""Check the public metadata CLI. --native requires an isolated Linux worker and a private tmpfs upper parent."""

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time

from local_flight_preflight_contract import inventory, watch_names


OBJ = "--metadata-object-bytes"
HIST = "--metadata-history-bytes"
MAX_OBJ, MAX_HIST = 64 << 20, 128 << 20


def need(ok, why):
    if not ok:
        raise ValueError(why)


def uint(value):
    return type(value) is int and value >= 0


def call(binary, args):
    return subprocess.run([binary, *args], capture_output=True, stdin=subprocess.DEVNULL, timeout=12)


def success(binary, args):
    proc = call(binary, args)
    need(proc.returncode == 0, f"{args[0]} failed: {proc.stderr!r}")
    return proc.stdout


def reject(binary, args):
    proc = call(binary, args)
    need(proc.returncode == 2 and not proc.stdout.strip(), f"{args[0]} did not reject cleanly")
    row = json.loads(proc.stderr)
    need(row["schema"] == "casfs.error.v1" and row["message"], f"{args[0]} missing CLI error")
    return row


def check_stats(stats, obj, hist, count, total, entries):
    for key, expected in (("max_object_bytes", obj), ("max_history_bytes", hist),
                          ("objects", count), ("encoded_bytes", total), ("entries", entries)):
        need(uint(stats[key]) and stats[key] == expected, f"wrong metadata.{key}: {stats[key]!r}")
    need(uint(stats["elapsed_ns"]) and stats["eager"] is True
         and stats["regular_payloads_requested"] is False, "incomplete metadata load scope")


def put(binary, store, root, data):
    src = root / "object-input"
    src.write_bytes(data)
    expected = hashlib.sha256(data).hexdigest()
    need(success(binary, ["put", store, src]).decode().strip() == expected, "fixture put mismatch")
    return expected


def field(value):
    return struct.pack(">I", len(value)) + value


def kernel_mount(point):
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = line.split(b" - ", 1)
        words = left.split()
        name = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), words[4])
        if name == os.fsencode(point):
            return int(words[0]), right.split()[0]
    return None


def native_session(binary, args, point, upper, generation, expected, origin_enabled, logs, full_stdout=False):
    need(kernel_mount(point) is None, "test point was already mounted")
    errors = logs.with_suffix(".err")
    if full_stdout:
        need(Path("/dev/full").is_char_device(), "expected Linux /dev/full")
    output = Path("/dev/full").open("wb") if full_stdout else logs.open("xb")
    with output as out, errors.open("xb") as err:
        process = subprocess.Popen([binary, *args], stdout=out, stderr=err, stdin=subprocess.DEVNULL)
    owned = None
    try:
        deadline = time.monotonic() + 12
        status = None
        while time.monotonic() < deadline and process.poll() is None:
            current = kernel_mount(point)
            if current and current[1] == b"fuse.casfs-cow":
                if owned is None:
                    owned = current
                need(current == owned, "mount changed while waiting for readiness")
                observed = call(binary, ["status", point, upper])
                if observed.returncode == 0:
                    row = json.loads(observed.stdout)
                    if row.get("responsive") is True:
                        status = row
                        break
            time.sleep(.02)
        need(status is not None and status["mount_id"] == owned[0] and status["mounted"] is True
             and status["generation"] == generation and status["daemon_pid"] == process.pid,
             "ready status did not identify the owned daemon and mount")
        need(status["hydration"]["enabled"] is origin_enabled and status["hydration"]["origin_gets"] == 0,
             "startup performed an origin fetch")
        if full_stdout:
            need((point / "d").is_dir(), "known directory lookup failed with daemon stdout on /dev/full")
    finally:
        current = kernel_mount(point)
        if owned is not None and current == owned:
            success(binary, ["unmount", point, "--if-mounted"])
        try:
            rc = process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=5)
            raise
    need(kernel_mount(point) is None and not list(upper.iterdir()), "native cleanup incomplete")
    if full_stdout:
        need(rc in (0, 2), f"unexpected daemon exit with /dev/full: {rc}")
        diagnostic = None
        if rc == 2:
            diagnostic = json.loads(errors.read_bytes())
            need(diagnostic.get("schema") == "casfs.error.v1" and diagnostic.get("errno") == errno.ENOSPC,
                 f"exit 2 was not a stopped-output ENOSPC error: {diagnostic}")
        return {"origin_enabled": origin_enabled, "mount_id": owned[0], "daemon_pid": process.pid,
                "responsive": True, "directory_lookup": True, "removed": True, "upper_entries": 0,
                "daemon_exit": rc, "stopped_output_error": diagnostic}
    need(rc == 0, f"normal daemon exited {rc}")
    events = [json.loads(line) for line in logs.read_bytes().splitlines() if line.strip()]
    rows = [e for e in events if e.get("schema") == "casfs.mount.startup.v1" and e.get("phase") == "ready"]
    need(len(rows) == 1, "expected exactly one startup receipt")
    event = rows[0]
    need(event["generation"] == generation and event["daemon_pid"] == process.pid and uint(event["elapsed_ns"])
         and event["elapsed_ns"] >= event["metadata"]["elapsed_ns"], "startup identity or timing mismatch")
    check_stats(event["metadata"], *expected)


def exercise(binary, root, upper_parent, native):
    store, origin, point, upper = [root / name for name in ("store", "origin", "point", "upper")]
    success(binary, ["init", store])
    success(binary, ["init", origin])
    point.mkdir(mode=0o700)
    upper.mkdir(mode=0o700)
    marker = point / "occupied"
    marker.touch()
    payload = b"left absent during diagnostic"
    leaf = hashlib.sha256(payload).digest()
    base = (b"CASFSM\0\x01" + struct.pack(">HQ", 0o750, 3)
            + field(b"d") + b"\x01" + struct.pack(">H", 0o750)
            + field(b"d/\xff") + b"\x02" + struct.pack(">H", 0o640) + leaf
            + field(b"z") + b"\x04" + struct.pack(">Q", 1))
    base_id = put(binary, store, root, base)
    delta = b"CASFSD\0\x01" + bytes.fromhex(base_id) + struct.pack(">HQ", 0o700, 0)
    tip = put(binary, store, root, delta)
    obj, hist = max(len(base), len(delta)), len(base) + len(delta)
    args = ["metadata", store, tip]
    missing = store / "objects" / leaf.hex()
    need(not missing.exists() and not (origin / "objects" / leaf.hex()).exists(), "fixture leaf already present")
    for flags, o, h in (([], MAX_OBJ, MAX_HIST), ([OBJ, str(obj), HIST, str(hist)], obj, hist),
                         ([HIST, "00" + str(hist), OBJ, str(obj)], obj, hist)):
        row = json.loads(success(binary, args + flags))
        need(row["schema"] == "casfs.metadata.v1" and row["generation"] == tip, "diagnostic identity mismatch")
        check_stats(row["metadata"], o, h, 2, hist, 3)
    invalid = [[OBJ], [HIST], ["--unknown-metadata-flag", "2"], [OBJ,str(obj),OBJ,str(obj)],
               [HIST,str(hist),HIST,str(hist)], [OBJ,str(MAX_OBJ+1)], [HIST,str(MAX_HIST+1)]]
    for option in (OBJ, HIST):
        for value in ("", "-1", "+1000", " 1000", "1000 ", "１０００", str(1 << 64)):
            invalid.append([option, value])
    for flags in invalid:
        reject(binary, args + flags)
    bad = [[OBJ, str(obj-1), HIST, str(hist)], [OBJ, str(obj), HIST, str(hist-1)], [OBJ,"0"], [HIST,"0"]]
    for flags in bad:
        reject(binary, args + flags)
    need(not missing.exists(), "diagnostic materialized absent payload")

    # The cold payload exists in the origin only during the mount-option checks.
    put(binary, origin, root, payload)
    reference = inventory(root)
    mount = ["mount", store, tip, point, upper]
    origin_flags = ["--origin-store", origin]
    destination = reject(binary, mount + origin_flags)["message"]
    need("empty" in destination.lower(), "occupied-point downstream control did not fire")
    for flags in ([OBJ,str(obj),*origin_flags,HIST,str(hist)], [HIST,str(hist),OBJ,str(obj),*origin_flags]):
        need(reject(binary, mount + flags)["message"] == destination, "valid mixed flags rejected before point check")
    for flags in bad + invalid:
        with watch_names(root) as watched:
            message = reject(binary, mount + origin_flags + flags)["message"]
            try:
                events = os.read(watched, 65536)
            except BlockingIOError:
                events = b""
            need(not events and inventory(root) == reference, "rejected mount changed an owned path")
        need(message != destination and kernel_mount(point) is None, "invalid request reached mount setup")
    full_controls = []
    if native:
        marker.unlink()
        for label, enabled in (("origin", True), ("plain", False)):
            if not enabled:
                put(binary, store, root, payload)
            for full_stdout in (False, True):
                case = label + ("-full" if full_stdout else "")
                nativepoint = root / ("mount-" + case)
                nativepoint.mkdir(mode=0o700)
                with tempfile.TemporaryDirectory(dir=upper_parent) as ud:
                    u = Path(ud)
                    flags = [HIST,str(hist),*(origin_flags if enabled else []),OBJ,str(obj)]
                    receipt = native_session(binary, ["mount", store, tip, nativepoint, u, *flags],
                                             nativepoint, u, tip, (obj,hist,2,hist,3), enabled,
                                             root / ("log-" + case), full_stdout=full_stdout)
                    if full_stdout:
                        full_controls.append(receipt)
                if enabled:
                    need(not missing.exists(), "native startup fetched untouched leaf")
    return {"generation": tip, "metadata_object_limit": obj, "metadata_history_bytes": hist,
            "invalid_flag_cases": len(invalid), "overbudget_cases": len(bad),
            "native_startup_receipts": 2 if native else None,
            "native_full_stdout_controls": full_controls if native else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--native", action="store_true")
    parser.add_argument("--upper-parent", type=Path)
    args = parser.parse_args()
    if args.native != (args.upper_parent is not None):
        parser.error("supply --native and --upper-parent together")
    result = {"passed": False}
    try:
        binary = args.binary.resolve(strict=True)
        result["binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory(prefix="casfs-metadata-cli-") as temp:
            result.update(exercise(binary, Path(temp), args.upper_parent, args.native))
        result["passed"] = True
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        result["error"] = str(error)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
