#!/usr/bin/env python3
"""Run with an unmodified CLI and the Rust consumer built against its casfs_core."""
import argparse
import hashlib
import json
import os
import random
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def run(*args, expected=0):
    p = subprocess.run(args, capture_output=True, timeout=105)
    print(json.dumps({"argv": list(map(str, args)), "exit": p.returncode,
                      "stdout": p.stdout.decode(errors="replace")[:500],
                      "stderr": p.stderr.decode(errors="replace")[:500]}), flush=True)
    check(p.returncode == expected, f"{args} returned {p.returncode}")
    return p.stdout.decode().strip()


def census(directory):
    seen = {}
    for path in [directory, *directory.rglob("*")]:
        info = path.lstat()
        seen[info.st_dev, info.st_ino] = info.st_blocks * 512
    fs = os.statvfs(directory)
    return {"inodes": len(seen), "allocated": sum(seen.values()),
            "free": fs.f_bfree * fs.f_frsize}


def crash_compaction(cli, probe):
    run(cli, "init", "pack")
    run(probe, "seed", "pack")
    obj = Path("pack/objects")
    inventory = Path("inventory")
    ids = [hashlib.sha256(i.to_bytes(8, "big")).hexdigest() for i in range(10_017)]
    inventory.write_text("".join(d + "\n" for d in ids))
    before = census(obj)
    # Stop a real process after the atomic publish, before all duplicate loose
    # links disappear. The observer touches no candidate data.
    published = obj / ".casfs-packs"
    with subprocess.Popen([probe, "compact", "pack"]) as p:
        observed = False
        deadline = time.monotonic() + 100
        while p.poll() is None and time.monotonic() < deadline:
            if published.exists() and any(len(f.name) == 64 for f in published.iterdir()):
                p.send_signal(signal.SIGSTOP)
                observed = True
                break
            time.sleep(.001)
        try:
            check(observed and p.poll() is None, "missed publish window")
            os.waitpid(p.pid, os.WUNTRACED)
            check(any(len(f.name) == 64 for f in obj.iterdir()), "missed partial cleanup")
        finally:
            p.kill()
            p.wait(timeout=5)
        check(p.returncode == -signal.SIGKILL, "process did not terminate by SIGKILL")
    interrupted = census(obj)
    run(probe, "verify", "pack", inventory)
    run(probe, "compact", "pack")
    run(probe, "verify", "pack", inventory)
    after = census(obj)
    print(json.dumps({"before": before, "interrupted": interrupted, "after": after}), flush=True)
    check(after["inodes"] * 20 <= before["inodes"], "less than 95% inode reduction")
    return inventory


def remote_recovery(cli, probe):
    run(cli, "init", "source")
    run(cli, "init", "receive")
    remote = Path("remote")
    remote.mkdir()
    tree = Path("tree")
    tree.mkdir()
    a = random.Random(110931).randbytes(3_000_001)
    payload = tree / "payload"
    payload.write_bytes(a)
    os.link(payload, tree / "alias")
    payload.chmod(0o640)
    parent = run(cli, "snapshot", "source", tree)
    changed = a[:131072] + b"middle insertion" + a[131072:]
    payload.write_bytes(changed)
    tip = run(probe, "delta", "source", tree, parent)
    run(probe, "push", "source", remote, parent)
    already = set(remote.glob("chunk-*"))
    run(probe, "push", "source", remote, tip)
    chunks = sorted(remote.glob("chunk-*"))
    check(chunks, "no chunks transferred")
    # Two generations share all possible bytes except the insertion. Bound
    # uploaded chunk payload versus independent uncompressed input sizes.
    wire = sum(f.stat().st_size for f in chunks)
    print(json.dumps({"chunk_bytes": wire, "logical": len(a) + len(changed)}))
    incremental = sum(f.stat().st_size for f in chunks if f not in already)
    check(2 * incremental <= len(changed), "less than 50% reuse on inserted payload")
    print(json.dumps({"incremental_chunk_bytes": incremental, "changed_bytes": len(changed)}))
    # A one-time remote mutation must prevent tip installation. Repair remote
    # bytes and retry in a fresh consumer process reusing its partial receiver.
    victim = chunks[len(chunks)//2]
    original = victim.read_bytes()
    mode = stat.S_IMODE(victim.stat().st_mode)
    victim.chmod(mode | 0o200)
    victim.write_bytes(bytes([original[0] ^ 1]) + original[1:])
    try:
        run(probe, "pull", "receive", remote, tip, expected=1)
        check(not (Path("receive/objects") / tip).exists(), "damaged tip published")
    finally:
        victim.write_bytes(original)
        victim.chmod(mode)
    run(probe, "pull", "receive", remote, tip)
    remote.rename("disconnected")
    for index, (generation, expected) in enumerate(((parent, a), (tip, changed))):
        dest = Path(f"out-{index}")
        run(cli, "checkout", "receive", generation, dest)
        left, right = dest / "payload", dest / "alias"
        check(left.read_bytes() == expected, "reconstructed bytes differ")
        check(left.samefile(right), "hardlink topology differs")
        check(stat.S_IMODE(left.stat().st_mode) == 0o640, "mode differs")


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("cli", type=Path)
    args.add_argument("probe", type=Path)
    opt = args.parse_args()
    cli, probe = opt.cli.resolve(strict=True), opt.probe.resolve(strict=True)
    previous = os.getcwd()
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        try:
            inventory = crash_compaction(cli, probe)
            remote_recovery(cli, probe)
            run(cli, "fsck", "pack", "--expect", inventory)
            run(cli, "restore", "pack", "restored")
            run(probe, "verify", "restored", inventory)
        finally:
            os.chdir(previous)


if __name__ == "__main__":
    main()
