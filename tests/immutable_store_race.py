#!/usr/bin/env python3
"""Exercise the built CAS CLI against native, independently generated files."""
import argparse
import errno
import hashlib
import json
import os
import random
import stat
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def sha(data):
    return hashlib.sha256(data).hexdigest()


def allocation(path):
    inodes = {}
    for entry in [path, *path.rglob("*")]:
        try:
            info = entry.lstat()
        except FileNotFoundError:
            continue
        inodes[info.st_dev, info.st_ino] = info.st_blocks * 512
    fs = os.statvfs(path)
    return {"named": sum(inodes.values()), "free": fs.f_bfree * fs.f_frsize,
            "device": path.stat().st_dev}


def require(condition, msg):
    if not condition:
        raise AssertionError(msg)


def audit(binary, root, seed, log):
    cas, native = root / "store", root / "native"
    native.mkdir()
    rng = random.Random(seed)
    lock = threading.Lock()

    def record(argv, code, stdout, stderr):
        with lock:
            log["commands"].append({"args": list(map(str, argv)), "exit": code,
                                    "stdout_sha256": sha(stdout), "stderr": stderr.decode(errors="replace")})

    def cli(*args, status=0):
        p = subprocess.run([binary, *args], capture_output=True, timeout=15)
        record(args, p.returncode, p.stdout, p.stderr)
        require(p.returncode == status, (args, p.returncode, p.stderr[:500]))
        return p

    cli("init", cas)
    block = os.statvfs(cas).f_bsize
    sizes = sorted({0, 1, block - 1, block, block + 1, 65535, 65536, 65537})
    fixtures = {}
    for length in sizes:
        data = rng.randbytes(length)
        digest = sha(data)
        fixtures[digest] = data
        (native / digest).write_bytes(data)
    log["fixtures"] = {key: len(value) for key, value in fixtures.items()}
    def sample():
        return {"cas": allocation(cas), "native": allocation(native), "total": allocation(root)}

    log["before"] = sample()
    snapshots = [log["before"]]
    done = threading.Event()

    def collect():
        while not done.wait(0.005):
            snapshots.append(sample())

    # Synchronize four fresh processes on their first write. Two publish
    # identical bytes, one streams a boundary case and one streams empty input.
    # Keep sampling synchronized with the worker lifetime and surface sampler errors.
    with ThreadPoolExecutor(max_workers=1) as monitor:
        sampling = monitor.submit(collect)
        try:
            for length in sizes:
                primary = next(d for d in fixtures.values() if len(d) == length)
                group = [primary, primary, fixtures[rng.choice(list(fixtures))], b""]
                rng.shuffle(group)
                barrier = threading.Barrier(len(group), timeout=10)

                def writer(spec):
                    index, data = spec
                    args = ("put", cas, "-")
                    with subprocess.Popen([binary, *args], stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as p:
                        barrier.wait()
                        for start in range(0, len(data), 173 + 209 * index):
                            fragment = data[start:start + 173 + 209 * index]
                            require(p.stdin.write(fragment) == len(fragment), "short pipe write")
                            if start == 0:
                                time.sleep(0.003)
                        p.stdin.close()
                        p.stdin = None
                        out, err = p.communicate(timeout=12)
                        record(args, p.returncode, out, err)
                        require(p.returncode == 0 and out == (sha(data) + "\n").encode(), (out, err))

                with ThreadPoolExecutor(max_workers=len(group)) as pool:
                    list(pool.map(writer, enumerate(group)))
        finally:
            done.set()
            sampling.result()
    log["after_publish"] = sample()
    snapshots.append(log["after_publish"])
    log["sampled_peak"] = {label: max(snapshots, key=lambda s: s[label]["named"])[label]
                           for label in ("cas", "native", "total")}
    log["samples"] = len(snapshots)
    log["accounting"] = ("5 ms sampling target; named inode blocks charged once per dev/ino in each "
                         "tree. Free blocks include unrelated activity on the same filesystem. "
                         "Each namespace is on the device in its sample; no separate tmpfs tier.")
    # The final named inventory is cross-checked by the offline checker.
    manifest = root / "expected"
    manifest.write_text("".join(d + "\n" for d in sorted(fixtures)))
    cli("fsck", cas, "--expect", manifest)
    def read_oracle(command, digest):
        p = subprocess.run([command, "get", cas, digest], capture_output=True, timeout=12)
        record((command, "get", cas, digest), p.returncode, p.stdout, p.stderr)
        require(p.returncode == 0 and p.stdout == (native / digest).read_bytes(),
                f"byte mismatch for {digest}")

    for digest in fixtures:
        read_oracle(binary, digest)
    # Native exclusive-create and CLI export must preserve a preexisting hardlink.
    sentinel = root / "sentinel"
    sentinel.write_bytes(b"preserve existing bytes\x00")
    alias = root / "alias"
    os.link(sentinel, alias)
    prior = alias.lstat()
    try:
        alias.open("xb").close()
    except OSError as e:
        native_errno = e.errno
    else:
        raise AssertionError("native exclusive create replaced the alias")
    target = sha(primary)
    problem = cli("get", cas, target, alias, status=2)
    require(json.loads(problem.stderr)["errno"] == native_errno == errno.EEXIST,
            problem.stderr)
    after = alias.lstat()
    require((prior.st_dev, prior.st_ino, prior.st_mode, prior.st_nlink) ==
            (after.st_dev, after.st_ino, after.st_mode, after.st_nlink), "alias changed")
    require(alias.read_bytes() == b"preserve existing bytes\x00", "sentinel changed")

    # Negative control: real CLI input and exit status, with a one-byte export loss.
    mutant = root / "truncating-cli"
    mutant.write_text("#!" + sys.executable + "\nimport subprocess,sys\n"
                      "r=subprocess.run([" + repr(str(binary)) + ",*sys.argv[1:]],stdout=subprocess.PIPE)\n"
                      "sys.stdout.buffer.write(r.stdout[:-1])\nsys.exit(r.returncode)\n")
    mutant.chmod(0o700)
    try:
        read_oracle(mutant, target)
    except AssertionError as e:
        log["mutant_rejection"] = str(e)
    else:
        raise AssertionError("truncation escaped the byte oracle")
    victim = [p for p in cas.rglob("*") if p.is_file() and p.read_bytes() == primary]
    require(len(victim) == 1, "expected exactly one loose object with victim bytes")
    obj = victim[0]
    require(not obj.stat().st_mode & 0o222, "stored bytes writable")
    obj.chmod(stat.S_IMODE(obj.stat().st_mode) | stat.S_IWUSR)
    with obj.open("r+b") as f:
        f.seek(len(primary) // 2)
        old = f.read(1)[0]
        f.seek(-1, 1)
        f.write(bytes([old ^ 1]))
        f.flush()
        os.fsync(f.fileno())
    obj.chmod(stat.S_IMODE(obj.stat().st_mode) & ~stat.S_IWUSR)
    dirty = cli("fsck", cas, "--expect", manifest, status=1)
    log["corrupt_fsck"] = dirty.stdout.decode()
    records = [json.loads(line) for line in dirty.stdout.splitlines()]
    # Match the victim in the corruption-specific record, not the clean inventory.
    require(any(rec.get("kind") == "corrupt" and rec.get("name_hex") == target.encode().hex()
                for rec in records), "checker did not identify the corrupted digest")
    log["after_corruption"] = sample()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--revision", help="commit ID recovered with git get-tar-commit-id for an archive")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    log = {"seed": args.seed, "binary_sha256": sha(binary.read_bytes()), "commands": [],
           "mountinfo": Path("/proc/self/mountinfo").read_text(),
           "revision": args.revision or subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()}
    try:
        with tempfile.TemporaryDirectory(prefix="cas-race-") as work:
            audit(binary, Path(work), args.seed, log)
    finally:
        args.receipt.write_text(json.dumps(log, indent=2) + "\n")


if __name__ == "__main__":
    main()
