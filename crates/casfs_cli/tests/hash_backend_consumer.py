#!/usr/bin/env python3
"""Compare OpenSSL EVP and portable SHA-256 consumers on an immutable Linux fixture.

Run hash_backend_consumer.py EVP_BINARY PORTABLE_BINARY --revision FULL_GIT_SHA.
The JSON receipt includes kernel mount records, content oracles and corruption
controls. Requires FUSE3 and private user/mount namespaces. Failures exit nonzero.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile

from brick_consumer import Consumer, allocation, digest

BACKENDS = ("openssl-evp", "portable-sha256")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def make_fixture(root, seed):
    root.mkdir()
    nested = root / "nested"
    nested.mkdir()
    for name, size, mode in (("empty", 0, 0o600), ("tiny", 57, 0o644), ("payload", 262201, 0o640)):
        path = nested / name
        path.write_bytes(hashlib.shake_256(seed + b"/" + name.encode()).digest(size))
        path.chmod(mode)
    payload = nested / "payload"
    os.link(payload, root / "alias")
    (root / "separate").write_bytes(payload.read_bytes())
    (root / "separate").chmod(0o640)
    os.symlink("nested/payload", root / "link")
    raw = nested / os.fsdecode(b"raw-\xff")
    raw.write_bytes(b"\0\xff\n")
    raw.chmod(0o700)
    nested.chmod(0o751)
    root.chmod(0o750)


def manifest(root):
    """Describe native v1 metadata and aliases without comparing inode numbers across trees."""
    paths = [root, *sorted(root.rglob("*"), key=lambda p: os.fsencode(p.relative_to(root)))]
    entries, primaries = {}, {}
    for path in paths:
        name = os.fsencode(path.relative_to(root)).hex()
        st = path.lstat()
        row = {"mode": stat.S_IMODE(st.st_mode)}
        if stat.S_ISREG(st.st_mode):
            row.update(kind="file", bytes=st.st_size, sha256=digest(path), nlink=st.st_nlink,
                       primary=primaries.setdefault((st.st_dev, st.st_ino), name))
        elif stat.S_ISDIR(st.st_mode):
            row.update(kind="dir")
        elif stat.S_ISLNK(st.st_mode):
            row.update(kind="symlink", target_hex=os.fsencode(os.readlink(path)).hex())
        else:
            raise ValueError(f"unexpected node type at {name}")
        entries[name] = row
    return entries


def mounted_reads(point, source, mount_id):
    original = (source / "nested/payload").read_bytes()
    reads = []
    for name, offset, size in (("alias", 0, 37), ("nested/payload", 61, 67),
                               ("separate", 65531, 4097), ("link", len(original) - 7, 13),
                               ("alias", len(original), 16)):
        fd = os.open(point / name, os.O_RDONLY)
        try:
            fdinfo = Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
            actual_id = next(int(line.split()[1]) for line in fdinfo if line.startswith("mnt_id:"))
            require(actual_id == mount_id, f"file descriptor is outside the observed mount at {name}")
            data = os.pread(fd, size, offset)
        finally:
            os.close(fd)
        require(data == original[offset:offset + size], f"pread mismatch at {name}:{offset}")
        reads.append({"path": name, "offset": offset, "requested": size,
                      "mount_id": actual_id, "returned": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    return reads


def corruption_control(consumer, store, object_id, root, receipt):
    object_path = store / "objects" / object_id
    original = object_path.read_bytes()
    require(hashlib.sha256(original).hexdigest() == object_id, "uncorrupted control was already invalid")
    changed = bytearray(original)
    changed[len(changed) // 2] ^= 1
    object_path.chmod(0o600)
    object_path.write_bytes(changed)
    output = root / "must-not-exist"
    receipt.update(requested_sha256=object_id, mutant_sha256=digest(object_path), commands={})
    for arguments in (("verify", store, object_id), ("get", store, object_id, output)):
        trial = subprocess.run([consumer.binary, *arguments], cwd=root, capture_output=True, timeout=10)
        failure = {"exit": trial.returncode, "stderr": os.fsdecode(trial.stderr), "stdout_bytes": len(trial.stdout)}
        receipt["commands"][arguments[0]] = failure
        error = json.loads(trial.stderr)
        failure["error"] = error
        require(trial.returncode > 0 and not trial.stdout and error.get("kind") == "InvalidData"
                and "object hash mismatch" in error.get("message", ""), "wrong corruption rejection")
    require(not os.path.lexists(output) and object_path.read_bytes() == changed,
            "corrupt export created an output or modified the evidence")


def compare(binaries, revision, root, report):
    source = root / "fixture"
    make_fixture(source, bytes.fromhex(report["seed"]))
    expected = manifest(source)
    report["native_manifest"] = expected
    stores, consumers, generations = {}, {}, {}
    for backend, binary in zip(BACKENDS, binaries):
        consumer = Consumer(binary, root, report)
        version = json.loads(consumer.cli("--version"))
        report["binaries"][backend] = {"path": str(binary), "sha256": digest(binary), "version": version}
        require(version.get("digest_backend") == backend and version.get("revision") == revision,
                f"wrong backend or build revision for {backend}")
        store = root / f"store-{backend}"
        consumer.cli("init", store)
        objects = {}
        report["objects"][backend] = objects
        for file in sorted((source / "nested").iterdir(), key=os.fsencode):
            object_id = consumer.cli("put", store, file)
            require(object_id == digest(file), "put digest differs from hashlib")
            verified = json.loads(consumer.cli("verify", store, object_id))
            require(verified.get("id") == object_id and verified.get("bytes") == file.stat().st_size,
                    "verify digest or length mismatch")
            objects[os.fsencode(file.name).hex()] = object_id
        generation = consumer.cli("snapshot", store, source)
        require(re.fullmatch(r"[0-9a-f]{64}", generation) and digest(store / "objects" / generation) == generation,
                "snapshot ID does not match its manifest bytes")
        report["generations"][backend] = generation
        stores[backend], consumers[backend], generations[backend] = store, consumer, generation
    require(len(set(generations.values())) == 1, "backends produced different snapshots")
    versions = report["binaries"]
    require(versions[BACKENDS[0]]["sha256"] != versions[BACKENDS[1]]["sha256"], "need two different binaries")
    require(len({v["version"]["target"] for v in versions.values()}) == 1, "build targets differ")
    for backend, producer in zip(BACKENDS, reversed(BACKENDS)):
        consumer = consumers[backend]
        case = root / backend
        case.mkdir()
        restored, checkout = case / "restored", case / "checkout"
        receipt = {"producer": producer}
        report["cross_reads"][backend] = receipt
        receipt["restore"] = json.loads(consumer.cli("restore", stores[producer], restored))
        generation = generations[producer]
        receipt["checkout"] = json.loads(consumer.cli("checkout", restored, generation, checkout))
        restored_manifest = manifest(checkout)
        if restored_manifest != expected:
            receipt["restored_manifest"] = restored_manifest
            raise ValueError("restored filesystem differs from the native manifest")
        receipt["restored_manifest_matches"] = True
        object_id = digest(source / "nested/payload")
        exported = case / "exported"
        consumer.cli("get", restored, object_id, exported)
        require(exported.read_bytes() == (source / "nested/payload").read_bytes(), "cross-backend get mismatch")
        receipt["allocation_after_restore"] = allocation(restored)
        with consumer.tier("upper", 16):
            with consumer.mounted(restored, generation, f"mount-{backend}") as (point, _):
                receipt["kernel_mount"] = report["sessions"][f"mount-{backend}"]["mount"]
                receipt["pread"] = mounted_reads(point, source, receipt["kernel_mount"]["id"])
        receipt["corruption"] = {}
        corruption_control(consumer, restored, object_id, case, receipt["corruption"])
    require(manifest(source) == expected, "source changed during the comparison")


def namespaces():
    return [os.readlink(f"/proc/self/ns/{name}") for name in ("user", "mnt")]


def isolated(evp, portable, revision, seed, directory, outer):
    current = namespaces()
    report = {"schema": "casfs.hash-backend-consumer.v1", "passed": False, "kernel": platform.release(),
              "namespaces": current, "seed": seed, "revision": revision, "commands": [], "binaries": {},
              "tiers": {}, "sessions": {}, "objects": {}, "generations": {}, "cross_reads": {}}
    try:
        require(not sys.flags.optimize and all(a != b for a, b in zip(current, json.loads(outer))),
                "private user/mount namespaces and enabled assertions required")
        compare([Path(evp), Path(portable)], revision, Path(directory), report)
        report["passed"] = True
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"
    print(json.dumps(report, sort_keys=True))
    return int(not report["passed"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evp", type=Path)
    parser.add_argument("portable", type=Path)
    parser.add_argument("--revision", required=True, help="expected full Git commit ID for both binaries")
    parser.add_argument("--seed", default="9a67d8ce180a28a0", help="hex fixture seed")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.revision) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,64}", args.seed):
        parser.error("expected a full lowercase revision and a 1..64 byte hex seed")
    runner = ("import sys;sys.path.insert(0,sys.argv[1]);"
              "from hash_backend_consumer import isolated;sys.exit(isolated(*sys.argv[2:]))")
    # The parent removes only its own directory, after the child's private mount namespace exits.
    with tempfile.TemporaryDirectory(prefix="casfs-hash-pair-") as directory:
        argv = ["unshare", "-Urnm", "--propagation", "private", sys.executable, "-B", "-c", runner,
                str(Path(__file__).resolve().parent), str(args.evp.resolve()), str(args.portable.resolve()),
                args.revision, args.seed, directory, json.dumps(namespaces())]
        child = subprocess.run(argv, capture_output=True)
    if child.stdout:
        sys.stdout.buffer.write(child.stdout)
    else:
        print(json.dumps({"schema": "casfs.hash-backend-consumer.v1", "passed": False,
                          "launcher_exit": child.returncode, "launcher_error": os.fsdecode(child.stderr)}))
    return child.returncode if child.returncode else int(not child.stdout)


if __name__ == "__main__":
    sys.exit(main())
