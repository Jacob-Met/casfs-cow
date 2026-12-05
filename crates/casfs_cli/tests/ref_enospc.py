#!/usr/bin/env python3
"""Real ENOSPC and journal replay in an explicitly capped private tmpfs."""
import errno
import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import tempfile

CAP = 8 * 1024 * 1024


def mount_record(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fields = Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
        ident = next(line.split()[1] for line in fields if line.startswith("mnt_id:"))
    finally:
        os.close(fd)
    return next(line for line in Path("/proc/self/mountinfo").read_text().splitlines()
                if line.split()[0] == ident)


def stats(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if ctypes.CDLL(None, use_errno=True).syncfs(fd) != 0:
            raise OSError(ctypes.get_errno(), "syncfs during tier measurement")
    finally:
        os.close(fd)
    seen = set()
    data_blocks = total_blocks = 0
    device = path.stat().st_dev
    for entry in [path, *path.rglob("*")]:
        st = entry.lstat()
        key = (st.st_dev, st.st_ino)
        if st.st_dev == device and key not in seen:
            seen.add(key)
            total_blocks += st.st_blocks
            if stat.S_ISREG(st.st_mode):
                data_blocks += st.st_blocks
    v = os.statvfs(path)
    return {"mountinfo": mount_record(path), "owned_blocks_bytes": total_blocks * 512,
            "regular_blocks_bytes": data_blocks * 512, "unique_inodes": len(seen),
            "tier_capacity": v.f_blocks * v.f_frsize, "tier_free": v.f_bavail * v.f_frsize}


def verified_cap(ram, source):
    rec = mount_record(ram)
    left, right = rec.split(" - ", 1)
    fields = left.split()
    cap = os.statvfs(ram).f_blocks * os.statvfs(ram).f_frsize
    if (fields[4] != str(ram) or right.split()[:2] != ["tmpfs", source] or
            not 0 < cap <= CAP or any(x.startswith(("shared:", "master:")) for x in fields[6:]) or
            os.readlink("/proc/self/ns/mnt") == os.environ["CASFS_ENOSPC_PARENT_NS"]):
        raise RuntimeError("mount is not the private capped qualification filesystem")
    return cap


def fill_private(ram, owned):
    cap = verified_cap(ram, "casfs-enospc")
    if owned.parent != ram or owned.stat().st_dev != ram.stat().st_dev:
        raise RuntimeError("filler must be owned by this run on the verified target")
    filler = owned / "filler"
    total = 0
    with filler.open("xb", buffering=0) as out:
        while total <= cap:
            try:
                n = out.write(b"Z" * 65536)
            except OSError as e:
                if e.errno != errno.ENOSPC:
                    raise
                os.fsync(out.fileno())
                return filler, total, e.errno
            if not n:
                raise RuntimeError("zero-byte filler write without ENOSPC")
            total += n
    raise RuntimeError("no physical ENOSPC on bounded tmpfs")


def compare_checkout(native, checkout):
    # Independent Linux data and lstat observations, including inode equivalence.
    if sorted(p.name for p in native.iterdir()) != sorted(p.name for p in checkout.iterdir()):
        raise RuntimeError("recovered checkout names differ")
    names = sorted(p.name for p in native.iterdir())
    groups = []
    for root in (native, checkout):
        rows = [root.joinpath(name).lstat() for name in names]
        groups.append([[names[j] for j, other in enumerate(rows)
                        if os.path.samestat(entry, other)] for entry in rows])
    if groups[0] != groups[1]:
        raise RuntimeError("recovered hard-link topology differs from native")
    facts = []
    if native.stat().st_mode != checkout.stat().st_mode:
        raise RuntimeError("recovered root mode differs")
    for name in names:
        original, actual = native / name, checkout / name
        a, b = original.lstat(), actual.lstat()
        if (a.st_mode, a.st_nlink) != (b.st_mode, b.st_nlink):
            raise RuntimeError(f"recovered lstat differs for {name!r}")
        if stat.S_ISLNK(a.st_mode):
            expected_bytes = os.readlink(os.fsencode(original))
            actual_bytes = os.readlink(os.fsencode(actual))
        else:
            expected_bytes = original.read_bytes()
            actual_bytes = actual.read_bytes()
        if expected_bytes != actual_bytes:
            raise RuntimeError(f"recovered bytes differ for {name!r}")
        facts.append({"name_hex": os.fsencode(name).hex(), "mode": a.st_mode, "nlink": a.st_nlink,
                      "native_inode": a.st_ino, "restored_inode": b.st_ino,
                      "sha256": hashlib.sha256(actual_bytes).hexdigest()})
    return facts


def qualify(binary, root, owned, ram, measure):
    log = []
    temp = root / "tmp"
    temp.mkdir(mode=0o700)
    child_env = dict(os.environ, TMPDIR=str(temp))
    def call(*args, rc=0):
        argv = [str(binary), *map(str, args)]
        result = subprocess.run(argv, text=True, capture_output=True, timeout=30, env=child_env)
        log.append({"argv": argv, "rc": result.returncode, "out": result.stdout.strip(),
                    "err": result.stderr.strip()})
        if result.returncode != rc:
            raise RuntimeError(json.dumps(log[-1]))
        return result.stdout.strip() if rc == 0 else result.stderr.strip()

    evidence = {"commands": log, "TMPDIR": str(temp)}
    tree = root / "tree"
    tree.mkdir()
    primary = tree / "file"
    fixture = root / "retry-payload"
    store = owned / "store"
    call("init", store)
    primary.write_bytes(b"base")
    os.chmod(primary, 0o640)
    os.link(primary, tree / "alias")
    old = call("snapshot", store, tree)
    primary.write_bytes(b"next")
    (tree / "same-bytes").write_bytes(b"next")
    os.chmod(tree / "same-bytes", 0o600)
    os.symlink(b"file", os.fsencode(tree) + b"/link-\xff")
    new = call("snapshot", store, tree)
    call("publish", store, "main", "-", old)
    fixture.write_bytes(hashlib.shake_256(b"casfs real ENOSPC").digest(65536))
    required = hashlib.sha256(fixture.read_bytes()).hexdigest()
    rd, wr = os.pipe()
    env = dict(child_env, CASFS_TEST_BARRIER="JOURNAL_SEALED", CASFS_TEST_BARRIER_FD=str(wr))
    argv = [str(binary), "publish", str(store), "main", old, new]
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env=env, pass_fds=(wr,))
    os.close(wr)
    try:
        with os.fdopen(rd, "rb", buffering=0) as receipt:
            if not select.select([receipt], [], [], 15)[0] or receipt.readline() != b"JOURNAL_SEALED\n":
                raise RuntimeError("publisher did not report durable decision")
        stopped, status = os.waitpid(proc.pid, os.WUNTRACED)
        if stopped != proc.pid or not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != signal.SIGSTOP:
            raise RuntimeError("publisher did not enter barrier stop")
        filler, written, physical_errno = fill_private(ram, owned)
        evidence["peak"] = measure()
        if json.loads(call("put", store, fixture, rc=2))["errno"] != errno.ENOSPC:
            raise RuntimeError("CAS did not propagate ENOSPC")
        if (store / "objects" / required).exists():
            raise RuntimeError("failed CAS put exposed a partial object")
        proc.send_signal(signal.SIGCONT)
        out, err = proc.communicate(timeout=20)
        log.append({"argv": argv, "rc": proc.returncode, "out": out.strip(), "err": err.strip()})
        if proc.returncode != 2 or json.loads(err)["errno"] != errno.ENOSPC:
            raise RuntimeError("mirror publication did not propagate ENOSPC: " + str(log[-1]))
        mirror = store / "refs" / "main"
        if mirror.read_text() != old + "\n":
            raise RuntimeError("failed mirror publication replaced previous complete ref")
        filler.unlink()
        evidence["after_free"] = measure()
        result = json.loads(call("recover", store, "main"))
        if result["root"] != new or not result["repaired"] or mirror.read_text() != new + "\n":
            raise RuntimeError("sealed decision did not roll forward")
        again = json.loads(call("recover", store, "main"))
        if again["repaired"] or again["truncated_bytes"] or again["root"] != new:
            raise RuntimeError("recovery was not idempotent")
        checkout = root / "recovered"
        call("checkout", store, result["root"], checkout)
        evidence["checkout"] = compare_checkout(tree, checkout)
        if call("put", store, fixture) != required:
            raise RuntimeError("CAS retry failed after freeing owned filler")
        restored = root / "retrieved"
        call("get", store, required, restored)
        if restored.read_bytes() != fixture.read_bytes():
            raise RuntimeError("retried object readback differs from native bytes")
        evidence.update(filler_bytes=written, physical_errno=physical_errno, fixture_sha256=required,
                        old=old, new=new, after_recovery=measure())
        return evidence
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

@contextlib.contextmanager
def capped(base, name):
    path = base / name
    path.mkdir(mode=0o700)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=8m,mode=0700,nodev,nosuid",
                    name, str(path)], check=True)
    try:
        verified_cap(path, name)
        yield path
    finally:
        subprocess.run(["umount", str(path)], check=True)


def main(binary):
    with tempfile.TemporaryDirectory(prefix="casfs-enospc-", dir="/tmp") as temp:
        root = Path(temp)
        with capped(root, "casfs-enospc") as ram, capped(root, "casfs-fixtures") as fixture_tier:
            if ram.stat().st_dev == fixture_tier.stat().st_dev:
                raise RuntimeError("data tiers share one filesystem")
            def measure():
                return {"cas_and_ref": stats(ram), "fixtures_and_tmp": stats(fixture_tier)}
            before = measure()
            with tempfile.TemporaryDirectory(dir=ram) as cas_owned, \
                 tempfile.TemporaryDirectory(dir=fixture_tier) as fixtures:
                evidence = qualify(binary, Path(fixtures), Path(cas_owned), ram, measure)
            evidence["before"] = before
            evidence["after_cleanup"] = measure()
            for tier, initial in before.items():
                final = evidence["after_cleanup"][tier]
                if (initial["owned_blocks_bytes"], initial["tier_free"]) != (final["owned_blocks_bytes"], final["tier_free"]):
                    raise RuntimeError(f"{tier} retained allocation after owned cleanup")
            evidence["revision"] = subprocess.check_output(
                ["git", "-C", str(Path(__file__).resolve().parent), "rev-parse", "HEAD"], text=True
            ).strip()
            print(json.dumps(evidence))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 ref_enospc.py /path/to/casfs")
    binary = os.path.abspath(sys.argv[1])
    if "CASFS_ENOSPC_PARENT_NS" not in os.environ:
        env = dict(os.environ, CASFS_ENOSPC_PARENT_NS=os.readlink("/proc/self/ns/mnt"))
        os.execvpe("unshare", ["unshare", "-Urnm", "--propagation", "private", sys.executable,
                              os.path.abspath(__file__), binary], env)
    main(binary)
