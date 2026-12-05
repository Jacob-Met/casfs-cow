#!/usr/bin/env python3
"""Real tmpfs census calibration, including process-owned and mapping-only inodes."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

from allocation_census import census, owner


def fixture_child(root):
    path = root / "process-held"
    path.write_bytes(b"h" * 8192)
    fd = os.open(path, os.O_RDONLY)
    alias = os.dup(fd)
    path.unlink()
    print(json.dumps({"ino": os.fstat(fd).st_ino, "fds": [fd, alias]}), flush=True)
    assert input() == "map"
    name = root / "mapping-only"
    name.write_bytes(b"m" * 4096)
    mapped = os.open(name, os.O_RDONLY)
    info = os.fstat(mapped)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
                          ctypes.c_int, ctypes.c_long]
    libc.mmap.restype = ctypes.c_void_p
    address = libc.mmap(None, info.st_size, 1, 1, mapped, 0)
    if address == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_errno(), "mmap")
    name.unlink()
    os.close(mapped)
    print(json.dumps({"ino": info.st_ino, "allocated": info.st_blocks * 512}), flush=True)
    assert input() == "release"
    os.close(alias)
    os.close(fd)
    assert libc.munmap(ctypes.c_void_p(address), ctypes.c_size_t(info.st_size)) == 0
    print("released", flush=True)
    assert input() == "exit"


def actual(root):
    src = root / "lower"
    src.write_bytes(b"x" * 8192)
    os.link(src, root / "alias")
    shutil.copyfile(src, root / "copy")
    sparse = root / "sparse"
    with sparse.open("wb") as out:
        out.seek(1024 * 1024)
        out.write(b"S")
    (root / "link").symlink_to("/dev/null")
    source = os.open(src, os.O_RDONLY)
    duplicate = os.dup(source)
    proc = subprocess.Popen([sys.executable, "-B", __file__, "--child", root],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    def command(line):
        proc.stdin.write(line + "\n")
        proc.stdin.flush()
        return proc.stdout.readline().strip()
    token = owner(proc.pid)
    def sample(**options):
        return census({"owned": root}, owned_fds=(source, duplicate), **options)
    def by_ino(snapshot, number):
        return [r for r in snapshot["files"] if r["ino"] == number and stat.S_ISREG(r["mode"])]
    try:
        held = json.loads(proc.stdout.readline())
        absent = sample()
        assert absent["filesystems"][0]["residual_bytes"] == 8192 and not absent["point_reconciled"], absent
        def inspect(pins):
            fd = pins[source]
            return {"ino": os.fstat(fd).st_ino, "sha256": hashlib.sha256(os.pread(fd, 8192, 0)).hexdigest()}
        before = sample(owners=[token], verify=inspect)
        assert before["point_reconciled"], before["gaps"]
        assert before["duration_ns"] > 0 and not before["peak_bound"]
        h, = by_ino(before, held["ino"])
        assert not h["paths"] and h["links"] == 0 and h["allocated_bytes"] == 8192
        assert sorted(row[-1] for row in h["fds"]) == sorted(held["fds"])
        row, = by_ino(before, src.stat().st_ino)
        assert len(row["paths"]) == 2 and len(row["fds"]) == 2
        assert row["allocated_bytes"] == (root / "copy").stat().st_blocks * 512
        assert by_ino(before, (root / "copy").stat().st_ino)[0]["ino"] != row["ino"]
        assert before["verification"] == {"ino": row["ino"], "sha256": hashlib.sha256(src.read_bytes()).hexdigest()}
        sp, = by_ino(before, sparse.stat().st_ino)
        assert sp["allocated_bytes"] < sp["size"] and sp["allocated_bytes"] > 0
        assert before["sharing_credit_bytes"] == 0
        stale = sample(owners=[(token[0], token[1] + 1)])
        assert any(g["kind"] == "owner_unbound" for g in stale["gaps"])
        m = json.loads(command("map"))
        mapped = sample(owners=[token])
        rows = by_ino(mapped, m["ino"])
        if rows:
            assert len(rows) == 1 and rows[0]["maps"] and not rows[0]["fds"] and not rows[0]["paths"]
            assert mapped["point_reconciled"] and mapped["filesystems"][0]["residual_bytes"] == 0
        else:
            assert any(g["kind"] == "mapping_without_stat" and g["location"][-1] == m["ino"]
                       for g in mapped["gaps"])
            assert not mapped["point_reconciled"]
            assert mapped["filesystems"][0]["residual_bytes"] == m["allocated"]
        assert command("release") == "released"
        after = sample(owners=[token])
        assert after["point_reconciled"] and not by_ino(after, held["ino"])
        assert not by_ino(after, m["ino"])
        used = lambda phase: phase["filesystems"][0]["after"]["used_bytes"]
        assert used(mapped) - used(after) == h["allocated_bytes"] + m["allocated"]
        proc.stdin.write("exit\n")
        proc.stdin.flush()
        assert proc.wait(timeout=5) == 0
        gone = sample(owners=[token])
        assert any(g["kind"] == "owner_unbound" for g in gone["gaps"])
        def interrupt(pins):
            with (root / "copy").open("ab") as out:
                out.write(b"c")
        changing = sample(verify=interrupt)
        assert not changing["point_reconciled"] and any(g["kind"]=="inventory_changed_between_passes" for g in changing["gaps"])
        return {"schema": "casfs.allocation-census-smoke.v1", "ok": True, "held": held, "mapping": m,
                "phases": {"owner_omitted": absent, "owned": before, "stale_token": stale,
                           "mapping_only": mapped, "closed": after, "owner_exited": gone, "mutation": changing}}
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(duplicate)
        os.close(source)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--child":
        fixture_child(Path(sys.argv[2]))
        return
    if os.environ.get("CASFS_CENSUS_PRIVATE") != "1":
        os.execvpe("unshare", ["unshare", "-Urnm", "--propagation", "private", sys.executable,
                              "-B", os.path.abspath(__file__)], dict(os.environ, CASFS_CENSUS_PRIVATE="1"))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0700,size=8m", "census", root], check=True)
        try:
            report = actual(root)
            summary = {name: {"point_reconciled": phase["point_reconciled"],
                              "regular_bytes": phase["filesystems"][0]["regular_bytes"],
                              "used_bytes": phase["filesystems"][0]["after"]["used_bytes"],
                              "residual_bytes": phase["filesystems"][0]["residual_bytes"],
                              "gaps": sorted({g["kind"] for g in phase["gaps"]})}
                       for name, phase in report["phases"].items()}
            print(json.dumps({"schema": "casfs.census-control-summary.v1", "phases": summary}))
            print(json.dumps(report, sort_keys=True))
        finally:
            subprocess.run(["umount", root], check=True)


if __name__ == "__main__":
    main()
