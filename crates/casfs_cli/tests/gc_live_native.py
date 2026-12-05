"""Measure live CAS GC against Linux tmpfs block accounting on a private capped mount."""
import argparse
import concurrent.futures
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT/"tests"), str(ROOT/"crates/casfs_fuse/examples"), str(ROOT/"crates/casfs_manager/tests")]
from hundred_mounts import mounts, command as shell
from journal_export_contract import runok
from journal_mount_contract import command, ref_tree
from mount_sessions import Sessions
from wal_frame_contract import digest, need


def disk(root):
    v = os.statvfs(root)
    df = shell("df", "-B1", "--output=avail", root)
    return dict(device=root.stat().st_dev, cap=v.f_blocks*v.f_frsize, free=v.f_bfree*v.f_frsize,
                avail=v.f_bavail*v.f_frsize, df=df, df_avail=int(df.splitlines()[-1]))


def inventory(directory):
    rows = {}
    for p in directory.iterdir():
        if len(p.name) == 64:
            s = p.stat()
            rows[p.name] = [s.st_dev, s.st_ino, s.st_size, s.st_blocks*512]
    return rows


def writers_excluded(binary, store, out):
    fd = os.open(store/"objects",os.O_DIRECTORY|os.O_RDONLY)
    def can_exclude():
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        fcntl.flock(fd,fcntl.LOCK_UN)
        return True
    producer = None
    data = b"streaming live-writer fixture"
    try:
        need(can_exclude(),"store had another writer before private put")
        producer = subprocess.Popen([binary,"put",store,"/dev/stdin"],stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        producer.stdin.write(data)
        producer.stdin.flush()
        end = time.monotonic()+5
        while can_exclude():
            need(producer.poll() is None and time.monotonic()<end,"did not observe active put lease")
            time.sleep(0.005)
        before = inventory(store/"objects")
        r = out["busy_gc"] = command(binary,"gc",store,"--apply")
        need(r["exit"] == 2 and inventory(store/"objects") == before and producer.poll() is None,
             "GC swept or succeeded during blocked streaming put")
    finally:
        os.close(fd)
        if producer is not None:
            raw,err = producer.communicate(timeout=8)
            out["writer"] = dict(pid=producer.pid,rc=producer.returncode,stdout=raw.decode(),stderr=err.decode())
    need(producer.returncode == 0 and raw.decode().strip() == digest(data),"writer did not publish the complete bytes")

def exercise(a, store, work, uppers, out):
    seed = work/"seed"
    seed.mkdir()
    data = {name:hashlib.shake_256(name.encode()).digest(size) for name,size in
            [("hot",4096),("unopened",65536),("kept",65536),("dead",2 << 20)]}
    for name,raw in data.items():
        (seed/name).write_bytes(raw)
    runok(a.binary, "init", store)
    pinned, ref = work/"pinned", work/"ref"
    pinned.mkdir()
    ref.mkdir()
    for name in ("hot","unopened"):
        os.link(seed/name,pinned/name)
    os.link(seed/"kept",ref/"kept")
    live = runok(a.binary,"snapshot",store,pinned)["stdout"].strip()
    protected = runok(a.binary,"snapshot",store,ref)["stdout"].strip()
    runok(a.binary,"publish",store,"gc-sentinel","-",protected)
    reuse = b"previously unreferenced loose payload"
    (seed/"reuse").write_bytes(reuse)
    reused_id = runok(a.binary,"put",store,seed/"reuse")["stdout"].strip()
    need(reused_id == digest(reuse),"invalid reusable loose object")
    dead = runok(a.binary,"put",store,seed/"dead")["stdout"].strip()
    need(dead == digest(data["dead"]), "wrong unreferenced payload")
    point = work/"points"
    point.mkdir()
    mount = Sessions(a.binary,store,live,point,uppers,1,mount_table=mounts,run_command=shell,evidence_root=work)
    out.update(live=live, published=protected, hashes={n:digest(b) for n,b in data.items()})
    refs = ref_tree(store)
    try:
        out["start"] = mount.start()
        objects = store/"objects"
        unknown = objects/"fixture.keep"
        unknown.write_bytes(b"unknown named store entry")
        initial_files = inventory(objects)
        for label, flags in [("dry", []), ("budget", ["--apply","--max-objects","1"]),
                             ("bad_root", ["--apply","--keep",dead])]:
            cmd = out[label] = command(a.binary,"gc",store,*flags)
            need(inventory(objects) == initial_files,"dry run or incomplete root set modified a CAS object")
            if label == "dry":
                report = json.loads(cmd["stdout"])
                need(cmd["exit"] == 0 and report["schema"] == "casfs.gc.v1" and report["applied"] is False and
                     report["deleted_objects"] == 0 and report["candidate_objects"] >= 1 and report["live_mounts"] >= 1,
                     "default GC dry run did not report the live root and unreachable data")
            else:
                need(cmd["exit"] == 2 and cmd["stderr"],"incomplete mark accepted")
        writers_excluded(a.binary,store,out)
        live_point = point/"0"
        (live_point/"reused").write_bytes(reuse)
        unsaved = b"new upper-only snapshot data"
        (live_point/"dirty").write_bytes(unsaved)
        rejected = out["expected_conflict"] = command(a.binary,"commit",live_point,uppers/"0","gc-sentinel","-")
        need(rejected["exit"] != 0 and ref_tree(store) == refs,"expected publication conflict changed reference")
        go, done = threading.Event(), threading.Event()
        def reader():
            count = 0
            overlaps = []
            with (point/"0"/"hot").open("rb",buffering=0) as stream:
                while not done.is_set():
                    t = time.monotonic_ns()
                    need(os.pread(stream.fileno(),4096,0) == data["hot"],"bad concurrent mounted read")
                    u = time.monotonic_ns()
                    count += 1
                    if len(overlaps) < 50000:
                        overlaps.append((t,u))
                    go.set()
            return count,overlaps
        out["before_objects"] = before = inventory(objects)
        out["before_fs"] = initial = disk(store)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as service:
            future = service.submit(reader)
            try:
                need(go.wait(timeout=4),"reader did not start")
                t0 = time.monotonic_ns()
                result = out["gc"] = command(a.binary, "gc", store, "--apply")
                t1 = time.monotonic_ns()
            finally:
                done.set()
            count,samples = future.result(timeout=4)
        overlap = [(s,e) for s,e in samples if t0 <= s <= e <= t1]
        out["read_evidence"] = dict(window=[t0,t1], completed=count, in_window=len(overlap), first_last=overlap[:1]+overlap[-1:])
        need(result["exit"] == 0 and overlap,"no successful GC with completed reads in its CLI time window")
        out["after_objects"] = after = inventory(objects)
        out["after_fs"] = final = disk(store)
        report = json.loads(result["stdout"])
        removed = before.keys()-after.keys()
        need(report["schema"] == "casfs.gc.v1" and report["applied"] is True and
             report["deleted_objects"] == len(removed) and report["deleted_bytes"] == sum(before[k][2] for k in removed)
             and report["deleted_allocated_bytes"] == sum(before[k][3] for k in removed) and
             unknown.read_bytes() == b"unknown named store entry","wrong deletion accounting or changed unknown entry")
        need(dead in before and before[dead][3] >= len(data["dead"]) and dead not in after,"garbage block inventory")
        need(initial["device"] == final["device"] == before[dead][0] and
             final["avail"]-initial["avail"] >= before[dead][3] and final["df_avail"]-initial["df_avail"] >= before[dead][3],
             "tmpfs net free-space change does not cover reclaimed data")
        for oid in (live,protected,*[digest(data[n]) for n in ("hot","unopened","kept")]):
            need(after[oid] == before[oid],"live or referenced object removed/replaced")
        need((point/"0"/"unopened").read_bytes() == data["unopened"] and refs == ref_tree(store),
             "unopened live file or refs changed")
        need(reused_id in before and reused_id not in after and (live_point/"reused").read_bytes()==reuse
             and (live_point/"dirty").read_bytes()==unsaved,"sweep lost live dirty/reused bytes")
        published = out["post_gc_commit"] = runok(a.binary,"commit",live_point,uppers/"0","gc-result","-")
        need((objects/reused_id).read_bytes()==reuse and (objects/digest(unsaved)).read_bytes()==unsaved,
             "successful commit did not republish verified regular bytes")
        generation = json.loads(runok(a.binary,"ref",store,"gc-result")["stdout"])["root"]
        checkout = work/"result-tree"
        runok(a.binary,"checkout",store,generation,checkout)
        need((checkout/"reused").read_bytes()==reuse and (checkout/"dirty").read_bytes()==unsaved,
             "fresh checkout lost post-sweep bytes")
        out["dirty_cache_pre_sweep"] = digest(unsaved) in before
        out["dirty_cache_swept"] = digest(unsaved) in before and digest(unsaved) not in after
        out["live_after"] = mount.live()
    finally:
        out["cleanup"] = mount.stop()
    clean, = out["cleanup"]
    need(clean["rc"] == 0 and not clean["error"] and clean["residual_mount"] is False and type(clean["upper_entries"]) is int and clean["upper_entries"] == 0,
         "mount cleanup incomplete")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("binary","store-mount","upper-parent"):
        p.add_argument("--"+key,type=Path,required=True)
    a = p.parse_args()
    a.binary = a.binary.resolve(strict=True)
    root = a.store_mount.resolve(strict=True)
    out = dict(schema="casfs.gc-live-native.v1", passed=False, binary_sha256=digest(a.binary.read_bytes()))
    store = work = uppers = None
    try:
        mounted = out["store_mount"] = mounts().get(str(root))
        need(mounted and mounted["filesystem"] == "tmpfs" and not any(root.iterdir())
             and root.stat().st_dev != a.upper_parent.stat().st_dev and 16 << 20 <= disk(root)["cap"] <= 256 << 20,
             "requires separate fresh capped 16–256 MiB tmpfs mount for isolated store accounting")
        need(shell("stat","-f","-c","%T",a.upper_parent) == "tmpfs","upper parent must be tmpfs")
        store = Path(tempfile.mkdtemp(prefix="gc-store-",dir=root))
        work = Path(tempfile.mkdtemp(prefix="gc-work-"))
        uppers = Path(tempfile.mkdtemp(prefix="gc-upper-",dir=a.upper_parent))
        exercise(a,store,work,uppers,out)
        out["passed"] = True
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        out["error"] = str(exc)
    finally:
        paths = [p for p in (store,work,uppers) if p]
        if all(not any(Path(m)==p or p in Path(m).parents for m in mounts()) for p in paths) and all(
                r["rc"] is not None for r in out.get("cleanup",[])):
            for path in paths:
                shutil.rmtree(path)
        out["workspace_removed"] = len(paths)==3 and all(not p.exists() for p in paths)
    print(json.dumps(out,sort_keys=True))
    return 0 if out["passed"] and out["workspace_removed"] else 1


if __name__ == "__main__":
    sys.exit(main())
