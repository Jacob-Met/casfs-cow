"""Replay the bounded author-produced post-fsync recovery receipt using retained opaque WAL bytes."""
import argparse
import json
from pathlib import Path
import re
import stat
import sys

from journal_mount_replay import cmd, decode, files, mountinfo_rw, same, sha, subset
from logical_tree_report_contract import load, need


DATA = b"acknowledged journal bytes\x00\xff"
PENDING_BYTES = len(b"uninstalled synthetic proposal")
SCOPE = "SIGKILL after successful fsync; synthetic leftover staging file; no mid-request or power-loss qualification"


def lifecycle(session, argv, identity, expected_events, seq, size):
    same(session["argv"], argv, "wrong daemon argv")
    logs = [load(line) for line in session["stdout"].splitlines() if line.strip()]
    events = [e for e in logs if e.get("schema") == "casfs.journal.mount.v1"]
    same([e["event"] for e in events], expected_events, "lifecycle events")
    ready = session["ready"]
    same(ready, events[0], "separate ready receipt")
    need(re.fullmatch(r"casfs-cow:[0-9a-f]{32}", ready["source"]) and type(ready["pid"]) is int and ready["pid"]>0
         and type(ready["mount_id"]) is int and ready["mount_id"]>0, "missing mount identity")
    for e in events:
        subset(e, dict(identity, source=ready["source"], pid=ready["pid"], mount_id=ready["mount_id"],
                       repaired_tail_bytes=0, fenced=False, last_seq=seq, valid_bytes=size,
                       durability_scope="daemon-acknowledged-operations"))
    return ready


def project(records):
    need([r["tag"] for r in records] in ([2], [2,3]), "unexpected fixture transactions")
    first = records[0]
    subset(first, dict(offset=0, prior=4, data_hex=DATA.hex()))
    need(first["ino"]>1 and first["mtime"]==first["ctime"], "invalid regular write state")
    state = bytearray(b"base")
    state[:len(DATA)] = bytes.fromhex(first["data_hex"])
    if len(records) == 2:
        attr = records[1]
        subset(attr, dict(ino=first["ino"], prior=len(state), size=len(DATA), mode=first["mode"]))
        need(attr["flags"]&1 and (attr["flags"]&4 or attr["atime"]==first["atime"]), "missing truncate or invalid atime")
        del state[attr["size"]:]
    return bytes(state)


def replay(data, revision, binary_sha, out):
    r = load(data)
    out.update(author_passed=r.get("passed"), author_error=r.get("error"))
    subset(r, dict(schema="casfs.journal-reap-smoke.v1", passed=True, synthetic_pending=True, scope=SCOPE,
                   binary_sha256=binary_sha, residual_mount=None, workspace_removed=True))
    need(re.fullmatch("[0-9a-f]{40}",revision) and re.fullmatch("[0-9a-f]{64}",binary_sha), "build identity")
    subset(r["version"], dict(revision=revision))
    wal = bytes.fromhex(r["wal_hex"])
    ws, ep, base, records = decode(wal)
    recovered = project(records)
    need(bytes.fromhex(r["recovered_data_hex"])==recovered==DATA, "recovered payload disagrees with sealed WAL")
    inventory = r["wal_before"]
    need(set(inventory)=={"wal.lock","wal.log"}, "missing named WAL inventory")
    for k, expected in files(wal).items():
        item = inventory[k]
        subset(item, expected)
        need(stat.S_ISREG(item["mode"]) and item["inode"]>0 and isinstance(item["mtime_ns"],int), "WAL metadata")
    need(inventory["wal.lock"]["inode"]!=inventory["wal.log"]["inode"], "same inode for WAL and lock")
    same(inventory, r["wal_after_reap"], "WAL or lock inventory changed across reap")
    dead, resume = r["killed"], r["resumed"]
    need(len(dead["argv"])==7, "new mount argv")
    binary, verb, store, cli_base, point, old, jd = dead["argv"]
    root, ram = Path(point).parent, Path(old).parent
    need(all(Path(p).is_absolute() for p in (binary,point,old)) and root!=ram and verb=="journal-mount-new"
         and cli_base==base and [store,point,jd,old]==list(map(str,[root/"store",root/"mount",root/"wal",ram/"old"])),
         "new workspace identity")
    identity = dict(workspace=ws, epoch=ep, base_generation=base)
    a = lifecycle(dead, dead["argv"], identity, ["ready"], 0, 84)
    same(dead["exit"],-9,"death exit status")
    kernel = mountinfo_rw(dead["mountinfo_before"], point)
    subset(kernel, dict(id=a["mount_id"],source=a["source"],filesystem="fuse.casfs-cow"))
    if dead["mountinfo_after"] is not None:
        same(mountinfo_rw(dead["mountinfo_after"],point),kernel,"unexpected residual mount identity")
    args = [binary,"journal-mount-resume",store,base,point,str(ram/"fresh"),jd,"--workspace",ws,"--epoch",ep]
    b = lifecycle(resume, args, identity, ["ready","stopped"],len(records),len(wal))
    need(b["source"]!=a["source"] and resume["exit"]==0,"unclean or reused session")
    subset(r["pending"], dict(mode=stat.S_IFREG|0o600,links=1,bytes=PENDING_BYTES))
    need(len(r["commands"])==2 and "cleanup_reap" not in r,"unexpected fallback cleanup")
    reap, unmount = r["commands"]
    subset(load(cmd(reap,[binary,"reap",point,old],0)),dict(schema="casfs.reap.v1",changed=True,
           mount_id=a["mount_id"],initial_generation=base))
    subset(load(cmd(unmount,[binary,"unmount",point],0)),dict(schema="casfs.mount.lifecycle.v1",state="unmounted"))
    out.update(replay_passed=True, revision=revision, binary_sha256=binary_sha, base=base,
               workspace=ws, epoch=ep, first_mount_id=a["mount_id"], resumed_mount_id=b["mount_id"],
               killed_exit=-9, resumed_exit=0, sealed_records=len(records),wal_bytes=len(wal),wal_sha256=sha(wal),
               recovered_bytes=len(recovered),recovered_sha256=sha(recovered),synthetic_pending_bytes=PENDING_BYTES,
               wal_inventory_match_across_reap=True, residual_mount=None, workspace_removed=True,
               author_only_checks=["fsync before kill","old and fresh upper emptiness","WAL inventory after resume",
                                   "kernel mount presence at resume"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("frame", type=Path)
    for flag in ("sha256","revision","binary-sha256"):
        p.add_argument("--"+flag,required=True)
    a = p.parse_args()
    out = dict(replay_passed=False, scope="Offline decoding and comparison of an author-generated bounded recovery report.")
    try:
        with a.frame.open("rb") as f:
            data = f.read((1<<20)+1)
        need(len(data)<=1<<20 and sha(data)==a.sha256,"raw frame size or SHA256 mismatch")
        out["frame_sha256"] = a.sha256
        replay(data,a.revision,a.binary_sha256,out)
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError) as error:
        out["error"]=str(error)
    print(json.dumps(out,sort_keys=True))
    return 0 if out["replay_passed"] else 1


if __name__=="__main__":
    sys.exit(main())
