"""Offline JED1 namespace and inode replay plus independent V1 bytes for the bounded rename fixture."""
import argparse
from copy import deepcopy
import errno
import json
from pathlib import Path
import re
import struct
import sys

from journal_mount_replay import Cursor, body_record, cleanup, cmd, crc, files, mountinfo_rw, same, sha, subset
from logical_tree_report_contract import load, need


T, S, C = b"left/tmp-\xff", b"left/save-\xfe", b"right/in-\xfd"
O, M, A, H = b"right/old", b"left/victim", b"left/alias", b"right/third"
DATA, OLD, LINKED = b"new version\0", b"displaced", b"linked victim"
STEPS = [
    ("same_inode", M, A, 0, 0), ("occupied_alias", M, A, 1, errno.EEXIST),
    ("occupied_other", T, M, 1, errno.EEXIST), ("directory", b"left", b"renamed-dir", 0, errno.EOPNOTSUPP),
    ("symlink", b"ptr", b"renamed-link", 0, errno.EOPNOTSUPP), ("symlink_victim", T, b"ptr", 0, errno.EOPNOTSUPP),
    ("exchange", T, M, 2, errno.EOPNOTSUPP), ("save", T, S, 0, 0), ("cross", S, C, 1, 0),
    ("replace_orphan", C, O, 0, 0), ("replace_linked", O, M, 0, 0)]


def component(value):
    need(1 <= len(value) <= 255 and value not in (b".", b"..") and b"\x00" not in value and b"/" not in value,
         "noncanonical component")
    return value


def parse(raw):
    c = Cursor(raw)
    need(c.take(16) == b"CASFSUW1\x00\x01"+bytes(6), "WAL identity")
    ws, ep, base = c.take(16), c.take(16), c.take(32)
    need(c.num(4) == crc(raw[:80]), "WAL header CRC")
    frames = []
    while c.pos < len(raw):
        start = c.pos
        need(c.take(8) == b"UWT1\x01\x01\x00\x00" and c.take(16) == ep, "record identity")
        seq, size = c.num(8), c.num(4)
        need(seq == len(frames)+1 and 0 < size <= 1<<20 and c.num(4) == crc(raw[start:start+36]), "WAL record header")
        body = c.take(size)
        need(c.take(4) == b"UWS1" and c.num(8) == seq and c.num(4) == size, "WAL trailer")
        end = c.pos
        need(c.num(4) == crc(raw[start:end]), "WAL frame CRC")
        if body[:5] == b"JED1\x04":
            d = Cursor(body[5:])
            ino, src_parent, dst_parent, victim = [d.num(8) for _ in range(4)]
            flags, detach, move = d.num(1), d.num(8, True), d.num(8, True)
            src, dst = [component(d.take(d.num(2))) for _ in range(2)]
            need(size == 58+len(src)+len(dst) and d.pos == len(d.raw) and min(ino, src_parent, dst_parent)>0 and
                 flags in (0, 1) and victim != ino and (victim or detach == 0) and not (victim and flags), "rename fields")
            row = dict(tag=4, ino=ino, src_parent=src_parent, dst_parent=dst_parent, victim=victim, flags=flags,
                       detach=detach, move=move, src=src, dst=dst)
        else:
            row = body_record(body, seq)
        frames.append((c.pos, row))
    return ws.hex(), ep.hex(), base.hex(), frames


def manifest(exported):
    def string(v):
        return struct.pack(">I", len(v))+v
    def reg(mode, data):
        return struct.pack(">BH", 2, mode)+bytes.fromhex(sha(data))
    directory = struct.pack(">BH", 1, 0o750)
    alias = struct.pack(">BQ", 4, 1)  # first family occurrence is left/alias, index 1
    rows = {b"left":directory, b"right":directory, b"ptr":struct.pack(">BH", 3, 0o777)+string(b"left/victim"),
            A:reg(0o640, LINKED), M:reg(0o640, DATA) if exported else alias, H:alias}
    if not exported:
        rows[O] = reg(0o660, OLD)
    return b"CASFSM\0\1"+struct.pack(">HQ", 0o751,len(rows))+b"".join(string(k)+rows[k] for k in sorted(rows))


class Projection:
    def __init__(self, initial):
        self.names = {}
        self.inodes = {}
        for key, st in initial.items():
            n, ino = bytes.fromhex(key), st["ino"]
            self.names[n] = ino
            need(ino>0, "bad observed inode")
            same(self.inodes.setdefault(ino, deepcopy(st)), st, "inconsistent aliases")
        need(set(self.names) == {b"", b"left", b"right", b"ptr", O, M, A, H}, "base bindings")
        need(len(set(self.names.values())) == 6 and self.names[M] == self.names[A] == self.names[H], "base alias groups")
        for n, d, mode, links in ((M, LINKED, 0o640, 3), (O, OLD, 0o660, 1)):
            subset(self.inodes[self.names[n]], dict(kind="regular", data=d.hex(), mode=mode, links=links, size=len(d)))
        for n, mode in ((b"", 0o751), (b"left", 0o750), (b"right", 0o750)):
            subset(self.inodes[self.names[n]], dict(kind="directory", mode=mode))
        subset(self.inodes[self.names[b"ptr"]], dict(kind="symlink", target=b"left/victim".hex()))
        self.parents = {ino:n for n,ino in self.names.items() if self.inodes[ino]["kind"] == "directory"}
        self.orphan = self.names[O]

    def directory_name(self, parent, component):
        p = self.parents[parent]
        return p+b"/"+component if p else component

    def apply(self, r):
        ino, tag = r["ino"], r["tag"]
        if tag == 1:
            name = self.directory_name(r["parent"], bytes.fromhex(r["name_hex"]))
            need(ino not in self.inodes and name == T and name not in self.names, "temporary create binding")
            self.names[name] = ino
            t = r["now"]
            self.inodes[ino] = dict(kind="regular", ino=ino, mode=r["mode"], size=0, links=1, atime=t, mtime=t, ctime=t, data="")
            self.inodes[r["parent"]].update(mtime=t, ctime=t)
            return
        state = self.inodes[ino]
        need(state["kind"] == "regular", "redo requires regular inode")
        if tag == 4:
            src = self.directory_name(r["src_parent"], r["src"])
            dst = self.directory_name(r["dst_parent"], r["dst"])
            need(self.names[src] == ino and self.names.get(dst, 0) == r["victim"] and src != dst, "rename preimage binding")
            if r["victim"]:
                old = self.inodes[self.names[dst]]
                need(old["links"]>0 and old["kind"]=="regular", "invalid replaced inode")
                old.update(links=old["links"]-1, ctime=r["detach"])
            del self.names[src]
            self.names[dst] = ino
            state["ctime"] = r["move"]
            for parent in {r["src_parent"], r["dst_parent"]}:
                self.inodes[parent].update(mtime=r["move"], ctime=r["move"])
            return
        data = bytes.fromhex(state["data"])
        need(len(data)==r["prior"]==state["size"], "wrong regular preimage")
        if tag == 2:
            pos, payload = r["offset"], bytes.fromhex(r["data_hex"])
            need(pos+len(payload)<=4096 and r["mode"] == state["mode"] and r["atime"] == state["atime"] and
                 r["mtime"] == r["ctime"], "invalid write effects")
            data = data[:pos]+bytes(max(0,pos-len(data)))+payload+data[pos+len(payload):]
        else:
            flags, size = r["flags"], r["size"]
            need(size<=4096 and (flags&1 or len(data)==size) and (flags&2 or state["mode"]==r["mode"]) and
                 (flags&4 or state["atime"]==r["atime"]) and (flags&9 or state["mtime"]==r["mtime"]), "unselected setattr")
            data = data[:size]+bytes(max(0,size-len(data)))
        state.update(data=data.hex(), size=len(data), **{k:r[k] for k in ("mode","atime","mtime","ctime")})

    def names_view(self):
        return {n.hex():self.inodes[ino] for n,ino in self.names.items()}

def verify_edits(probe, raw, frames, refs):
    subset(probe, dict(passed=True))
    first = probe["initial"]
    need(isinstance(refs,dict) and any(r.get("sha256") for r in refs.values()), "missing seeded reference inventory")
    model = Projection(first["names"])
    at = 0
    def compare(capture, has_fd):
        nonlocal at
        end = capture["wal"]["wal.log"]["bytes"]
        need(84 <= end <= len(raw) and end >= (frames[at-1][0] if at else 84), "nonmonotonic observation")
        start = at
        while at < len(frames) and frames[at][0] <= end:
            model.apply(frames[at][1])
            at += 1
        need(end == (frames[at-1][0] if at else 84), "capture inside frame")
        subset(capture, dict(wal=files(raw[:end]), names=model.names_view(), refs=refs,
                             held=model.inodes[model.orphan] if has_fd else None))
        return [r for _,r in frames[start:at]]
    same(compare(first, False), [], "initial WAL not empty")
    same(len(probe["steps"]), len(STEPS), "wrong case count")
    no_effect = []
    for i, (step, (label, src, dst, flags, code)) in enumerate(zip(probe["steps"], STEPS)):
        subset(step, dict(label=label, source=src.hex(), dest=dst.hex(), flags=flags, errno=code))
        held = label in ("replace_orphan","replace_linked")
        before = compare(step["before"], held)
        if i == 0:
            same([r["tag"] for r in before], [1,2,3], "temporary create/write/truncate sequence")
            need(bytes.fromhex(before[1]["data_hex"]) == DATA+b"trim" and before[1]["offset"]==0 and
                 before[2]["flags"]&1 and before[2]["size"]==len(DATA), "temporary write/truncate content")
        else:
            need(not before, "unattributed write before rename")
        delta = compare(step["after"], held)
        if label == "same_inode" or code:
            need(not delta, "no-op/refusal wrote frame")
            same(step["before"], step["after"], "no-op/refusal changed namespace, clock, refs or WAL")
            no_effect.append(label)
            continue
        need(len(delta)==1 and delta[0]["tag"]==4, "successful move must seal one rename")
        r = delta[0]
        prior = step["before"]["names"]
        for name, parent, raw_name in ((src, "src_parent", "src"), (dst, "dst_parent", "dst")):
            directory, part = name.rsplit(b"/",1)
            need(r[parent]==prior[directory.hex()]["ino"] and r[raw_name]==part, "raw move routing")
        need(r["ino"] == prior[src.hex()]["ino"] and r["flags"] == flags and
             r["victim"] == prior.get(dst.hex(), {}).get("ino",0), "rename inode or flag identity")
        if label=="replace_orphan":
            need(r["victim"] == model.orphan and model.inodes[model.orphan]["links"]==0, "orphan link count")
            changed = compare(probe["orphan_after_edits"], True)
            need([x["tag"] for x in changed]==[2,3] and all(x["ino"]==model.orphan for x in changed) and
                 changed[0]["offset"]==0 and bytes.fromhex(changed[0]["data_hex"])==b"OLD!" and changed[1]["flags"]&12==12,
                 "orphan redo sequence")
            subset(model.inodes[model.orphan], dict(data=(b"OLD!"+OLD[4:]).hex(), links=0,
                                                  atime=1600000001111111111, mtime=1600000002222222222))
            need(model.inodes[model.names[O]]["data"] == DATA.hex(), "old handle changed replacement")
        elif label=="replace_linked":
            family = model.names[A]
            need(r["victim"]==family==model.names[H] and model.inodes[family]["links"]==2, "wrong surviving victim aliases")
    need(not compare(probe["final"],False) and at==len(frames) and model.orphan not in model.names.values(),
         "unexplained trailing records or reachable orphan")
    return model.names_view(), no_effect


def lifecycle(r, argv, ws, ep, base, first, offset, count, length):
    same(r["argv"], argv, "daemon argv")
    m = r["mount"]
    subset(m, mountinfo_rw(m["mountinfo"],argv[4]))
    need(m["filesystem"]=="fuse.casfs-cow" and re.fullmatch("casfs-cow:[0-9a-f]{32}",m["source"]), "kernel mount")
    need(r["pid"]>0 and r["starttime_ticks"]>0, "missing PID identity")
    events = [load(line) for line in r["stdout"].splitlines() if line.strip()]
    rows = [e for e in events if e.get("schema")=="casfs.journal.mount.v1"]
    same([e["event"] for e in rows], ["ready","stopped"], "lifecycle events")
    same(rows[0],r["ready"], "ready capture")
    for row, seq, end in ((rows[0],first,offset), (rows[1],count,length)):
        subset(row,dict(workspace=ws,epoch=ep,base_generation=base,pid=r["pid"],mount_id=m["id"],source=m["source"],
                        last_seq=seq,valid_bytes=end,repaired_tail_bytes=0,fenced=False,durability_scope="daemon-acknowledged-operations"))
    subset(load(cmd(r["info"],[argv[0],"wal-info",argv[6]],0)),dict(workspace=ws,epoch=ep,base_generation=base,
           schema="casfs.wal.info.v1",last_seq=count,valid_bytes=length,tail_bytes=0,framing_complete=True))
    cleanup(r,0)
    subset(load(cmd(r["cleanup"]["unmount"],[argv[0],"unmount",argv[4]],0)),dict(state="unmounted"))
    return m["source"]


def verify_checkout(v):
    same(v["root_mode"],0o751,"V1 root mode")
    rows = {bytes.fromhex(n):r for n,r in v["entries"].items()}
    need(set(rows)=={b"left", b"right", b"ptr", A, M, H}, "export retained displaced binding or lost entry")
    for n in (b"left", b"right"):
        subset(rows[n],dict(kind="directory",mode=0o750))
    subset(rows[b"ptr"],dict(kind="symlink",mode=0o777,target_hex=b"left/victim".hex()))
    for n,d,links in ((A,LINKED,2),(H,LINKED,2),(M,DATA,1)):
        subset(rows[n],dict(kind="regular",mode=0o640,data_hex=d.hex(),size=len(d),links=links))
    ids = {n:(r["device"],r["ino"]) for n,r in rows.items()}
    need(ids[A]==ids[H] and len(set(ids.values()))==len(rows)-1,"export alias grouping")


def replay(raw, revision, binary_sha, out):
    r = load(raw)
    subset(r,dict(schema="casfs.journal-rename-native-contract.v1",passed=True,workspace_removed=True,binary_sha256=binary_sha))
    need(re.fullmatch("[0-9a-f]{40}",revision) and re.fullmatch("[0-9a-f]{64}",binary_sha),"missing artifact identity")
    binary, w, up = r["version"]["argv"][0], r["work"], r["uppers"]
    need(all(Path(x).is_absolute() for x in (binary,w,up)) and w!=up, "workspace paths")
    store, jd, native = w+"/store", w+"/journal", w+"/native"
    subset(load(cmd(r["version"],[binary,"--version"],0)),dict(revision=revision))
    cmd(r["init"],[binary,"init",store],0)
    wal = bytes.fromhex(r["wal_hex"])
    ws, ep, base, frames = parse(wal)
    need(base == sha(manifest(False)) == cmd(r["snapshot"],[binary,"snapshot",store,native],0).strip(),"base V1 differs")
    cmd(r["pin"],[binary,"publish",store,"rename-pin","-",base],0)
    sources = []
    for label in ("new","resume"):
        argv = [binary,"journal-mount-"+label,store,base,w+"/mnt-"+label,up+"/"+label,jd]
        if label=="resume":
            argv += ["--workspace",ws,"--epoch",ep]
        session = r["sessions"][label]
        sources.append(lifecycle(session,argv,ws,ep,base,0 if label=="new" else len(frames),
                                 84 if label=="new" else len(wal),len(frames),len(wal)))
    need(len(set(sources))==2, "mount source reused")
    e = r["export"]
    refs = e["before"]["refs"]
    final, no_effect = verify_edits(r["sessions"]["new"]["probe"],wal,frames,refs)
    resume = r["sessions"]["resume"]["probe"]
    subset(resume,dict(passed=True,names=final))
    expected = manifest(True)
    gen = sha(expected)
    need(bytes.fromhex(r["generation_hex"])==expected, "export V1 differs from fixture wire")
    argv = [binary,"journal-export",store,base,up+"/export-rename",jd,"--workspace",ws,"--epoch",ep]
    export = load(cmd(e["command"],argv,0))
    subset(export,dict(schema="casfs.journal.export.v1",workspace=ws,epoch=ep,base_generation=base,generation=gen,
                       last_seq=len(frames),valid_bytes=len(wal),tail_bytes=0,entries=6,verified_objects=2,
                       verified_bytes=len(DATA)+len(LINKED),journal_mutated=False,references_published=False,
                       metadata_scope="v1-content-mode-aliases",limits={"max_logical_bytes":1<<30}))
    subset(e,dict(before=dict(journal=files(wal),refs=refs), after=e["before"],upper_before=[],upper_after=[],
                  mounts_after=e["mounts_before"]))
    need(not e["mounts_before"]["fixture_mounts"] and not r["cleanup_witness"]["fixture_mounts"], "remaining fixture mount")
    cmd(r["checkout"],[binary,"checkout",store,gen,w+"/checkout"],0)
    verify_checkout(r["view"])
    subset(load(cmd(r["post_ref"],[binary,"ref",store,"rename-pin"],0)),dict(name="rename-pin",root=base))
    out.update(replay_passed=True,revision=revision,binary_sha256=binary_sha,base=base,generation=gen,
               wal_sha256=sha(wal),wal_bytes=len(wal),last_seq=len(frames),rename_frames=4,
               unchanged_noop_or_refusals=no_effect,orphan_write_and_combined_times=True,
               recovered_reachable_nonroot_entries=len(final)-1,verified_distinct_payload_bytes=len(DATA)+len(LINKED),
               cleanup=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("frame",type=Path)
    for flag in ("sha256","revision","binary-sha256"):
        p.add_argument("--"+flag,required=True)
    a = p.parse_args()
    out = dict(replay_passed=False,scope="Retained native observations and clean-stop JED1/V1 state reconstruction.")
    try:
        with a.frame.open("rb") as f:
            data=f.read((1<<20)+1)
        need(len(data)<=1<<20 and sha(data)==a.sha256,"raw frame size or SHA256")
        out["frame_sha256"]=a.sha256
        replay(data,a.revision,a.binary_sha256,out)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError) as exc:
        out["error"]=str(exc)
    print(json.dumps(out,sort_keys=True))
    return 0 if out["replay_passed"] else 1


if __name__=="__main__":
    sys.exit(main())
