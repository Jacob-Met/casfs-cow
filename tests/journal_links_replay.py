"""Independent sealed-link decoding, live inode/binding projection and detached V1 byte check."""
import argparse
from copy import deepcopy
import errno
import json
from pathlib import Path
import re
import struct
import sys

from journal_mount_replay import Cursor, body_record, cmd, crc, files, same, sha, subset
from journal_rename_replay import component, lifecycle, Projection
from logical_tree_report_contract import load, need


O, A, B, N, P = b"d/live-\xff", b"e/cross-\x80", b"e/side-\xfe", b"e/final-\xfd", b"e/peer"
BASE, NEW = b"original data", b"new binding\0"
D=b"d/dir-\xfb"
CHILD=D+b"/file-\xfa"
SURVIVOR=b"e/kept"
CASES = [
    ("link_cross","link",(O,A),0), ("link_near","link",(A,B),0), ("occupied","link",(B,P),errno.EEXIST),
    ("missing","unlink",(b"e/absent",),errno.ENOENT), ("symlink_source","link",(b"p",b"symlink-copy"),errno.EOPNOTSUPP),
    ("symlink_unlink","unlink",(b"p",),errno.EOPNOTSUPP), ("dir_attrs","chmod",(b"empty",),errno.EOPNOTSUPP),
    ("unlink_initial","unlink",(O,),0), ("unlink_near","unlink",(B,),0), ("unlink_last","unlink",(A,),0),
    ("unbound_source","link",(O,b"e/absent"),errno.ENOENT), ("link_recreated","link",(O,N),0)]


def manifest(final):
    def string(n):
        return struct.pack(">I",len(n))+n
    def file(mode, data):
        return struct.pack(">BH",2,mode)+bytes.fromhex(sha(data))
    dirs = struct.pack(">BH",1,0o755)
    rows = {k:dirs for k in (b"d",b"e",b"empty")}
    rows.update({b"p":struct.pack(">BH",3,0o777)+string(O), P:file(0o640,BASE),
                 O:file(0o600,NEW) if final else file(0o640,BASE)})
    if final:
        rows[D]=struct.pack(">BH",1,0o700)
        rows[SURVIVOR]=file(0o600,b"dir bytes")
        rows[N]=struct.pack(">BQ",4,sorted(rows).index(O))
    return b"CASFSM\0\1"+struct.pack(">HQ",0o750,len(rows))+b"".join(string(n)+rows[n] for n in sorted(rows))


def decode(raw):
    c=Cursor(raw)
    need(c.take(16)==b"CASFSUW1\0\1"+bytes(6),"WAL header")
    ws,ep,base=c.take(16),c.take(16),c.take(32)
    need(c.num(4)==crc(raw[:80]),"header CRC")
    frames=[]
    while c.pos<len(raw):
        start=c.pos
        need(c.take(8)==b"UWT1\1\1\0\0" and c.take(16)==ep,"frame identity")
        seq,size=c.num(8),c.num(4)
        need(seq==len(frames)+1 and 0<size<=1<<20 and c.num(4)==crc(raw[start:start+36]),"frame sequence/header CRC")
        body=c.take(size)
        need(c.take(4)==b"UWS1" and c.num(8)==seq and c.num(4)==size,"frame trailer")
        end=c.pos
        need(c.num(4)==crc(raw[start:end]),"frame CRC")
        if body[:4]==b"JED1" and body[4:5] in (b"\x05",b"\x06",b"\x07",b"\x08"):
            b=Cursor(body[5:])
            ino,parent=b.num(8),b.num(8)
            mode=b.num(2) if body[4]==7 else None
            now=b.num(8,True)
            name=component(b.take(b.num(2)))
            need(size==(33 if mode is not None else 31)+len(name) and b.pos==len(b.raw) and min(ino,parent)>0,"link/unlink canonical body")
            rec=dict(tag=body[4],ino=ino,parent=parent,now=now,name=name)
            if mode is not None:
                need(mode<=0o7777,"mkdir permission bits")
                rec["mode"]=mode
        else:
            rec=body_record(body,seq)
        frames.append((c.pos,rec))
    return ws.hex(),ep.hex(),base.hex(),frames


class Model(Projection):
    def __init__(self, initial):
        self.names = {bytes.fromhex(n):row["ino"] for n,row in initial.items()}
        self.inodes = {row["ino"]:deepcopy(row) for row in initial.values()}
        need(set(self.names)=={b"",b"d",b"e",b"empty",b"p",O,P} and len(self.inodes)==len(self.names)
             and min(self.inodes)>0,"initial independent inode bindings")
        self.orphan = self.names[O]
        for n in (O,P):
            subset(self.inodes[self.names[n]],dict(kind="regular",links=1,mode=0o640,size=len(BASE),data=BASE.hex()))
        for n in (b"",b"d",b"e",b"empty"):
            subset(self.inodes[self.names[n]],dict(kind="directory",mode=0o755 if n else 0o750,links=2 if n else 5))
        subset(self.inodes[self.names[b"p"]],dict(kind="symlink",mode=0o777,target=O.hex()))
        self.parents = {ino:n for n,ino in self.names.items() if self.inodes[ino]["kind"]=="directory"}

    def apply(self, r):
        ino, tag = r["ino"],r["tag"]
        if tag in (2,3):
            super().apply(r)
            return
        parent, when = r["parent"],r["now"]
        name = self.directory_name(parent, bytes.fromhex(r["name_hex"]) if tag==1 else r["name"])
        if tag in (1,7):
            need(ino==max(self.inodes)+1 and name in (O,CHILD,D) and name not in self.names and
                 self.inodes[self.orphan]["links"]==0,"invalid new allocation or orphan resurrection")
            state=self.inodes[ino]=dict(ino=ino,mode=r["mode"],atime=when,mtime=when,ctime=when)
            if tag==7:
                need(name==D,"unexpected mkdir")
                state.update(kind="directory",links=2)
                self.parents[ino]=name
                self.inodes[parent]["links"]+=1
            else:
                need(name!=D,"unexpected regular creation")
                state.update(kind="regular",links=1,size=0,data="")
            self.names[name]=ino
        elif tag==8:
            need(self.names[name]==ino and self.inodes[ino]["kind"]=="directory" and
                 not any(n.startswith(name+b"/") for n in self.names),"rmdir preimage")
            del self.names[name]
            del self.parents[ino]
            self.inodes[parent]["links"]-=1
            self.inodes[ino].update(links=0,ctime=when)
        else:
            state=self.inodes[ino]
            need(state["kind"]=="regular" and state["links"]>0 and ino in self.names.values(),"unlinked or nonregular target")
            if tag==5:
                need(name not in self.names,"link destination already exists")
                self.names[name]=ino
                state["links"]+=1
            else:
                need(tag==6 and self.names[name]==ino,"unlink preimage identity")
                del self.names[name]
                state["links"]-=1
            state["ctime"]=when
        self.inodes[parent].update(mtime=when,ctime=when)


def trace(probe, wal, frames, refs):
    subset(probe,dict(passed=True))
    old=Model(probe["initial"]["names"])
    at=0
    def capture(row):
        nonlocal at
        end=row["wal"]["wal.log"]["bytes"]
        lo=at
        while at<len(frames) and frames[at][0]<=end:
            old.apply(frames[at][1])
            at+=1
        need(end==(frames[at-1][0] if at else 84),"observation is not a sealed frame boundary")
        subset(row,dict(names=old.names_view(),fd=old.inodes[old.orphan],wal=files(wal[:end]),refs=refs))
        return [r for _,r in frames[lo:at]]
    same(capture(probe["initial"]),[],"initial records")
    same(len(probe["steps"]),len(CASES),"case coverage")
    for row,(label,op,paths,error) in zip(probe["steps"],CASES):
        if label=="link_recreated":
            changes=capture(probe["orphan"])
            need([r["tag"] for r in changes]==[2,3] and all(r["ino"]==old.orphan for r in changes)
                 and changes[0]["offset"]==0 and bytes.fromhex(changes[0]["data_hex"])==b"gone!" and
                 changes[1]["flags"]&12==12,"lost post-unlink operations")
            subset(old.inodes[old.orphan],dict(links=0,data=(b"gone!"+BASE[5:]).hex(),
                                               atime=1610000001123456789,mtime=1610000002987654321))
            create=capture(probe["recreated"])
            need([r["tag"] for r in create]==[1,2] and old.names[O]!=old.orphan and
                 create[0]["ino"]==create[1]["ino"]==old.names[O] and create[1]["offset"]==0 and
                 bytes.fromhex(create[1]["data_hex"])==NEW,"recreated name same inode or wrong bytes")
        subset(row,dict(label=label,op=op,paths=[n.hex() for n in paths],errno=error))
        same(capture(row["before"]),[],"unexpected unassigned records")
        source=old.names.get(paths[0])
        delta=capture(row["after"])
        if error:
            need(not delta,"refusal appended WAL")
            same(row["before"],row["after"],"refusal changed namespace, fd, refs, or WAL")
            continue
        need(len(delta)==1,"expected one namespace transaction")
        parent,component_name=paths[-1].rsplit(b"/",1)
        record=delta[0]
        need(record["tag"]==(5 if op=="link" else 6) and record["ino"]==source and
             record["parent"]==old.names[parent] and record["name"]==component_name,"operation/record mismatch")
    verify_directories(probe["directories"], old, capture)
    need(probe["detached_getdents"] in ([{"bytes":0,"raw_hex":""}],[{"errno":errno.ENOENT}]),
         "raw detached directory read lacks EOF or a kernel dead-directory refusal")
    need(not capture(probe["final"]) and at==len(frames),"unexplained terminal frames")
    need(old.orphan not in old.names.values() and old.names[N]==old.names[O]!=old.orphan and
         old.names[P]!=old.names[O] and old.inodes[old.names[P]]["data"]==BASE.hex(),"terminal projection")
    return old.names_view()

def verify_directories(rows, model, capture):
    cases=[("mkdir",0,[7]),("duplicate",errno.EEXIST,[]),("child",0,[1,2]),
           ("nonempty",errno.ENOTEMPTY,[]),("regular_target",errno.ENOTDIR,[]),
           ("symlink_target",(errno.ENOTDIR,errno.EOPNOTSUPP),[]),
           ("child_link",0,[5]),("child_unlink",0,[6]),("rmdir",0,[8]),("recreate",0,[7])]
    same(len(rows),len(cases),"directory case count")
    old_ino=None
    def check_fd(snap):
        if old_ino is None:
            same(snap["dir_fd"],None,"dirfd before open")
            return
        data=dict(model.inodes[old_ino])
        data.pop("kind")
        # The fixture opens this directory while empty. FUSE retains that
        # opening-time listing. The separate path walk opens it afresh.
        data["entries"] = []
        same(snap["dir_fd"],data,"open directory identity, entries, nlink or clocks")
    for row,(name,err,tags) in zip(rows,cases):
        same(row["label"],name,"directory label")
        need(row["errno"] in (err if isinstance(err,tuple) else (err,)),"unexpected directory errno")
        same(capture(row["before"]),[],"unattributed directory transaction")
        check_fd(row["before"])
        parent_links=model.inodes[model.names[b"d"]]["links"]
        delta=capture(row["after"])
        same([r["tag"] for r in delta],tags,"directory operation transaction sequence")
        check_fd(row["after"])
        if err:
            same(row["before"],row["after"],"directory refusal changed WAL, clocks or bindings")
        elif name in ("mkdir","recreate"):
            ino=model.names[D]
            subset(model.inodes[ino],dict(ctime=delta[0]["now"],mtime=delta[0]["now"],atime=delta[0]["now"],
                                          links=2,mode=0o750 if name=="mkdir" else 0o700))
            same(model.inodes[model.names[b"d"]]["links"],parent_links+1,"parent nlink after mkdir")
            if name=="mkdir":
                old_ino=ino
            else:
                need(ino!=old_ino,"recreated directory reused open inode")
        elif name=="rmdir":
            need(delta[0]["ino"]==old_ino and model.inodes[old_ino]["links"]==0 and
                 model.inodes[model.names[b"d"]]["links"]==parent_links-1,"last directory binding or parent nlink")
        elif name=="child":
            need(delta[0]["parent"]==old_ino and delta[0]["ino"]==delta[1]["ino"]==model.names[CHILD] and
                 delta[1]["data_hex"]==b"dir bytes".hex(),"child creation")
        elif name=="child_link":
            need(model.names[CHILD]==model.names[SURVIVOR],"surviving alias for directory child")
        elif name=="child_unlink":
            need(CHILD not in model.names and model.inodes[model.names[SURVIVOR]]["links"]==1,"removed child alias")


def replay(raw, rev, binary_sha, out):
    r=load(raw)
    out.update(producer_passed=r.get("passed"),producer_error=r.get("error"))
    subset(r,dict(schema="casfs.journal-links-native-contract.v1",passed=True,workspace_removed=True,binary_sha256=binary_sha))
    need(re.fullmatch("[0-9a-f]{40}",rev) and re.fullmatch("[0-9a-f]{64}",binary_sha),"build identity")
    binary,w,up=r["version"]["argv"][0],r["work"],r["uppers"]
    need(all(Path(p).is_absolute() for p in (binary,w,up)) and w!=up,"fixture paths")
    store,jd=w+"/store",w+"/journal"
    subset(load(cmd(r["version"],[binary,"--version"],0)),dict(revision=rev))
    cmd(r["init"],[binary,"init",store],0)
    wal=bytes.fromhex(r["wal_hex"])
    ws,ep,base,frames=decode(wal)
    need(base==sha(manifest(False))==cmd(r["snapshot"],[binary,"snapshot",store,w+"/native"],0).strip(),"base V1")
    cmd(r["pin"],[binary,"publish",store,"links-pin","-",base],0)
    sources=[]
    for label in ("new","resume"):
        argv=[binary,"journal-mount-"+label,store,base,w+"/mnt-"+label,up+"/"+label,jd]
        if label=="resume":
            argv+=["--workspace",ws,"--epoch",ep]
        sources.append(lifecycle(r["sessions"][label],argv,ws,ep,base,0 if label=="new" else len(frames),
                                 84 if label=="new" else len(wal),len(frames),len(wal)))
    need(len(set(sources))==2,"daemon source reused")
    exp=r["export"]
    refs=exp["before"]["refs"]
    need(isinstance(refs,dict) and any(row["sha256"] for row in refs.values()),"missing seeded refs inventory")
    final=trace(r["sessions"]["new"]["probe"],wal,frames,refs)
    subset(r["sessions"]["resume"]["probe"],dict(passed=True,names=final))
    expected=manifest(True)
    gen=sha(expected)
    need(bytes.fromhex(r["generation_hex"])==expected,"detached V1 manifest")
    argv=[binary,"journal-export",store,base,up+"/export-links",jd,"--workspace",ws,"--epoch",ep]
    summary=load(cmd(exp["command"],argv,0))
    subset(summary,dict(schema="casfs.journal.export.v1",workspace=ws,epoch=ep,base_generation=base,generation=gen,
                        last_seq=len(frames),valid_bytes=len(wal),tail_bytes=0,entries=9,verified_objects=3,
                        verified_bytes=len(NEW)+len(BASE)+9,journal_mutated=False,references_published=False,
                        metadata_scope="v1-content-mode-aliases",limits={"max_logical_bytes":1<<30}))
    subset(exp,dict(before=dict(journal=files(wal),refs=refs),after=exp["before"],upper_before=[],upper_after=[],
                    mounts_after=exp["mounts_before"]))
    need(not exp["mounts_before"]["fixture_mounts"] and not r["cleanup_witness"]["fixture_mounts"],"remaining mount")
    cmd(r["checkout"],[binary,"checkout",store,gen,w+"/checkout"],0)
    view=r["view"]
    rows={bytes.fromhex(k):v for k,v in view["entries"].items()}
    need(view["root_mode"]==0o750 and set(rows)=={b"d",b"e",b"empty",b"p",O,N,P,D,SURVIVOR},"export binding inventory")
    for n in (b"d",b"e",b"empty"):
        subset(rows[n],dict(kind="directory",mode=0o755))
    subset(rows[D],dict(kind="directory",mode=0o700))
    subset(rows[b"p"],dict(kind="symlink",mode=0o777,target_hex=O.hex()))
    for n,body,mode,links in ((N,NEW,0o600,2),(O,NEW,0o600,2),(P,BASE,0o640,1),(SURVIVOR,b"dir bytes",0o600,1)):
        subset(rows[n],dict(kind="regular",size=len(body),data_hex=body.hex(),mode=mode,links=links))
    ids={n:(v["device"],v["ino"]) for n,v in rows.items()}
    need(ids[N]==ids[O] and len(set(ids.values()))==len(ids)-1,"native checkout inode groups")
    subset(load(cmd(r["post_ref"],[binary,"ref",store,"links-pin"],0)),dict(name="links-pin",root=base))
    out.update(replay_passed=True,revision=rev,binary_sha256=binary_sha,wal_sha256=sha(wal),wal_bytes=len(wal),
               last_seq=len(frames),link_records=4,unlink_records=4,mkdir_records=2,rmdir_records=1,
               symlink_rmdir_errno=next(row["errno"] for row in r["sessions"]["new"]["probe"]["directories"] if row["label"]=="symlink_target"),
               detached_getdents=r["sessions"]["new"]["probe"]["detached_getdents"],detached_dirfd_verified=True,unchanged_refusals=4+sum(bool(c[3]) for c in CASES),
               last_unlink_open_fd_verified=True,recreated_inode_distinct=True,base=base,generation=gen,
               reachable_entries=len(rows),distinct_verified_bytes=len(NEW)+len(BASE)+9,cleanup=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("frame",type=Path)
    for flag in ("sha256","revision","binary-sha256"):
        p.add_argument("--"+flag,required=True)
    a=p.parse_args()
    out=dict(replay_passed=False,scope="Retained clean-stop native link/unlink fixture and JED1/V1 reconstruction.")
    try:
        with a.frame.open("rb") as f:
            raw=f.read((1<<20)+1)
        need(len(raw)<=1<<20 and sha(raw)==a.sha256,"raw frame size or SHA256")
        out["frame_sha256"]=a.sha256
        replay(raw,a.revision,a.binary_sha256,out)
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError) as exc:
        out["error"]=str(exc)
    print(json.dumps(out,sort_keys=True))
    return 0 if out["replay_passed"] else 1


if __name__=="__main__":
    sys.exit(main())
