"""Offline replay of opaque symlink targets, mixed type preimages and detached V1 bytes."""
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
from wal_frame_contract import frame

A,B,C=b"base-a",b"base-b",b"base-c"
T,M,V,P=b"d/new-\xfd",b"move-\xfc",b"regular",b"d/plain"
R,S,L=b"d/relative",b"d/stale-\xfa",b"d/long"
BASE,ABS,REL=b"../dangling-\xfb",b"/missing/\xff/../opaque",b".././missing-\x80"
OLD,OTHER=b"original victim",b"regular bytes\0"
CASES=[
    ("alias_noop",(0,),0),("alias_noreplace",(errno.EEXIST,),0),("exchange",(errno.EOPNOTSUPP,),0),
    ("link_symlink",(errno.EOPNOTSUPP,),0),("dir_source",(errno.EOPNOTSUPP,),0),
    ("empty",(errno.ENOENT,errno.EINVAL),0),("nul",("python-embedded-nul",),0),("oversize",(errno.ENAMETOOLONG,),0),
    ("plain_move",(0,),4),("absolute",(0,),9),("relative",(0,),9),("maximum",(0,),9),("unlink_long",(0,),10),
    ("absent_move",(0,),11),("replace_file",(0,),11),("orphan_write",(0,),2),("orphan_times",(0,),3),
    ("replace_alias",(0,),11),("replace_symlink",(0,),11),("quota",(errno.ENOSPC,),0)]
KINDS={0:None,1:"regular",2:"symlink"}


def v1(final):
    def string(x):
        return struct.pack(">I",len(x))+x
    def link(raw):
        return struct.pack(">BH",3,0o777)+string(raw)
    def regular(raw):
        return struct.pack(">BH",2,0o640)+bytes.fromhex(sha(raw))
    alias=struct.pack(">BQ",4,0)
    rows={A:link(BASE),B:alias,C:regular(OTHER) if final else alias,b"d":struct.pack(">BH",1,0o750),
          b"equal":regular(OTHER),S:link(REL if final else b"stale"),V:link(ABS) if final else regular(OLD)}
    if not final:
        rows[b"plain"]=regular(OTHER)
    rows[b"plain-link"]=struct.pack(">BQ",4,sorted(rows).index(C if final else b"plain"))
    return b"CASFSM\0\1"+struct.pack(">HQ",0o750,len(rows))+b"".join(string(n)+rows[n] for n in sorted(rows))


def typed(raw,seq):
    b=Cursor(raw)
    need(b.take(4)==b"JED1","body magic")
    tag,ino=b.num(1),b.num(8)
    need(ino>0,"zero inode")
    if tag in (2,3):
        return body_record(raw,seq)
    r=dict(tag=tag,ino=ino)
    if tag in (9,10):
        r.update(parent=b.num(8),now=b.num(8,True))
        r["name"]=component(b.take(b.num(2)))
        need(r["parent"]>0,"zero parent")
        if tag==9:
            target=b.take(b.num(2))
            need(1<=len(target)<=4095 and b"\0" not in target and len(raw)==33+len(r["name"])+len(target),"symlink definition")
            r["target"]=target
        else:
            need(len(raw)==31+len(r["name"]),"unlink symlink length")
    else:
        need(tag in (4,11),"unexpected tag")
        r.update(src_parent=b.num(8),dst_parent=b.num(8),victim=b.num(8),flags=b.num(1))
        u,v=(b.num(1),b.num(1)) if tag==11 else (1,int(bool(r["victim"])))
        need(u in (1,2) and v in KINDS and (tag==4 or 2 in (u,v)) and (v==0)==(r["victim"]==0),"kind/preimage")
        r.update(u=u,v=v,detach=b.num(8,True),move=b.num(8,True))
        r["src"],r["dst"]=[component(b.take(b.num(2))) for _ in range(2)]
        need(min(r["src_parent"],r["dst_parent"])>0 and ino!=r["victim"] and r["flags"] in (0,1) and
             (r["victim"] or r["detach"]==0) and not(r["victim"] and r["flags"]) and
             len(raw)==(60 if tag==11 else 58)+len(r["src"])+len(r["dst"]),"move preconditions/length")
    need(b.pos==len(raw),"trailing typed bytes")
    return r


def decode(raw):
    c=Cursor(raw)
    need(c.take(16)==b"CASFSUW1\0\1"+bytes(6),"header magic/version")
    ws,ep,base=c.take(16),c.take(16),c.take(32)
    need(c.num(4)==crc(raw[:80]),"header CRC")
    frames=[]
    while c.pos<len(raw):
        start=c.pos
        need(c.take(8)==b"UWT1\1\1\0\0" and c.take(16)==ep,"frame identity")
        seq,size=c.num(8),c.num(4)
        need(seq==len(frames)+1 and 0<size<=1<<20 and c.num(4)==crc(raw[start:start+36]),"bounded frame header")
        body=c.take(size)
        need(c.take(4)==b"UWS1" and c.num(8)==seq and c.num(4)==size,"trailer binding")
        end=c.pos
        need(c.num(4)==crc(raw[start:end]),"record CRC")
        frames.append((start,c.pos,body,typed(body,seq)))
    return ws.hex(),ep.hex(),base.hex(),frames

class State(Projection):
    def __init__(self,names):
        self.names={bytes.fromhex(n):s["ino"] for n,s in names.items()}
        self.inodes={}
        for s in names.values():
            same(self.inodes.setdefault(s["ino"],deepcopy(s)),s,"base inode alias metadata")
        need(set(self.names)=={b"",b"d",A,B,C,S,V,b"plain",b"plain-link",b"equal"} and
             self.names[A]==self.names[B]==self.names[C] and self.names[b"plain"]==self.names[b"plain-link"]
             and len(self.inodes)==len(self.names)-3,"base bindings")
        self.parents={self.names[n]:n for n in (b"",b"d")}
        self.orphan=self.names[V]
        for n,t,links in ((A,BASE,3),(S,b"stale",1)):
            subset(names[n.hex()],dict(kind="symlink",mode=0o777,links=links,target=t.hex()))
        for n,data,links in ((V,OLD,1),(b"plain",OTHER,2),(b"equal",OTHER,1)):
            subset(names[n.hex()],dict(kind="regular",mode=0o640,links=links,data=data.hex(),size=len(data)))

    def apply(self,r):
        tag,ino=r["tag"],r["ino"]
        if tag in (2,3):
            need(ino==self.orphan and self.inodes[ino]["links"]==0,"orphan operation preimage")
            return super().apply(r)
        if tag in (9,10):
            name=self.directory_name(r["parent"],r["name"])
            now=r["now"]
            if tag==9:
                need(name not in self.names and ino==max(self.inodes)+1,"symlink create identity")
                self.names[name]=ino
                self.inodes[ino]=dict(kind="symlink",target=r["target"].hex(),mode=0o777,links=1,ino=ino,
                                      atime=now,mtime=now,ctime=now)
            else:
                state=self.inodes[ino]
                need(self.names[name]==ino and state["kind"]=="symlink","unlink symlink preimage")
                del self.names[name]
                state.update(links=state["links"]-1,ctime=now)
            self.inodes[r["parent"]].update(mtime=now,ctime=now)
            return
        a=self.directory_name(r["src_parent"],r["src"])
        b=self.directory_name(r["dst_parent"],r["dst"])
        victim=r["victim"]
        need(a!=b and self.names[a]==ino and self.inodes[ino]["kind"]==KINDS[r["u"]] and self.names.get(b,0)==victim,"rename bindings")
        if victim:
            st=self.inodes[victim]
            need(st["kind"]==KINDS[r["v"]] and st["links"]>0,"victim kind")
            st.update(links=st["links"]-1,ctime=r["detach"])
        del self.names[a]
        self.names[b]=ino
        self.inodes[ino]["ctime"]=r["move"]
        for parent in {r["src_parent"],r["dst_parent"]}:
            self.inodes[parent].update(mtime=r["move"],ctime=r["move"])


def check_steps(p,raw,frames,refs):
    subset(p,dict(passed=True))
    model=State(p["initial"]["names"])
    at=0
    def check(row):
        end=frames[at-1][1] if at else 84
        subset(row,dict(names=model.names_view(),held=model.inodes[model.orphan],refs=refs,wal=files(raw[:end])))
    check(p["initial"])
    need(len(p["steps"])==len(CASES),"wrong operation count")
    moves={"plain_move":(b"plain",P,0),"absent_move":(T,M,1),"replace_file":(M,V,0),
           "replace_alias":(P,C,0),"replace_symlink":(R,S,0)}
    syms={"absolute":(T,ABS),"relative":(R,REL),"maximum":(L,b"x"*4095)}
    for (label,codes,tag),step in zip(CASES,p["steps"]):
        need(step["label"]==label and step["status"] in codes,"label/status "+label)
        check(step["before"])
        if tag:
            _,_,_,r=frames[at]
            need(r["tag"]==tag,"wrong opcode "+label)
            if label in moves:
                src,dst,flag=moves[label]
                need((model.directory_name(r["src_parent"],r["src"]),model.directory_name(r["dst_parent"],r["dst"]),r["flags"])
                     ==(src,dst,flag),"wrong raw move")
            elif label in syms:
                need((model.directory_name(r["parent"],r["name"]),r["target"])==syms[label],"wrong target or raw name")
            elif label=="unlink_long":
                need(model.directory_name(r["parent"],r["name"])==L,"unlinked wrong link")
            elif label=="orphan_write":
                subset(r,dict(offset=0,data_hex=b"GONE!".hex()))
            elif label=="orphan_times":
                need(r["flags"]&12==12 and (r["atime"],r["mtime"])==(1620000001123456789,1620000002987654321),"combined fd times")
            model.apply(r)
            at+=1
        else:
            same(step["before"],step["after"],"no-op/refusal mutated observed state")
        check(step["after"])
    need(at==11==len(frames) and model.orphan not in model.names.values(),"missing transactions or reachable orphan")
    check(p["final"])
    return model.names_view()


def check_checkout(v):
    need(v["root_mode"]==0o750, "root mode")
    rows={bytes.fromhex(n):x for n,x in v["entries"].items()}
    need(set(rows)=={A,B,C,b"d",S,V,b"plain-link",b"equal"},"export names")
    for n,t,l in ((A,BASE,2),(B,BASE,2),(V,ABS,1),(S,REL,1)):
        subset(rows[n],dict(kind="symlink",mode=0o777,target_hex=t.hex(),links=l))
    for n,l in ((C,2),(b"plain-link",2),(b"equal",1)):
        subset(rows[n],dict(kind="regular",mode=0o640,data_hex=OTHER.hex(),size=len(OTHER),links=l))
    subset(rows[b"d"],dict(kind="directory",mode=0o750))
    pairs={n:(i["ino"],i["device"]) for n,i in rows.items()}
    need(pairs[A]==pairs[B] and pairs[C]==pairs[b"plain-link"] and len(set(pairs.values()))==len(pairs)-2,"checkout aliases")


def verify_checks(checks,binary,w,up,base,ws,ep,raw,tail,damaged,refs,final):
    need(set(checks)=={"clean","wrong","invalid_flag","bad_typed","tail"},"semantic check coverage")
    nodes={v["ino"]:v for v in final.values()}
    names=[v for k,v in final.items() if k]
    counts=dict(entries=len(names),directory_entries=sum(v["kind"]=="directory" for v in names),
                regular_entries=sum(v["kind"]=="regular" for v in names),symlink_entries=sum(v["kind"]=="symlink" for v in names),
                inodes=len(nodes),regular_inodes=sum(v["kind"]=="regular" for v in nodes.values()),
                symlink_inodes=sum(v["kind"]=="symlink" for v in nodes.values()),alias_entries=len(names)+1-len(nodes),
                logical_regular_bytes=sum(v["size"] for v in nodes.values() if v["kind"]=="regular"))
    same(counts,dict(entries=8,directory_entries=1,regular_entries=3,symlink_entries=4,inodes=7,regular_inodes=2,
                     symlink_inodes=3,alias_entries=2,logical_regular_bytes=2*len(OTHER)),"fixture counts")
    for label,row in checks.items():
        log=damaged if label=="bad_typed" else raw+(tail if label=="tail" else b"")
        jd=w+"/bad-wrong_victim_kind" if label=="bad_typed" else w+"/journal"
        workspace=(("f" if ws[0]!="f" else "0")+ws[1:]) if label=="wrong" else ws
        args=[binary,"journal-check",w+"/store",base,up+"/check-"+label,jd,"--workspace",workspace,"--epoch",ep]
        if label=="invalid_flag":
            args+=["--export-max-logical-bytes","0"]
        same(row["before"],row["after"],"journal-check changed storage or mount inventory")
        observed=row["before"]
        subset(observed,dict(inventory=dict(journal=files(log),refs=refs),upper_entries=[]))
        need(not observed["mounts"]["fixture_mounts"] and base in observed["objects"],"missing CAS or mount inventory")
        for name,stat in observed["objects"].items():
            need(stat["sha256"]==name and stat["bytes"]>=0 and stat["ino"]>0,"invalid object inventory")
        if label in ("clean","tail"):
            info=json.loads(cmd(row["command"],args,0))
            subset(info,dict(schema="casfs.journal.check.v1",workspace=ws,epoch=ep,base_generation=base,last_seq=11,
                             valid_bytes=len(raw),tail_bytes=len(log)-len(raw),typed_replay_checked=True,
                             untouched_regular_payloads_verified=False,objects_published=False,references_published=False,
                             journal_mutated=False,counts=counts,limits=dict(max_record_bytes=1<<20,max_journal_bytes=256<<20,
                                                                         max_records=1<<20)))
            need("generation" not in info and type(info["elapsed_ns"]) is int and info["elapsed_ns"]>=0,"check scope")
        else:
            kind="InvalidInput" if label=="invalid_flag" else "InvalidData"
            need(not cmd(row["command"],args,2,kind).strip(),"refused check emitted stdout")
    return counts


def replay(data,revision,binary_sha,out):
    r=load(data)
    subset(r,dict(schema="casfs.journal-symlinks-native-contract.v1",passed=True,workspace_removed=True,binary_sha256=binary_sha))
    need(re.fullmatch("[0-9a-f]{40}",revision) and re.fullmatch("[0-9a-f]{64}",binary_sha),"build identity")
    binary,w,up=r["version"]["argv"][0],r["work"],r["uppers"]
    store,jd=w+"/store",w+"/journal"
    need(all(Path(n).is_absolute() for n in (binary,w,up)) and w!=up,"workspace paths")
    subset(load(cmd(r["version"],[binary,"--version"],0)),dict(revision=revision))
    cmd(r["init"],[binary,"init",store],0)
    raw=bytes.fromhex(r["wal_hex"])
    ws,ep,base,frames=decode(raw)
    need(base==sha(v1(False))==cmd(r["snapshot"],[binary,"snapshot",store,w+"/native"],0).strip(),"independent base V1")
    cmd(r["pin"],[binary,"publish",store,"symlink-pin","-",base],0)
    sources=[]
    for label in ("new","resume"):
        argv=[binary,"journal-mount-"+label,store,base,w+"/mnt-"+label,up+"/"+label,jd,"--wal-max-records","11"]
        if label=="resume":
            argv+=["--workspace",ws,"--epoch",ep]
        sources.append(lifecycle(r["sessions"][label],argv,ws,ep,base,0 if label=="new" else 11,
                                 84 if label=="new" else len(raw),11,len(raw)))
    need(len(set(sources))==2,"source reused")
    exp=r["export"]
    refs=exp["before"]["refs"]
    need(isinstance(refs,dict) and any(i["sha256"] for i in refs.values()),"ref inventory")
    final=check_steps(r["sessions"]["new"]["probe"],raw,frames,refs)
    subset(r["sessions"]["resume"]["probe"],dict(passed=True,names=final))
    wire=v1(True)
    gen=sha(wire)
    need(bytes.fromhex(r["generation_hex"])==wire,"output manifest wire")
    argv=[binary,"journal-export",store,base,up+"/export-symlinks",jd,"--workspace",ws,"--epoch",ep,
          "--export-max-logical-bytes",str(2*len(OTHER))]
    summary=load(cmd(exp["command"],argv,0))
    subset(summary,dict(schema="casfs.journal.export.v1",workspace=ws,epoch=ep,base_generation=base,generation=gen,
                        last_seq=11,valid_bytes=len(raw),tail_bytes=0,entries=8,verified_objects=1,verified_bytes=len(OTHER),
                        references_published=False,journal_mutated=False,metadata_scope="v1-content-mode-aliases",
                        limits=dict(max_logical_bytes=2*len(OTHER))))
    subset(exp,dict(before=dict(journal=files(raw),refs=refs),after=exp["before"],upper_before=[],upper_after=[],
                    mounts_after=exp["mounts_before"]))
    cmd(r["checkout"],[binary,"checkout",store,gen,w+"/checkout"],0)
    check_checkout(r["view"])
    need(not exp["mounts_before"]["fixture_mounts"] and not r["cleanup_witness"]["fixture_mounts"],"residual mount")
    bad_cases=r["malformed"]
    need(set(bad_cases)=={"bad_kind","wrong_victim_kind","sameino","regular_only"},"malformed coverage")
    pos=next(j for j in range(len(frames)) if frames[j][3]["tag"]==11 and frames[j][3]["v"]==1)
    start,stop,body,_=frames[pos]
    changed={}
    for label,(at,byte) in {"bad_kind":(38,b"\x07"),"wrong_victim_kind":(39,b"\x02"),
                            "sameino":(29,body[5:13]),"regular_only":(38,b"\x01")}.items():
        bad=raw[:start]+frame(pos+1,body[:at]+byte+body[at+len(byte):],epoch=bytes.fromhex(ep))
        changed[label]=bad
        row=bad_cases[label]
        need(bytes.fromhex(row["wal_hex"])==bad,"malformed control bytes")
        args=[binary,"journal-export",store,base,up+"/export-"+label,w+"/bad-"+label,"--workspace",ws,"--epoch",ep]
        need(not cmd(row["command"],args,2,"InvalidData").strip(),"malformed export stdout")
        subset(row,dict(before=dict(journal=files(bad),refs=refs),after=row["before"],upper_before=[],upper_after=[],
                        mounts_after=row["mounts_before"]))
    tail=bytes.fromhex(r["tail_hex"])
    need(tail==b"UWT1\1\1\0\0"+bytes.fromhex(ep)[:7],"compatible tail")
    counts=verify_checks(r["checks"],binary,w,up,base,ws,ep,raw,tail,changed["wrong_victim_kind"],refs,final)
    subset(load(cmd(r["post_ref"],[binary,"ref",store,"symlink-pin"],0)),dict(name="symlink-pin",root=base))
    out.update(replay_passed=True,revision=revision,binary_sha256=binary_sha,base=base,generation=gen,
               wal_sha256=sha(raw),wal_bytes=len(raw),last_seq=11,max_raw_target_bytes=4095,
               ordinary_rename_tag4=1,mixed_rename_tag11=4,create_tag9=3,unlink_tag10=1,
               malformed_export_refusals=4,typed_check_counts=counts,check_tail_bytes_preserved=15,
               unchanged_check_inventories=len(r["checks"]),cleanup=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("frame",type=Path)
    for flag in ("sha256","binary-sha256","revision"):
        p.add_argument("--"+flag,required=True)
    a=p.parse_args()
    out=dict(replay_passed=False,scope="Retained clean-stop mount, WAL, typed-check inventories and detached V1 content.")
    try:
        with a.frame.open("rb") as f:
            data=f.read((1<<20)+1)
        need(len(data)<=1<<20 and sha(data)==a.sha256,"raw receipt hash/size")
        out["frame_sha256"]=a.sha256
        replay(data,a.revision,a.binary_sha256,out)
    except (OSError,ValueError,TypeError,AttributeError,IndexError,KeyError,StopIteration) as e:
        out["error"]=str(e)
    print(json.dumps(out,sort_keys=True))
    return 0 if out["replay_passed"] else 1


if __name__=="__main__":
    sys.exit(main())
