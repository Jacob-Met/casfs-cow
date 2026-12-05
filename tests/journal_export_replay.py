"""Offline reconstruction of the V1 export generation from the fixture and retained JED1 observations."""
import argparse
import errno
import json
from pathlib import Path
import re
import struct
import sys

from journal_mount_replay import cleanup, cmd, decode, files, mountinfo_rw, same, sha, subset
from logical_tree_report_contract import load, need
from wal_frame_contract import frame


A,L,D=b"alpha",b"alpha-link",b"independent"
K,N,P,U=b"keep",b"keep/new-\xfe",b"pointer",b"untouched"
BODY=b"exported\0\xff"
NEW=bytes(7)+b"new!"
BASEONLY=b"base-only regular payload"
VERIFIED={sha(b):b for b in (BODY,NEW,BASEONLY)}
SCHEMA="casfs.journal.export.v1"


def wire(exported,root_mode=0o751):
    def string(b):
        return struct.pack(">I",len(b))+b
    def reg(mode,b):
        return struct.pack(">BH",2,mode)+bytes.fromhex(sha(b))
    kinds={A:reg(0o640 if exported else 0o664,BODY if exported else b"original data"),
           L:struct.pack(">BQ",4,0),D:reg(0o640,BODY),K:struct.pack(">BH",1,0o750),
           P:struct.pack(">BH",3,0o777)+string(N),U:reg(0o444,BASEONLY)}
    if exported:
        kinds[N]=reg(0o604,NEW)
    return b"CASFSM\0\1"+struct.pack(">HQ",root_mode,len(kinds))+b"".join(string(n)+kinds[n] for n in sorted(kinds))


def check_view(v):
    subset(v,dict(root_mode=0o751))
    items={bytes.fromhex(k):x for k,x in v["entries"].items()}
    need(set(items)=={A,L,D,K,N,P,U},"wrong exported name set")
    for n,b,mode,links in ((A,BODY,0o640,2),(L,BODY,0o640,2),(D,BODY,0o640,1),
                           (N,NEW,0o604,1),(U,BASEONLY,0o444,1)):
        subset(items[n],dict(kind="regular",data_hex=b.hex(),size=len(b),mode=mode,links=links))
    subset(items[K],dict(kind="directory",mode=0o750))
    subset(items[P],dict(kind="symlink",mode=0o777,target_hex=N.hex()))
    ids={n:(r["device"],r["ino"]) for n,r in items.items()}
    need(all(all(type(v) is int and v>=0 for v in pair) and pair[1]>0 for pair in ids.values()),"invalid native identities")
    need(ids[A]==ids[L] and len(set(ids.values()))==len(items)-1,"V1 alias grouping differs")
    return items


def apply(records,live):
    initial={live[A]["ino"]:(b"original data",0o664),live[D]["ino"]:(BODY,0o640),live[U]["ino"]:(BASEONLY,0o444)}
    ino_new=live[N]["ino"]
    for r in records:
        ino=r["ino"]
        if r["tag"]==1:
            need(ino not in initial and ino==ino_new and r["parent"]==live[K]["ino"] and
                 r["name_hex"]==N.split(b"/")[1].hex(),"unexpected created binding")
            initial[ino]=(b"",r["mode"])
        elif r["tag"]==2:
            b,m=initial[ino]
            payload=bytes.fromhex(r["data_hex"])
            pos=r["offset"]
            need(len(b)==r["prior"] and pos+len(payload)<=4096 and r["mode"]==m,"write preimage")
            initial[ino]=(b[:pos]+bytes(max(0,pos-len(b)))+payload+b[pos+len(payload):],m)
        else:
            b,m=initial[ino]
            size=r["size"]
            need(r["prior"]==len(b) and size<=4096 and (r["flags"]&1 or size==len(b))
                 and (r["flags"]&2 or r["mode"]==m),"invalid setattr effect")
            initial[ino]=(b[:size]+bytes(max(0,size-len(b))),r["mode"])
    for n in (A,L,D,N,U):
        need(initial[live[n]["ino"]]==(bytes.fromhex(live[n]["data_hex"]),live[n]["mode"]),"journal file state differs")


def generation_report(row,gen,base,ws,ep,seq,size,tail,budget):
    subset(row,dict(schema=SCHEMA,generation=gen,base_generation=base,workspace=ws,epoch=ep,last_seq=seq,
                    valid_bytes=size,tail_bytes=tail,entries=7,verified_objects=len(VERIFIED),
                    verified_bytes=sum(map(len,VERIFIED.values())),journal_mutated=False,references_published=False,
                    metadata_scope="v1-content-mode-aliases",limits={"max_logical_bytes":budget}))
    need(type(row["elapsed_ns"]) is int and row["elapsed_ns"]>=0,"missing export elapsed time")


def writer(r,argv,base,ws,ep,seq,size):
    same(r["argv"],argv,"writer command")
    m=r["mount"]
    subset(m,mountinfo_rw(m["mountinfo"],argv[4]))
    need(m["filesystem"]=="fuse.casfs-cow" and re.fullmatch("casfs-cow:[0-9a-f]{32}",m["source"]),"writer mount identity")
    events=[load(s) for s in r["stdout"].splitlines() if s.strip()]
    events=[e for e in events if e.get("schema")=="casfs.journal.mount.v1"]
    need([e["event"] for e in events]==["ready","stopped"],"missing writer lifecycle")
    same(r["ready"],events[0],"ready event differs")
    for e,k,n in ((events[0],0,84),(events[1],seq,size)):
        subset(e,dict(pid=r["pid"],mount_id=m["id"],source=m["source"],workspace=ws,epoch=ep,base_generation=base,
                      last_seq=k,valid_bytes=n,repaired_tail_bytes=0,fenced=False,durability_scope="daemon-acknowledged-operations"))
    cleanup(r,0)
    cmd(r["cleanup"]["unmount"],[argv[0],"unmount",argv[4]],0)
    return m["mountinfo"]


def replay(raw,revision,binary_sha,out):
    r=load(raw)
    out.update(producer_passed=r.get("passed"),producer_error=r.get("error"),workspace_removed=r.get("workspace_removed"))
    subset(r,dict(passed=True,schema="casfs.journal-export-native-contract.v1",binary_sha256=binary_sha,workspace_removed=True))
    need(re.fullmatch("[0-9a-f]{40}",revision) and re.fullmatch("[0-9a-f]{64}",binary_sha),"build identity")
    binary=r["version"]["argv"][0]
    subset(load(cmd(r["version"],[binary,"--version"],0)),dict(revision=revision))
    w,up=r["work"],r["uppers"]
    src,jd=w+"/store",w+"/journal"
    need(all(Path(v).is_absolute() for v in (binary,w,up)) and w!=up,"fixture paths unavailable")
    cmd(r["init"],[binary,"init",src],0)
    base,other,gen=sha(wire(False)),sha(wire(False,0o750)),sha(wire(True))
    subset(r,dict(base=base,other_base=other,generation=gen,generation_hex=wire(True).hex(),
                  payload_bytes={key:b.hex() for key,b in VERIFIED.items()}))
    same([cmd(row,[binary,"snapshot",src,w+"/native"],0).strip() for row in r["snapshots"]],[base,other],
         "input snapshot disagrees with independent canonical V1")
    cmd(r["seed_ref"],[binary,"publish",src,"export-pin","-",base],0)
    subset(load(cmd(r["post_ref"],[binary,"ref",src,"export-pin"],0)),dict(schema="casfs.ref.v1",name="export-pin",root=base))
    wal=bytes.fromhex(r["wal_hex"])
    ws,ep,jbase,records=decode(wal)
    need(jbase==base and sha(wal)==r["wal_sha256"] and (ws,ep)==(r["workspace"],r["epoch"]),"journal/source identity")
    rlive=r["live"]
    subset(rlive,dict(passed=True))
    live=check_view(rlive["view"])
    apply(records,live)
    groups={(v["device"],v["ino"]):v["size"] for v in live.values() if v["kind"]=="regular"}
    logical=sum(groups.values())
    need(len(groups)==4 and logical==len(BODY)*2+len(NEW)+len(BASEONLY),"wrong final inode logical-size charge")
    same(r["logical_inode_bytes"],logical,"wrong reported logical-size charge")
    seq=len(records)
    writer_id=writer(r["writer"],[binary,"journal-mount-new",src,base,w+"/mnt-writer",up+"/writer",jd],
                     base,ws,ep,seq,len(wal))
    tail=bytes.fromhex(r["tail_hex"])
    need(tail==b"UWT1\1\1\0\0"+bytes.fromhex(ep)[:7] and len(tail)==15,"invalid synthetic EOF prefix")
    def other_id(v):
        return ("0" if v[0]!="0" else "1")+v[1:]
    damaged_crc=wal[:-1]+bytes([wal[-1]^1])
    damaged_typed=wal+frame(seq+1,b"JED1\x7f",epoch=bytes.fromhex(ep))
    subset(r,dict(damaged_logs={"bad_crc":damaged_crc.hex(),"bad_typed":damaged_typed.hex()},
                  damaged_payload=dict(name=sha(BASEONLY),data_hex=(BASEONLY[:-1]+bytes([BASEONLY[-1]^1])).hex())))
    lens=[]
    at=84
    while at<len(wal):
        n=int.from_bytes(wal[at+32:at+36],"big")
        lens.append(n)
        at+=60+n
    bounds=["--wal-max-records",str(seq),"--wal-max-bytes",str(len(wal)),"--wal-max-record-bytes",str(max(lens))]
    expected={"busy","clean","repeat","logical_short","logical_exact","short_budget","tail","workspace","epoch","base","bad_crc","bad_typed","bad_payload"}
    need(set(r["cases"])==expected,"missing or unrecognized export case")
    originals={}
    captured_refs=None
    namespace=None
    for name,c in r["cases"].items():
        bad_payload=name=="bad_payload"
        s=w+"/store-bad-payload" if bad_payload else src
        j=w+"/journal-"+name if name in ("bad_crc","bad_typed") else jd
        flags=bounds if name=="repeat" else (["--wal-max-bytes",str(len(wal)-1)] if name=="short_budget" else [])
        if name in ("logical_short","logical_exact"):
            flags=["--export-max-logical-bytes",str(logical-(name=="logical_short"))]
        argv=[binary,"journal-export",s,other if name=="base" else base,up+"/export-"+name,j,
              "--workspace",other_id(ws) if name=="workspace" else ws,"--epoch",other_id(ep) if name=="epoch" else ep,*flags]
        before,after=c["before"],c["after"]
        same(before,after,"journal or refs modified")
        want=wal if name in ("busy","clean","repeat","short_budget","logical_short","logical_exact") else wal+tail
        if name=="bad_crc": want=damaged_crc
        if name=="bad_typed": want=damaged_typed
        same(before["journal"],files(want),name+" journal bytes")
        refs=before["refs"]
        need(type(refs) is dict and any(v.get("sha256") for v in refs.values()),"missing populated refs inventory")
        if not bad_payload:
            if captured_refs is None: captured_refs=refs
            same(captured_refs,refs,"operative refs changed between exports")
        witness=c["mounts_before"]
        same(witness,c["mounts_after"],"mount namespace changed across command")
        need(type(witness["namespace_inode"]) is int and witness["namespace_inode"]>0 and witness["table_rows"]>0 and
             re.fullmatch("[0-9a-f]{64}",witness["table_sha256"]),"missing mount table witness")
        if namespace is None: namespace=witness["namespace_inode"]
        same(witness["namespace_inode"],namespace,"different mount namespace")
        same(witness["fixture_mounts"],[writer_id] if name=="busy" else [],"unexpected fixture mount at command endpoint")
        same(c["upper_before"],[],"upper not fresh")
        same(c["upper_after"],[],"upper not cleaned")
        if name in ("clean","repeat","tail","logical_exact"):
            row=load(cmd(c["command"],argv,0))
            generation_report(row,gen,base,ws,ep,seq,len(wal),len(tail) if name=="tail" else 0,logical if name=="logical_exact" else 1<<30)
            originals[name]=row["generation"]
            if name in ("clean","repeat"):
                cmd(c["checkout"],[binary,"checkout",src,gen,w+"/checkout-"+name],0)
                check_view(c["view"])
        else:
            stdout=cmd(c["command"],argv,2)
            need(not stdout.strip(),"refusal printed success output")
            error=load(c["command"]["stderr"])
            subset(error,dict(schema="casfs.error.v1"))
            if name=="logical_short":
                subset(error,dict(kind="InvalidInput"))
                cas=c["cas_before"]
                same(cas,c["cas_after"],"CAS inventory changed on logical budget refusal")
                need(base in cas and other in cas and gen not in cas,"refusal fixture was not pre-export")
                for key,observed in cas.items():
                    need(re.fullmatch("[0-9a-f]{64}",key) and observed["sha256"]==key and type(observed["bytes"]) is int and
                         observed["bytes"]>=0 and observed["ino"]>0,"invalid observed object inventory")
                for body in (wire(False),wire(False,0o750),b"original data",BODY,BASEONLY):
                    subset(cas[sha(body)],dict(bytes=len(body),sha256=sha(body)))
            elif name=="busy":
                subset(error,dict(kind="WouldBlock"))
            else:
                need(type(error["kind"]) is str and error["kind"],"untyped export refusal")
    out.update(replay_passed=True,revision=revision,binary_sha256=binary_sha,base=base,generation=gen,
               journal_sha256=sha(wal),valid_bytes=len(wal),last_seq=seq,compatible_tail_bytes_preserved=15,
               distinct_verified_objects=len(VERIFIED),distinct_verified_bytes=sum(map(len,VERIFIED.values())),
               entries=7,reachable_regular_inodes=len(groups),logical_inode_bytes=logical,one_below_unchanged_cas=True,
               matching_export_generations=originals,verified_native_checkouts=2,
               rejected_exports=len(expected)-len(originals),reference_preserved=True,mount_table_endpoints_matched=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("frame",type=Path)
    p.add_argument("--sha256",required=True)
    p.add_argument("--binary-sha256",required=True)
    p.add_argument("--revision",required=True)
    a=p.parse_args()
    out=dict(replay_passed=False,scope="Offline V1 content/mode/alias and JED1 replay, native checkout and command endpoint receipts.")
    try:
        with a.frame.open("rb") as f:
            raw=f.read(4*1024*1024+1)
        need(len(raw)<=4*1024*1024,"fixture receipt too large")
        out["frame_sha256"]=sha(raw)
        same(out["frame_sha256"],a.sha256,"frame SHA256 mismatch")
        replay(raw,a.revision,a.binary_sha256,out)
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError) as error:
        out["error"]=str(error)
    print(json.dumps(out,sort_keys=True))
    return 0 if out["replay_passed"] else 1


if __name__=="__main__":
    sys.exit(main())
