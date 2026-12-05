"""Offline independent byte and receipt replay for the bounded mounted JED1 fixture."""
import argparse
import errno
import hashlib
import json
from pathlib import Path
import re
import sys

from logical_tree_report_contract import load, need


A,L,I,N=[s.hex() for s in (b"alpha",b"alpha-link",b"independent",b"keep/new-\xfe")]
AT,MT=1600000001123456789,1600000002987654321
SCOPE="daemon-acknowledged-operations"
LIMITS=dict(max_record_bytes=1048576,max_journal_bytes=268435456,max_records=1048576,record_bytes_scope="opaque-body")


def same(a,b,why):
    need(json.dumps(a,sort_keys=True)==json.dumps(b,sort_keys=True),why)


def subset(row,expected):
    for key,val in expected.items():
        same(row[key],val,key+" mismatch")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def table_entry(byte):
    for _ in range(8):
        byte=(byte>>1)^(0x82f63b78 if byte&1 else 0)
    return byte


TABLE=tuple(map(table_entry,range(256)))


def crc(raw):
    value=0xffffffff
    for b in raw:
        value=TABLE[(value^b)&255]^(value>>8)
    return value^0xffffffff


class Cursor:
    def __init__(self,data):
        self.raw=data
        self.pos=0

    def take(self,n):
        end=self.pos+n
        need(0<=n and end<=len(self.raw),"truncated record")
        data=self.raw[self.pos:end]
        self.pos=end
        return data

    def num(self,n,signed=False):
        return int.from_bytes(self.take(n),"big",signed=signed)


def body_record(body,seq):
    c=Cursor(body)
    need(c.take(4)==b"JED1","bad redo magic")
    tag=c.num(1)
    row=dict(seq=seq,tag=tag,ino=c.num(8))
    if tag==1:
        row.update(parent=c.num(8),mode=c.num(2),now=c.num(8,True))
        name=c.take(c.num(2))
        need(0<len(name)<=255 and name not in (b".",b"..") and b"/" not in name and b"\0" not in name,"invalid raw component")
        row["name_hex"]=name.hex()
    else:
        need(tag in (2,3),"unknown redo tag")
        row["prior"]=c.num(8)
        if tag==2:
            row["offset"]=c.num(8)
            length=c.num(4)
            need(0<length<=65536,"invalid write span")
        else:
            row.update(size=c.num(8),flags=c.num(1))
            need(0<row["flags"]<16,"invalid setattr flags")
        row.update(mode=c.num(2),atime=c.num(8,True),mtime=c.num(8,True),ctime=c.num(8,True))
        if tag==2:
            row["data_hex"]=c.take(length).hex()
    need(c.pos==len(body) and row["mode"]<=0o7777,"noncanonical redo body")
    return row


def decode(raw):
    need(84<len(raw)<=4<<20,"unexpected fixture log length")
    c=Cursor(raw)
    need(c.take(8)==b"CASFSUW1" and (c.num(2),c.num(2),c.num(4))==(1,0,0),"file header")
    ws,ep,base=c.take(16),c.take(16),c.take(32)
    need(c.num(4)==crc(raw[:80]),"header CRC32C")
    records=[]
    while c.pos<len(raw):
        start=c.pos
        need(c.take(8)==b"UWT1\1\1\0\0" and c.take(16)==ep,"frame identity/epoch")
        seq,size=c.num(8),c.num(4)
        need(seq==len(records)+1 and 0<size<=1<<20 and c.num(4)==crc(raw[start:start+36]),"frame sequence/size/header CRC32C")
        body=c.take(size)
        need(c.take(4)==b"UWS1" and c.num(8)==seq and c.num(4)==size,"trailer binding")
        end=c.pos
        need(c.num(4)==crc(raw[start:end]),"frame CRC32C")
        records.append(body_record(body,seq))
    return ws.hex(),ep.hex(),base.hex(),records


def state_projection(records,probe):
    before=probe["before"]
    need(set(before)=={A,L,I},"initial name set")
    same(before[A],before[L],"base hardlink differs")
    for key in (A,I):
        subset(before[key],dict(data_hex=b"0123456789".hex(),size=10,links=2 if key==A else 1))
    need(before[A]["ino"]!=before[I]["ino"],"independent equal content collapsed")
    state={x["ino"]:dict(x) for x in before.values()}
    path_inode={k:v["ino"] for k,v in before.items()}
    combined=False
    for r in records:
        ino=r["ino"]
        if r["tag"]==1:
            need(ino not in state and N not in path_inode and r["parent"]==probe["parent_ino"]
                 and r["name_hex"]==b"new-\xfe".hex(),"unexpected CREATE binding")
            path_inode[N]=ino
            state[ino]=dict(ino=ino,links=1,mode=r["mode"],size=0,data_hex="",atime=r["now"],mtime=r["now"],ctime=r["now"])
            continue
        s=state[ino]
        data=bytes.fromhex(s["data_hex"])
        need(len(data)==s["size"]==r["prior"],"unexpected redo preimage length")
        if r["tag"]==2:
            pos=r["offset"]
            fragment=bytes.fromhex(r["data_hex"])
            need(pos+len(fragment)<=1<<20 and s["atime"]==r["atime"] and s["mode"]==r["mode"]
                 and r["mtime"]==r["ctime"],"unsupported WRITE state or span")
            data=data[:pos]+bytes(max(0,pos-len(data)))+fragment+data[pos+len(fragment):]
        else:
            flags,size=r["flags"],r["size"]
            need(size<=1<<20 and (flags&1 or size==len(data)) and (flags&2 or s["mode"]==r["mode"])
                 and (flags&4 or s["atime"]==r["atime"]) and (flags&9 or s["mtime"]==r["mtime"]),"unselected SETATTR effect")
            data=data[:size]+bytes(max(0,size-len(data)))
            combined |= (flags&12)==12 and (r["atime"],r["mtime"])==(AT,MT)
        s.update({k:r[k] for k in ("mode","atime","mtime","ctime")})
        s.update(size=len(data),data_hex=data.hex())
    need(combined,"combined explicit timestamps missing")
    final={k:state[v] for k,v in path_inode.items()}
    same(final,probe["after"],"live view differs from independent redo")
    subset(final[A],dict(links=2,mode=0o640,data_hex=(b"01XY4567"+bytes(4)).hex(),atime=AT,mtime=MT))
    subset(final[I],dict(links=1,data_hex=b"I\0".hex()))
    subset(final[N],dict(links=1,mode=0o660,data_hex=(bytes(7)+b"new!").hex()))
    return final


def files(raw):
    return {"wal.lock":{"bytes":0,"sha256":sha(b"")},"wal.log":{"bytes":len(raw),"sha256":sha(raw)}}


def cmd(row,argv,exit_code,kind=None):
    subset(row,dict(argv=argv,exit=exit_code))
    if kind:
        err=load(row["stderr"])
        subset(err,dict(schema="casfs.error.v1",kind=kind))
        if kind=="Unsupported":
            subset(err,dict(errno=errno.EOPNOTSUPP))
    return row["stdout"]


def info(row,raw,valid,seq,workspace,epoch,base,argv):
    expected=dict(schema="casfs.wal.info.v1",workspace=workspace,epoch=epoch,base_generation=base,last_seq=seq,
                  valid_bytes=valid,tail_bytes=len(raw)-valid,framing_complete=len(raw)==valid,
                  transaction_semantics_checked=False,limits=LIMITS)
    subset(row,expected)
    subset(load(cmd(row["command"],argv,0)),expected)
    subset(row,dict(files_before=files(raw),files_after=files(raw)))


def cleanup(row,code):
    subset(row["cleanup"],dict(exit=code,residual_mount=None,mountpoint_entries=[],upper_entries=[]))
    need(not row["cleanup"].get("still_running"),"daemon still running")


def mountinfo_rw(line,point):
    left,right=line.split(" - ",1)
    cols,tail=left.split(),right.split()
    decoded=re.sub(rb"\\([0-7]{3})",lambda m:bytes([int(m[1],8)]),cols[4].encode())
    need(decoded==point.encode() and "rw" in cols[5].split(",") and "ro" not in cols[5].split(","),
         "wrong kernel mountpoint/options")
    return dict(id=int(cols[0]),device=cols[2],options=cols[5],filesystem=tail[0],source=tail[1])


def healthy_mount(row,argv,base,ws,ep,start_seq,start_size,seq,size,repair):
    subset(row,dict(argv=argv))
    m=row["mount"]
    subset(m,mountinfo_rw(m["mountinfo"],argv[4]))
    need(m["filesystem"]=="fuse.casfs-cow" and re.fullmatch("casfs-cow:[0-9a-f]{32}",m["source"]),"unexpected mount")
    need(type(row["pid"]) is int and row["pid"]>0 and type(row["starttime_ticks"]) is int and row["starttime_ticks"]>0,
         "daemon identification unavailable")
    events=[load(line) for line in row["stdout"].splitlines() if line.strip()]
    logs=[e for e in events if e.get("schema")=="casfs.journal.mount.v1"]
    need([e.get("event") for e in logs]==["ready","stopped"],"missing or duplicate lifecycle records")
    same(logs[0],row["ready"],"ready capture differs")
    for e,s,end in ((logs[0],start_seq,start_size),(logs[1],seq,size)):
        subset(e,dict(pid=row["pid"],mount_id=m["id"],source=m["source"],workspace=ws,epoch=ep,
                      base_generation=base,last_seq=s,valid_bytes=end,fenced=False,
                      repaired_tail_bytes=repair,durability_scope=SCOPE))
    cleanup(row,0)
    subset(load(cmd(row["cleanup"]["unmount"],[argv[0],"unmount",argv[4]],0)),dict(schema="casfs.mount.lifecycle.v1",state="unmounted"))
    subset(row["probe"],dict(passed=True,schema="casfs.journal-native-contract.v1"))
    return m["source"]


def replay(raw,revision,binary_sha,result):
    r=load(raw)
    result.update(producer_passed=r.get("passed"),producer_error=r.get("error"),workspace_removed=r.get("workspace_removed"))
    subset(r,dict(schema="casfs.journal-native-contract.v1",passed=True,workspace_removed=True,binary_sha256=binary_sha))
    need(re.fullmatch("[0-9a-f]{40}",revision) and re.fullmatch("[0-9a-f]{64}",binary_sha),"invalid build identity")
    binary=r["version_command"]["argv"][0]
    version=load(cmd(r["version_command"],[binary,"--version"],0))
    same(version,r["binary_version"],"binary version source")
    subset(version,dict(revision=revision))
    work,uppers=r["work"],r["upper_root"]
    store,journal=work+"/store",work+"/journal"
    need(all(Path(p).is_absolute() for p in (binary,work,uppers)) and work!=uppers,"unidentified workspace or upper")
    cmd(r["init_command"],[binary,"init",store],0)
    snapshots=r["snapshot_commands"]
    need(len(snapshots)==2,"missing base snapshots")
    bases=[cmd(c,[binary,"snapshot",store,work+"/native"],0).strip() for c in snapshots]
    need(all(re.fullmatch("[0-9a-f]{64}",b) for b in bases) and bases[0]!=bases[1],"invalid distinct generations")
    wal=bytes.fromhex(r["wal_hex"])
    ws,ep,base,records=decode(wal)
    need(base==r["base"]==bases[0] and sha(wal)==r["wal_sha256"],"WAL base or digest mismatch")
    cmd(r["seed_ref"],[binary,"publish",store,"wal-existing","-",base],0)
    same(records,r["jed1_records"],"redo summary differs from raw bytes")
    seq=len(records)
    tail=bytes.fromhex(r["synthetic_tail_hex"])
    need(len(tail)==15 and tail==b"UWT1\1\1\0\0"+bytes.fromhex(ep)[:7],"not a canonical 15-byte next-frame prefix")
    old=wal+tail
    ia=[binary,"wal-info",journal]
    info(r["clean_info"],wal,len(wal),seq,ws,ep,base,ia)
    info(r["tail_info"],old,len(wal),seq,ws,ep,base,ia)
    info(r["recovered_info"],wal,len(wal),seq,ws,ep,base,ia)
    def argv(label,b,w,e):
        args=[binary,"journal-mount-new" if label=="new" else "journal-mount-resume",
              store,b,work+"/mnt-"+label,uppers+"/"+label,journal]
        return args if label=="new" else args+["--workspace",w,"--epoch",e]
    new,resume=r["new"],r["resume"]
    first=healthy_mount(new,argv("new",base,ws,ep),base,ws,ep,0,84,seq,len(wal),0)
    second=healthy_mount(resume,argv("resume",base,ws,ep),base,ws,ep,seq,len(wal),seq,len(wal),15)
    need(first!=second,"mount source reused")
    subset(resume,dict(files_before=files(old),files_at_ready=files(wal)))
    for rec,expected in ((new,wal[:84]),(resume,wal)):
        p=rec["probe"]
        cmd(p["busy_wal_info"],ia,2,"WouldBlock")
        subset(p,dict(busy_before=files(expected),busy_after=files(expected),live_wal_sha256=sha(wal)))
    final=state_projection(records,new["probe"])
    same(final,resume["probe"]["after"],"fresh-upper state differs from WAL")
    live=new["probe"]
    subset(live,dict(refusals_before=files(wal),refusals_after=files(wal),
                     mutation_errno={k:errno.EOPNOTSUPP for k in ("unlink","rename","link","symlink","mkdir","rmdir","dir_setattr")}))
    for label,ref,expected,root,exit_code in (("first","wal-rejected","-",None,1),("stale","wal-existing",bases[1],base,0)):
        key="commit_refusal" if label=="first" else "stale_commit_refusal"
        cmd(live[key],[binary,"commit",work+"/mnt-new",uppers+"/new",ref,expected],2,"Unsupported")
        prefix="" if label=="first" else "stale_"
        for sub in ("ref_before","ref_after"):
            subset(load(cmd(live[prefix+sub],[binary,"ref",store,ref],exit_code)),
                   dict(schema="casfs.ref.v1",name=ref,root=root))
        same(live[prefix+"ref_before"],live[prefix+"ref_after"],"ref changed after refused commit")
        left,right=live["refs_at_"+label],live["refs_after_"+label]
        need(type(left) is dict and any(v["sha256"] is not None for v in left.values()),"ref inventory incomplete")
        same(left,right,"raw ref storage changed")
        subset(live,{"wal_at_"+label:files(wal),"wal_after_"+label:files(wal)})
    denied=r["wrong_identity"]
    need(set(denied)=={"base","workspace","epoch"},"wrong-identity coverage")
    def alter(s):
        return ("0" if s[0]!="0" else "1")+s[1:]
    for label,b,w,e in (("base",bases[1],ws,ep),("workspace",base,alter(ws),ep),("epoch",base,ws,alter(ep))):
        x=denied[label]
        subset(x,dict(mount=None,ready=None,argv=argv(label,b,w,e),expected_base=b,expected_workspace=w,
                      expected_epoch=e,files_before=files(old),files_after=files(old)))
        cleanup(x,2)
        subset(load(x["stderr"]),dict(schema="casfs.error.v1",kind="InvalidData"))
        need(not x["stdout"].strip(),"refused mount emitted success receipt")
    result.update(replay_passed=True,revision=revision,binary_sha256=binary_sha,base=base,workspace=ws,epoch=ep,
                  valid_bytes=len(wal),last_seq=seq,wal_sha256=sha(wal),repaired_tail_bytes=15,
                  create_frames=sum(r["tag"]==1 for r in records),write_frames=sum(r["tag"]==2 for r in records),
                  setattr_frames=sum(r["tag"]==3 for r in records),mount_sources=[first,second],
                  recovered_bindings=len(final),wrong_identity_refusals=3,rejected_commit_ref_inventories=2)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("frame",type=Path)
    parser.add_argument("--sha256",required=True)
    parser.add_argument("--binary-sha256",required=True)
    parser.add_argument("--revision",required=True)
    a=parser.parse_args()
    result=dict(replay_passed=False,scope="Retained native observations, exact JED1 WAL and synthetic incomplete EOF repair after clean stop.")
    try:
        with a.frame.open("rb") as f:
            raw=f.read(16*1024*1024+1)
        need(len(raw)<=16*1024*1024,"oversized fixture receipt")
        result["receipt_sha256"]=sha(raw)
        need(result["receipt_sha256"]==a.sha256,"raw frame SHA256 differs")
        replay(raw,a.revision,a.binary_sha256,result)
    except (OSError,ValueError,IndexError,TypeError,KeyError,AttributeError) as error:
        result["error"]=str(error)
    print(json.dumps(result,sort_keys=True))
    return 0 if result["replay_passed"] else 1


if __name__=="__main__":
    sys.exit(main())
