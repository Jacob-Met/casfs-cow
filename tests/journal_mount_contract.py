"""Native journal mount/reopen contract for an isolated Linux namespace with a fresh tmpfs upper parent."""
import argparse
from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

from paged_mount_native_contract import identity as mounted, proc_start, logs
from wal_frame_contract import checksum, digest, frame, inventory, need


ALPHA,ALIAS,EQUAL,NEW=b"alpha",b"alpha-link",b"independent",b"keep/new-\xfe"
INITIAL=b"0123456789"
ATIME,MTIME=1_600_000_001_123456789,1_600_000_002_987654321
SCOPE="daemon-acknowledged-operations"


def command(binary,*args):
    r=subprocess.run([binary,*args],stdin=subprocess.DEVNULL,capture_output=True,timeout=15)
    return dict(argv=list(map(str,[binary,*args])),exit=r.returncode,stdout=r.stdout.decode(),stderr=r.stderr.decode())


def ok(binary,*args):
    r=command(binary,*args)
    need(r["exit"]==0,f"{args[0]} failed: {r['stderr'][-500:]}")
    return r["stdout"]


def rejected(row,kind):
    e=json.loads(row["stderr"])
    need(row["exit"]==2 and e["schema"]=="casfs.error.v1" and e["kind"]==kind,f"wrong rejection: {row}")
    if kind=="Unsupported":
        need(e["errno"]==errno.EOPNOTSUPP,"commit refusal lacks EOPNOTSUPP")


def logbytes(path):
    with path.open("rb") as f:
        raw=f.read(4*1024*1024+1)
    need(len(raw)<=4*1024*1024,"fixture log unexpectedly large")
    return raw


def journal_files(directory):
    return {p.name:{"bytes":p.stat().st_size,"sha256":digest(logbytes(p))} for p in directory.iterdir()}


def unpack(fmt,raw,offset):
    return struct.unpack_from(">"+fmt,raw,offset)


def decode_log(raw,base,workspace,epoch):
    need(len(raw)>=84 and raw[:16]==b"CASFSUW1"+struct.pack(">HHI",1,0,0) and raw[16:32].hex()==workspace
         and raw[32:48].hex()==epoch and raw[48:80].hex()==base and raw[80:84]==checksum(raw[:80]),"WAL header")
    records=[]
    at=84
    while at<len(raw):
        head=raw[at:at+40]
        need(len(head)==40 and head[:8]==b"UWT1"+bytes([1,1,0,0]) and head[8:24].hex()==epoch
             and head[36:40]==checksum(head[:36]),"frame header")
        seq,size=unpack("QI",head,24)
        end=at+40+size
        body=raw[at+40:end]
        trailer=raw[end:end+20]
        need(seq==len(records)+1 and 5<=size<=1<<20 and len(body)==size and len(trailer)==20 and
             trailer[:16]==b"UWS1"+struct.pack(">QI",seq,size) and trailer[16:]==checksum(raw[at:end+16]),
             "frame length/sequence/checksum")
        need(body[:4]==b"JED1","wrong redo type")
        tag=body[4]
        if tag==1:
            ino,parent,mode,now,length=unpack("QQHqH",body,5)
            n=body[33:]
            need(length==len(n) and 0<length<=255 and b"/" not in n and b"\0" not in n,"create name")
            item=dict(tag=tag,ino=ino,parent=parent,mode=mode,now=now,name_hex=n.hex())
        elif tag in (2,3):
            ino,prior,value=unpack("QQQ",body,5)
            if tag==2:
                length,=unpack("I",body,29)
                need(0<length<=65536 and len(body)==59+length,"write body length")
                item=dict(tag=tag,ino=ino,prior=prior,offset=value,data_hex=body[59:].hex())
                offset=33
            else:
                need(len(body)==56 and 0<body[29]<16,"setattr flags/length")
                item=dict(tag=tag,ino=ino,prior=prior,size=value,flags=body[29])
                offset=30
            mode,a,m,c=unpack("Hqqq",body,offset)
            item.update(mode=mode,atime=a,mtime=m,ctime=c)
        else:
            raise ValueError("unknown JED1 tag")
        need(item["mode"]<=0o7777,"noncanonical JED1 mode")
        records.append(dict(seq=seq,**item))
        at=end+20
    return records


def observe(root,names):
    out={}
    for n in names:
        p=os.path.join(os.fsencode(root),n)
        before=os.lstat(p)
        with open(p,"rb") as f:
            data=f.read()
        after=os.lstat(p)
        need(before.st_atime_ns==after.st_atime_ns,"automatic atime changed")
        out[n.hex()]=dict(ino=after.st_ino,links=after.st_nlink,mode=stat.S_IMODE(after.st_mode),size=after.st_size,
                          atime=after.st_atime_ns,mtime=after.st_mtime_ns,ctime=after.st_ctime_ns,data_hex=data.hex())
    return out


def edits(point):
    p=lambda n:os.path.join(os.fsencode(point),n)
    fd=os.open(p(ALPHA),os.O_RDWR)
    try:
        need(os.pwrite(fd,b"XY",2)==2,"short pwrite")
        os.fsync(fd)
    finally:
        os.close(fd)
    with open(p(ALIAS),"ab",buffering=0) as f:
        need(f.write(b"-tail")==5,"short append")
        os.fsync(f.fileno())
    os.truncate(p(ALIAS),8)
    os.truncate(p(ALPHA),12)
    os.chmod(p(ALIAS),0o640)
    os.utime(p(ALPHA),ns=(ATIME,MTIME))
    with open(p(ALPHA),"rb") as f:
        os.fsync(f.fileno())
    fd=os.open(p(EQUAL),os.O_TRUNC|os.O_WRONLY)
    try:
        need(os.write(fd,b"I\0")==2,"short independent write")
        os.fsync(fd)
    finally:
        os.close(fd)
    fd=os.open(p(NEW),os.O_CREAT|os.O_EXCL|os.O_RDWR,0o660)
    try:
        need(os.pwrite(fd,b"new",7)==3,"short created-file write")
        os.fchmod(fd,0o660)
        os.fsync(fd)
    finally:
        os.close(fd)
    with open(p(NEW),"ab",buffering=0) as f:
        need(f.write(b"!")==1,"short created-file append")
        os.fsync(f.fileno())
    return observe(point,[ALPHA,ALIAS,EQUAL,NEW])


def project(records,before,after,parent):
    state={s["ino"]:dict(s) for s in before.values()}
    combined=False
    for r in records:
        ino=r["ino"]
        if r["tag"]==1:
            need(ino not in state and r["name_hex"]==NEW.rsplit(b"/",1)[1].hex() and r["parent"]==parent,
                 "create binding mismatch")
            state[ino]=dict(ino=ino,mode=r["mode"],links=1,size=0,data_hex="",atime=r["now"],mtime=r["now"],ctime=r["now"])
            continue
        s=state[ino]
        data=bytearray.fromhex(s["data_hex"])
        need(len(data)==r["prior"],"redo prior-size mismatch")
        if r["tag"]==2:
            raw=bytes.fromhex(r["data_hex"])
            at=r["offset"]
            need(at+len(raw)<=1<<20 and r["atime"]==s["atime"],"invalid fixture write offset or atime")
            data.extend(bytes(max(0,at+len(raw)-len(data))))
            data[at:at+len(raw)]=raw
        else:
            size=r["size"]
            need(size<=1<<20 and (size==len(data) or r["flags"]&1),"unselected/excessive size")
            del data[size:]
            data.extend(bytes(size-len(data)))
            if r["flags"]&12==12 and (r["atime"],r["mtime"])==(ATIME,MTIME):
                combined=True
        s.update({k:r[k] for k in ("atime","mtime","ctime","mode")})
        s.update(size=len(data),data_hex=data.hex())
    need(combined,"explicit combined atime/mtime setattr missing")
    for item in after.values():
        need(item==state[item["ino"]],"independent JED1 projection differs from native view")
    alias=after[ALPHA.hex()]
    need(alias==after[ALIAS.hex()] and alias["links"]==2 and alias["mode"]==0o640 and
         (alias["atime"],alias["mtime"])==(ATIME,MTIME) and bytes.fromhex(alias["data_hex"])==b"01XY4567"+bytes(4),
         "base hardlink identity/bytes/mode/time")
    distinct=after[EQUAL.hex()]
    need(distinct["ino"]!=alias["ino"] and distinct["data_hex"]==b"I\0".hex(),"equal-content binding collapsed")
    new=after[NEW.hex()]
    need(new["mode"]==0o660 and bytes.fromhex(new["data_hex"])==bytes(7)+b"new!","created binding differs")


def ref_tree(store):
    base=store/"refs"
    if not base.exists():
        return None
    return {p.relative_to(base).as_posix():dict(mode=p.lstat().st_mode,ino=p.lstat().st_ino,
            mtime_ns=p.lstat().st_mtime_ns,bytes=p.lstat().st_size,sha256=digest(logbytes(p)) if p.is_file() else None)
            for p in [base,*sorted(base.rglob("*"))]}


def refusal(binary,point,upper,journal,stale,record):
    p=lambda n:os.path.join(os.fsencode(point),n)
    results=record["mutation_errno"]={}
    for name,call in (("unlink",lambda:os.unlink(p(ALPHA))),("rename",lambda:os.rename(p(ALPHA),p(b"moved"))),
                      ("link",lambda:os.link(p(ALPHA),p(b"new-link"))),("symlink",lambda:os.symlink(b"alpha",p(b"s"))),
                      ("mkdir",lambda:os.mkdir(p(b"d"))),("rmdir",lambda:os.rmdir(p(b"empty"))),
                      ("dir_setattr",lambda:os.chmod(p(b"keep"),0o700))):
        try:
            call()
        except OSError as e:
            results[name]=e.errno
            need(e.errno==errno.EOPNOTSUPP,f"{name} returned errno {e.errno}")
        else:
            raise ValueError(name+" succeeded")
    store=point.parent/"store"
    record["ref_before"]=command(binary,"ref",store,"wal-rejected")
    record["refs_at_first"]=ref_tree(store)
    record["wal_at_first"]=journal_files(journal)
    r=command(binary,"commit",point,upper,"wal-rejected","-")
    record["commit_refusal"]=r
    rejected(r,"Unsupported")
    record["refs_after_first"]=ref_tree(store)
    record["wal_after_first"]=journal_files(journal)
    record["stale_ref_before"]=command(binary,"ref",store,"wal-existing")
    record["refs_at_stale"]=ref_tree(store)
    record["wal_at_stale"]=journal_files(journal)
    record["stale_commit_refusal"]=command(binary,"commit",point,upper,"wal-existing",stale)
    record["refs_after_stale"]=ref_tree(store)
    record["wal_after_stale"]=journal_files(journal)
    rejected(record["stale_commit_refusal"],"Unsupported")
    record["stale_ref_after"]=command(binary,"ref",store,"wal-existing")
    need(record["refs_at_first"]==record["refs_after_first"] and record["refs_at_stale"]==record["refs_after_stale"]
         and record["stale_ref_before"]==record["stale_ref_after"],"ref storage mutated on refused commit")
    record["ref_after"]=command(binary,"ref",store,"wal-rejected")
    need(record["ref_after"]==record["ref_before"],"ref changed after refused commit")


@contextmanager
def session(binary,work,upper_root,journal,base,ident,label,record):
    verb="journal-mount-resume" if ident else "journal-mount-new"
    point=work/("mnt-"+label)
    upper=upper_root/label
    point.mkdir(mode=0o700)
    upper.mkdir(mode=0o700)
    need(mounted(point) is None,"mountpoint occupied")
    args=[binary,verb,work/"store",base,point,upper,journal]
    if ident:
        args+=["--workspace",ident[0],"--epoch",ident[1]]
    record["argv"]=list(map(str,args))
    proc=owned=None
    out,err=work/(label+".out"),work/(label+".err")
    try:
        with out.open("xb") as stdout,err.open("xb") as stderr:
            proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr)
        record["pid"]=proc.pid
        record["starttime_ticks"]=proc_start(proc.pid)
        deadline=time.monotonic()+15
        ready=None
        while time.monotonic()<deadline:
            current=mounted(point)
            if current:
                need(current["filesystem"]=="fuse.casfs-cow" and re.fullmatch("casfs-cow:[0-9a-f]{32}",current["source"]),
                     "unexpected mount type")
                need(owned is None or owned==current,"mount identity changed")
                owned=current
                ready=next((e for e in logs(out) if e.get("event")=="ready"),None)
                if ready:
                    break
            if proc.poll() is not None:
                break
            time.sleep(0.02)
        record["mount"]=owned
        record["ready"]=ready
        if ready:
            need(ready["schema"]=="casfs.journal.mount.v1" and ready["pid"]==proc.pid and ready["mount_id"]==owned["id"]
                 and ready["source"]==owned["source"] and ready["base_generation"]==base and ready["fenced"] is False
                 and ready["durability_scope"]==SCOPE,"invalid ready lifecycle")
            need("rw" in owned["options"].split(","),"journal mount not writable")
        yield point,upper,ready
    finally:
        clean=record["cleanup"]={}
        current=mounted(point)
        if owned and current==owned:
            clean["unmount"]=command(binary,"unmount",point)
        if proc:
            try:
                clean["exit"]=proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                clean["still_running"]=True
        clean["residual_mount"]=mounted(point)
        if clean["residual_mount"] is None:
            clean["mountpoint_entries"]=list(os.listdir(point))
        clean["upper_entries"]=sorted(os.listdir(upper))
        record["stdout"]=out.read_text(errors="replace") if out.exists() else None
        record["stderr"]=err.read_text(errors="replace") if err.exists() else None
        need(clean.get("residual_mount") is None and not clean.get("still_running") and
             clean.get("mountpoint_entries")==[] and clean["upper_entries"]==[],"incomplete journal fixture cleanup")


def info(binary,journal,base,ident,seq,valid,tail):
    inv=inventory(journal)
    before=journal_files(journal)
    cli=command(binary,"wal-info",journal)
    after=journal_files(journal)
    need(cli["exit"]==0 and inventory(journal)==inv,"wal-info failed or mutated journal")
    row=json.loads(cli["stdout"])
    expected=dict(schema="casfs.wal.info.v1",workspace=ident[0],epoch=ident[1],base_generation=base,last_seq=seq,
                  valid_bytes=valid,tail_bytes=tail,framing_complete=tail==0,transaction_semantics_checked=False)
    expected["limits"]=dict(max_record_bytes=1<<20,max_journal_bytes=256<<20,max_records=1048576,record_bytes_scope="opaque-body")
    for key,val in expected.items():
        need(type(row[key]) is type(val) and row[key]==val,"wal-info differs: "+key)
    return dict(row,command=cli,files_before=before,files_after=after)


def probe(binary,point,upper,journal,mode,record,stale):
    record["busy_before"]=journal_files(journal)
    record["busy_wal_info"]=command(binary,"wal-info",journal)
    record["busy_after"]=journal_files(journal)
    rejected(record["busy_wal_info"],"WouldBlock")
    if mode=="new":
        record["before"]=observe(point,[ALPHA,ALIAS,EQUAL])
        record["parent_ino"]=os.stat(point/"keep").st_ino
        record["after"]=edits(point)
        original=inventory(journal)
        record["refusals_before"]=journal_files(journal)
        refusal(binary,point,upper,journal,stale,record)
        record["refusals_after"]=journal_files(journal)
        need(inventory(journal)==original,"refused operation altered journal")
        need(observe(point,[ALPHA,ALIAS,EQUAL,NEW])==record["after"],"refused operation changed file state")
        need(sorted(os.listdir(point))==["alpha","alpha-link","empty","independent","keep"] and
             os.listdir(os.fsencode(point/"keep"))==[NEW.rsplit(b"/",1)[1]],"refused operation changed namespace")
    else:
        record["after"]=observe(point,[ALPHA,ALIAS,EQUAL,NEW])
    record["live_wal_sha256"]=digest(logbytes(journal/"wal.log"))


def invoke_probe(binary,point,upper,journal,label,work,record,children,stale):
    out=work/(label+".probe")
    err=work/(label+".probe.err")
    with out.open("xb") as stdout,err.open("xb") as stderr:
        child=subprocess.Popen([sys.executable,"-B",str(Path(__file__).resolve()),"--binary",binary,
                                "--live-probe",label,"--point",point,"--upper",upper,"--journal",journal,"--stale-base",stale],
                               stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr)
    children.append(child)
    code=child.wait(timeout=35)
    record["probe"]=json.loads(out.read_bytes())
    need(code==0 and record["probe"]["passed"] is True,f"native probe failed: {record['probe'].get('error',err.read_text()[-400:])}")
    return record["probe"]


def stopped(session,base,ident,seq,offset):
    r=session["cleanup"]
    need(r.get("exit")==0 and r["unmount"]["exit"]==0,"unmount or foreground process failed")
    events=[json.loads(line) for line in session["stdout"].splitlines() if line.strip()]
    rows=[e for e in events if e.get("schema")=="casfs.journal.mount.v1"]
    need([e.get("event") for e in rows]==["ready","stopped"],"missing or duplicate lifecycle events")
    end=rows[-1]
    for key,value in (("source",session["mount"]["source"]),("mount_id",session["mount"]["id"]),("pid",session["pid"]),
                      ("workspace",ident[0]),("epoch",ident[1]),("base_generation",base),("fenced",False),
                      ("durability_scope",SCOPE),("last_seq",seq),("valid_bytes",offset)):
        need(end[key]==value,"stopped mismatch: "+key)


def run(binary,upper_parent,work_parent,result):
    fst=subprocess.run(["stat","-f","-c","%T",str(upper_parent)],capture_output=True,text=True,check=True,timeout=5)
    need(fst.stdout.strip()=="tmpfs","upper parent must be a tmpfs")
    work=Path(tempfile.mkdtemp(prefix="casfs-journal-check-",dir=work_parent))
    uppers=Path(tempfile.mkdtemp(prefix="casfs-journal-upper-",dir=upper_parent))
    journal=work/"journal"
    journal.mkdir(mode=0o700)
    result.update(work=str(work),upper_root=str(uppers))
    attempts=[]
    children=[]
    try:
        store=work/"store"
        result["init_command"]=command(binary,"init",store)
        need(result["init_command"]["exit"]==0,"init failed")
        native=work/"native"
        native.mkdir()
        for nm in ("keep","empty"):
            (native/nm).mkdir()
        (native/"alpha").write_bytes(INITIAL)
        os.chmod(native/"alpha",0o664)
        os.link(native/"alpha",native/"alpha-link")
        (native/"independent").write_bytes(INITIAL)
        first=command(binary,"snapshot",store,native)
        base=first["stdout"].strip()
        (native/"base-marker").write_bytes(b"second valid generation")
        second=command(binary,"snapshot",store,native)
        result["snapshot_commands"]=[first,second]
        need(first["exit"]==second["exit"]==0,"snapshot command failed")
        other=second["stdout"].strip()
        need(re.fullmatch("[0-9a-f]{64}",base) and re.fullmatch("[0-9a-f]{64}",other) and other!=base,"invalid test bases")
        result["base"]=base
        result["seed_ref"]=command(binary,"publish",store,"wal-existing","-",base)
        need(result["seed_ref"]["exit"]==0,"failed to publish fixture ref")
        r=result["new"]={}
        attempts.append(r)
        with session(binary,work,uppers,journal,base,None,"new",r) as (point,upper,ready):
            need(ready,"fresh mount readiness missing")
            ident=(ready["workspace"],ready["epoch"])
            need(all(re.fullmatch("[0-9a-f]{32}",s) for s in ident),"invalid workspace/epoch")
            need((ready["last_seq"],ready["valid_bytes"],ready["repaired_tail_bytes"])==(0,84,0),"fresh WAL not empty")
            probe_new=invoke_probe(binary,point,upper,journal,"new",work,r,children,other)
        wal=journal/"wal.log"
        raw=logbytes(wal)
        result.update(wal_hex=raw.hex(),wal_sha256=digest(raw))
        records=decode_log(raw,base,*ident)
        result["jed1_records"]=records
        seq=len(records)
        need(seq>0 and probe_new["live_wal_sha256"]==digest(raw),"stop changed acknowledged WAL")
        project(records,probe_new["before"],probe_new["after"],probe_new["parent_ino"])
        stopped(r,base,ident,seq,len(raw))
        result["clean_info"]=info(binary,journal,base,ident,seq,len(raw),0)
        tail=frame(seq+1,b"declared synthetic EOF suffix",epoch=bytes.fromhex(ident[1]))[:15]
        with wal.open("ab") as f:
            f.write(tail)
            f.flush()
            os.fsync(f.fileno())
        result["synthetic_tail_hex"]=tail.hex()
        result["tail_info"]=info(binary,journal,base,ident,seq,len(raw),len(tail))
        def differing(s):
            return ("0" if s[:1]!="0" else "1")+s[1:]
        refused=result["wrong_identity"]={}
        for label,b,wrong in (("base",other,ident),("workspace",base,(differing(ident[0]),ident[1])),
                              ("epoch",base,(ident[0],differing(ident[1])))):
            before=inventory(journal)
            r=refused[label]=dict(files_before=journal_files(journal),expected_base=b,expected_workspace=wrong[0],expected_epoch=wrong[1])
            attempts.append(r)
            with session(binary,work,uppers,journal,b,wrong,label,r) as (_,_,ready):
                need(ready is None and r["mount"] is None,"wrong identity mounted")
            r["files_after"]=journal_files(journal)
            rejected(dict(exit=r["cleanup"]["exit"],stderr=r["stderr"]),"InvalidData")
            need(before==inventory(journal),"wrong identity changed or repaired journal")
        r=result["resume"]=dict(files_before=journal_files(journal))
        attempts.append(r)
        with session(binary,work,uppers,journal,base,ident,"resume",r) as (point,upper,ready):
            need(ready and (ready["workspace"],ready["epoch"])==ident and ready["last_seq"]==seq and
                 ready["valid_bytes"]==len(raw) and ready["repaired_tail_bytes"]==len(tail),"resume repair receipt differs")
            r["files_at_ready"]=journal_files(journal)
            need(logbytes(wal)==raw,"recovery rewrote validated prefix")
            recovered=invoke_probe(binary,point,upper,journal,"resume",work,r,children,other)
            need(recovered["after"]==probe_new["after"] and recovered["live_wal_sha256"]==digest(raw),
                 "fresh-upper recovery differs from acknowledged state")
        stopped(r,base,ident,seq,len(raw))
        need(logbytes(wal)==raw,"resume teardown changed log")
        result["recovered_info"]=info(binary,journal,base,ident,seq,len(raw),0)
    finally:
        for c in children:
            if c.poll() is None:
                try: c.wait(timeout=5)
                except subprocess.TimeoutExpired: pass
        safe=all(c.poll() is not None for c in children) and all(a.get("cleanup",{}).get("residual_mount","unknown") is None
                 and not a.get("cleanup",{}).get("still_running") for a in attempts)
        if safe:
            shutil.rmtree(work)
            shutil.rmtree(uppers)
        result["workspace_removed"]=not work.exists() and not uppers.exists()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary",required=True,type=Path)
    p.add_argument("--upper-parent",type=Path)
    p.add_argument("--work-parent",type=Path)
    p.add_argument("--stale-base",help=argparse.SUPPRESS)
    p.add_argument("--live-probe",choices=("new","resume"),help=argparse.SUPPRESS)
    for key in ("point","upper","journal"):
        p.add_argument("--"+key,type=Path,help=argparse.SUPPRESS)
    args=p.parse_args()
    result=dict(passed=False,schema="casfs.journal-native-contract.v1")
    try:
        binary=args.binary.resolve(strict=True)
        if args.live_probe:
            probe(binary,args.point,args.upper,args.journal,args.live_probe,result,args.stale_base)
        else:
            need(args.upper_parent,"--upper-parent is required")
            result["version_command"]=command(binary,"--version")
            need(result["version_command"]["exit"]==0,"version failed")
            result.update(binary_sha256=digest(binary.read_bytes()),binary_version=json.loads(result["version_command"]["stdout"]),
                          scope="Daemon-acknowledged FUSE edits, successful fsync, clean stop and explicit fresh-upper replay.")
            run(binary,args.upper_parent,args.work_parent,result)
            need(result["workspace_removed"],"fixture cleanup incomplete")
        result["passed"]=True
    except (OSError,ValueError,KeyError,TypeError,IndexError,struct.error,subprocess.SubprocessError) as e:
        result["error"]=str(e)
    print(json.dumps(result,sort_keys=True))
    return 0 if result["passed"] else 1


if __name__=="__main__":
    sys.exit(main())
