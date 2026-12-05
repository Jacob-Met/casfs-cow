"""Native clean-stop/export/checkout fixture. Run with a dedicated tmpfs upper parent."""

import argparse
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

from journal_mount_contract import command, decode_log, journal_files, logbytes, ref_tree, session, stopped
from wal_frame_contract import digest, frame, need


ALPHA,ALIAS,DUP=b"alpha",b"alpha-link",b"independent"
NEW=b"keep/new-\xfe"
FINAL=b"exported\0\xff"
EMBEDDED=bytes(7)+b"new!"
UNTOUCHED=b"base-only regular payload"
OLDER=b"original data"
TARGET=NEW


def runok(binary,*args):
    r=command(binary,*args)
    need(r["exit"]==0,f"{args[0]} failed: {r['stderr'][-500:]}")
    return r


def native_base(path):
    path.mkdir(mode=0o751)
    path.chmod(0o751)
    (path/"keep").mkdir(mode=0o750)
    (path/"keep").chmod(0o750)
    for key,data,mode in ((ALPHA,OLDER,0o664),(DUP,FINAL,0o640),(b"untouched",UNTOUCHED,0o444)):
        name=os.path.join(os.fsencode(path),key)
        with open(name,"xb") as f:
            f.write(data)
        os.chmod(name,mode)
    os.link(path/"alpha",path/"alpha-link")
    os.symlink(TARGET,os.path.join(os.fsencode(path),b"pointer"))


def live_edit(point):
    raw=os.fsencode(point)
    a=os.path.join(raw,ALIAS)
    fd=os.open(a,os.O_WRONLY|os.O_TRUNC)
    try:
        need(os.write(fd,FINAL)==len(FINAL),"short alias write")
        os.fchmod(fd,0o640)
        os.fsync(fd)
    finally:
        os.close(fd)
    f=os.open(os.path.join(raw,NEW),os.O_CREAT|os.O_EXCL|os.O_RDWR,0o604)
    try:
        need(os.pwrite(f,b"new!",7)==4,"short raw binding write")
        os.fchmod(f,0o604)
        os.fsync(f)
    finally:
        os.close(f)


def view(path):
    root=os.fsencode(path)
    found={}
    def walk(rel):
        here=os.path.join(root,rel)
        for name in sorted(os.listdir(here)):
            n=os.path.join(rel,name)
            p=os.path.join(root,n)
            st=os.lstat(p)
            row=found[n.hex()]=dict(mode=stat.S_IMODE(st.st_mode),ino=st.st_ino,device=st.st_dev,links=st.st_nlink)
            if stat.S_ISDIR(st.st_mode):
                row["kind"]="directory"
                walk(n)
            elif stat.S_ISLNK(st.st_mode):
                row.update(kind="symlink",target_hex=os.readlink(p).hex())
            else:
                need(stat.S_ISREG(st.st_mode) and st.st_size<=4096,"unexpected fixture type or size")
                with open(p,"rb") as f:
                    data=f.read()
                row.update(kind="regular",size=st.st_size,data_hex=data.hex())
    walk(b"")
    return dict(root_mode=stat.S_IMODE(os.stat(root).st_mode),entries=found)


def projection(v):
    entries=v["entries"]
    groups={}
    for n,row in entries.items():
        if row["kind"]=="regular":
            groups.setdefault((row["device"],row["ino"]),[]).append(n)
    return dict(root_mode=v["root_mode"],entries={k:{a:b for a,b in row.items() if a not in ("device","ino","links")}
                for k,row in entries.items()},regular_links=sorted(sorted(names) for names in groups.values()))


def expected_view(v):
    table=v["entries"]
    kinds={ALPHA:"regular",ALIAS:"regular",DUP:"regular",NEW:"regular",b"untouched":"regular",b"pointer":"symlink",b"keep":"directory"}
    need(v["root_mode"]==0o751 and set(table)=={n.hex() for n in kinds},"root mode or name inventory differs")
    for n,k in kinds.items():
        need(table[n.hex()]["kind"]==k,"wrong object kind")
    need(table[b"keep".hex()]["mode"]==0o750 and table[b"pointer".hex()]["mode"]==0o777 and
         table[b"pointer".hex()]["target_hex"]==TARGET.hex(),"directory or raw symlink differs")
    for n,body,mode,links in ((ALPHA,FINAL,0o640,2),(ALIAS,FINAL,0o640,2),(DUP,FINAL,0o640,1),
                              (NEW,EMBEDDED,0o604,1),(b"untouched",UNTOUCHED,0o444,1)):
        row=table[n.hex()]
        need((row["mode"],row["size"],row["data_hex"],row["links"])==(mode,len(body),body.hex(),links),"regular binding differs")
    need(sorted([ALPHA.hex(),ALIAS.hex()]) in projection(v)["regular_links"],"hardlink identity differs")


def inv(journal,store):
    return dict(journal=journal_files(journal),refs=ref_tree(store))


def object_files(store):
    observed={}
    for p in sorted((store/"objects").iterdir()):
        st=p.lstat()
        need(stat.S_ISREG(st.st_mode),"unexpected loose CAS file type")
        observed[p.name]=dict(bytes=st.st_size,sha256=digest(logbytes(p)),ino=st.st_ino,mode=st.st_mode,mtime_ns=st.st_mtime_ns)
    return observed


def mount_table():
    return Path("/proc/self/mountinfo").read_text().splitlines()


def mount_path(line):
    raw=line.split(" - ",1)[0].split()[4].encode()
    return Path(os.fsdecode(re.sub(rb"\\([0-7]{3})",lambda m:bytes([int(m[1],8)]),raw)))


def mount_witness(paths):
    rows=mount_table()
    own=[]
    for line in rows:
        p=mount_path(line)
        if any(p==root or root in p.parents for root in paths):
            own.append(line)
    return dict(namespace_inode=Path("/proc/self/ns/mnt").stat().st_ino,table_rows=len(rows),
                table_sha256=digest(("\n".join(rows)+"\n").encode()),fixture_mounts=own)


def export_case(binary,store,base,upper_root,journal,ident,name,limits,expect,record):
    upper=upper_root/("export-"+name)
    upper.mkdir(mode=0o700)
    args=[binary,"journal-export",store,base,upper,journal,"--workspace",ident[0],"--epoch",ident[1],*limits]
    record.update(before=inv(journal,store),mounts_before=mount_witness((store.parent,upper_root)),upper_before=os.listdir(upper))
    if name=="logical_short":
        record["cas_before"]=object_files(store)
    r=record["command"]=command(*args)
    if name=="logical_short":
        record["cas_after"]=object_files(store)
        need(record["cas_before"]==record["cas_after"],"under-budget export changed CAS inventory")
    record.update(after=inv(journal,store),mounts_after=mount_witness((store.parent,upper_root)),upper_after=os.listdir(upper))
    need(record["before"]==record["after"],"export mutated WAL or refs")
    need(record["mounts_before"]==record["mounts_after"] and record["upper_before"]==record["upper_after"]==[],
         "export left a mount or upper artifact")
    if not expect:
        need(r["exit"]==2 and not r["stdout"].strip() and json.loads(r["stderr"])["schema"]=="casfs.error.v1",
             f"{name}: expected an export refusal")
        return None
    need(r["exit"]==0,f"{name} export failed: {r['stderr'][-500:]}")
    row=json.loads(r["stdout"])
    need(row["schema"]=="casfs.journal.export.v1" and row["workspace"]==ident[0] and row["epoch"]==ident[1] and
         row["base_generation"]==base and row["journal_mutated"] is False and row["references_published"] is False
         and row["metadata_scope"]=="v1-content-mode-aliases","export result scope/identity")
    return row


def run(binary,upper_parent,work_parent,result):
    fst=subprocess.run(["stat","-f","-c","%T",str(upper_parent)],capture_output=True,text=True,timeout=5,check=True)
    need(fst.stdout.strip()=="tmpfs","fresh upper parent must use tmpfs")
    work=Path(tempfile.mkdtemp(prefix="jed-export-",dir=work_parent))
    uppers=Path(tempfile.mkdtemp(prefix="jed-export-uppers-",dir=upper_parent))
    result.update(work=str(work),uppers=str(uppers),cases={})
    store,journal,native=work/"store",work/"journal",work/"native"
    journal.mkdir(mode=0o700)
    result["writer"]=writer={}
    child=None
    try:
        result["init"]=runok(binary,"init",store)
        native_base(native)
        s1=runok(binary,"snapshot",store,native)
        base=s1["stdout"].strip()
        native.chmod(0o750)
        s2=runok(binary,"snapshot",store,native)
        wrong=s2["stdout"].strip()
        result.update(snapshots=[s1,s2],base=base,other_base=wrong)
        need(base!=wrong and len(base)==len(wrong)==64,"distinct valid base generations required")
        result["seed_ref"]=runok(binary,"publish",store,"export-pin","-",base)
        def call(label,ident,expect,*,d=journal,src=store,b=base,limits=()):
            rec=result["cases"][label]={}
            return export_case(binary,src,b,uppers,d,ident,label,limits,expect,rec)
        with session(binary,work,uppers,journal,base,None,"writer",writer) as (point,_,ready):
            need(ready,"writer did not mount")
            ident=ready["workspace"],ready["epoch"]
            out,err=work/"live.json",work/"live.err"
            with out.open("xb") as stdout,err.open("xb") as stderr:
                child=subprocess.Popen([sys.executable,"-B",str(Path(__file__).resolve()),"--live",point],
                                       stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr)
            code=child.wait(timeout=25)
            result["live"]=json.loads(out.read_bytes())
            need(code==0 and result["live"]["passed"],"fixture edit failed")
            live=result["live"]["view"]
            expected_view(live)
            call("busy",ident,False)
            need(json.loads(result["cases"]["busy"]["command"]["stderr"])["kind"]=="WouldBlock","wrong busy refusal")
        wal=journal/"wal.log"
        raw=logbytes(wal)
        result.update(wal_hex=raw.hex(),wal_sha256=digest(raw),workspace=ident[0],epoch=ident[1])
        records=decode_log(raw,base,*ident)
        seq=len(records)
        stopped(writer,base,ident,seq,len(raw))
        at,max_body=84,0
        while at<len(raw):
            length=int.from_bytes(raw[at+32:at+36],"big")
            max_body=max(max_body,length)
            at+=60+length
        exact=["--wal-max-records",str(seq),"--wal-max-bytes",str(len(raw)),"--wal-max-record-bytes",str(max_body)]
        inodes={(r["device"],r["ino"]):r["size"] for r in live["entries"].values() if r["kind"]=="regular"}
        logical=sum(inodes.values())
        need(len(inodes)==4 and logical==2*len(FINAL)+len(EMBEDDED)+len(UNTOUCHED),"fixture inode logical-size sum")
        result["logical_inode_bytes"]=logical
        call("logical_short",ident,False,limits=["--export-max-logical-bytes",str(logical-1)])
        fail=result["cases"]["logical_short"]["command"]
        need(json.loads(fail["stderr"])["kind"]=="InvalidInput","short logical budget returned wrong error")
        gen=None
        for label,limits in (("clean",()),("repeat",exact)):
            row=call(label,ident,True,limits=limits)
            need(row["limits"]=={"max_logical_bytes":1<<30},"wrong default export budget")
            if gen is None:
                gen=row["generation"]
                need(gen not in result["cases"]["logical_short"]["cas_before"],"generation already present before refusal")
            need(row["generation"]==gen and row["last_seq"]==seq and row["valid_bytes"]==len(raw) and row["tail_bytes"]==0,
                 "repeated generation or bounds mismatch")
            need(row["entries"]==7 and row["verified_objects"]==3 and row["verified_bytes"]==len(FINAL)+len(EMBEDDED)+len(UNTOUCHED),
                 "distinct regular payload verification counts")
            dest=work/("checkout-"+label)
            rec=result["cases"][label]
            rec["checkout"]=runok(binary,"checkout",store,gen,dest)
            checked=rec["view"]=view(dest)
            expected_view(checked)
            need(projection(checked)==projection(live),"checkout differs from last live view")
        exact_logical=call("logical_exact",ident,True,limits=["--export-max-logical-bytes",str(logical)])
        need(exact_logical["generation"]==gen and exact_logical["limits"]=={"max_logical_bytes":logical},
             "exact per-inode budget did not export the same generation")
        result["generation"]=gen
        obj=store/"objects"
        result["generation_hex"]=logbytes(obj/gen).hex()
        result["payload_bytes"]={digest(b):logbytes(obj/digest(b)).hex() for b in (FINAL,EMBEDDED,UNTOUCHED)}
        call("short_budget",ident,False,limits=["--wal-max-bytes",str(len(raw)-1)])
        tail=frame(seq+1,b"fixture suffix",epoch=bytes.fromhex(ident[1]))[:15]
        with wal.open("ab") as f:
            f.write(tail)
            f.flush()
            os.fsync(f.fileno())
        result["tail_hex"]=tail.hex()
        r=call("tail",ident,True)
        need(r["limits"]=={"max_logical_bytes":1<<30} and r["tail_bytes"]==len(tail) and r["last_seq"]==seq and r["valid_bytes"]==len(raw) and r["generation"]==gen,
             "eligible tail changed export")
        for i,label in ((0,"workspace"),(1,"epoch")):
            changed=list(ident)
            changed[i]=("0" if changed[i][0]!="0" else "1")+changed[i][1:]
            call(label,tuple(changed),False)
        call("base",ident,False,b=wrong)
        cases={"bad_crc":raw[:-1]+bytes([raw[-1]^1]),
               "bad_typed":raw+frame(seq+1,b"JED1\x7f",epoch=bytes.fromhex(ident[1]))}
        result["damaged_logs"]={}
        for name,body in cases.items():
            private=work/("journal-"+name)
            shutil.copytree(journal,private)
            (private/"wal.log").write_bytes(body)
            result["damaged_logs"][name]=body.hex()
            call(name,ident,False,d=private)
        copy=work/"store-bad-payload"
        shutil.copytree(store,copy)
        damaged=copy/"objects"/digest(UNTOUCHED)
        damaged.chmod(0o600)
        damaged.write_bytes(UNTOUCHED[:-1]+bytes([UNTOUCHED[-1]^1]))
        result["damaged_payload"]=dict(name=damaged.name,data_hex=damaged.read_bytes().hex())
        call("bad_payload",ident,False,src=copy)
        result["post_ref"]=runok(binary,"ref",store,"export-pin")
        need(logbytes(wal)==raw+tail,"operative WAL differs after all attempts")
    finally:
        if child and child.poll() is None:
            try: child.wait(timeout=5)
            except subprocess.TimeoutExpired: pass
        clean=writer.get("cleanup",{})
        safe=(child is None or child.poll() is not None) and not clean.get("still_running") and clean.get("residual_mount","unknown") is None
        for line in mount_table():
            seen=mount_path(line)
            if any(seen==p or p in seen.parents for p in (work,uppers)):
                safe=False
        if safe:
            shutil.rmtree(work)
            shutil.rmtree(uppers)
        result["workspace_removed"]=not work.exists() and not uppers.exists()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary",type=Path)
    p.add_argument("--upper-parent",type=Path)
    p.add_argument("--work-parent",type=Path)
    p.add_argument("--live",type=Path,help=argparse.SUPPRESS)
    a=p.parse_args()
    result=dict(passed=False,schema="casfs.journal-export-native-contract.v1")
    try:
        if a.live:
            live_edit(a.live)
            result["view"]=view(a.live)
            expected_view(result["view"])
        else:
            need(a.binary and a.upper_parent,"--binary and --upper-parent are required")
            binary=a.binary.resolve(strict=True)
            result.update(binary_sha256=digest(binary.read_bytes()),version=runok(binary,"--version"))
            run(binary,a.upper_parent,a.work_parent,result)
            need(result["workspace_removed"],"fixture cleanup incomplete")
        result["passed"]=True
    except (OSError,TypeError,ValueError,IndexError,KeyError,subprocess.SubprocessError) as e:
        result["error"]=str(e)
    print(json.dumps(result,sort_keys=True))
    return 0 if result["passed"] else 1


if __name__=="__main__":
    sys.exit(main())
