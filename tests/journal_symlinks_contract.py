"""Native opaque symlink targets, mixed replacement, recovery, and V1 checkout."""
import argparse
from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from journal_export_contract import export_case, inv, object_files, mount_witness, runok, view
from journal_mount_contract import command, journal_files, logbytes, ref_tree, stopped, SCOPE
from journal_rename_contract import held, observed, rename
from paged_mount_native_contract import identity as mounted, proc_start, logs
from wal_frame_contract import digest, frame, need

A,B,C = b"base-a",b"base-b",b"base-c"
TMP,MOVE,VICTIM,PLAIN = b"d/new-\xfd",b"move-\xfc",b"regular",b"d/plain"
REL,STALE,LONG = b"d/relative",b"d/stale-\xfa",b"d/long"
BASE_TARGET,ABS_TARGET,REL_TARGET = b"../dangling-\xfb",b"/missing/\xff/../opaque",b".././missing-\x80"
ORIGINAL,OTHER = b"original victim",b"regular bytes\0"
AT,MT = 1620000001123456789,1620000002987654321
LIMIT = 11


def seed(root):
    root.mkdir()
    root.chmod(0o750)
    (root/"d").mkdir()
    (root/"d").chmod(0o750)
    path=lambda n:os.path.join(os.fsencode(root),n)
    for n,b in ((VICTIM,ORIGINAL),(b"plain",OTHER),(b"equal",OTHER)):
        with open(path(n),"xb") as f:
            f.write(b)
        os.chmod(path(n),0o640)
    os.link(path(b"plain"),path(b"plain-link"))
    os.symlink(BASE_TARGET,path(A))
    for n in (B,C):
        os.link(path(A),path(n),follow_symlinks=False)
    os.symlink(b"stale",path(STALE))
    need(os.lstat(path(A)).st_nlink==3 and os.lstat(path(A)).st_ino==os.lstat(path(C)).st_ino,"native symlink hardlinks unavailable")


def edit(point,result):
    path=lambda n:os.path.join(os.fsencode(point),n)
    journal,store=point.parent/"journal",point.parent/"store"
    fd=os.open(path(VICTIM),os.O_RDWR)
    def snap():
        return dict(names=observed(point),held=held(fd),wal=journal_files(journal),refs=ref_tree(store))
    def step(label,operation,allowed=(0,)):
        r=dict(label=label,before=snap())
        result["steps"].append(r)
        try:
            operation()
            status=0
        except OSError as exc:
            status=exc.errno
        except ValueError as exc:
            status="python-embedded-nul" if "null" in str(exc).lower() else str(exc)
        r.update(status=status,after=snap())
        need(status in allowed,f"{label} unexpected {status}")
        if status or label=="alias_noop":
            need(r["before"]==r["after"],label+" changed WAL, refs or visible state")
    result["steps"]=[]
    try:
        result["initial"]=snap()
        step("alias_noop",lambda:rename(path,A,B,0))
        step("alias_noreplace",lambda:rename(path,A,B,1),(errno.EEXIST,))
        step("exchange",lambda:rename(path,A,VICTIM,2),(errno.EOPNOTSUPP,))
        step("link_symlink",lambda:os.link(path(A),path(b"extra"),follow_symlinks=False),(errno.EOPNOTSUPP,))
        step("dir_source",lambda:rename(path,b"d",b"renamed",0),(errno.EOPNOTSUPP,))
        step("empty",lambda:os.symlink(b"",path(TMP)),(errno.ENOENT,errno.EINVAL))
        step("nul",lambda:os.symlink(b"bad\0target",path(TMP)),("python-embedded-nul",))
        step("oversize",lambda:os.symlink(b"x"*4096,path(TMP)),(errno.ENAMETOOLONG,))
        step("plain_move",lambda:rename(path,b"plain",PLAIN,0))
        step("absolute",lambda:os.symlink(ABS_TARGET,path(TMP)))
        step("relative",lambda:os.symlink(REL_TARGET,path(REL)))
        step("maximum",lambda:os.symlink(b"x"*4095,path(LONG)))
        step("unlink_long",lambda:os.unlink(path(LONG)))
        step("absent_move",lambda:rename(path,TMP,MOVE,1))
        step("replace_file",lambda:rename(path,MOVE,VICTIM,0))
        need(held(fd)["links"]==0 and held(fd)["data"]==ORIGINAL.hex() and os.readlink(path(VICTIM))==ABS_TARGET,"displaced regular descriptor")
        def orphan_write():
            need(os.pwrite(fd,b"GONE!",0)==5,"short orphan write")
            os.fsync(fd)
        step("orphan_write",orphan_write)
        def orphan_times():
            os.utime(fd,ns=(AT,MT))
            os.fsync(fd)
        step("orphan_times",orphan_times)
        step("replace_alias",lambda:rename(path,PLAIN,C,0))
        step("replace_symlink",lambda:rename(path,REL,STALE,0))
        step("quota",lambda:os.symlink(b"out of records",path(b"d/over")),(errno.ENOSPC,))
        result["final"]=snap()
        names=result["final"]["names"]
        need(names[A.hex()]==names[B.hex()] and names[A.hex()]["links"]==2 and
             names[C.hex()]["data"]==OTHER.hex() and os.readlink(path(STALE))==REL_TARGET and
             os.readlink(path(VICTIM))==ABS_TARGET and held(fd)["data"]==(b"GONE!"+ORIGINAL[5:]).hex(),"terminal views")
    finally:
        os.close(fd)


@contextmanager
def session(binary,work,upper_root,journal,base,ident,label,record):
    verb="journal-mount-resume" if ident else "journal-mount-new"
    point=work/("mnt-"+label)
    upper=upper_root/label
    point.mkdir(mode=0o700)
    upper.mkdir(mode=0o700)
    need(mounted(point) is None,"mountpoint occupied")
    args=[binary,verb,work/"store",base,point,upper,journal]
    args+=["--wal-max-records",str(LIMIT)]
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


def damaged(raw,epoch):
    start=84
    while start<len(raw):
        length=int.from_bytes(raw[start+32:start+36],"big")
        seq=int.from_bytes(raw[start+24:start+32],"big")
        b=raw[start+40:start+40+length]
        if b[:5]==b"JED1\x0b" and b[38:40]==b"\x02\x01":
            changes={"bad_kind":(38,b"\x07"),"wrong_victim_kind":(39,b"\x02"),
                     "sameino":(29,b[5:13]),"regular_only":(38,b"\x01")}
            out={}
            for label,(pos,replacement) in changes.items():
                changed=b[:pos]+replacement+b[pos+len(replacement):]
                out[label]=raw[:start]+frame(seq,changed,epoch=bytes.fromhex(epoch))
            return out
        start+=60+length
    raise ValueError("no mixed replacement record")


def semantic_case(checks,binary,store,base,uppers,journal,ident,label,expected,flags=()):
    upper=uppers/("check-"+label)
    upper.mkdir(mode=0o700)
    def capture():
        return dict(inventory=inv(journal,store),objects=object_files(store),upper_entries=os.listdir(upper),
                    mounts=mount_witness((store.parent,uppers)))
    row=checks[label]=dict(before=capture())
    row["command"]=cmd=command(binary,"journal-check",store,base,upper,journal,"--workspace",ident[0],"--epoch",ident[1],*flags)
    row["after"]=capture()
    need(row["before"]==row["after"] and row["after"]["upper_entries"]==[],label+" mutated a persistent inventory or upper")
    need(cmd["exit"]==expected,label+" exit "+str(cmd["exit"])+": "+cmd["stderr"][-250:])
    if expected==0:
        report=json.loads(cmd["stdout"])
        need("generation" not in report and report["typed_replay_checked"] is True and
             report["untouched_regular_payloads_verified"] is False,"unexpected check result scope")


def run(a,result):
    binary=a.binary.resolve(strict=True)
    result.update(binary_sha256=digest(binary.read_bytes()),version=runok(binary,"--version"))
    fs=subprocess.run(["stat","-f","-c","%T",a.upper_parent],capture_output=True,text=True,timeout=5,check=True)
    need(fs.stdout.strip()=="tmpfs","upper parent must be tmpfs")
    work=Path(tempfile.mkdtemp(prefix="symlinks-wal-",dir=a.work_parent)).resolve()
    uppers=Path(tempfile.mkdtemp(prefix="symlinks-upper-",dir=a.upper_parent)).resolve()
    store,journal=work/"store",work/"journal"
    result.update(work=str(work),uppers=str(uppers),sessions={})
    child=None
    try:
        journal.mkdir(mode=0o700)
        result["init"]=runok(binary,"init",store)
        seed(work/"native")
        result["snapshot"]=runok(binary,"snapshot",store,work/"native")
        base=result["snapshot"]["stdout"].strip()
        result["pin"]=runok(binary,"publish",store,"symlink-pin","-",base)
        ident=None
        for label in ("new","resume"):
            row=result["sessions"][label]={}
            with session(binary,work,uppers,journal,base,ident,label,row) as (point,_,ready):
                need(ready is not None,"journal session unavailable")
                if ident is None:
                    ident=(ready["workspace"],ready["epoch"])
                out=work/(label+".probe")
                with out.open("xb") as outfd,(work/(label+".probe-errors")).open("xb") as err:
                    child=subprocess.Popen([sys.executable,"-B",__file__,"--probe",label,"--point",point],
                                           stdin=subprocess.DEVNULL,stdout=outfd,stderr=err)
                status=child.wait(timeout=35)
                probe=row["probe"]=json.loads(out.read_bytes())
                need(status==0 and probe["passed"],f"{label} probe: {probe.get('error', 'failed')}")
            raw=logbytes(journal/"wal.log")
            row["info"]=runok(binary,"wal-info",journal)
            stopped(row,base,ident,LIMIT,len(raw))
            if label=="new":
                result["wal_hex"]=raw.hex()
            else:
                need(raw.hex()==result["wal_hex"],"read-only resume changed WAL")
                live=result["sessions"]["new"]["probe"]["final"]["names"]
                need(probe["names"]==live,"fresh upper differs")
        checks=result["checks"]={}
        semantic_case(checks,binary,store,base,uppers,journal,ident,"clean",0)
        wrong=(("f" if ident[0][0]!="f" else "0")+ident[0][1:],ident[1])
        semantic_case(checks,binary,store,base,uppers,journal,wrong,"wrong",2)
        semantic_case(checks,binary,store,base,uppers,journal,ident,"invalid_flag",2,
                                             ("--export-max-logical-bytes","0"))
        e=result["export"]={}
        limits=("--export-max-logical-bytes",str(2*len(OTHER)))
        notice=export_case(binary,store,base,uppers,journal,ident,"symlinks",limits,True,e)
        gen=notice["generation"]
        result["generation_hex"]=logbytes(store/"objects"/gen).hex()
        result["checkout"]=runok(binary,"checkout",store,gen,work/"checkout")
        result["view"]=view(work/"checkout")
        rows=result["view"]["entries"]
        need(set(rows)==set(live)-{""} and result["view"]["root_mode"]==live[""]["mode"],"V1 entry set/root")
        for key,r in rows.items():
            target=live[key]
            need((r["kind"],r["mode"])==(target["kind"],target["mode"]),"V1 binding type/mode")
            if r["kind"]=="symlink":
                need(r["target_hex"]==target["target"] and r["links"]==target["links"],"V1 symlink target/aliases")
            if r["kind"]=="regular":
                need(r["data_hex"]==target["data"],"V1 regular bytes")
        need(rows[A.hex()]["ino"]==rows[B.hex()]["ino"],"symlink aliases split on checkout")
        result["malformed"]={}
        for label,bad in damaged(raw,ident[1]).items():
            copy=work/("bad-"+label)
            shutil.copytree(journal,copy)
            (copy/"wal.log").write_bytes(bad)
            case=result["malformed"][label]=dict(wal_hex=bad.hex())
            export_case(binary,store,base,uppers,copy,ident,label,(),False,case)
            if label=="wrong_victim_kind":
                semantic_case(checks,binary,store,base,uppers,copy,ident,"bad_typed",2)
            need(json.loads(case["command"]["stderr"])["kind"]=="InvalidData","malformed redo error kind")
        tail=frame(LIMIT+1,b"unused",epoch=bytes.fromhex(ident[1]))[:15]
        with (journal/"wal.log").open("ab") as wal:
            wal.write(tail)
            wal.flush()
            os.fsync(wal.fileno())
        result["tail_hex"]=tail.hex()
        semantic_case(checks,binary,store,base,uppers,journal,ident,"tail",0)
        result["post_ref"]=runok(binary,"ref",store,"symlink-pin")
    finally:
        clean=result["cleanup_witness"]=mount_witness((work,uppers))
        safe=not clean["fixture_mounts"] and (child is None or child.poll() is not None)
        if safe and all(r.get("cleanup",{}).get("exit") is not None for r in result["sessions"].values()):
            shutil.rmtree(work)
            shutil.rmtree(uppers)
        result["workspace_removed"]=not work.exists() and not uppers.exists()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for flag in ("binary","work-parent","upper-parent","point"):
        p.add_argument("--"+flag,type=Path)
    p.add_argument("--probe",choices=("new","resume"),help=argparse.SUPPRESS)
    a=p.parse_args()
    r=dict(schema="casfs.journal-symlinks-native-contract.v1",passed=False)
    try:
        if a.probe=="new":
            edit(a.point,r)
        elif a.probe=="resume":
            r["names"]=observed(a.point)
        else:
            need(a.binary and a.work_parent and a.upper_parent,"missing fixture locations")
            run(a,r)
            need(r["workspace_removed"],"incomplete cleanup")
        r["passed"]=True
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,subprocess.SubprocessError) as e:
        r["error"]=str(e)
    print(json.dumps(r,sort_keys=True))
    return 0 if r["passed"] else 1


if __name__=="__main__":
    sys.exit(main())
