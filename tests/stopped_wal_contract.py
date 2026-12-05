"""Evaluate retained StoppedWal leases and independently framed byte receipts in private Linux files."""
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import tempfile
import time
from wal_frame_contract import A, B, LIMIT, changed, digest, frame, header, need, visit


def inventory(d):
    found={}
    for p in sorted(d.iterdir()):
        s=p.lstat()
        need(stat.S_ISREG(s.st_mode),"unexpected fixture file")
        b=p.read_bytes()
        found[p.name]=dict(sha256=digest(b),size=len(b),mode=s.st_mode,dev=s.st_dev,ino=s.st_ino,links=s.st_nlink,
                           mtime_ns=s.st_mtime_ns,ctime_ns=s.st_ctime_ns)
    return found


def unlocked(d):
    with (d/"wal.lock").open("rb") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        fcntl.flock(lock,fcntl.LOCK_UN)
        return True


def store(root,name,raw):
    d=root/name
    d.mkdir(mode=0o700)
    for file,data in (("wal.lock",b""),("wal.log",raw)):
        with (d/file).open("xb") as f:
            os.fchmod(f.fileno(),0o600)
            f.write(data)
    return d


class Channel:
    def __init__(self,args,row):
        self.child=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.buf=b""
        self.read=[]
        self.row=row
        row.update(argv=args,pid=self.child.pid,events=[])
    def wait_for(self,label):
        deadline=time.monotonic()+12
        while True:
            while b"\n" not in self.buf:
                left=deadline-time.monotonic()
                need(left>0 and select.select([self.child.stdout],[],[],left)[0],"timeout at "+label)
                part=os.read(self.child.stdout.fileno(),4096)
                need(part,"unexpected EOF at "+label)
                self.buf+=part
                need(len(self.buf)<=65536,"consumer stdout bound")
            line,self.buf=self.buf.split(b"\n",1)
            self.read.append(line+b"\n")
            if line.startswith(b"WAIT "):
                need(line==("WAIT "+label).encode(),"unexpected synchronization line "+repr(line))
                self.row["events"].append(label)
                return
    def proceed(self):
        self.child.stdin.write(b"continue\n")
        self.child.stdin.flush()
    def end(self):
        self.child.stdin.close()
        self.child.stdin=None
        stdout,stderr=self.child.communicate(timeout=12)
        full=b"".join(self.read)+self.buf+stdout
        self.row.update(exit=self.child.returncode,stdout=full.decode(),stderr=stderr.decode())


class Checks:
    def __init__(self,exe,root,result):
        self.exe=str(exe.resolve())
        self.root=root
        self.rows=result["cases"]={}
    def args(self,op,d,limits=LIMIT,identity="normal"):
        return list(map(str,[self.exe,op,d,*limits,identity]))
    def new(self,name,raw):
        row=self.rows[name]=dict(commands=[],source_hex=raw.hex())
        return store(self.root,name,raw),row
    def call(self,row,d,op,*,limits=LIMIT,identity="normal",error=None,unchanged=True):
        args=self.args(op,d,limits,identity)
        rec=dict(argv=args,before=inventory(d))
        row["commands"].append(rec)
        p=subprocess.run(args,capture_output=True,text=True,stdin=subprocess.DEVNULL,timeout=12)
        rec.update(exit=p.returncode,stdout=p.stdout,stderr=p.stderr,after=inventory(d))
        if unchanged:
            need(rec["before"]==rec["after"],op+" changed fixture inventory")
        if error:
            need(p.returncode==1 and p.stderr.strip()=="ERR "+error,f"{op} expected {error}: {p.stderr[:200]}")
        else:
            need(p.returncode==0,op+" failed: "+p.stderr[:300])
        return p.stdout.splitlines()
    @contextlib.contextmanager
    def active(self,row,d,op,limits=LIMIT,identity="normal",witness_error=False):
        journal=row["active"]={}
        fd=os.open(d,os.O_DIRECTORY|os.O_RDONLY)
        try:
            st=os.fstat(fd)
            journal["independent_dir_fd_before"]=[st.st_dev,st.st_ino]
            channel=Channel(self.args(op,d,limits,identity)+(["--witness-error"] if witness_error else []),journal)
            try:
                yield channel
            finally:
                channel.end()
                st=os.fstat(fd)
                journal["independent_dir_fd_after"]=[st.st_dev,st.st_ino]
        finally:
            os.close(fd)
    def probes(self,row,d,phase):
        blocked=not unlocked(d)
        row.setdefault("lock_tests",{})[phase]=blocked
        need(blocked,"independent flock not blocked at "+phase)
        for op in ("inspect","resume","scan"):
            need(not self.call(row,d,op,error="WouldBlock"),"blocked observer entered callback")
    def receipt(self,d,canonical,bodies,tail):
        s=d.stat()
        return [visit(i,b) for i,b in enumerate(bodies,1)]+[
            f"H {len(bodies)} {len(canonical)} {len(tail)} {digest(canonical)} {s.st_dev} {s.st_ino}","VERIFIED"]
    def scan_case(self,name,bodies,tail=b"",limits=LIMIT):
        canonical=header()+b"".join(frame(i,b) for i,b in enumerate(bodies,1))
        d,row=self.new(name,canonical+tail)
        out=self.call(row,d,"scan",limits=limits)
        need(out==self.receipt(d,canonical,bodies,tail),"sealed prefix receipt: "+name)
        need(unlocked(d),"scan did not release")
    def busy(self,name,bodies,tail):
        canonical=header()+b"".join(frame(i,b) for i,b in enumerate(bodies,1))
        raw=canonical+tail
        d,row=self.new(name,raw)
        before=inventory(d)
        with self.active(row,d,"hold") as channel:
            if bodies:
                channel.wait_for("callback")
                self.probes(row,d,"callback")
                channel.proceed()
            channel.wait_for("guard")
            self.probes(row,d,"guard")
            channel.proceed()
            channel.wait_for("dropped")
            need(unlocked(d),"explicit drop did not release lock while former owner still alive")
            need(before==inventory(d),"held reader modified input")
            after=canonical+frame(len(bodies)+1,b"append after release")
            out=self.call(row,d,"append",unchanged=False)
            need(out==[f"REPAIR {len(tail)}",f"A {len(bodies)+1} {len(after)}"] and
                 (d/"wal.log").read_bytes()==after,"writer did not append at exact sealed prefix")
            row["post_append_hex"]=after.hex()
            channel.proceed()
        active=row["active"]
        need(active["independent_dir_fd_before"]==active["independent_dir_fd_after"]==[d.stat().st_dev,d.stat().st_ino],
             "independently pinned directory identity")
        lines=[l for l in active["stdout"].splitlines() if not l.startswith("WAIT ")]
        need(active["exit"]==0 and lines==self.receipt(d,canonical,bodies,tail),"held receipt mismatch")


    def rejected(self,name,raw,kind,visits,*,identity="normal",limits=LIMIT,op="scan",valid=None):
        d,row=self.new(name,raw)
        before=inventory(d)
        with self.active(row,d,op,limits,identity,True) as channel:
            channel.wait_for("error")
            row["unlocked_while_error_process_alive"]=unlocked(d)
            need(row["unlocked_while_error_process_alive"],"guard leaked after error in live process: "+name)
            need(inventory(d)==before,"failed reader changed inputs")
            channel.proceed()
        p=row["active"]
        need(p["exit"]==1 and p["stderr"].strip()=="ERR "+kind,"wrong error: "+name)
        need(p["stdout"].splitlines()==[visit(i,b) for i,b in enumerate(visits,1)]+["WAIT error"],
             "unexpected callbacks before rejection: "+name)
        if valid is not None:
            # A separate private fixture edit restores an ordinary complete WAL.
            (d/"wal.log").write_bytes(valid)
            self.call(row,d,"scan")
    def mutation(self,name,raw,phase,edit):
        d,row=self.new(name,raw)
        original=d.stat()
        row["original_dir"]=[original.st_dev,original.st_ino]
        row["before_owned_edit"]=inventory(d)
        with self.active(row,d,"pause-last" if phase=="callback" else "pause-guard",witness_error=True) as channel:
            channel.wait_for(phase)
            need(not unlocked(d),"guard not held before fixture edit")
            if edit=="directory":
                retired=d.with_name(name+"-retired")
                d.rename(retired)
                store(self.root,name,raw)
                row["renamed_original"]=[retired.stat().st_dev,retired.stat().st_ino]
            elif edit=="log":
                (d/"wal.log").rename(d/"original.log")
                dest=d/"wal.log"
                with dest.open("xb") as f:
                    os.fchmod(f.fileno(),0o600)
                    f.write(raw)
            elif edit=="length":
                with (d/"wal.log").open("ab") as f:
                    f.write(b"U")
                    f.flush()
                    os.fsync(f.fileno())
            else:
                # Multiple real writes can share one filesystem ctime tick.
                # Hold the same reader and compare against its original stamp throughout.
                baseline=row["before_owned_edit"]["wal.log"]
                attempts=row["same_size_attempts"]=[]
                prior=raw
                for i,delay_ms in enumerate((0,10,20,40,80,160,320,640,1280)):
                    if delay_ms:
                        time.sleep(delay_ms/1000)
                    before=inventory(d)["wal.log"]
                    different=raw[:-1]+bytes([raw[-1]^(1+i%2)])
                    attempt=dict(delay_ms=delay_ms,before=before,requested=1,
                                 original_last_byte=raw[-1],new_last_byte=different[-1])
                    attempts.append(attempt)
                    with (d/"wal.log").open("r+b") as f:
                        f.seek(-1,os.SEEK_END)
                        attempt["written"]=f.write(different[-1:])
                        f.flush()
                        os.fsync(f.fileno())
                    after=attempt["after"]=inventory(d)["wal.log"]
                    need(all(before[k]==after[k]==baseline[k] for k in ("size","dev","ino")) and
                         attempt["written"]==1 and before["sha256"]==digest(prior) and
                         after["sha256"]==digest(different) and different!=prior and different!=raw,
                         "invalid private same-size edit")
                    if after["ctime_ns"]!=baseline["ctime_ns"]:
                        break
                    prior=different
                else:
                    raise ValueError("no observable ctime change after nine valid private edits")
            row["after_owned_edit"]=inventory(d)
            row["visible_dir"]=[d.stat().st_dev,d.stat().st_ino]
            channel.proceed()
            channel.wait_for("error")
            row["unlocked_while_error_process_alive"]=unlocked(retired if edit=="directory" else d)
            need(row["unlocked_while_error_process_alive"],"verification error left lease held")
            channel.proceed()
        p=row["active"]
        need(p["independent_dir_fd_before"]==p["independent_dir_fd_after"]==row["original_dir"],
             "external directory descriptor changed")
        need(p["exit"]==1 and p["stderr"].strip().startswith("ERR "),"mutated source accepted")
        lines=p["stdout"].splitlines()
        need(lines[:2]==[visit(1,A),visit(2,B)] and "VERIFIED" not in lines,"unexpected mutable observation")
        if phase=="callback":
            need(not any(v.startswith("H ") for v in lines),"constructor returned guard after scan-stamp change")
        else:
            expected=f"H 2 {len(raw)} 0 {digest(raw)} {original.st_dev} {original.st_ino}"
            need(expected in lines,"incorrect original observation before edit")
        held_dir=retired if edit=="directory" else d
        need(unlocked(held_dir) and inventory(d)==row["after_owned_edit"],"reader retained lock or altered external edit")
        if edit=="directory":
            need(row["renamed_original"]==row["original_dir"]!=row["visible_dir"] and
                 (held_dir/"wal.log").read_bytes()==(d/"wal.log").read_bytes()==raw,"directory replacement fixture")
        elif edit=="log":
            old=row["before_owned_edit"]["wal.log"]
            new=row["after_owned_edit"]["wal.log"]
            need(old["ino"]!=new["ino"] and old["sha256"]==new["sha256"],"log replacement fixture")
        row["unlocked_after_error"]=True

    def run(self):
        h=header()
        one=h+frame(1,A)
        two=one+frame(2,B)
        suffix=frame(3,b"unsealed proposal")
        self.busy("exclusive_empty",[],b"")
        self.busy("exclusive_populated",[A,B],suffix[:-1])
        for label,n in (("magic_prefix",3),("complete_header",40),("partial_body",44),
                        ("complete_body",40+len(b"unsealed proposal")),("partial_trailer",len(suffix)-1)):
            self.scan_case(label,[A,B],suffix[:n])
        self.scan_case("empty_at_limit",[],limits=(1,84,0))
        self.scan_case("inclusive_limits",[A,B],limits=(max(len(A),len(B)),len(two),2))
        self.scan_case("stream_buffer_crossing",[bytes(range(256))*257,B])
        for identity in ("workspace","epoch","base"):
            self.rejected("wrong_"+identity,two,"InvalidData",[],identity=identity,valid=two)
        self.rejected("late_crc",changed(two,-1),"InvalidData",[A],valid=two)
        self.rejected("callback_abort",two,"Interrupted",[A,B],op="callback-error",valid=two)
        self.rejected("impossible_tail",two+b"X","InvalidData",[A,B],valid=two)
        self.rejected("byte_limit",two,"InvalidData",[],limits=(1024,len(two)-1,2))
        self.rejected("body_limit",one,"InvalidData",[],limits=(len(A)-1,len(one),1))
        self.rejected("record_limit",two,"InvalidData",[A],limits=(1024,len(two),1))
        self.rejected("bad_limit",one,"InvalidInput",[],limits=(0,len(one),1))
        for label,phase,edit in (("replace_log","guard","log"),("replace_directory","guard","directory"),
                                 ("change_size","guard","length"),("same_size_edit","guard","same-size"),
                                 ("edit_in_last_callback","callback","same-size")):
            self.mutation(label,two,phase,edit)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--consumer",type=Path,required=True)
    p.add_argument("--work-parent",type=Path,required=True)
    p.add_argument("--backend",choices=["openssl-evp","portable-sha256"],required=True)
    a=p.parse_args()
    root=None
    result=dict(schema="casfs.stopped-wal-contract.v1",passed=False,scope="Owned local files, cooperative leases and bounded verification of original framing bytes.")
    try:
        exe=a.consumer.resolve(strict=True)
        args=[str(exe),"backend"]
        ver=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=10)
        result.update(consumer_sha256=digest(exe.read_bytes()),backend=ver.stdout.strip(),
                      version=dict(argv=args,exit=ver.returncode,stdout=ver.stdout,stderr=ver.stderr))
        need(ver.returncode==0 and result["backend"]==a.backend,"unexpected linked digest backend")
        with tempfile.TemporaryDirectory(prefix="stopped-wal-",dir=a.work_parent) as name:
            root=Path(name).resolve()
            Checks(exe,root,result).run()
        result["passed"]=True
    except (OSError,ValueError,TypeError,KeyError,IndexError,subprocess.SubprocessError) as exc:
        result["error"]=str(exc)
    result["workspace_removed"]=root is not None and not root.exists()
    result["passed"] &= result["workspace_removed"]
    print(json.dumps(result,sort_keys=True))
    return 0 if result["passed"] else 1


if __name__=="__main__":
    sys.exit(main())
