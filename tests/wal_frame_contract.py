"""Check ordinary WAL API/wire fixtures. --storage-full requires an isolated Linux mount namespace."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import uuid


def need(ok,reason):
    if not ok:
        raise ValueError(reason)


def crc32c(data):
    crc=0xffffffff
    for octet in data:
        crc^=octet
        for _ in range(8):
            crc=(crc>>1) ^ (0x82f63b78 if crc&1 else 0)
    return crc^0xffffffff


def checksum(raw):
    return struct.pack(">I",crc32c(raw))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


WS,EPOCH=bytes([0x37])*16,bytes([0xa6])*16
BASE=hashlib.sha256(b"wal contract base").digest()
LIMIT=(1<<20,256<<20,1048576)
A,B=b"first\0body",b"\xfe\0ordinary second"


def header(magic=b"CASFSUW1",major=1,minor=0,flags=0):
    raw=magic+struct.pack(">HHI",major,minor,flags)+WS+EPOCH+BASE
    return raw+checksum(raw)


def frame(seq,body,*,magic=b"UWT1",version=1,kind=1,flags=0,epoch=EPOCH,end=b"UWS1",endseq=None,endlen=None):
    head=magic+struct.pack(">BBH",version,kind,flags)+epoch+struct.pack(">QI",seq,len(body))
    head+=checksum(head)
    trailer=end+struct.pack(">QI",seq if endseq is None else endseq,len(body) if endlen is None else endlen)
    raw=head+body+trailer
    return raw+checksum(raw)


def changed(raw,i):
    buf=bytearray(raw)
    buf[i]^=1
    return bytes(buf)


def inventory(d):
    return {p.name:(p.stat().st_ino,stat.S_IMODE(p.stat().st_mode),p.stat().st_nlink,p.stat().st_mtime_ns,
                    digest(p.read_bytes())) for p in d.iterdir()}


def summary(seq,valid,tail=0):
    return f"S {seq} {valid} {tail} {WS.hex()} {EPOCH.hex()} {BASE.hex()}"


def visit(seq,body):
    return f"V {seq} {len(body)} {digest(body)}"


class Checks:
    def __init__(self,exe,parent,result):
        self.exe=exe
        self.parent=parent
        self.result=result

    def store(self,name,raw=None,lock=True):
        d=self.parent/name
        d.mkdir(mode=0o700)
        for path,data in [("wal.lock",b"" if lock else None),("wal.log",raw)]:
            if data is not None:
                with (d/path).open("xb") as fd:
                    os.fchmod(fd.fileno(),0o600)
                    fd.write(data)
        return d

    def args(self,d,op,limits=LIMIT,identity="normal",extra=()):
        return [str(self.exe),op,str(d),*map(str,limits),identity,*map(str,extra)]

    def call(self,d,op,*,limits=LIMIT,identity="normal",extra=(),error=None,unchanged=False):
        before=inventory(d) if unchanged else None
        run=subprocess.run(self.args(d,op,limits,identity,extra),capture_output=True,text=True,timeout=12)
        rows=run.stdout.splitlines()
        self.result["commands"]+=1
        if unchanged:
            need(inventory(d)==before,f"{d.name}/{op} changed existing evidence")
        if error:
            need(run.returncode==1 and rows and rows[-1].split()[:2]==["E",error],
                 f"{d.name}/{op} expected {error}, got {rows[-2:]} {run.stderr[-120:]}")
        else:
            need(run.returncode==0 and rows and not any(r.startswith("E ") for r in rows),f"{d.name}/{op}: {rows[-2:]}")
        return rows

    def canonical(self):
        h=header()
        one=h+frame(1,A)
        two=one+frame(2,B)
        need(len(h)==84 and len(frame(1,A))==60+len(A),"wire arithmetic")
        c=subprocess.run([str(self.exe),"crc"],capture_output=True,text=True,check=True,timeout=10)
        check=[crc32c(v) for v in (b"",b"123456789",b"\x80\0\xffA")]
        need(check[1]==0xe3069283 and c.stdout.splitlines()==[f"C {v:08x}" for v in check],"Castagnoli vector")
        fresh=self.store("created",lock=False)
        need(self.call(fresh,"create")==[summary(0,84)] and (fresh/"wal.log").read_bytes()==h,"created header differs")
        need(set(os.listdir(fresh))=={"wal.log","wal.lock"} and (fresh/"wal.lock").read_bytes()==b"","unexpected files")
        for p in fresh.iterdir():
            st=p.stat()
            need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1,"ownership mode")
        bodies=[]
        for i,body in enumerate((A,B)):
            f=self.parent/f"body-{i}"
            f.write_bytes(body)
            bodies.append(f)
        out=self.call(fresh,"append",extra=bodies)
        need([r for r in out if r.startswith("A ")]==[f"A 1 {len(one)}",f"A 2 {len(two)}"],"append offsets")
        need([r for r in out if r.startswith("P ")]==["P false","P false"] and
             (fresh/"wal.log").read_bytes()==two,"sync-returned canonical bytes")
        need(self.call(fresh,"inspect",unchanged=True)==[summary(2,len(two))],"reopened summary")
        out=self.call(fresh,"replay",unchanged=True)
        need([r for r in out if r.startswith("V ")]==[visit(1,A),visit(2,B)]*2 and out[-1]==summary(2,len(two)),"replay order")
        self.result["canonical"]=dict(crc="e3069283",header_sha256=digest(h),two_frame_sha256=digest(two),
                                      returned_offsets=[len(one),len(two)])
        return one,two,bodies

    def tails(self,one,two):
        next_frame=frame(2,B)
        cuts=range(1,len(next_frame))
        for cut in cuts:
            d=self.store(f"tail-{cut}",one+next_frame[:cut])
            need(self.call(d,"inspect",unchanged=True)==[summary(1,len(one),cut)],f"prefix classification {cut}")
            out=self.call(d,"resume")
            need(out==[visit(1,A),f"R {cut}",summary(1,len(one))] and (d/"wal.log").read_bytes()==one,
                 f"explicit repair {cut}")
        self.result["accepted_prefix_lengths"]=list(cuts)
        d=self.store("callback-refusal",two+frame(3,b"three")[:43])
        out=self.call(d,"callback-error",error="Other",unchanged=True)
        need([v for v in out if v.startswith("V ")]==[visit(1,A),visit(2,B)],"callback error delivery")
        for identity in ("workspace","epoch","base"):
            out=self.call(d,"resume",identity=identity,error="InvalidData",unchanged=True)
            need(not any(v.startswith("V ") for v in out),"callback before identity validation")

    def malformed(self,one):
        h=header()
        f=frame(2,B)
        bad={"short-header":h[:-1],"empty-log":b"","bad-header-crc":changed(h,-1),
             "header-version":header(major=2),"header-flags":header(flags=1),"header-minor":header(minor=1),
             "wrong-file-magic":header(magic=b"OTHERUW1"),"partial-wrong-magic":one+b"X",
             "partial-version":one+frame(2,B,version=2)[:5],"partial-epoch":one+changed(f,8)[:9],
             "partial-sequence":one+frame(3,B)[:32],"partial-header-crc":one+changed(f,36)[:37],
             "wrong-epoch":one+frame(2,B,epoch=WS),"gap":one+frame(3,B),"duplicate":one+frame(1,B),
             "zero-length":one+frame(2,b""),"bad-type":one+frame(2,B,kind=2),"bad-flags":one+frame(2,B,flags=1),
             "bad-header-check":one+changed(f,38),"bad-body":one+changed(f,40),"bad-tail-crc":one+changed(f,-1),
             "end-sequence":one+frame(2,B,endseq=1),"end-length":one+frame(2,B,endlen=len(B)+1),
             "bad-end-tag":one+frame(2,B,end=b"END2"),"partial-end-tag":one+changed(f,40+len(B))[:41+len(B)],
             "partial-end-sequence":one+frame(2,B,endseq=3)[:-8],"partial-end-crc":one+changed(f,-4)[:-3],
             "bad-then-good":one+changed(f,-1)+frame(3,A)}
        for label,data in bad.items():
            d=self.store(label,data)
            for op in ("inspect","resume"):
                self.call(d,op,error="InvalidData",unchanged=True)
        self.result["rejected_malformed"]=list(bad)

    def limits(self,one,two,bodies):
        d=self.store("limits",one)
        for lim in ((len(A),len(one),1),(len(A)+1,len(one)+1,2)):
            need(self.call(d,"inspect",limits=lim,unchanged=True)==[summary(1,len(one))],"inclusive budget")
        for lim in ((len(A)-1,len(one),1),(len(A),len(one)-1,1),(len(A),len(one),0)):
            self.call(d,"inspect",limits=lim,error="InvalidData",unchanged=True)
        for lim in ((0,84,0),((1<<20)+1,84,0),(1,83,0),(1,(64<<30)+1,0),(1,84,16777217)):
            self.call(d,"inspect",limits=lim,error="InvalidInput",unchanged=True)
        blank=self.store("no-records",header())
        need(self.call(blank,"inspect",limits=(1,84,0),unchanged=True)==[summary(0,84)],"empty journal at limit")
        need(self.call(blank,"inspect",limits=(1<<20,64<<30,16777216),unchanged=True)==[summary(0,84)],"hard limits")
        empty=self.parent/"empty-body"
        empty.write_bytes(b"")
        fresh=self.store("append-exact",header())
        out=self.call(fresh,"append",limits=(len(A),len(one),1),extra=(empty,bodies[1],bodies[0],bodies[0]))
        failures=[r.split() for r in out if r.startswith("F ")]
        need(len(failures)==3 and [x[1] for x in failures[:2]]==["InvalidInput"]*2 and failures[2][-1]=="28"
             and out.count("P false")==4 and f"A 1 {len(one)}" in out and (fresh/"wal.log").read_bytes()==one,
             "preflight rejection poisoned handle, wrote bytes or returned wrong errno")
        # Separate record and byte quotas: neither check may rely on the other.
        for k,lim in enumerate(((len(B),len(two)+5,1),(len(B),len(two)-1,2))):
            dest=self.store(f"append-budget-{k}",one)
            out=self.call(dest,"append",limits=lim,extra=(bodies[1],),unchanged=True)
            need([r.split()[-1] for r in out if r.startswith("F ")]==["28"] and "P false" in out,"quota refusal")
        dest=self.store("no-lock",one,lock=False)
        for op in ("resume","inspect"):
            self.call(dest,op,error="NotFound",unchanged=True)
        maximum=bytes(range(256))*4096
        large=self.parent/"maximum-body"
        oversize=self.parent/"oversize-body"
        large.write_bytes(maximum)
        oversize.write_bytes(maximum+b"x")
        dest=self.store("body-hard-limit",header())
        out=self.call(dest,"append",extra=(oversize,large))
        expected=header()+frame(1,maximum)
        need(len([r for r in out if r.startswith("F InvalidInput ")])==1 and
             out.count("P false")==2 and f"A 1 {len(expected)}" in out and (dest/"wal.log").read_bytes()==expected,
             "1 MiB inclusive body boundary")
        self.result["inclusive_and_preflight_quotas"]=True

    def ownership(self,one):
        d=self.store("ownership",one)
        before=inventory(d)
        p=spawn(self.args(d,"hold"))
        try:
            until(p,"LOCKED")
            for op in ("resume","inspect"):
                self.call(d,op,error="WouldBlock",unchanged=True)
        finally:
            remaining,err=p.communicate(timeout=8)
        need(p.returncode==0 and inventory(d)==before,f"holder release: {err[-150:]!r}")
        need(self.call(d,"inspect",unchanged=True)==[summary(1,len(one))],"released stable lock cannot be acquired")
        self.result["exclusive_owner_release"]=True


def spawn(argv):
    return subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)


def until(proc,marker):
    # Read exactly to the marker; leave later protocol records in the pipe.
    data=bytearray()
    deadline=time.monotonic()+10
    end=marker.encode()+b"\n"
    while not data.endswith(end):
        wait=deadline-time.monotonic()
        need(wait>0 and select.select([proc.stdout],[],[],wait)[0],"consumer marker unavailable")
        b=os.read(proc.stdout.fileno(),1)
        need(b and len(data)<16384,"short/oversize consumer protocol")
        data.extend(b)
    return data.decode().splitlines()


def mount_record(point):
    raw=os.fsencode(point)
    for a,b in ((b"\\",b"\\134"),(b" ",b"\\040"),(b"\t",b"\\011"),(b"\n",b"\\012")):
        raw=raw.replace(a,b)
    matches=[]
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        info,kind=line.split(b" - ",1)
        bits=info.split()
        if bits[4]==raw:
            fs,source,opts=kind.split()
            matches.append(dict(id=int(bits[0]),device=bits[2].decode(),filesystem=fs.decode(),
                                source=source.decode(),super_options=opts.decode(),raw=line.decode()))
    need(len(matches)<=1,"ambiguous tmpfs mount")
    return matches[0] if matches else None


def storage_full(checks,point,record):
    cap=2<<20
    source="casfs-wal-control-"+uuid.uuid4().hex
    point.mkdir(mode=0o700)
    need(mount_record(point) is None,"occupied mountpoint")
    before=Path("/proc/self/ns/mnt").stat().st_ino
    # Refuse to attach a fixture mount under a mount that can propagate it elsewhere.
    parent_raw=os.fsencode(point.resolve())
    covering=[]
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left=line.split(b" - ",1)[0].split()
        raw=left[4].replace(b"\\040",b" ").replace(b"\\011",b"\t").replace(b"\\012",b"\n").replace(b"\\134",b"\\")
        if parent_raw==raw or parent_raw.startswith(raw.rstrip(b"/")+b"/"):
            covering.append((len(raw),left[6:]))
    need(covering and not any(field.startswith(b"shared:") for field in max(covering)[1]),
         "storage-full case requires a private mount namespace with private propagation")
    subprocess.run(["mount","-t","tmpfs","-o","size=2m,nr_inodes=64,mode=0700,nodev,nosuid",source,str(point)],
                   check=True,capture_output=True,timeout=8)
    owned=None
    child=None
    try:
        seen=mount_record(point)
        need(seen and seen["filesystem"]=="tmpfs" and seen["source"]==source,"tmpfs source mismatch")
        owned=seen
        v=os.statvfs(point)
        need(v.f_frsize>0 and 0<v.f_blocks*v.f_frsize<=cap and point.stat().st_dev!=point.parent.stat().st_dev,
             "cannot establish isolated small tmpfs capacity")
        record.update(mount=owned,actual_cap=v.f_blocks*v.f_frsize,namespace_inode=before)
        d=point/"journal"
        d.mkdir(mode=0o700)
        checks.call(d,"create")
        child=spawn(checks.args(d,"storage-full"))
        until(child,"LOCKED")
        need(mount_record(point)==owned,"tmpfs identity changed before allocating")
        filler=point/"bounded-filler"
        with filler.open("xb",buffering=0) as f:
            space=os.fstatvfs(f.fileno())
            need(os.fstat(f.fileno()).st_dev==point.stat().st_dev and 0<space.f_blocks*space.f_frsize<=cap,
                 "filler does not belong to the owned capped tmpfs")
            size=(space.f_bavail-1)*space.f_frsize
            need(0<size<=cap,"unexpected filler allocation")
            os.posix_fallocate(f.fileno(),0,size)
            left=os.fstatvfs(f.fileno())
            need(left.f_bavail*left.f_frsize<131072,"post-preflight ENOSPC unavailable at bounded capacity")
            record.update(filler_bytes=size,free_before_append=left.f_bavail*left.f_frsize)
            child.stdin.write(b"append\n")
            first=until(child,"ATTEMPTED")
            record["first"]=first
        need(mount_record(point)==owned,"tmpfs identity changed before release")
        filler.unlink()
        data,err=child.communicate(input=b"retry\n",timeout=10)
        second=data.decode().splitlines()
        record.update(first=first,second=second,exit=child.returncode,stderr=err.decode())
        need(child.returncode==0 and [r.split()[-1] for r in first if r.startswith("F ")]==["28"] and "P true" in first,
             "post-preflight ENOSPC or poisoned handle not observed")
        lengths=[int(r[2:]) for r in first if r.startswith("L ")]
        need(len(lengths)==1 and lengths[0]>=84 and second.count(f"L2 {lengths[0]}")==1 and
             (d/"wal.log").stat().st_size==lengths[0],"poisoned retry changed the file")
        need(any(r.startswith("F2 ") for r in second) and any(r.startswith("Q ") and r!="Q ok" for r in second)
             and "P2 true" in second and not any(r.startswith(("A2 ","V ")) for r in second),
             "poisoned handle permitted another append/replay")
        record.update(passed=True,observed_length=lengths[0],log_sha256=digest((d/"wal.log").read_bytes()))
    finally:
        if child and child.poll() is None:
            child.communicate(timeout=8)
        if owned and mount_record(point)==owned:
            subprocess.run(["umount",str(point)],check=True,timeout=8,capture_output=True)
        record["residual_mount"]=mount_record(point)
        need(record["residual_mount"] is None,"owned tmpfs cleanup incomplete")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--consumer",required=True,type=Path)
    p.add_argument("--parent",type=Path)
    p.add_argument("--storage-full",action="store_true",help="exercise actual ENOSPC on one newly mounted two-MiB tmpfs")
    args=p.parse_args()
    result=dict(passed=False,commands=0,scope="Ordinary byte fixtures, actual ownership and successful append/reopen observations.")
    work=None
    try:
        consumer=args.consumer.resolve(strict=True)
        result["consumer_sha256"]=digest(consumer.read_bytes())
        work=Path(tempfile.mkdtemp(prefix="wal-api-contract-",dir=args.parent))
        checks=Checks(consumer,work,result)
        one,two,bodies=checks.canonical()
        checks.tails(one,two)
        checks.malformed(one)
        checks.limits(one,two,bodies)
        checks.ownership(one)
        result["framing_passed"]=True
        poison=result["post_preflight_enospc"]={"attempted":args.storage_full,"passed":None}
        if args.storage_full:
            storage_full(checks,work/"capped",poison)
        result["passed"]=True
    except (OSError,ValueError,subprocess.SubprocessError,IndexError,KeyError) as error:
        result["error"]=str(error)
    finally:
        if work is not None:
            if mount_record(work/"capped") is None:
                shutil.rmtree(work)
            result["workspace_removed"]=not work.exists()
            if work.exists():
                result.update(passed=False,retained_path=str(work))
    print(json.dumps(result,sort_keys=True))
    return 0 if result["passed"] else 1


if __name__=="__main__":
    raise SystemExit(main())
