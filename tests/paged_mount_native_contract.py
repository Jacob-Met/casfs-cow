"""Exercise the real read-only paged mount in an isolated native Linux mount namespace."""

import argparse
import ctypes
import errno
import hashlib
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

from paged_directory_contract import AccessWatch, be, fixture_name, label, need, sha


BODY = b"paged file content\x00\xfe\xff"
ABSENT = b"declared unmaterialized content"
NAMES = [fixture_name(i) for i in range(129)] + [b"nested",b"sym"]
TARGET = NAMES[0]
DIR = os.O_RDONLY | os.O_DIRECTORY


def fixture():
    rows = {}
    blobs = {}
    def obj(raw):
        key = sha(raw)
        blobs[key.hex()] = raw
        return key
    def regular(raw):
        return be("BH",1,0o666)+sha(raw)+be("Q",len(raw))
    def leaf(names):
        return obj(b"CASFSPD2"+be("BH",0,len(names))+b"".join(label(n)+rows[n] for n in names))
    def descriptor(level, top, n, dirs):
        return be("B",level)+top+be("QQ",n,dirs)
    rows[b"child"] = regular(BODY)
    nested = leaf([b"child"])
    obj(BODY)
    obj(TARGET)
    for i,n in enumerate(NAMES[:129]):
        rows[n] = regular(ABSENT if i==3 else BODY)
    rows[b"nested"] = be("BH",2,0o777)+descriptor(0,nested,1,0)
    rows[b"sym"] = be("BH",3,0o777)+be("H",len(TARGET))+sha(TARGET)
    halves = (NAMES[:128],NAMES[128:])
    children = [leaf(part) for part in halves]
    edges = [label(part[0])+label(part[-1])+child+be("QQ",len(part),int(b"nested" in part))
             for child,part in zip(children,halves)]
    top = obj(b"CASFSPD2"+be("BH",1,2)+b"".join(edges))
    gen = obj(b"CASFSPG2"+be("H",0o777)+descriptor(1,top,len(NAMES),1))
    return gen.hex(), blobs, children[1].hex()


def identity(point):
    escaped = os.fsencode(point).replace(b"\\",b"\\134").replace(b" ",b"\\040")
    matches = []
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left, right = line.split(b" - ",1)
        f, rest = left.split(), right.split()
        if f[4]==escaped:
            matches.append(dict(id=int(f[0]),device=f[2].decode(),options=f[5].decode(),
                                filesystem=rest[0].decode(),source=rest[1].decode(),
                                mountinfo=line.decode()))
    need(len(matches)<=1,"multiple mount IDs at private point")
    return matches[0] if matches else None


def listening_paths(pid):
    sockets = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            link = os.readlink(fd)
        except FileNotFoundError:
            continue
        m = re.fullmatch(r"socket:\[([0-9]+)\]",link)
        if m:
            sockets.add(m[1])
    result = []
    for line in Path("/proc/net/unix").read_text().splitlines()[1:]:
        cols = line.split(None,7)
        if len(cols)==8 and cols[6] in sockets:
            result.append(cols[7])
    return result


def cli(binary,*args):
    cmd = subprocess.run([binary,*args],stdin=subprocess.DEVNULL,capture_output=True,timeout=12)
    need(cmd.returncode==0,f"{args[0]} exit {cmd.returncode}: {cmd.stderr[-500:]!r}")
    return cmd.stdout


def logs(path):
    return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b"\n")]


def error_case(record, label, expected, operation):
    try:
        operation()
    except OSError as error:
        record[label] = error.errno
        need(error.errno==expected, f"{label}: errno {error.errno}, expected {expected}")
    else:
        record[label] = 0
        raise ValueError(f"{label}: unexpectedly succeeded")


def get_batch(fd, capacity, log):
    fn = ctypes.CDLL(None,use_errno=True).getdents64
    fn.argtypes = [ctypes.c_int,ctypes.c_void_p,ctypes.c_size_t]
    fn.restype = ctypes.c_ssize_t
    buf = ctypes.create_string_buffer(capacity)
    n = fn(fd,buf,capacity)
    if n<0:
        code = ctypes.get_errno()
        log.append(dict(errno=code))
        raise OSError(code,"getdents64")
    raw = buf.raw[:n]
    log.append(dict(bytes=n,raw_hex=raw.hex()))
    rows = []
    pos = 0
    while pos<n:
        need(n-pos>=20,"short dirent")
        ino,cookie,length,kind = struct.unpack_from("=QqHB",raw,pos)
        need(20<=length<=n-pos,"invalid dirent record length")
        tail = raw[pos+19:pos+length]
        need(b"\0" in tail,"unterminated d_name")
        rows.append((tail.split(b"\0",1)[0],ino,cookie,kind))
        pos+=length
    return rows


def scan(fd,size,log):
    rows=[]
    for _ in range(len(NAMES)+6):
        batch=get_batch(fd,size,log)
        if not batch:
            return rows
        rows.extend(batch)
        need(len(rows)<=len(NAMES)+2,"repeated directory rows")
    raise ValueError("unbounded directory scan")


def enumeration(point, record):
    names=[b".",b"..",*NAMES]
    fd=os.open(point,DIR)
    try:
        suites=record["getdents64"]=[]
        def take(fd,capacity,cookie=None):
            item=dict(capacity=capacity,seek_cookie=cookie,syscalls=[])
            suites.append(item)
            if cookie is not None:
                need(os.lseek(fd,cookie,os.SEEK_SET)==cookie,"seek returned a different cookie")
            return scan(fd,capacity,item["syscalls"])
        rows=take(fd,64)
        need([r[0] for r in rows]==names,"raw directory names/order differ")
        need(len({r[2] for r in rows})==len(rows) and all(r[2]>0 for r in rows),"invalid continuation cookies")
        for i in (1,128,129,len(rows)-1):
            again=take(fd,96,rows[i][2])
            need(again==rows[i+1:],"cookie did not return the exclusive suffix")
        need(take(fd,96,0)==rows,"rewind changed raw records")
        second=os.open(point,DIR)
        try:
            need(take(second,192)==rows,"fresh directory stream differs")
        finally:
            os.close(second)
        stat_rows=record["lstat"]=[]
        for n,ino,_,_ in rows[2:]:
            st=os.stat(n,dir_fd=fd,follow_symlinks=False)
            stat_rows.append([n.hex(),st.st_ino,st.st_mode,st.st_size,st.st_nlink])
            need(ino==st.st_ino,"d_ino differs from stat")
            if n==b"nested":
                need(stat.S_ISDIR(st.st_mode) and st.st_nlink==2,"nested directory stat")
            elif n==b"sym":
                need(stat.S_ISLNK(st.st_mode) and st.st_size==len(TARGET),"symlink stat")
            else:
                size=len(ABSENT) if n==NAMES[3] else len(BODY)
                need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o666
                     and st.st_nlink==1 and st.st_size==size,"regular stat differs")
        need(rows[2][1]!=rows[3][1],"independent equal payload files share inode")
        sub=os.open(b"nested",DIR,dir_fd=fd)
        try:
            subrows=take(sub,64)
            need([r[0] for r in subrows]==[b".",b"..",b"child"] and subrows[0][1]==os.fstat(sub).st_ino
                 and subrows[1][1]==os.fstat(fd).st_ino,"nested parent/bindings differ")
        finally:
            os.close(sub)
    finally:
        os.close(fd)


def watched(directory, record, key, func):
    watch=AccessWatch(directory)
    try:
        return func()
    finally:
        try:
            record[key]=sorted(watch.observed())
        finally:
            os.close(watch.fd)


def probe(point,objects,missing,record):
    raw=os.fsencode(point)
    path=lambda n: os.path.join(raw,n)
    payloads={sha(x).hex() for x in (BODY,TARGET,ABSENT)}
    errors=record["errnos"]={}
    if missing:
        st=os.stat(path(NAMES[0]))
        need(stat.S_ISREG(st.st_mode) and st.st_size==len(BODY),"unaffected route failed")
        error_case(errors,"authenticated_gap",errno.ENOENT,lambda:os.stat(path(NAMES[127]+b"!")))
        error_case(errors,"absent_name",errno.ENOENT,lambda:os.stat(path(b"zzz")))
        error_case(errors,"missing_page_lookup",errno.EIO,lambda:os.stat(path(NAMES[128])))
        fd=os.open(point,DIR)
        try:
            log=record["getdents64_missing_leaf"]=[]
            error_case(errors,"missing_page_readdir",errno.EIO,lambda:scan(fd,64,log))
        finally:
            os.close(fd)
        return
    watched(objects,record,"stat_list_access",lambda:enumeration(point,record))
    need(not (set(record["stat_list_access"]) & payloads),"stat/list accessed payload")
    def readfile(n):
        with open(path(n),"rb") as f:
            return f.read()
    data=watched(objects,record,"read_access",lambda:readfile(NAMES[0]))
    record["read_sha256"]=sha(data).hex()
    need(data==BODY and sha(BODY).hex() in record["read_access"],"missing successful data access witness")
    link=watched(objects,record,"readlink_access",lambda:os.readlink(path(b"sym")))
    need(link==TARGET and sha(TARGET).hex() in record["readlink_access"],"readlink differs or lacks target access")
    error_case(errors,"missing_payload",errno.EIO,lambda:readfile(NAMES[3]))
    def openclose(n,flags):
        os.close(os.open(path(n),flags,0o600))
    for label,op in (("create",lambda:openclose(b"new",os.O_WRONLY|os.O_CREAT|os.O_EXCL)),
                     ("write_open",lambda:openclose(NAMES[0],os.O_WRONLY)),
                     ("truncate",lambda:os.truncate(path(NAMES[0]),1)),
                     ("unlink",lambda:os.unlink(path(NAMES[0]))),
                     ("rename",lambda:os.rename(path(NAMES[0]),path(b"moved"))),
                     ("mkdir",lambda:os.mkdir(path(b"newdir")))):
        error_case(errors,label,errno.EROFS,op)
    need(sorted(os.listdir(raw))==NAMES and readfile(NAMES[0])==BODY,"read-only mutations changed fixture")
    for name_hex,ino,mode,size,nlink in record["lstat"]:
        st=os.lstat(path(bytes.fromhex(name_hex)))
        need((st.st_ino,st.st_mode,st.st_size,st.st_nlink)==(ino,mode,size,nlink),"post-mutation stat changed")


def proc_start(pid):
    text=Path(f"/proc/{pid}/stat").read_text()
    return int(text.rsplit(") ",1)[1].split()[19])


def mounted_case(binary,work,gen,missing,record):
    mode="missing" if missing else "healthy"
    store=work/"store"
    point=work/("mnt-"+mode)
    point.mkdir()
    need(identity(point) is None,"mountpoint initially occupied")
    out,err=work/(mode+".out"), work/(mode+".err")
    proc=child=owned=None
    startup_watch=AccessWatch(store/"objects")
    rcpt=record["cleanup"]={"complete":False}
    try:
        argv=[str(binary),"paged-mount-ro",str(store),gen,str(point),"--page-max-bytes","327680","--page-max-objects","5"]
        record["argv"]=argv
        with out.open("xb") as stdout, err.open("xb") as stderr:
            proc=subprocess.Popen(argv,stdout=stdout,stderr=stderr,stdin=subprocess.DEVNULL)
        record.update(pid=proc.pid,starttime_ticks=proc_start(proc.pid))
        deadline=time.monotonic()+15
        ready=None
        while time.monotonic()<deadline and proc.poll() is None:
            current=identity(point)
            if current:
                need(current["filesystem"]=="fuse.casfs-cow" and re.fullmatch(r"casfs-cow:[0-9a-f]{32}",current["source"]),
                     "unexpected mount identity")
                need(owned is None or owned==current,"mount replaced while waiting")
                owned=current
                events=[e for e in logs(out) if e.get("event")=="ready"]
                if events:
                    need(len(events)==1,"duplicate ready event")
                    ready=events[0]
                    break
            time.sleep(0.02)
        need(owned and ready,"responsive owned mount ready evidence unavailable")
        record["startup_access"]=sorted(startup_watch.observed())
        need(record["startup_access"]==[gen],"startup accessed objects beyond the generation")
        record["mount"]=owned
        need(ready["schema"]=="casfs.paged.mount.v1" and ready["generation"]==gen and ready["pid"]==proc.pid
             and ready["mount_id"]==owned["id"] and ready["source"]==owned["source"] and ready["read_only"] is True,
             "ready record differs from owned mount")
        need(ready["complete_tree_verified"] is False and ready["payloads_checked"] is False and
             ready["open_receipt"]=={"objects":1,"encoded_bytes":59},"root-only ready record incomplete")
        need("ro" in owned["options"].split(","),"kernel mount is writable")
        record["status"]=json.loads(cli(binary,"status",point))
        s=record["status"]
        need(s["mounted"] is True and s["mount_id"]==owned["id"] and s["source"]==owned["source"]
             and s["filesystem"]==owned["filesystem"],"status differs from kernel identity")
        record["unix_socket_paths"]=listening_paths(proc.pid)
        need(not any(Path(p).name==".casfs-control.sock" for p in record["unix_socket_paths"]),
             "writable commit socket exists")
        probe_out=work/(mode+".probe")
        probe_err=work/(mode+".probe.err")
        with probe_out.open("xb") as stdout, probe_err.open("xb") as stderr:
            child=subprocess.Popen([sys.executable,"-B",str(Path(__file__).resolve()),"--probe",mode,
                                    "--point",str(point),"--objects",str(store/"objects")],
                                   stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr)
        code=child.wait(timeout=35)
        record["probe"]=json.loads(probe_out.read_bytes())
        need(code==0 and record["probe"].get("passed") is True,
             f"native probe failed: {record['probe'].get('error',probe_err.read_text()[-400:])}")
        need(identity(point)==owned and proc_start(proc.pid)==record["starttime_ticks"],"mounted identity changed")
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as error:
        record["error"]=str(error)
    finally:
        os.close(startup_watch.fd)
        if proc is not None:
            try:
                current=identity(point)
                # A fresh private, initially empty point belongs to this invocation. Require a CASFS
                # source before unmounting even if startup failed before it emitted 'ready'.
                if current and owned is None and proc.poll() is None and current["filesystem"]=="fuse.casfs-cow" and re.fullmatch(r"casfs-cow:[0-9a-f]{32}",current["source"]):
                    owned=current
                if current and current==owned:
                    rcpt["unmount"]=json.loads(cli(binary,"unmount",point))
                rcpt["daemon_exit"]=proc.wait(timeout=8)
            except (OSError,ValueError,subprocess.SubprocessError) as error:
                rcpt["error"]=str(error)
        if child is not None:
            try:
                rcpt["probe_exit"]=child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                rcpt["probe_still_running"]=True
        rcpt["residual_mount"]=identity(point)
        if out.exists():
            record["daemon_stdout"]=out.read_text(errors="replace")
            record["daemon_stderr"]=err.read_text(errors="replace")
        if rcpt.get("residual_mount") is None:
            rcpt["mountpoint_entries"]=[os.fsencode(n).hex() for n in os.listdir(point)]
        rcpt["complete"]=(proc is not None and rcpt.get("daemon_exit")==0 and rcpt["residual_mount"] is None
                          and rcpt.get("mountpoint_entries")==[] and "error" not in rcpt and not rcpt.get("probe_still_running"))
    need("error" not in record,record.get("error",""))
    need(rcpt["complete"],"owned teardown incomplete")
    stopped=[e for e in logs(out) if e.get("schema")=="casfs.paged.mount.v1" and e.get("event")=="stopped"]
    need(len(stopped)==1,"missing or duplicate stopped lifecycle record")
    # The manager returns 1 for a successfully queried, currently unmounted path.
    post=subprocess.run([binary,"status",point],stdin=subprocess.DEVNULL,capture_output=True,timeout=12)
    record["post_status_exit"]=post.returncode
    record["post_status_stdout"]=post.stdout.decode()
    record["post_status_stderr"]=post.stderr.decode()
    need(post.returncode==1,"post-unmount status must report an unmounted point")
    record["post_status"]=json.loads(record["post_status_stdout"])
    need(record["post_status"]["mounted"] is False,"status still mounted")


def check_options(binary, work, gen, result):
    absent=work/"absent-layout"
    point=work/"option-point"
    point.mkdir()
    cases=result["option_preflight"]=[]
    for flags in (["--page-max-bytes"],["--page-max-bytes","-1"],["--page-max-objects","+3"],
                  ["--page-max-objects"," 2"],["--page-max-objects","18446744073709551616"],
                  ["--page-max-bytes","59","--page-max-bytes","59"],["--unknown","1"]):
        proc=subprocess.run([binary,"paged-mount-ro",absent,gen,point,*flags],stdin=subprocess.DEVNULL,
                            capture_output=True,timeout=5)
        error=json.loads(proc.stderr)
        cases.append(dict(flags=flags,exit=proc.returncode,error=error))
        need(proc.returncode==2 and error.get("kind")=="InvalidInput","option not rejected before absent layout")
        need(identity(point) is None and not absent.exists() and list(point.iterdir())==[],
             "rejected mount option changed private layout")


def run(binary, parent, result):
    work=Path(tempfile.mkdtemp(prefix="paged-mount-contract-",dir=parent))
    result["work"]=str(work)
    gen,blobs,right=fixture()
    result["generation"]=gen
    result["manifest"]={k:len(b) for k,b in blobs.items()}
    result["removed_page"]=right
    sessions=result["sessions"]={}
    try:
        store=work/"store"
        cli(binary,"init",store)
        for key,body in blobs.items():
            path=store/"objects"/key
            with path.open("xb") as f:
                f.write(body)
        check_options(binary,work,gen,result)
        failures=[]
        for mode in ("healthy","missing"):
            if mode=="missing":
                (store/"objects"/right).unlink()
            record=sessions[mode]={}
            try:
                mounted_case(binary,work,gen,mode=="missing",record)
            except (OSError,ValueError,KeyError,subprocess.SubprocessError) as error:
                record.setdefault("error",str(error))
                failures.append(mode+": "+str(error))
                if not record.get("cleanup",{}).get("complete"):
                    break
        need(not failures,"; ".join(failures))
        need(sessions["healthy"]["mount"]["source"]!=sessions["missing"]["mount"]["source"],"daemon reused old mount source")
        need((store/"objects"/sha(ABSENT).hex()).exists() is False,"absent payload appeared")
        actual={p.name:sha(p.read_bytes()).hex() for p in (store/"objects").iterdir()}
        need(actual=={k:k for k in blobs if k!=right},"read-only daemon modified object store")
    finally:
        safe=all(r.get("cleanup",{}).get("residual_mount","unknown") is None and
                 not r.get("cleanup",{}).get("probe_still_running") and
                 r.get("cleanup",{}).get("daemon_exit") is not None for r in sessions.values())
        if safe:
            shutil.rmtree(work)
        result["workspace_removed"]=not work.exists()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary",type=Path)
    parser.add_argument("--work-parent",type=Path)
    parser.add_argument("--probe",choices=("healthy","missing"),help=argparse.SUPPRESS)
    parser.add_argument("--point",type=Path,help=argparse.SUPPRESS)
    parser.add_argument("--objects",type=Path,help=argparse.SUPPRESS)
    args=parser.parse_args()
    result=dict(passed=False)
    try:
        if args.probe:
            probe(args.point,args.objects,args.probe=="missing",result)
        else:
            need(args.binary is not None,"--binary is required")
            binary=args.binary.resolve(strict=True)
            result.update(schema="casfs.paged-mount-native-contract.v1",kernel=os.uname().release,
                          binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                          binary_version=json.loads(cli(binary,"--version")),
                          scope="Owned Linux FUSE mounts, directory records and per-phase local IN_ACCESS sets.")
            run(binary,args.work_parent,result)
        result["passed"]=True
    except (OSError,ValueError,RuntimeError,KeyError,AttributeError,subprocess.SubprocessError) as error:
        result["error"]=str(error)
    print(json.dumps(result,sort_keys=True))
    return 0 if result["passed"] else 1


if __name__=="__main__":
    sys.exit(main())
