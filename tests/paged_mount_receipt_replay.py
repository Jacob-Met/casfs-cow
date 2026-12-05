"""Replay exact bytes of a retained paged mount native contract receipt offline."""

import argparse
import errno
import json
import re
import stat
import struct
import sys
from hashlib import sha256
from pathlib import Path

from logical_tree_report_contract import equals, load, need, number
from paged_mount_native_contract import ABSENT, BODY, NAMES, TARGET, fixture


def decode(calls, cap, missing=False):
    need(type(calls) is list and 1<=len(calls)<=len(NAMES)+6,"invalid directory syscall count")
    rows=[]
    for i,call in enumerate(calls):
        final=i==len(calls)-1
        if "errno" in call:
            need(missing and final and set(call)=={"errno"},"unexpected directory error")
            equals(call,"errno",errno.EIO)
            return rows
        raw=bytes.fromhex(call["raw_hex"])
        size=number(call,"bytes")
        need(len(raw)==size<=cap and len(call["raw_hex"])==2*size,"wrong directory buffer length")
        if final:
            need(not missing and size==0,"missing final EOF or EIO")
        else:
            need(size>0,"premature EOF")
        pos=0
        while pos<size:
            need(size-pos>=20,"short dirent")
            ino,cookie,length,kind=struct.unpack_from("=QqHB",raw,pos)
            need(20<=length<=size-pos and length%8==0 and ino>0 and cookie>0,"invalid dirent header")
            n,terminator,_=raw[pos+19:pos+length].partition(b"\0")
            need(terminator and 0<len(n)<=255 and b"/" not in n and kind in (0,4,8,10),"invalid dirent name or type")
            rows.append((n,ino,cookie,kind))
            need(len(rows)<=len(NAMES)+2,"excess directory rows")
            pos+=length
    return rows


def enumeration(probe):
    captures=probe["getdents64"]
    need(len(captures)==8,"incomplete directory captures")
    def take(i,size,cookie):
        equals(captures[i],"capacity",size)
        equals(captures[i],"seek_cookie",cookie)
        return decode(captures[i]["syscalls"],size)
    rows=take(0,64,None)
    need([r[0] for r in rows]==[b".",b"..",*NAMES],"wrong raw name sequence")
    need(len({r[2] for r in rows})==len(rows),"repeated directory offsets")
    need(len({r[1] for r in rows[2:]})==len(NAMES) and rows[0][1] not in {r[1] for r in rows[2:]},
         "independent bindings share an inode")
    for i,at in enumerate((1,128,129,len(rows)-1),1):
        need(take(i,96,rows[at][2])==rows[at+1:],"wrong exclusive seek suffix")
    need(take(5,96,0)==rows and take(6,192,None)==rows,"rewind or fresh directory stream changed")
    nested=take(7,64,None)
    need([r[0] for r in nested]==[b".",b"..",b"child"] and nested[0][1]==rows[-2][1]
         and nested[1][1]==rows[0][1] and nested[2][1] not in {r[1] for r in rows},"nested directory identity")
    stats=probe["lstat"]
    need(len(stats)==len(NAMES),"incomplete lstat set")
    for row,(n,ino,_,kind) in zip(stats,rows[2:]):
        need(type(row) is list and len(row)==5 and row[0]==n.hex() and all(type(v) is int for v in row[1:]),
             "invalid lstat row")
        _,stat_ino,mode,size,links=row
        need(stat_ino==ino and size>=0,"lstat inode disagrees with d_ino")
        if n==b"nested":
            need(stat.S_ISDIR(mode) and stat.S_IMODE(mode)==0o777 and links==2 and kind in (0,4),"directory attributes")
        elif n==b"sym":
            need(stat.S_ISLNK(mode) and stat.S_IMODE(mode)==0o777 and size==len(TARGET) and links==1
                 and kind in (0,10),"symlink attributes")
        else:
            need(stat.S_ISREG(mode) and stat.S_IMODE(mode)==0o666 and links==1 and kind in (0,8)
                 and size==len(ABSENT if n==NAMES[3] else BODY),"regular attributes")
    return dict(root_bindings=len(stats),streams=len(captures),syscalls=sum(len(c["syscalls"]) for c in captures))


def errnos(row,expected):
    need(set(row)==set(expected),"missing or extra errno")
    for key,value in expected.items():
        equals(row,key,value)


def access(row,key,allowed,required):
    captured=row[key]
    need(type(captured) is list and all(type(k) is str for k in captured) and captured==sorted(set(captured))
         and set(required)<=set(captured)<=set(allowed),f"unexpected {key}")
    return captured


def mountinfo(raw,point):
    left,right=raw.split(" - ",1)
    cols,tail=left.split(),right.split()
    need(len(cols)>=6 and len(tail)>=3,"short mountinfo")
    path=re.sub(rb"\\([0-7]{3})",lambda m:bytes([int(m[1],8)]),cols[4].encode())
    need(path==point.encode(),"wrong mountpoint")
    flags=cols[5].split(",")
    need("ro" in flags and "rw" not in flags,"missing read-only kernel option")
    return dict(id=int(cols[0]),device=cols[2],options=cols[5],filesystem=tail[0],source=tail[1])


def startup_duration(ready):
    total=number(ready,"elapsed_ns")
    components=sum(number(ready,k) for k in ("metadata_open_ns","mount_preflight_ns","fuse_ready_ns"))
    need(components<=total,"combined startup components exceed handler duration")
    return total


def lifecycle(row,mode,gen,work):
    need("error" not in row,"recorded session failure")
    pid=number(row,"pid",1)
    number(row,"starttime_ticks",1)
    point=work+"/mnt-"+mode
    argv=row["argv"]
    need(type(argv) is list and len(argv)==9 and
         argv[1:]==["paged-mount-ro",work+"/store",gen,point,"--page-max-bytes","327680","--page-max-objects","5"],
         "wrong daemon argv")
    m=row["mount"]
    for k,v in mountinfo(m["mountinfo"],point).items():
        equals(m,k,v)
    mid=number(m,"id",1)
    equals(m,"filesystem","fuse.casfs-cow")
    source=m["source"]
    need(re.fullmatch("casfs-cow:[0-9a-f]{32}",source),"invalid mount source")
    equals(row,"post_status_exit",1)
    need(load(row["post_status_stdout"])==row["post_status"],"post-status raw stdout differs")
    for label,current in (("status",True),("post_status",False)):
        status=row[label]
        equals(status,"schema","casfs.mount.status.v1")
        equals(status,"mountpoint_hex",point.encode().hex())
        equals(status,"mounted",current)
        if current:
            for k,v in (("mount_id",mid),("source",source),("filesystem",m["filesystem"]),("options",m["options"])):
                equals(status,k,v)
    events=[load(line) for line in row["daemon_stdout"].splitlines() if line.strip()]
    observed=[e for e in events if e.get("schema")=="casfs.paged.mount.v1"]
    need([e["event"] for e in observed]==["ready","stopped"],"missing or duplicate lifecycle record")
    ready,stopped=observed
    for event in observed:
        for k,v in (("pid",pid),("mount_id",mid),("source",source),("generation",gen),("read_only",True)):
            equals(event,k,v)
    equals(ready,"complete_tree_verified",False)
    equals(ready,"payloads_checked",False)
    equals(ready["open_receipt"],"objects",1)
    equals(ready["open_receipt"],"encoded_bytes",59)
    elapsed=startup_duration(ready)
    if "elapsed_ns" in stopped:
        need(number(stopped,"elapsed_ns")>=elapsed,"elapsed time regressed through shutdown")
    need(type(row["unix_socket_paths"]) is list and not any(Path(p).name==".casfs-control.sock"
         for p in row["unix_socket_paths"]),"commit socket observed")
    c=row["cleanup"]
    need("error" not in c and not c.get("probe_still_running"),"incomplete cleanup")
    for k,v in (("complete",True),("residual_mount",None),("daemon_exit",0),("probe_exit",0),("mountpoint_entries",[])):
        equals(c,k,v)
    equals(c["unmount"],"schema","casfs.mount.lifecycle.v1")
    equals(c["unmount"],"state","unmounted")
    return dict(pid=pid,mount_id=mid,source=source,ready_stopped_identity_matches=True,
                root_open_bytes=59,daemon_and_probe_exited=True)


def replay(raw,revision,result):
    report=load(raw)
    eq=equals
    eq(report,"schema","casfs.paged-mount-native-contract.v1")
    result["producer_passed"]=report.get("passed")
    result["producer_error"]=report.get("error")
    result["reported_workspace_removed"]=report.get("workspace_removed")
    result["session_outcomes"]={mode:dict(error=r.get("error"),cleanup=r.get("cleanup"))
                                for mode,r in report.get("sessions",{}).items()}
    eq(report,"passed",True)
    eq(report,"workspace_removed",True)
    need("error" not in report and type(report["kernel"]) is str and report["kernel"],"failed or unidentified kernel")
    need(re.fullmatch("[0-9a-f]{40}",revision),"expected full revision")
    eq(report["binary_version"],"revision",revision)
    need(re.fullmatch("[0-9a-f]{64}",report["binary_sha256"]),"invalid binary digest")
    gen,blobs,right=fixture()
    eq(report,"generation",gen)
    eq(report,"removed_page",right)
    need(set(report["manifest"])==set(blobs),"fixture object set differs")
    for k,data in blobs.items():
        need(sha256(data).hexdigest()==k,"invalid fixture key")
        eq(report["manifest"],k,len(data))
    work=report["work"]
    need(Path(work).is_absolute(),"missing work path")
    options=report["option_preflight"]
    expected_flags=[["--page-max-bytes"],["--page-max-bytes","-1"],["--page-max-objects","+3"],
                    ["--page-max-objects"," 2"],["--page-max-objects","18446744073709551616"],
                    ["--page-max-bytes","59","--page-max-bytes","59"],["--unknown","1"]]
    need(len(options)==len(expected_flags),"incomplete preflight")
    for row,flags in zip(options,expected_flags):
        eq(row,"flags",flags)
        eq(row,"exit",2)
        eq(row["error"],"schema","casfs.error.v1")
        eq(row["error"],"kind","InvalidInput")
    sessions=report["sessions"]
    need(set(sessions)=={"healthy","missing"},"incomplete cold mounts")
    verified={}
    for mode in ("healthy","missing"):
        s=sessions[mode]
        verified[mode]=lifecycle(s,mode,gen,work)
        access(s,"startup_access",{gen},{gen})
        eq(s["probe"],"passed",True)
        need("error" not in s["probe"],"native probe failed")
    need(verified["healthy"]["source"]!=verified["missing"]["source"],"mount source reused")
    hp=sessions["healthy"]["probe"]
    present=sha256(BODY).hexdigest()
    target=sha256(TARGET).hexdigest()
    metadata=set(blobs)-{present,target}
    hp_sets={}
    hp_sets["stat_list_access"]=access(hp,"stat_list_access",metadata,metadata-{gen})
    hp_sets["read_access"]=access(hp,"read_access",metadata|{present},{present})
    hp_sets["readlink_access"]=access(hp,"readlink_access",metadata|{target},{target})
    eq(hp,"read_sha256",present)
    errors={op:errno.EROFS for op in ("create","write_open","truncate","unlink","rename","mkdir")}
    errnos(hp["errnos"],dict(errors,missing_payload=errno.EIO))
    verified["healthy"].update(enumeration(hp),observed_object_sets=hp_sets,errnos=hp["errnos"])
    mp=sessions["missing"]["probe"]
    errnos(mp["errnos"],dict(authenticated_gap=errno.ENOENT,absent_name=errno.ENOENT,
                             missing_page_lookup=errno.EIO,missing_page_readdir=errno.EIO))
    prefix=decode(mp["getdents64_missing_leaf"],64,missing=True)
    allowed=[b".",b"..",*NAMES[:128]]
    need([r[0] for r in prefix]==allowed[:len(prefix)],"missing-page directory returned fabricated names")
    need(len({r[2] for r in prefix})==len(prefix),"repeated cookie before missing-page error")
    verified["missing"].update(dirents_before_eio=len(prefix),errnos=mp["errnos"])
    result.update(revision=revision,binary_sha256=report["binary_sha256"],generation=gen,removed_page=right,
                  verified_sessions=verified,workspace_removal_reported=True,replay_passed=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt",type=Path)
    parser.add_argument("--sha256",required=True,help="native-contract frame SHA256 from worker index")
    parser.add_argument("--revision",required=True)
    parser.add_argument("--binary-sha256",help="optional worker CASFS executable SHA256")
    args=parser.parse_args()
    result=dict(replay_passed=False,scope="Offline framed native observations and reported cleanup.")
    try:
        with args.receipt.open("rb") as f:
            raw=f.read(4*1024*1024+1)
        need(len(raw)<=4*1024*1024,"native fixture frame exceeds 4 MiB")
        result["frame_sha256"]=sha256(raw).hexdigest()
        equals(result,"frame_sha256",args.sha256)
        if args.binary_sha256:
            equals(load(raw),"binary_sha256",args.binary_sha256)
        replay(raw,args.revision,result)
    except (OSError,ValueError,KeyError,IndexError,TypeError,AttributeError,struct.error) as error:
        result["replay_error"]=str(error)
    print(json.dumps(result,sort_keys=True))
    return 0 if result["replay_passed"] else 1


if __name__=="__main__":
    sys.exit(main())
