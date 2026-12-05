"""Rebuild the paged mounted benchmark wire fixture and listing projection from retained JSONL."""

import argparse
import json
import re
import struct
import sys
from hashlib import sha256
from pathlib import Path

from logical_tree_paired_contract import check_identity, sample
from logical_tree_report_contract import equals, load, need, number
from paged_mount_receipt_replay import mountinfo


CASES=(513,131200,2000000)


def name(i):
    return f"file-{i:08d}".encode()+(b"\xff" if i%128 in (0,127) else b"")


def label(raw):
    return bytes([len(raw)])+raw


def recipe(n,base):
    need(n in CASES and type(base) is int and 1<base<=(1<<64)-n,"unsupported fixture or inode base")
    bodies=[bytes((i*37+j)%256 for j in range(97+31*i)) for i in range(8)]
    object_ids=[sha256(b).digest() for b in bodies]
    rows=[struct.pack(">BH",1,0o444)+k+struct.pack(">Q",len(b)) for b,k in zip(bodies,object_ids)]
    sentinels=sorted({0,1,2,3,4,5,6,7,127,128,n//2,n-1,*((8191,8192) if n>8192 else ())})
    routed=set()
    listings=sha256()
    leaf_count=(n+127)//128
    height=0
    while leaf_count>1:
        height+=1
        leaf_count=(leaf_count+63)//64
    pending=[[] for _ in range(height+1)]
    def emit(level,begin,end,raw):
        digest=sha256(raw).digest()
        if any(begin<=i<end for i in sentinels):
            routed.add(digest.hex())
        branch=pending[level]
        branch.append((begin,end,digest))
        if level<height and (len(branch)==64 or end==n):
            body=bytearray(b"CASFSPD2"+struct.pack(">BH",level+1,len(branch)))
            for low,high,child in branch:
                body.extend(label(name(low))+label(name(high-1))+child+struct.pack(">QQ",high-low,0))
            first=branch[0][0]
            branch.clear()
            emit(level+1,first,end,body)
    native_bytes=48  # two 24-byte dot entries
    for begin in range(0,n,128):
        end=min(begin+128,n)
        leaf=bytearray(b"CASFSPD2"+struct.pack(">BH",0,end-begin))
        for i in range(begin,end):
            raw=name(i)
            leaf.extend(label(raw)+rows[i%8])
            listings.update(struct.pack(">H",len(raw))+raw+struct.pack(">QQ",base+i,i+3))
            native_bytes+=(19+len(raw)+1+7)//8*8
        emit(0,begin,end,leaf)
    need(len(pending[height])==1,"fixture root height inconsistent")
    root=b"CASFSPG2"+struct.pack(">HB",0o555,height)+pending[height][0][2]+struct.pack(">QQ",n,0)
    need(len(root)==59,"generation header length")
    counts=[n//8+int(i<n%8) for i in range(8)]
    return dict(generation=sha256(root).hexdigest(),level=height,entries=n,payload_ids=[k.hex() for k in object_ids],
                logical_payload_bytes=sum(len(b)*k for b,k in zip(bodies,counts)),distinct_payload_bytes=sum(map(len,bodies)),
                unique_payload_objects=8,repeated_payload_bindings=n-8),routed,listings.hexdigest(),native_bytes,sentinels,counts


def memory(row,stage,pid,bound=None):
    equals(row,"stage",stage)
    equals(row,"continuous_peak_verified",False)
    obs=row["observation"]
    if stage=="ready":
        bound=check_identity(obs,"proc_stat_initial","initial_identity")
        need(bound and bound["pid"]==pid,"ready proc stat does not identify daemon")
    rss,hwm=sample(obs,pid,bound)
    need(rss is not None and hwm is not None,"incomplete proc evidence")
    return bound,dict(vm_rss_bytes=rss,vm_hwm_bytes=hwm,started_ns=obs["started_ns_since_spawn"],
                      ended_ns=obs["ended_ns_since_spawn"])


def replay(raw,n,revision,result):
    rows=[load(line) for line in raw.splitlines()]
    events=[row["event"] for row in rows]
    result["observed_events"]=events
    if rows and rows[-1].get("event")=="result":
        result["producer_result"]=rows[-1]
    for row in rows:
        equals(row,"schema","casfs.paged.mount-bench.v1")
    need(events==["fixture","ready","memory","stat","read","listing","memory","cleanup","daemon_logs","result"],
         "unexpected, missing or partial stage")
    fixture,ready,mem0,stat,read,ls,mem1,clean,logs,finish=rows
    equals(finish,"ok",True)
    need(not any("error" in r for r in rows),"recorded stage error")
    need(re.fullmatch("[a-f0-9]{40}",revision),"invalid expected revision")
    equals(load(fixture["manager_version_raw"]),"revision",revision)
    base=number(ls,"first_file_ino",2)
    expect,route,projection,dirbytes,ordinal,counts=recipe(n,base)
    for k,v in expect.items():
        equals(fixture,k,v)
    generation=expect["generation"]
    payloads=set(expect["payload_ids"])
    equals(ready,"accessed_ids",[generation])
    mountline=ready["mountinfo_raw"]
    rawpoint=mountline.split(" - ",1)[0].split()[4].encode()
    point=re.sub(rb"\\([0-7]{3})",lambda m:bytes([int(m[1],8)]),rawpoint).decode()
    need(Path(point).name=="point" and re.fullmatch(r"paged-mount-bench-[1-9][0-9]*",Path(point).parent.name),
         "unexpected private benchmark mountpoint")
    m=mountinfo(mountline,point)
    need(m["filesystem"]=="fuse.casfs-cow" and re.fullmatch("casfs-cow:[0-9a-f]{32}",m["source"]),
         "wrong filesystem or source")
    lifecycle=[load(line) for line in logs["daemon_stdout"].splitlines() if line.strip()]
    owned=[e for e in lifecycle if e.get("schema")=="casfs.paged.mount.v1"]
    need([e.get("event") for e in owned]==["ready","stopped"],"missing or duplicate lifecycle rows")
    start,stop=owned
    need(ready["manager_ready_raw"] in logs["daemon_stdout"].splitlines() and load(ready["manager_ready_raw"])==start,
         "daemon ready capture differs")
    pid=number(start,"pid",1)
    for r in owned:
        for k,v in (("source",m["source"]),("mount_id",m["id"]),("generation",generation),("pid",pid),("read_only",True)):
            equals(r,k,v)
    equals(start,"complete_tree_verified",False)
    equals(start,"payloads_checked",False)
    equals(start["open_receipt"],"objects",1)
    equals(start["open_receipt"],"encoded_bytes",59)
    external=number(ready,"spawn_to_observed_ready_ns",1)
    handler=number(start,"elapsed_ns")
    need(handler<=external,"handler timing exceeds external startup")
    for k in ("metadata_open_ns","mount_preflight_ns","fuse_ready_ns"):
        need(number(start,k)<=handler,"startup component exceeds handler")
    if "elapsed_ns" in stop:
        need(number(stop,"elapsed_ns")>=handler,"lifecycle elapsed regressed")
    identity,r0=memory(mem0,"ready",pid)
    _,r1=memory(mem1,"after_workload",pid,identity)
    need(r1["started_ns"]>=r0["ended_ns"],"memory sample windows overlap")
    need(sum(start[k] for k in ("metadata_open_ns","mount_preflight_ns","fuse_ready_ns"))<=handler,
         "combined startup components exceed handler")
    pairs=stat["ordinal_inode_pairs"]
    need(type(pairs) is list and len(pairs)==len(ordinal) and all(type(pair) is list and len(pair)==2 and
         all(type(v) is int for v in pair) and pair==[i,base+i] for pair,i in zip(pairs,ordinal)),"stat ordinal/inode pairs")
    equals(stat,"accessed_ids",sorted(route))
    equals(read,"read_count",len(ordinal))
    equals(read,"accessed_payload_ids",sorted(payloads))
    captured=read["accessed_ids"]
    need(type(captured) is list and captured==sorted(set(captured)) and payloads<=set(captured)<=payloads|route|{generation},
         "wrong positive data/metadata accesses")
    for k,v in (("rows",n),("last_file_ino",base+n-1),("last_file_cookie",n+2),("dirent_bytes",dirbytes),
                ("row_sha256",projection)):
        equals(ls,k,v)
    calls=number(ls,"getdents64_calls_including_eof",2)
    need((dirbytes+65535)//65536+1<=calls<=n+3,"syscall count inconsistent with bounded directory buffers")
    number(ls,"elapsed_ns",1)
    for k,v in (("pid",pid),("unmounted",True),("mount_gone",True),("sent_term",False),("daemon_exit","exit status: 0")):
        equals(clean,k,v)
    result.update(replay_passed=True,revision=revision,generation=generation,entries=n,logical_bytes=expect["logical_payload_bytes"],
                  distinct_payload_bytes=expect["distinct_payload_bytes"],payload_binding_counts=counts,
                  repeated_payload_bindings=n-8,positive_payload_ids=sorted(payloads),stat_route_objects=len(route),
                  listing_projection_sha256=projection,dirent_bytes=dirbytes,first_file_ino=base,
                  last_file_ino=base+n-1,last_cookie=n+2,getdents_calls=calls,mount_id=m["id"],mount_source=m["source"],
                  daemon_pid=pid,starttime_ticks=identity["starttime_ticks"],spawn_to_observed_ready_ns=external,
                  daemon_memory=dict(ready=r0,after_workload=r1),ordinary_cleanup=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("frame",type=Path)
    parser.add_argument("--sha256",required=True,help="raw frame SHA256 from the worker index")
    parser.add_argument("--entries",type=int,required=True,choices=CASES)
    parser.add_argument("--revision",required=True)
    args=parser.parse_args()
    result=dict(replay_passed=False,scope="Offline fixture and listing projection replay, named access observations and two pre-cleanup /proc endpoints.")
    try:
        with args.frame.open("rb") as f:
            raw=f.read(1_048_577)
        need(len(raw)<=1_048_576,"stage frame exceeds 1 MiB")
        result["frame_sha256"]=sha256(raw).hexdigest()
        equals(result,"frame_sha256",args.sha256)
        replay(raw,args.entries,args.revision,result)
    except (OSError,ValueError,KeyError,IndexError,TypeError,AttributeError,struct.error) as error:
        result["error"]=str(error)
    print(json.dumps(result,sort_keys=True))
    return 0 if result["replay_passed"] else 1


if __name__=="__main__":
    sys.exit(main())
