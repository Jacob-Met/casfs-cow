"""Offline evidence replay only. No filesystem workloads, mounts, signals or process execution."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import sys


def need(x, message):
    if not x:
        raise ValueError(message)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canonical(a):
    return json.dumps(a,sort_keys=True,separators=(",",":")).encode()


def subset(d, **kw):
    for k,v in kw.items():
        need(canonical(d[k])==canonical(v),k+" mismatch")


def unpack(path, expected):
    raw=path.read_bytes()
    need(sha(raw)==expected and raw.endswith(b"\n"),"whole wire digest or final newline")
    parts,files,descriptors={}, {}, []
    records=raw.splitlines()
    end=json.loads(records.pop())
    for line in records:
        need(len(line)<120000,"oversized stream frame")
        r=json.loads(line)
        name=r["path"]
        encoding="hex" if name.endswith(".wal") else "utf8-surrogateescape"
        need(r["encoding"]==encoding and name not in files and name.startswith(("runner/","evidence/")) and
             all(p not in ("",".","..") for p in name.split("/")),"bad/duplicate envelope")
        data,count=parts.get(name,(bytearray(),0))
        if r["type"]=="casfs.pilot.file-part.v1":
            b=bytes.fromhex(r["content"]) if encoding=="hex" else r["content"].encode("utf8","surrogateescape")
            subset(r,offset=len(data),part=count,sha256=sha(b),bytes=len(b))
            data.extend(b)
            parts[name]=(data,count+1)
        else:
            subset(r,type="casfs.pilot.file.v1",bytes=len(data),parts=count,sha256=sha(data))
            parts.pop(name,None)
            files[name]=bytes(data)
            descriptors.append(r)
    need(not parts,"unclosed file at footer")
    subset(end,type="casfs.pilot.index.v1",scope="qualification-shard",files=len(files),
           raw_file_bytes=sum(map(len,files.values())),index_sha256=sha(canonical(descriptors)))
    return files,end


def recipe(seed,case):
    rng=random.Random(f"casfs.recovery.v1/{seed}/{case}")
    checkpoint=rng.randbytes(16)
    ops=[]
    for _ in range(25):
        pos=rng.randrange(97)
        ops.append((pos,rng.randbytes(rng.randrange(8,48))))
    return checkpoint,ops,rng.randrange(9),rng.choice([0,50,200,500,1200])


def base_id():
    wire=b"CASFSM\0\1"+struct.pack(">HQ",0o700,2)
    for n,b in ((b"dst",b"replaced"),(b"tmp",b"0123456789abcdef")):
        wire+=struct.pack(">I",len(n))+n+struct.pack(">BH",2,0o640)+bytes.fromhex(sha(b))
    return sha(wire)


def verify_case(i,files,index,gen,seed):
    prefix=f"evidence/{i:06}/"
    get=lambda f: files[prefix+f]
    need({n[len(prefix):] for n in files if n.startswith(prefix)}==
         {"case.json","first.stdout","first.stderr","resumed.stdout","resumed.stderr","checkpoint.wal",
          "pre-signal.wal","death.wal","reap.wal","resumed.wal"},"case file set")
    r=json.loads(get("case.json"))
    ck,ops,threshold,delay=recipe(seed,i)
    subset(r,case=i,seed=seed,threshold=threshold,delay_us=delay,passed=True,scratch_removed=True,residual_mount=None)
    need(not any(r.get(k) for k in ("error","cleanup_error","evidence_error","emergency_reap")),"case failure")
    subset(index,case=i,path=f"{i:06}/case.json",passed=True,projection=r["projection"])
    first,second=r["sessions"]
    subset(first,exit=-9)
    subset(second,exit=0)
    wals=r["wal"]
    blobs={}
    for k,name in (("checkpoint","checkpoint"),("pre_signal","pre-signal"),("death","death"),("reap","reap"),("resumed","resumed")):
        b=blobs[k]=get(name+".wal")
        subset(wals[k],file=name+".wal",sha256=sha(b))
        if k!="pre_signal":
            stat=wals[k]["stat"]
            subset(stat["wal.log"],size=len(b))
            subset(stat["wal.lock"],size=0)
    before,inter,dead,reaped,resumed=(blobs[k] for k in ("checkpoint","pre_signal","death","reap","resumed"))
    need(dead==reaped and inter.startswith(before) and dead.startswith(inter) and dead.startswith(resumed) and
         resumed.startswith(before),"inconsistent WAL observation chain")
    need(wals["death"]["stat"]==wals["reap"]["stat"] and
         wals["death"]["stat"]["wal.lock"]==wals["resumed"]["stat"]["wal.lock"] and
         all(wals["death"]["stat"]["wal.log"][k]==wals["resumed"]["stat"]["wal.log"][k] for k in ("ino","dev","mode")),
         "identity changed during recovery")
    ws,ep,base,frames=parse(resumed)
    need(base==gen and len(frames)>=2 and frames[1][0]==len(before),"sealed checkpoint identity")
    start=r["events"][0]
    subset(start,kind="checkpoint")
    ino,victim=start["ino"],start["victim"]
    a,b=frames[0][1],frames[1][1]
    subset(a,tag=2,ino=ino,prior=16,offset=0,data_hex=ck.hex(),mode=0o640,atime=0)
    need(a["mtime"]==a["ctime"] and ino!=victim,"checkpoint")
    subset(b,tag=4,ino=ino,victim=victim,src_parent=1,dst_parent=1,flags=0)
    need(b["src"]==b"tmp" and b["dst"]==b"dst","checkpoint rename names")
    payload=bytearray(ck)
    mtime,ctime=a["mtime"],b["move"]
    for nth,(_,x) in enumerate(frames[2:]):
        pos,fragment=ops[nth]
        subset(x,tag=2,ino=ino,prior=len(payload),offset=pos,data_hex=fragment.hex(),mode=0o640,atime=0)
        need(x["mtime"]==x["ctime"],"unmatched write timestamps")
        mtime=ctime=x["ctime"]
        if len(payload)<pos:
            payload.extend(bytes(pos-len(payload)))
        payload[pos:pos+len(fragment)]=fragment
    want=dict(ino=ino,mode=0o640,regular=True,nlink=1,size=len(payload),data=payload.hex(),atime=0,
              mtime=mtime,ctime=ctime,parent_mtime=b["move"],parent_ctime=b["move"])
    need(r["observed"]==r["expected"]==want,"recovered bytes or metadata differ")
    # A partial next frame must be compatible with the next deterministic WRITE.
    tail=dead[len(resumed):]
    if tail:
        n=len(frames)-2
        need(n<len(ops),"extra tail")
        pos,value=ops[n]
        body_size=59+len(value)
        hdr=b"UWT1\1\1\0\0"+bytes.fromhex(ep)+struct.pack(">QI",len(frames)+1,body_size)
        hdr+=struct.pack(">I",crc(hdr))
        need(tail[:40]==hdr[:len(tail)] and len(tail)<60+body_size,"incompatible tail header")
        part=tail[40:40+body_size]
        known=b"JED1\2"+struct.pack(">QQQIHq",ino,len(payload),pos,len(value),0o640,0)
        need(part[:len(known)]==known[:len(part)] and part[59:]==value[:max(0,len(part)-59)],"incompatible partial body")
        if len(part)>=59:
            need(part[43:51]==part[51:59],"tail WRITE clocks")
        if len(tail)>40+body_size:
            footer=b"UWS1"+struct.pack(">QI",len(frames)+1,body_size)
            footer+=struct.pack(">I",crc(hdr+part+footer))
            need(footer.startswith(tail[40+body_size:]),"incompatible partial trailer")

    issued=returned=acked=0
    last_kind="checkpoint"
    last_t=start["t"]
    kill=first["kill_sent_ns"]
    events=r["events"][1:]
    for e in events:
        t,k=e["t"],e["kind"]
        need(t>=last_t and last_kind!="io_error","unordered client event")
        if k=="intent":
            subset(e,index=issued)
            need(issued==acked and issued<len(ops),"duplicate pending write")
            issued+=1
        elif k=="write_return":
            need(last_kind=="intent","return without issuance")
            subset(e,index=returned,count=len(ops[returned][1]))
            returned+=1
        elif k=="fsync_ack":
            need(last_kind=="write_return","fsync ack without completed write")
            subset(e,index=acked)
            acked+=1
        else:
            need(k=="io_error" and t>=kill and e["errno"] in (5,107,103),"unexpected client failure")
        last_kind,last_t=k,t
    sealed=len(frames)-2
    need(acked<=sealed<=issued and issued-acked<=1 and wals["pre_signal"]["begin_ns"]<=wals["pre_signal"]["end_ns"]<=kill<=first["exit_confirmed_ns"],"timing/sealed frontier")
    subset(r["timing"],issued_before_signal=sum(e["kind"]=="intent" and e["t"]<=kill for e in events),fsync_ack_before_signal=sum(e["kind"]=="fsync_ack" and e["t"]<=kill for e in events),observed_internal_barrier=None)
    need(r["timing"]["issued_before_signal"]>=threshold+1,"target issuance absent")
    subset(r["projection"],sealed=sealed,issued=issued,pwrite_returned=returned,fsync_acknowledged=acked,sealed_without_fsync_ack=sealed-acked,last_seq=len(frames),tail_bytes=len(tail),valid_bytes=len(resumed))
    point=first["argv"][4]
    for s,tag,n,size,repair,verbs in ((first,"first",0,84,0,["ready"]),(second,"resumed",len(frames),len(resumed),len(tail),["ready","stopped"])):
        subset(s,stdout=tag+".stdout",stderr=tag+".stderr")
        q=s["argv"]
        need(q[1]==("journal-mount-new" if tag=="first" else "journal-mount-resume") and q[3]==base and q[4]==point
             and q[7:13]==["--wal-max-record-bytes","1024","--wal-max-bytes","65536","--wal-max-records","64"]
             and q[13:]==([] if tag=="first" else ["--workspace",ws,"--epoch",ep]),"daemon invocation")
        mt=s["mount"]
        kp=mountinfo_rw(mt["raw"],point)
        subset(mt,id=kp["id"],fs="fuse.casfs-cow",source=kp["source"],flags=kp["options"],device=kp["device"])
        logs=[json.loads(l) for l in get(tag+".stdout").splitlines() if l.strip()]
        logs=[v for v in logs if v.get("schema")=="casfs.journal.mount.v1"]
        need([v.get("event") for v in logs]==verbs and logs[0]==s["ready"],"raw lifecycle event mismatch")
        for v in logs:
            subset(v,mount_id=kp["id"],source=kp["source"],pid=s["ready"]["pid"],base_generation=base,workspace=ws,epoch=ep,valid_bytes=size,last_seq=n,repaired_tail_bytes=repair,fenced=False)
            need(v["pid"]>0 and re.fullmatch("casfs-cow:[0-9a-f]{32}",v["source"]),"source or pid")
    need(r["mount_after_kill"] in (None,first["mount"]) and first["argv"][5]!=second["argv"][5],"mount substitution or upper reuse")
    need(len(r["commands"])==2,"missing reap or unmount")
    for c,argv,expected in zip(r["commands"],([first["argv"][0],"reap",point,first["argv"][5]],[second["argv"][0],"unmount",point]),(dict(schema="casfs.reap.v1",changed=True,mount_id=first["mount"]["id"],initial_generation=base),dict(schema="casfs.mount.lifecycle.v1",state="unmounted"))):
        subset(c,argv=argv,complete=True,timed_out=False,exit=0)
        subset(json.loads(c["stdout"]),**expected)
    return (ws,ep),[s["mount"]["source"] for s in (first,second)],dict(sealed=sealed,acked=acked,issued=issued,returned=returned,without_ack=sealed-acked,tail_bytes=len(tail),nonempty_tail=int(bool(tail)))

def shard(root,o,freeze):
    folder=root/str(o)
    job=json.loads((folder/"job.json").read_bytes())
    need(job["exit"]==0 and job["id"],"worker exit/identity")
    files,footer=unpack(folder/"wire.ndjson",job["stdout_cas"])
    subset(footer,offset=o,seed=20261203,cases_requested=50,passed=True,reason=None,unshare_exit=0,source=freeze["revision"],tree=freeze["tree"],archive=freeze["archive"])
    get=lambda n:json.loads(files[n])
    summary=get("evidence/summary.json")
    subset(summary,schema="casfs.journal.recovery-trials.v1",requested=50,completed=50,attempted=50,offset=o,seed=20261203,passed=True,generation=base_id())
    need(0<=summary["elapsed_seconds"]<=summary["budget_seconds"]<=120 and len(summary["case_reports"])==50,"shard count/budget")
    need(files["runner/trial.exit"].strip()==b"0" and files["runner/upper-unmounted"].strip()==b"clean","missing cleanup")
    subset(get("runner/inner-cleanup.json"),residual_trial_mounts=[],work_entries=[],upper_entries=[])
    outer,inner=get("runner/outer.json"),get("runner/inner.json")
    need(all(outer[k]!=inner[k] for k in ("mnt","pid","user","net")),"namespace identity mismatch")
    subset(summary["upper"],namespace=inner["mnt"],parent_mount_namespace=outer["mnt"],size_bytes=64<<20,max_inodes=16384)
    v=get("runner/version.json")
    need(v==summary["version"] and re.fullmatch("[0-9a-f]{64}",summary["binary_sha256"]),"binary metadata")
    subset(v,revision=freeze["revision"],digest_backend="portable-sha256")
    need({n.split("/")[1] for n in files if re.fullmatch(r"evidence/[0-9]+/.*",n)}=={f"{i:06}" for i in range(o,o+50)},"extra or missing case")
    count=Counter()
    sources=[]
    journals=[]
    for i,index in enumerate(summary["case_reports"],o):
        try:
            key,tokens,counts=verify_case(i,files,index,summary["generation"],20261203)
        except Exception as error:
            raise ValueError(f"shard {o}, case {i}: {error}") from error
        sources.extend(tokens)
        journals.append(key)
        count.update(counts)
    return dict(job=job["id"],stdout_sha256=job["stdout_cas"],offset=o,files=footer["files"],bytes=footer["raw_file_bytes"],index_sha256=footer["index_sha256"],binary_sha256=summary["binary_sha256"],cpu=summary["cpu"],totals=dict(count)),sources,journals


def main():
    global parse,mountinfo_rw,crc
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("series",type=Path)
    p.add_argument("--tests",type=Path,required=True)
    p.add_argument("--revision",required=True)
    p.add_argument("--offset",type=int,choices=range(0,500,50))
    a=p.parse_args()
    sys.path.insert(0,str(a.tests))
    from journal_rename_replay import parse
    from journal_mount_replay import mountinfo_rw,crc
    out=dict(passed=False,scope="Offline same-family replay of retained native worker evidence; no internal barrier or power-loss observation.",shards=[])
    try:
        freeze=json.loads((a.series/"freeze.json").read_bytes())
        subset(freeze,revision=a.revision)
        need(re.fullmatch("[0-9a-f]{40}",a.revision) and re.fullmatch("[0-9a-f]{40}",freeze["tree"]) and re.fullmatch("[0-9a-f]{64}",freeze["archive"]),"unbound freeze")
        sources,journals=[],[]
        total=Counter()
        offsets=list(range(0,500,50)) if a.offset is None else [a.offset]
        for o in offsets:
            row,s,j=shard(a.series,o,freeze)
            sources.extend(s)
            journals.extend(j)
            total.update(row["totals"])
            out["shards"].append(row)
        need(len(set(sources))==len(offsets)*100 and len(set(journals))==len(offsets)*50,"duplicate session source or journal")
        need(len({s["job"] for s in out["shards"]})==len(offsets),"duplicated job")
        out.update(passed=True,cases=len(offsets)*50,unique_mount_sources=len(set(sources)),unique_journals=len(set(journals)),ids=[min(offsets),max(offsets)+49],totals=dict(total),seed=20261203,revision=a.revision,tree=freeze["tree"],archive=freeze["archive"],pilot_counted=False)
    except (ValueError,OSError,KeyError,TypeError,IndexError) as e:
        out["error"]=str(e)
    print(json.dumps(out,sort_keys=True))
    return 0 if out["passed"] else 1


if __name__=="__main__":
    sys.exit(main())
