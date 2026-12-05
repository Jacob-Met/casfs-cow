"""Measure real local-origin lazy FUSE mounts against an independently committed Git tree."""
import argparse
import collections
import contextlib
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

import gauntlet_sampler
import monorepo_fixture as fixture

MIB = 1 << 20


def require(value, reason):
    if not value:
        raise ValueError(reason)


def run(argv, *, capture=True):
    p=subprocess.run(list(map(str,argv)),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
    if p.returncode:
        raise RuntimeError({"argv":list(map(str,argv)),"returncode":p.returncode,
                            "stderr":os.fsdecode(p.stderr[-4096:]),"stdout":os.fsdecode(p.stdout[-1024:])})
    return p.stdout.strip().decode() if capture else None


def capacities(plan):
    # Independent ceilings cover dense blocks for all files plus loose Git
    # objects. The receipt records the actual allocation of each mounted tier.
    data=plan["tracked_bytes"]+plan["tracked_files"]*8192+plan["manifest_v1_encoded_bytes"]
    cap=((data+4*MIB+MIB-1)//MIB)*MIB
    return {"source":cap,"git":cap*2,"origin":cap,"cache":cap,"upper":4*MIB}


@contextlib.contextmanager
def capped(base,label,size):
    point=base/label
    point.mkdir(mode=0o700)
    name="casfs-lazy-"+label
    run(["mount","-t","tmpfs","-o",f"size={size},mode=0700,nodev,nosuid",name,point])
    try:
        sample=gauntlet_sampler.sample({label:point})[label]
        require(sample["mount_root"] and sample["filesystem"]=="tmpfs" and
                f" - tmpfs {name} " in sample["mountinfo"] and sample["capacity_bytes"]<=size,
                "wrong benchmark backing mount")
        yield point
    finally:
        run(["umount",point])


def inventory(store):
    dirs=store/"objects"
    return {f.name for f in dirs.iterdir() if f.is_file()}


def mounted_id(point):
    escaped=os.fsencode(point).replace(b"\\",b"\\134").replace(b" ",b"\\040").replace(b"\t",b"\\011").replace(b"\n",b"\\012")
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        left,right=line.split(b" - ",1)
        fields=left.split()
        if fields[4]==escaped and right.split()[0]==b"fuse.casfs-cow":
            return int(fields[0])
    return None


@contextlib.contextmanager
def mount(binary,cache,root,point,upper,meter,origin=None):
    point.mkdir(mode=0o700)
    upper.mkdir(mode=0o700)
    argv=[str(binary),"mount",str(cache),root,str(point),str(upper)]
    if origin is not None:
        argv.extend(["--origin-store",str(origin)])
    meter["argv"]=argv
    started=time.monotonic_ns()
    process=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    mid=None
    try:
        deadline=time.monotonic()+25
        while time.monotonic()<deadline:
            if process.poll() is not None:
                stdout,stderr=process.communicate()
                raise RuntimeError({"mount_exit":process.returncode,"stdout":os.fsdecode(stdout[-512:]),
                                    "stderr":os.fsdecode(stderr[-2048:])})
            mid=mounted_id(point)
            if mid is not None:
                if "kernel_visible_ns" not in meter:
                    meter["kernel_visible_ns"]=time.monotonic_ns()-started
                if (upper/".casfs-control.sock").is_socket():
                    break
            time.sleep(.001)
        else:
            raise TimeoutError("owned FUSE mount did not become ready")
        status=json.loads(run([binary,"status",point,upper]))
        require(status["mount_id"]==mid and status["generation"]==root and status["responsive"],
                "wrong mount generation or readiness")
        require(stat.S_ISDIR(point.stat().st_mode), "mounted root stat failed")
        meter.update(ready_ns=time.monotonic_ns()-started,status_at_ready=status,
                     mount_id=mid,pid=process.pid)
        yield
    finally:
        try:
            if mid is not None and mounted_id(point)==mid:
                run([binary,"unmount",point])
            stdout,stderr=process.communicate(timeout=10)
        except BaseException:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=8)
            raise
        meter["teardown"]={"returncode":process.returncode,"residual_mount_id":mounted_id(point),
                           "upper_entries":len(list(upper.iterdir())),"stderr":os.fsdecode(stderr[-1024:])}
        require(process.returncode==0 and not meter["teardown"]["residual_mount_id"]
                and not meter["teardown"]["upper_entries"],"owned mount teardown failed")


def read_git_blob(path,expected):
    digest,size,mode=expected
    started=time.monotonic_ns()
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    opened=time.monotonic_ns()
    try:
        metadata=os.fstat(fd)
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_size==size and
                stat.S_IMODE(metadata.st_mode)==mode,"wrong mounted type, size or permissions")
        git=hashlib.sha1(f"blob {size}\0".encode())
        sha=hashlib.sha256()
        total=0
        first=None
        while True:
            part=os.read(fd,65536)
            if first is None:
                first=time.monotonic_ns()
            if not part:
                break
            total+=len(part)
            git.update(part)
            sha.update(part)
        require(total==size and git.hexdigest()==digest,"mounted bytes differ from native Git blob")
        return {"bytes":total,"sha256":sha.hexdigest(),"open_ns":opened-started,
                "open_to_first_read_ns":first-opened,"demand_to_first_read_ns":first-started,
                "duration_ns":time.monotonic_ns()-started}
    finally:
        os.close(fd)


def walk(point,expected):
    found=set()
    errors=collections.Counter()
    details=[]
    checked=total=0
    def record(name,op,error):
        key=f"{op}/errno-{error.errno}" if isinstance(error,OSError) else f"{op}/mismatch"
        errors[key]+=1
        if len(details)<32:
            details.append({"path":name,"operation":op,"detail":str(error)})
    pending=[point]
    while pending:
        directory=pending.pop()
        try:
            with os.scandir(directory) as items:
                for item in items:
                    p=Path(item.path)
                    rel=p.relative_to(point).as_posix()
                    try:
                        if item.is_dir(follow_symlinks=False):
                            pending.append(p)
                        else:
                            found.add(rel)
                    except OSError as e:
                        record(rel,"readdir-type",e)
        except OSError as e:
            record(directory.relative_to(point).as_posix(),"readdir",e)
    for name, want in expected.items():
        try:
            result=read_git_blob(point/name,want)
            total+=result["bytes"]
            checked+=1
        except (OSError,ValueError) as e:
            record(name,"open-fstat-read",e)
    missing=sorted(expected.keys()-found)
    unexpected=sorted(found-expected.keys())
    return {"expected_files":len(expected),"verified_files":checked,"verified_bytes":total,
            "missing_count":len(missing),"unexpected_count":len(unexpected),
            "missing_examples":missing[:16],"unexpected_examples":unexpected[:16],
            "errors":dict(errors),"details":details,"ok":not errors and not missing and not unexpected}

def execute(binary,recipe,limits,report):
    def sample(label):
        snap=gauntlet_sampler.sample(roots)
        require(not any(x["errors"] or x["races"] for x in snap.values()), "incomplete physical sample")
        report["physical"]["phases"][label]=snap

    with tempfile.TemporaryDirectory(prefix="casfs-lazy-",dir="/tmp") as name, contextlib.ExitStack() as stack:
        base=Path(name)
        roots={k:stack.enter_context(capped(base,k,v)) for k,v in limits.items()}
        require(len({p.stat().st_dev for p in roots.values()})==len(roots),"backing tiers not distinct")
        sample("empty")
        tree=roots["source"]/"worktree"
        expected,gitinfo=fixture.prepare(tree,roots["git"]/"repo.git",recipe)
        report["git"]=gitinfo
        origin=roots["origin"]/"store"
        cache=roots["cache"]/"store"
        run([binary,"init",origin])
        generation=run([binary,"snapshot",origin,tree])
        report["generation"]=generation
        files=inventory(origin)
        require(generation in files and (origin/"objects"/generation).stat().st_size==recipe["manifest_v1_encoded_bytes"],
                "stored snapshot differs from V1 format plan")
        sample("origin_ready")
        report["seed"]=run([binary,"cache-seed",origin,generation,cache])
        require(inventory(cache)=={generation},"cold cache did not contain exactly the root manifest")
        sample("metadata_only")
        points=base/"points"
        points.mkdir()
        select=fixture.relative(recipe["payload_files"]//2)
        want=expected[select]
        report["probe_path"]=select
        cold=report["mounts"]["cold"]={}
        with mount(binary,cache,generation,points/"cold",roots["upper"]/"cold",cold,origin):
            before=cold["status_at_ready"]["hydration"]
            require(before["origin_gets"]==0 and before["fetched_bytes"]==0 and inventory(cache)=={generation},
                    "data hydrated before first path demand")
            observed=read_git_blob(points/"cold"/select,want)
            after=json.loads(run([binary,"status",points/"cold",roots["upper"]/"cold"]))["hydration"]
            cold.update(first=observed,hydration_after_first=after)
            require(after["origin_gets"]-before["origin_gets"]==1 and
                    after["fetched_bytes"]-before["fetched_bytes"]==want[1],"first-demand counters disagree")
            require(inventory(cache)=={generation,observed["sha256"]},"unexpected first-demand cache contents")
            direct=(cache/"objects"/observed["sha256"]).stat()
            source=(origin/"objects"/observed["sha256"]).stat()
            cold["physical_blob"]={"cache":[direct.st_dev,direct.st_ino,direct.st_blocks*512],
                                   "origin":[source.st_dev,source.st_ino,source.st_blocks*512]}
            sample("first_demand")
        warm=report["mounts"]["offline"]={}
        with mount(binary,cache,generation,points/"offline",roots["upper"]/"offline",warm):
            warm["reread"]=read_git_blob(points/"offline"/select,want)
            warm["status_after"]=json.loads(run([binary,"status",points/"offline",roots["upper"]/"offline"]))
            require(warm["reread"]["sha256"]==cold["first"]["sha256"],"offline re-open differs")
            require(inventory(cache)=={generation,observed["sha256"]},"offline read changed cache inventory")
            sample("offline_reread")
        online=report["mounts"]["full_walk"]={}
        with mount(binary,cache,generation,points/"online",roots["upper"]/"online",online,origin):
            start=time.monotonic_ns()
            result=walk(points/"online",expected)
            result["duration_ns"]=time.monotonic_ns()-start
            report["posix_walk"]=result
            online["hydration_after"]=json.loads(run([binary,"status",points/"online",roots["upper"]/"online"]))["hydration"]
            sample("full_walk")
            require(result["ok"],"mounted tree walk differs from native Git")
            require(inventory(cache)==files,"hydrated cache differs from original object inventory")
            sizes={oid:n for oid,n,_ in expected.values()}
            require(online["hydration_after"]["origin_gets"]==len(sizes)-1 and
                    online["hydration_after"]["fetched_bytes"]==sum(sizes.values())-want[1],
                    "full walk hydration counters disagree with native unique Git blobs")
        sample("after_unmount")
        for label in roots:
            report["physical"]["named_phase_max"][label]={
                key:max(p[label][key] for p in report["physical"]["phases"].values())
                for key in ("data_bytes","total_bytes","used_bytes","unique_inodes")}
        report["cold_ready_under_50ms"]=cold["ready_ns"]<50_000_000
        report["functional_passed"]=True
        report["full_scale_qualified"]=recipe["matches_requested_scale"] and report["cold_ready_under_50ms"]

def arguments():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary",type=Path,help="installed casfs executable")
    parser.add_argument("--files",type=int,help="number of generated payload shards")
    parser.add_argument("--payload-bytes",type=int,help="aggregate bytes across those shards")
    parser.add_argument("--seed",default="casfs-w11-v1")
    parser.add_argument("--budget-bytes",type=int,default=512*MIB,help="sum of private tmpfs capacity ceilings")
    parser.add_argument("--full",action="store_true",help="2,000,000 shards and 10,000,000,000 payload bytes")
    parser.add_argument("--plan",action="store_true",help="emit recipe, limits and capacities without writing")
    parser.add_argument("--isolated",action="store_true",help=argparse.SUPPRESS)
    parser.add_argument("--entered-fd",type=int,help=argparse.SUPPRESS)
    options=parser.parse_args()
    if options.full and (options.files is not None or options.payload_bytes is not None):
        parser.error("--full sets both the file count and aggregate payload size")
    return options


def launch_isolated(report):
    # Distinguish a failure in unshare from a failure after the child started.
    # This marker is outside the measured filesystem tiers.
    with tempfile.TemporaryFile() as marker:
        cmd=["unshare","-Urnm","--propagation","private",sys.executable,"-B",
             str(Path(__file__).resolve()),"--isolated","--entered-fd",str(marker.fileno()),*sys.argv[1:]]
        try:
            child=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(marker.fileno(),))
        except OSError as exc:
            report.update(blocked="namespace launcher could not start",measurement_performed=False,
                          launcher={"argv":cmd,"returncode":None,"errno":exc.errno,"detail":str(exc)})
            print(json.dumps(report,sort_keys=True))
            return 2
        marker.seek(0)
        entered=marker.read()==b"entered"
    sys.stderr.buffer.write(child.stderr)
    sys.stderr.buffer.flush()
    try:
        output=json.loads(child.stdout)
    except (ValueError,UnicodeError):
        output=None
    exit_code=child.returncode if child.returncode>=0 else 128-child.returncode
    if isinstance(output,dict) and output.get("schema")==report["schema"]:
        # Forward the child's original product result, including any failures.
        sys.stdout.buffer.write(child.stdout)
        sys.stdout.buffer.flush()
        return exit_code
    report["launcher"]={"argv":cmd,"returncode":child.returncode,"child_entered":entered,
                        "stdout_hex":child.stdout.hex(),"stderr_hex":child.stderr.hex()}
    lines=child.stderr.lower().splitlines()
    namespace_error=any(line.startswith(b"unshare:") and
                        any(word in line for word in (b"uid_map",b"gid_map",b"setgroups",b"unshare failed",
                                                      b"cannot change root filesystem propagation"))
                        for line in lines)
    if not entered and child.returncode and namespace_error:
        report.update(blocked="private namespace prerequisite failed",measurement_performed=False)
    else:
        # Missing or malformed output after launch does not establish an
        # environment block. Keep measurement unknown and return failure.
        report.update(error={"type":"MissingBenchmarkReport",
                             "message":"namespace command did not emit the benchmark JSON envelope"},
                      measurement_performed=None)
    print(json.dumps(report,sort_keys=True))
    return exit_code or 1


def main():
    options=arguments()
    if options.isolated and options.entered_fd is not None:
        os.write(options.entered_fd,b"entered")
        os.close(options.entered_fd)
    files=fixture.FULL_FILES if options.full else 256 if options.files is None else options.files
    size=fixture.FULL_BYTES if options.full else 2*MIB if options.payload_bytes is None else options.payload_bytes
    recipe=fixture.plan(files,size,options.seed)
    limits=capacities(recipe)
    report={"schema":"casfs.lazy-monorepo.v1","recipe":recipe,"tier_capacity_bytes":limits,
            "budget_bytes":options.budget_bytes,"scope":"Local immutable loose-CAS origin, new FUSE process and payload-empty cache. Host page caches are warm/unspecified.",
            "functional_passed":False,"full_scale_qualified":False,"mounts":{},
            "physical":{"phases":{},"named_phase_max":{},"scope":"Named phase snapshots only."}}
    if not recipe["manifest_v1_supported"]:
        report["blocked"]="V1 manifest exceeds its entry or serialized byte limit"
    elif sum(limits.values())>options.budget_bytes:
        report["blocked"]="aggregate backing capacity exceeds the requested budget"
    if options.plan or "blocked" in report:
        report["measurement_performed"]=False
        print(json.dumps(report,sort_keys=True))
        return 0 if options.plan else 2
    if not options.isolated:
        return launch_isolated(report)
    os.umask(0o022)
    try:
        uidmap=Path("/proc/self/uid_map").read_text().split()
        require(len(uidmap)==3 and uidmap[0]=="0" and uidmap[2]=="1","private one-ID user namespace required")
        require(options.binary.is_file(),"casfs binary is absent")
        report["binary"]=json.loads(run([options.binary,"--version"]))
        report["measurement_performed"]=True
        execute(options.binary.resolve(),recipe,limits,report)
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError) as error:
        report["error"]={"type":type(error).__name__,"message":str(error),"errno":getattr(error,"errno",None)}
    print(json.dumps(report,sort_keys=True))
    return 0 if report["functional_passed"] else 1


if __name__=="__main__":
    sys.exit(main())
