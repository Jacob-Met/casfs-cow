"""Real native/FUSE controls for the point-only report census."""
import contextlib
import hashlib
import json
import ctypes
import os
from pathlib import Path
import runpy
import sys
import tempfile
import time


def main(binary):
    repo = Path(__file__).resolve().parents[3]
    crates = repo/"crates"
    def load(path):
        return runpy.run_path(str(path))
    launcher = load(crates/"casfs_manager/tests/hundred_mounts.py")
    fixture = load(crates/"casfs_fuse/examples/gauntlet_fixture.py")
    alloc = load(crates/"casfs_fuse/examples/allocation_census.py")
    trace = load(Path(__file__).with_name("gauntlet_trace.py"))["run_traced"]
    probe = load(Path(__file__).with_name("gauntlet_census.py"))
    cmd = launcher["command"]
    labels = ("stable","lower-copy","hardlink","rename","partial","unlinked","copied-replacement")
    with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as stack:
        top = Path(td)
        roots = {n:stack.enter_context(launcher["capped"](top,n,256))
                 for n in ("cas","upper","targets","fixtures","evidence")}
        start_mounts = launcher["mounts"]()
        tree, store = roots["fixtures"]/"source", roots["cas"]/"store"
        fixture["prepare"](tree)
        cmd(binary,"init",store)
        generation = cmd(binary,"snapshot",store,tree)
        baseline = launcher["object_baseline"](binary,store,generation)
        lower = [r["id"] for r in baseline["objects"]]
        def client(work,target,i,**options):
            argv = [sys.executable,"-B",str(crates/"casfs_manager/tests/traced_workspace.py"),
                    str(work),str(i),str(target)]
            out = trace(argv,repo,{"workspace":work,"target":target},90,
                        evidence_dir=roots["evidence"]/target.name,lower_hashes=lower,**options)
            assert out["returncode"] == out["observer_returncode"] == 0, out["stderr"][-1000:]
            return out, json.loads(out["stdout"])["semantic"]

        native = []
        for i in range(len(labels)):
            work, target = roots["fixtures"]/f"native-{i}", roots["targets"]/f"native-{i}"
            cmd("cp","-a",tree,work)
            target.mkdir()
            nt, semantic = client(work,target,i,native_producer_tier="target")
            native.append((nt["coverage"]["native_producer_sha256"],semantic,nt["coverage"]["supervision"]))
        injected=roots["fixtures"]/"embedded-copy"
        injected.write_bytes(b"before"+(roots["targets"]/"native-1"/"index.report").read_bytes()+b"after")
        ident=cmd(binary,"put",store,injected)
        assert ident == hashlib.sha256(injected.read_bytes()).hexdigest()
        baseline["objects"].append({"id":ident})
        lower.append(ident)
        points = top/"points"
        points.mkdir()
        sessions = launcher["Sessions"](binary,store,generation,points,roots["upper"],len(labels))
        stack.callback(sessions.stop)
        mounted = sessions.start()
        owners = [alloc["owner"](p.pid) for p in sessions.processes]
        slots, clients = [], []
        for i in range(len(labels)):
            target = roots["targets"]/f"mounted-{i}"
            target.mkdir()
            guard = probe["ReportGuard"](target)
            stack.callback(guard.close)
            start = time.monotonic_ns()
            tr, semantic = client(points/str(i),target,i,generated_report={"tier":"target",
                "sha256":native[i][1]["report_sha256"]},report_guard_fd=guard.fd)
            assert semantic == native[i][1]
            clients.append({"slot":i,"ok":True,"started_ns":start,"ended_ns":time.monotonic_ns(),
                "trace_returncode":tr["returncode"],"observer_returncode":tr["observer_returncode"],
                "timed_out":tr["timed_out"],"supervision":tr["coverage"]["supervision"]})
            slots.append({"slot":i,"target":target,"native_digest":semantic["report_sha256"],
                          "producer_sha256":native[i][0],"native_supervision":native[i][2],"trace":tr,"guard":guard})
        paths = [s["target"]/"index.report" for s in slots]
        os.link(paths[2],paths[2].with_name("also-linked"))
        moved=paths[3].with_name("briefly-renamed")
        paths[3].rename(moved)
        moved.rename(paths[3])
        with paths[4].open("r+b",buffering=0) as f:
            first=f.read(1)
            os.pwrite(f.fileno(),b"!",0)
            os.pwrite(f.fileno(),first,0)
        orphan=stack.enter_context(paths[5].open("rb"))
        paths[5].unlink()
        # Copy known reference bytes into a fresh inode and replace the name.
        # This is a real whole-file copy, even though the native digest matches.
        import shutil
        replacement=paths[6].with_name("copied-report")
        shutil.copyfile(roots["targets"]/"native-6"/"index.report",replacement)
        os.replace(replacement,paths[6])
        mounts = launcher["mounts"]()
        barrier = {"phase":"after_all_clients_joined","expected_clients":len(slots),"clients":clients,
             "mounts":[{"slot":i,"pid":o[0],"start_ticks":o[1],"before":mounted["mounts"][i],
                        "after":m} for i,(o,m) in enumerate(zip(owners,sessions.live()))],
             "tiers":{k:{"path":str(p),"dev":p.stat().st_dev,"ino":p.stat().st_ino,"before_mount":start_mounts[str(p)],
                         "after_mount":mounts[str(p)]} for k,p in roots.items()},
             "namespace":{k:{"dev":st.st_dev,"ino":st.st_ino} for k in ("mnt","user")
                          for st in [os.stat(f"/proc/self/ns/{k}")]},
             "observed_start_ns":time.monotonic_ns(),
             "physical":lambda fds:alloc["census"](roots,owners=owners,owned_fds=[*fds,orphan.fileno()])}
        # The filesystem-wide read-only seal must fail even if the other writer
        # holds only a mapping, with no writable descriptor left to enumerate.
        orphan_census=probe["report_census"](roots,slots,baseline,barrier)
        assert orphan_census["point_credit_bytes"]==0 and any("Errno 16" in g for g in orphan_census["gaps"]), orphan_census["gaps"]
        assert any(r["ino"]==os.fstat(orphan.fileno()).st_ino and r["links"]==0 and
                   r["allocated_bytes"]>0 for r in orphan_census["physical"]["files"])
        orphan.close()
        barrier["physical"]=lambda fds:alloc["census"](roots,owners=owners,owned_fds=fds)
        control=roots["targets"]/"seal-veto"
        control.write_bytes(b"x"*4096)
        def blocked():
            refused=probe["report_census"](roots,slots,baseline,barrier)
            assert refused["point_credit_bytes"] == 0 and any("Errno 16" in g for g in refused["gaps"]), refused["gaps"]
            return refused["gaps"]
        with control.open("r+b") as writable:
            with_fd=blocked()
            libc=ctypes.CDLL(None,use_errno=True)
            libc.mmap.restype=ctypes.c_void_p
            address=libc.mmap(None,4096,3,1,writable.fileno(),0)
            assert address != ctypes.c_void_p(-1).value
        try:
            # CPython mmap may duplicate the original writable FD. A direct
            # MAP_SHARED mapping tests the actual mapping-only remount veto.
            for name in os.listdir("/proc/self/fd"):
                try:
                    info=os.fstat(int(name))
                except OSError:
                    continue
                assert not os.path.samestat(info,control.stat()), "unexpected retained file descriptor"
            with_map=blocked()
        finally:
            assert libc.munmap(ctypes.c_void_p(address),4096)==0
        control.unlink()
        report = probe["report_census"](roots,slots,baseline,barrier)
        # Original mount flags must be restored, including successful writes.
        control.write_bytes(b"restored")
        control.unlink()
        # A separately traced child opens another slot on the same tmpfs.
        sibling=roots["targets"]/"foreign-child"
        sibling.mkdir()
        actor=trace([sys.executable,"-c","import os,sys; f=os.open(sys.argv[1],os.O_RDWR); os.close(f)",
                     str(paths[0])],repo,{"target":sibling},10,evidence_dir=roots["evidence"]/"foreign-proof",
                    lower_hashes=lower,native_producer_tier="target")
        supervision=actor["coverage"]["supervision"]
        assert actor["returncode"]==0 and supervision["foreign_target"]["count"]>0
        try:
            probe["verify_supervision"](supervision,barrier["namespace"])
        except ValueError as rejected:
            sibling_rejection=str(rejected)
        else:
            raise AssertionError("foreign client accepted")
        compact={"foreign_target_rejection":sibling_rejection,"orphan_veto":orphan_census["gaps"],"seal":report.get("target_seal"),"writable_fd_veto":with_fd,"writable_mapping_veto":with_map,"gaps":report["gaps"],"slots":dict(zip(labels,report["slots"])),
                 "raw_gaps":report["physical"]["gaps"][:8],"tiers":report["tiers"],
                 "peak_credit_bytes":report["peak_credit_bytes"],
                 "opaque":[s["trace"]["coverage"]["supervision"]["opaque_syscalls"] for s in slots]}
        print(json.dumps(compact),flush=True)
        assert report["slots"][0]["point_credit_bytes"] == os.statvfs(roots["targets"]).f_frsize
        assert all(s["point_credit_bytes"]==0 for s in report["slots"][1:]) and report["peak_credit_bytes"]==0


if __name__=="__main__":
    if sys.argv[1] == "isolated":
        main(Path(sys.argv[2]).resolve())
    else:
        os.execvp("unshare",["unshare","-Urnm","--propagation","private",sys.executable,
                             "-B",__file__,"isolated",os.path.abspath(sys.argv[1])])
