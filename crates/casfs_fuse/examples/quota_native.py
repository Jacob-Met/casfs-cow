"""Synchronous byte and inode quota checks on a real local V1 mount."""
import argparse, errno, json, os, shlex, subprocess, sys, tempfile, time
from pathlib import Path
from mount_smoke import mounted, run
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/"tests"))
from wal_frame_contract import digest, need


def exercise(point, out):
    def create(name):
        return os.open(point/name,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)
    def denied(label, action):
        try:
            action()
        except OSError as exc:
            out[label]=exc.errno
            need(exc.errno==errno.EDQUOT,"wrong errno for "+label)
        else:
            raise ValueError("unexpected success: "+label)
    with open(point/"family","r+b",buffering=0) as handle:
        os.ftruncate(handle.fileno(),12)
        expected=b"abcdefgh"+bytes(4)
        need((point/"alias").read_bytes()==expected,"exact quota through alias")
        before=os.fstat(handle.fileno())
        denied("grow",lambda:os.ftruncate(handle.fileno(),13))
        after=os.fstat(handle.fileno())
        need((before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns),"failed growth changed metadata")
        os.link(point/"alias",point/"third")
        with os.fdopen(create("spare"),"r+b",buffering=0) as spare:
            def extra():
                os.close(create("excess"))
            denied("inode_limit",extra)
            denied("byte_limit",lambda:os.ftruncate(spare.fileno(),1))
            need(not os.path.lexists(point/"excess") and os.fstat(spare.fileno()).st_size==0,"quota side effects")
            for name in ("alias","family","third"):
                os.unlink(point/name)
            need(os.fstat(handle.fileno()).st_nlink==0 and os.pread(handle.fileno(),12,0)==expected,"held inode lost")
            denied("held_inode",extra)
            denied("held_bytes",lambda:os.ftruncate(spare.fileno(),1))
            handle.close()
            start=time.monotonic_ns()
            out["release_attempts"]=[]
            while True:
                try:
                    os.ftruncate(spare.fileno(),12)
                    out["release_attempts"].append([time.monotonic_ns()-start,0])
                    break
                except OSError as exc:
                    out["release_attempts"].append([time.monotonic_ns()-start,exc.errno])
                    need(exc.errno==errno.EDQUOT and time.monotonic_ns()-start<3_000_000_000,"capacity not reclaimed")
                    time.sleep(.02)
            os.close(create("after-release"))
            need(os.pread(spare.fileno(),12,0)==bytes(12) and (point/"peer").read_bytes()==b"abcdefgh","wrong reclaimed contents")


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--binary",type=Path,required=True)
    p.add_argument("--upper-parent",type=Path,required=True)
    a=p.parse_args()
    binary=a.binary.resolve(strict=True)
    out=dict(schema="casfs.quota-native.v1",passed=False,binary_sha256=digest(binary.read_bytes()))
    try:
        with tempfile.TemporaryDirectory(prefix="quota-") as w,tempfile.TemporaryDirectory(dir=a.upper_parent) as u:
            work,upper=Path(w),Path(u)
            src,point,store=work/"src",work/"mount",work/"store"
            src.mkdir()
            point.mkdir()
            for name in ("family","peer"):
                (src/name).write_bytes(b"abcdefgh")
            os.link(src/"family",src/"alias")
            os.symlink("peer",src/"ptr")
            run(binary,"init",store)
            gen=run(binary,"snapshot",store,src)
            # Add flags to the existing native lifecycle helper; exec preserves the daemon PID.
            launcher=work/"quota-launch"
            real=shlex.quote(str(binary))
            daemon=shlex.quote(str(work/"daemon.out"))
            err=shlex.quote(str(work/"daemon.err"))
            launcher.write_text('#!/bin/sh\nif [ "$1" = mount ]; then exec '+real+' "$@" --quota-bytes 24 --quota-inodes 5 >'+daemon+' 2>'+err+'; fi\nexec '+real+' "$@"\n')
            launcher.chmod(0o700)
            try:
                with mounted(str(launcher),store,gen,point,upper):
                    out["status"]=json.loads(run(binary,"status",point,upper))
                    exercise(point,out)
            finally:
                for name in ("daemon.out","daemon.err"):
                    if (work/name).exists(): out[name]=(work/name).read_text()
            out["upper_entries"]=os.listdir(upper)
        out["workspace_removed"]=not work.exists() and not upper.exists()
        out["passed"]=out["workspace_removed"] and not out["upper_entries"]
    except (RuntimeError,OSError,ValueError,KeyError,AssertionError,subprocess.SubprocessError) as e:
        out["error"]=str(e)
    print(json.dumps(out,sort_keys=True))
    return 0 if out["passed"] else 1


if __name__=="__main__":
    sys.exit(main())
