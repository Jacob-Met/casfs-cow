"""Check the held GC barrier on an owned origin whose permissions prevent pin creation."""
import argparse
import errno
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

from mount_smoke import mounted, run
sys.path.insert(0, str(Path(__file__).resolve().parents[3]/"tests"))
from journal_mount_contract import command, rejected
from wal_frame_contract import digest, need

PROBE = """import os,sys
try: os.mkdir(sys.argv[1])
except OSError as e: print(e.errno)
else: os.rmdir(sys.argv[1]); print(0)
"""


def test(binary, upper, work, out):
    origin,cache,src,point=(work/name for name in ("origin","cache","src","point"))
    src.mkdir()
    point.mkdir()
    body=b"lazy bytes from a permission-restricted origin\\0"
    (src/"cold").write_bytes(body)
    run(binary,"init",origin)
    gen=run(binary,"snapshot",origin,src)
    run(binary,"init",cache)
    need(run(binary,"put",cache,origin/"objects"/gen)==gen,"cache missing metadata")
    need(not (cache/"objects"/digest(body)).exists(),"payload already warm")
    chmods={p:p.stat().st_mode & 0o7777 for p in (origin,origin/"objects")}
    try:
        for p in chmods:
            need(p.stat().st_uid==os.geteuid(),"private origin owner mismatch")
            p.chmod(0o500)
        need(not (origin/".gc-pins").exists(),"origin already has writable pin directory")
        prefix=[]
        args=[sys.executable,"-c",PROBE,str(origin/".permission-probe")]
        def check():
            return int(subprocess.check_output([*prefix,*args],text=True,timeout=5))
        code=check()
        if code==0:
            prefix=["setpriv","--bounding-set=-dac_override,-dac_read_search","--"]
            code=check()
        out.update(permission_errno=code,daemon_prefix=prefix,origin_mode=origin.stat().st_mode & 0o7777)
        need(code in (errno.EACCES,errno.EROFS),"cannot establish read-only permission precondition")
        helper=work/"launcher"
        actual=shlex.join([*prefix,str(binary)])
        helper.write_text('#!/bin/sh\nif [ "$1" = mount ]; then exec '+actual+' "$@" --origin-store '+
                          shlex.quote(str(origin))+' >'+shlex.quote(str(work/"stdout"))+' 2>'+
                          shlex.quote(str(work/"stderr"))+'; fi\nexec '+shlex.quote(str(binary))+' "$@"\n')
        helper.chmod(0o700)
        try:
            with mounted(str(helper),cache,gen,point,upper):
                out["status"]=json.loads(run(binary,"status",point,upper))
                need(not (origin/".gc-pins").exists() and not (cache/"objects"/digest(body)).exists(),
                     "mutable pin or premature cache fill")
                out["busy"]=command(binary,"gc",origin)
                rejected(out["busy"],"WouldBlock")
                observed=(point/"cold").read_bytes()
                out["read_sha256"]=digest(observed)
                need(observed==body and (cache/"objects"/digest(body)).read_bytes()==body,"cold read mismatch")
        finally:
            for name in ("stdout","stderr"):
                if (work/name).exists(): out[name]=(work/name).read_text()
        out["released"]=command(binary,"gc",origin)
        need(out["released"]["exit"]==0 and json.loads(out["released"]["stdout"])["applied"] is False,
             "origin GC barrier remained after unmount")
    finally:
        for p,mode in chmods.items(): p.chmod(mode)
        out["modes_restored"]=all(p.stat().st_mode & 0o7777==mode for p,mode in chmods.items())


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--binary",type=Path,required=True)
    p.add_argument("--upper-parent",type=Path,required=True)
    a=p.parse_args()
    binary=a.binary.resolve(strict=True)
    out=dict(schema="casfs.readonly-origin-gc.v1",passed=False,binary_sha256=digest(binary.read_bytes()))
    try:
        with tempfile.TemporaryDirectory(prefix="ro-origin-") as w,tempfile.TemporaryDirectory(dir=a.upper_parent) as u:
            work,upper=Path(w),Path(u)
            test(binary,upper,work,out)
            need(not os.listdir(upper),"upper not cleaned")
        out["workspace_removed"]=not work.exists() and not upper.exists()
        out["passed"]=out["workspace_removed"] and out["modes_restored"]
    except (RuntimeError,OSError,ValueError,KeyError,AssertionError,subprocess.SubprocessError) as exc:
        out["error"]=str(exc)
    print(json.dumps(out,sort_keys=True))
    return 0 if out["passed"] else 1


if __name__=="__main__":
    sys.exit(main())
