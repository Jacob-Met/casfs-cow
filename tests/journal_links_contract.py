"""Native journal-mode link, unlink, last-open descriptor, fresh resume and detached checkout contract."""
import argparse
import errno
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from journal_export_contract import export_case, mount_witness, runok, view
from journal_mount_contract import journal_files, logbytes, ref_tree, session, stopped
from journal_rename_contract import fields, held, observed
from paged_mount_native_contract import get_batch
from wal_frame_contract import digest, need


ORIGINAL, ACROSS, NEAR = b"d/live-\xff", b"e/cross-\x80", b"e/side-\xfe"
FINAL, PEER = b"e/final-\xfd", b"e/peer"
OLD, NEW = b"original data", b"new binding\0"
AT, MT = 1610000001123456789, 1610000002987654321


def seed(root):
    root.mkdir()
    root.chmod(0o750)
    for name in ("d", "e", "empty"):
        (root/name).mkdir()
        (root/name).chmod(0o755)
    path = lambda n: os.path.join(os.fsencode(root), n)
    for name in (ORIGINAL, PEER):
        with open(path(name), "xb") as f:
            f.write(OLD)
        os.chmod(path(name), 0o640)
    os.symlink(ORIGINAL, path(b"p"))


def directories(path, capture, report):
    directory = b"d/dir-\xfb"
    child = directory+b"/file-\xfa"
    survivor = b"e/kept"
    fd = None
    rows = report["directories"] = []
    def snap():
        row = capture()
        row["dir_fd"] = None if fd is None else dict(fields(os.fstat(fd)),
                          entries=sorted(os.fsencode(n).hex() for n in os.listdir(fd)))
        return row
    def step(label, perform, expected=0):
        row = dict(label=label, before=snap())
        rows.append(row)
        try:
            perform()
            code=0
        except OSError as exc:
            code=exc.errno
        row.update(errno=code, after=snap())
        need(code in (expected if isinstance(expected,tuple) else (expected,)), f"{label}: errno {code}, expected {expected}")
        if code:
            need(row["before"]==row["after"],label+" changed observations")
    def make_file():
        f=os.open(path(child),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        try:
            need(os.write(f,b"dir bytes")==9,"short directory child write")
            os.fsync(f)
        finally:
            os.close(f)
    step("mkdir",lambda:os.mkdir(path(directory),0o750))
    fd=os.open(path(directory),os.O_RDONLY|os.O_DIRECTORY)
    try:
        step("duplicate",lambda:os.mkdir(path(directory),0o750),errno.EEXIST)
        step("child",make_file)
        step("nonempty",lambda:os.rmdir(path(directory)),errno.ENOTEMPTY)
        step("regular_target",lambda:os.rmdir(path(child)),errno.ENOTDIR)
        step("symlink_target",lambda:os.rmdir(path(b"p")),(errno.ENOTDIR,errno.EOPNOTSUPP))
        step("child_link",lambda:os.link(path(child),path(survivor)))
        step("child_unlink",lambda:os.unlink(path(child)))
        step("rmdir",lambda:os.rmdir(path(directory)))
        need(os.fstat(fd).st_nlink==0 and os.listdir(fd)==[],"detached dirfd")
        os.lseek(fd,0,os.SEEK_SET)
        raw=report["detached_getdents"]=[]
        try:
            need(get_batch(fd,512,raw)==[],"detached directory returned an entry")
        except OSError as exc:
            # Linux may reject iteration of a dead directory before dispatch to FUSE.
            need(exc.errno==errno.ENOENT,"unexpected detached getdents errno")
        step("recreate",lambda:os.mkdir(path(directory),0o700))
        need(os.stat(path(directory)).st_ino!=os.fstat(fd).st_ino,"recreated directory reused open inode")
    finally:
        os.close(fd)


def edit(point, result):
    def path(n):
        return os.path.join(os.fsencode(point), n)
    store, journal = point.parent/"store", point.parent/"journal"
    old_fd = os.open(path(ORIGINAL), os.O_RDWR)
    def capture():
        return dict(names=observed(point), fd=held(old_fd), wal=journal_files(journal), refs=ref_tree(store))
    steps = result["steps"] = []
    def action(label, op, names, expected=0):
        row = dict(label=label, op=op, paths=[n.hex() for n in names], before=capture())
        steps.append(row)
        try:
            if op == "link":
                os.link(path(names[0]), path(names[1]), follow_symlinks=False)
            elif op == "unlink":
                os.unlink(path(names[0]))
            elif op == "chmod":
                os.chmod(path(names[0]), 0o700)
            code = 0
        except OSError as exc:
            code = exc.errno
        row.update(errno=code, after=capture())
        need(code==expected, f"{label} returned {code}, expected {expected}")
        if code:
            need(row["before"]==row["after"], label+" changed names, clocks, fd, WAL or refs")
    try:
        result["initial"] = capture()
        action("link_cross","link",(ORIGINAL,ACROSS))
        action("link_near","link",(ACROSS,NEAR))
        need(held(old_fd)["links"]==3, "link count did not reach three")
        action("occupied","link",(NEAR,PEER),errno.EEXIST)
        action("missing","unlink",(b"e/absent",),errno.ENOENT)
        action("symlink_source","link",(b"p",b"symlink-copy"),errno.EOPNOTSUPP)
        action("symlink_unlink","unlink",(b"p",),errno.EOPNOTSUPP)
        action("dir_attrs","chmod",(b"empty",),errno.EOPNOTSUPP)
        action("unlink_initial","unlink",(ORIGINAL,))
        action("unlink_near","unlink",(NEAR,))
        action("unlink_last","unlink",(ACROSS,))
        need(held(old_fd)["links"]==0 and held(old_fd)["data"]==OLD.hex(),"last link retained FD")
        action("unbound_source","link",(ORIGINAL,b"e/absent"),errno.ENOENT)
        need(os.pwrite(old_fd,b"gone!",0)==5,"short orphan write")
        os.utime(old_fd,ns=(AT,MT))
        os.fsync(old_fd)
        result["orphan"] = capture()
        need(held(old_fd)["data"]==(b"gone!"+OLD[5:]).hex() and held(old_fd)["atime"]==AT and held(old_fd)["mtime"]==MT,
             "orphan fd write or combined timestamp mismatch")
        fresh = os.open(path(ORIGINAL), os.O_CREAT|os.O_EXCL|os.O_RDWR, 0o600)
        try:
            need(os.fstat(fresh).st_ino!=os.fstat(old_fd).st_ino,"recreated name reused open inode")
            need(os.write(fresh,NEW)==len(NEW),"short new write")
            os.fsync(fresh)
        finally:
            os.close(fresh)
        result["recreated"] = capture()
        action("link_recreated","link",(ORIGINAL,FINAL))
        directories(path,capture,result)
        result["final"] = capture()
        rows = result["final"]["names"]
        need(rows[ORIGINAL.hex()]==rows[FINAL.hex()] and rows[FINAL.hex()]["links"]==2 and rows[FINAL.hex()]["data"]==NEW.hex()
             and held(old_fd)["links"]==0 and rows[PEER.hex()]["data"]==OLD.hex(), "terminal live identities")
    finally:
        os.close(old_fd)


def native(a, result):
    binary=a.binary.resolve(strict=True)
    result.update(binary_sha256=digest(binary.read_bytes()),version=runok(binary,"--version"))
    fs=subprocess.run(["stat","-f","-c","%T",a.upper_parent],capture_output=True,text=True,timeout=5,check=True)
    need(fs.stdout.strip()=="tmpfs","upper parent must be tmpfs")
    work=Path(tempfile.mkdtemp(prefix="links-wal-",dir=a.work_parent)).resolve()
    uppers=Path(tempfile.mkdtemp(prefix="links-upper-",dir=a.upper_parent)).resolve()
    store, journal = work/"store", work/"journal"
    result.update(work=str(work),uppers=str(uppers),sessions={})
    child=None
    try:
        journal.mkdir(mode=0o700)
        result["init"]=runok(binary,"init",store)
        seed(work/"native")
        result["snapshot"]=runok(binary,"snapshot",store,work/"native")
        base=result["snapshot"]["stdout"].strip()
        result["pin"]=runok(binary,"publish",store,"links-pin","-",base)
        ident=None
        for label in ("new","resume"):
            row=result["sessions"][label]={}
            with session(binary,work,uppers,journal,base,ident,label,row) as (point,_,ready):
                need(ready is not None,"journal session unavailable")
                if ident is None:
                    ident=(ready["workspace"],ready["epoch"])
                out=work/(label+".probe")
                with out.open("xb") as stdout, (work/(label+".err-probe")).open("xb") as stderr:
                    child=subprocess.Popen([sys.executable,"-B",__file__,"--probe",label,"--point",point],
                                           stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr)
                status=child.wait(timeout=35)
                probe=row["probe"]=json.loads(out.read_bytes())
                need(status==0 and probe["passed"], f"{label} probe: {probe.get('error', 'failed')}")
            raw=logbytes(journal/"wal.log")
            row["info"]=runok(binary,"wal-info",journal)
            stopped(row,base,ident,json.loads(row["info"]["stdout"])["last_seq"],len(raw))
            if label=="new":
                result["wal_hex"]=raw.hex()
            else:
                need(raw.hex()==result["wal_hex"],"inspection changed WAL")
                live=result["sessions"]["new"]["probe"]["final"]["names"]
                need(probe["names"]==live,"fresh upper did not match terminal reachable state")
        r=result["export"]={}
        notice=export_case(binary,store,base,uppers,journal,ident,"links",(),True,r)
        gen=notice["generation"]
        result["generation_hex"]=logbytes(store/"objects"/gen).hex()
        result["checkout"]=runok(binary,"checkout",store,gen,work/"checkout")
        result["view"]=view(work/"checkout")
        rows=result["view"]["entries"]
        need(set(rows)==set(live)-{""},"checkout name inventory differs")
        for k,row in rows.items():
            want=live[k]
            need(row["kind"]==want["kind"] and row["mode"]==want["mode"],"checkout type/mode")
            if row["kind"]=="regular":
                need(row["data_hex"]==want["data"] and row["links"]==want["links"],"checkout content/nlink")
            elif row["kind"]=="symlink":
                need(row["target_hex"]==want["target"],"checkout target")
        need(rows[FINAL.hex()]["ino"]==rows[ORIGINAL.hex()]["ino"]!=rows[PEER.hex()]["ino"],"checkout alias group")
        result["post_ref"]=runok(binary,"ref",store,"links-pin")
    finally:
        clean=result["cleanup_witness"]=mount_witness((work,uppers))
        safe=not clean["fixture_mounts"] and (child is None or child.poll() is not None)
        if safe and all(r.get("cleanup",{}).get("exit") is not None for r in result["sessions"].values()):
            shutil.rmtree(work)
            shutil.rmtree(uppers)
        result["workspace_removed"]=not work.exists() and not uppers.exists()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for flag in ("binary","work-parent","upper-parent","point"):
        p.add_argument("--"+flag,type=Path)
    p.add_argument("--probe",choices=("new","resume"),help=argparse.SUPPRESS)
    a=p.parse_args()
    result=dict(schema="casfs.journal-links-native-contract.v1",passed=False)
    try:
        if a.probe=="new":
            edit(a.point,result)
        elif a.probe=="resume":
            result["names"]=observed(a.point)
        else:
            need(a.binary and a.upper_parent and a.work_parent,"missing fixture location")
            native(a,result)
            need(result["workspace_removed"],"fixture cleanup incomplete")
        result["passed"]=True
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,subprocess.SubprocessError) as error:
        result["error"]=str(error)
    print(json.dumps(result,sort_keys=True))
    return 0 if result["passed"] else 1


if __name__=="__main__":
    sys.exit(main())
