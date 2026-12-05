"""Compare Linux directory syscall results from a fresh native tree and a real CASFS mount."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tests"))
from paged_mount_native_contract import ABSENT, BODY, DIR, NAMES, TARGET, cli, fixture, identity, need, scan


def seed(root, variant):
    root.mkdir()
    for i, name in enumerate(NAMES[:129]):
        path = os.path.join(os.fsencode(root), name)
        if variant == "v1" and i == 1:
            os.link(os.path.join(os.fsencode(root), NAMES[0]), path)
        else:
            with open(path, "xb") as f:
                f.write(ABSENT if i == 3 else BODY)
            os.chmod(path, 0o666)
    (root/"nested").mkdir()
    (root/"nested").chmod(0o777)
    (root/"nested"/"child").write_bytes(BODY)
    os.symlink(TARGET, os.path.join(os.fsencode(root), b"sym"))


def observe(root, record):
    fd = os.open(root, DIR)
    try:
        record["first"] = []
        rows = scan(fd, 128, record["first"])
        need(len(rows) == len(NAMES)+2 and {x[0] for x in rows} == {b".",b"..",*NAMES}, "bad directory listing")
        offset = rows[len(rows)//2][2]
        need(os.lseek(fd, offset, os.SEEK_SET) == offset, "directory seek failed")
        record["resumed"] = []
        resumed = scan(fd, 96, record["resumed"])
        suffix = rows[len(rows)//2+1:]
        need([r[:3] for r in resumed] == [r[:3] for r in suffix], "wrong continuation suffix")
    finally:
        os.close(fd)
    attrs, groups = {}, {}
    for name, ino, _, kind in sorted(rows):
        if name in (b".", b".."):
            continue
        st = os.lstat(os.path.join(os.fsencode(root), name))
        need(st.st_ino == ino and kind in (0, stat.S_IFMT(st.st_mode) >> 12), "dirent disagrees with lstat")
        primary = groups.setdefault(ino, name.hex())
        attrs[name.hex()] = [st.st_mode, None if stat.S_ISDIR(st.st_mode) else st.st_size, primary]
    for name, _, _, kind in resumed:
        if name not in (b".", b".."):
            need(kind in (0, stat.S_IFMT(attrs[name.hex()][0]) >> 12), "resumed d_type disagrees with lstat")
    record["attributes"] = attrs
    return attrs


def copy_ranges(root):
    names = [os.path.join(os.fsencode(root), n) for n in NAMES[:3]]
    with open(names[0], "rb", buffering=0) as src, open(names[1], "r+b", buffering=0) as alias, open(names[2], "r+b", buffering=0) as dst:
        def transfer(target, count, start, dest):
            return os.copy_file_range(src.fileno(), target.fileno(), count, start, dest)
        try:
            transfer(alias, 5, 0, 1)
        except OSError as error:
            need(error.errno == errno.EINVAL, "overlapping aliases returned wrong errno")
        else:
            raise ValueError("copy accepted overlapping aliases")
        size = len(BODY)
        copied = 0
        while copied < size:
            n = transfer(dst, size + 8 - copied, copied, 3 + copied)
            need(0 < n <= size-copied, "wrong short-copy progress")
            copied += n
        need(transfer(dst, 8, size, 3+size) == 0 and src.tell() == alias.tell() == dst.tell() == 0,
             "EOF or explicit offsets changed descriptor position")
        need(dst.read() == BODY[:3]+BODY and src.read() == BODY, "unexpected copied destination or modified source")
        return dict(copied=copied, source_hex=BODY.hex(), destination_hex=(BODY[:3]+BODY).hex(), overlap_errno=errno.EINVAL)


def run(binary, variant, work, upper, out):
    src, store, point = work/"src", work/"store", work/"point"
    seed(src, variant)
    point.mkdir(mode=0o700)
    cli(binary, "init", store)
    if variant == "v1":
        gen = cli(binary, "snapshot", store, src).decode().strip()
        args = ["mount", store, gen, point, upper]
    else:
        gen, objects, _ = fixture()
        for name, raw in objects.items():
            (store/"objects"/name).write_bytes(raw)
        args = ["paged-mount-ro", store, gen, point]
    reference = observe(src, out.setdefault("native", {}))
    out.update(generation=gen, argv=list(map(str,[binary,*args])))
    owned = None
    with (work/"out").open("xb") as stdout, (work/"err").open("xb") as stderr:
        proc = subprocess.Popen([binary,*args], stdout=stdout, stderr=stderr, stdin=subprocess.DEVNULL)
    out["pid"] = proc.pid
    try:
        deadline = time.monotonic()+15
        while time.monotonic() < deadline and proc.poll() is None:
            mount = identity(point)
            if mount:
                need(mount["filesystem"] == "fuse.casfs-cow" and owned in (None, mount), "mount identity mismatch")
                owned = mount
                status = subprocess.run([binary,"status",point], capture_output=True, timeout=5)
                if status.returncode == 0:
                    out["status"] = json.loads(status.stdout)
                    break
            time.sleep(0.02)
        need(owned and out.get("status",{}).get("mount_id") == owned["id"] and
             out["status"].get("source") == owned["source"], "no matching mounted status")
        out["mount"] = owned
        need(observe(point, out.setdefault("fuse", {})) == reference, "native/FUSE attribute or alias mismatch")
        if variant == "v1":
            out["native_copy"] = copy_ranges(src)
            out["fuse_copy"] = copy_ranges(point)
            need(out["native_copy"] == out["fuse_copy"], "native/FUSE copy_file_range results differ")
    finally:
        current = identity(point)
        if current and owned == current:
            cli(binary, "unmount", point)
        out["daemon_exit"] = proc.wait(timeout=12)
        out["residual_mount"] = identity(point)
        out["daemon_stdout"], out["daemon_stderr"] = (work/"out").read_text(), (work/"err").read_text()
        out["upper_entries"] = sorted(os.listdir(upper))
    need(out["daemon_exit"] == 0 and not out["residual_mount"] and not out["upper_entries"], "incomplete cleanup")
    counters = [json.loads(line) for line in out["daemon_stderr"].splitlines() if line.startswith("{")]
    counter, = [r for r in counters if r.get("schema") == "casfs.fuse.readdirplus.v1"]
    if variant == "v1":
        copy, = [r for r in counters if r.get("schema") == "casfs.fuse.copy_file_range.v1"]
        need(copy["requests"] >= copy["copied_requests"] >= 1 and copy["bytes"] == out["fuse_copy"]["copied"],
             "successful copy did not match daemon counters")
    for key in ("requests", "replies", "lookup_grants", "rollbacks", "stale_rows"):
        need(type(counter[key]) is int and counter[key] >= (1 if key in ("requests","replies","lookup_grants") else 0),
             "missing operation evidence for "+key)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", type=Path, required=True)
    p.add_argument("--upper-parent", type=Path, required=True)
    p.add_argument("--variant", choices=("v1","paged"), required=True)
    args = p.parse_args()
    binary = args.binary.resolve(strict=True)
    work = Path(tempfile.mkdtemp(prefix="casfs-dir-diff-"))
    upper = Path(tempfile.mkdtemp(prefix="dir-upper-", dir=args.upper_parent))
    out = dict(schema="casfs.readdirplus-differential.v1", variant=args.variant, passed=False,
               binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
    try:
        need(subprocess.check_output(["stat","-f","-c","%T",upper],timeout=5).strip() == b"tmpfs","upper needs tmpfs")
        run(binary, args.variant, work, upper, out)
        out["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        out["error"] = str(error)
    finally:
        if identity(work/"point") is None and ("pid" not in out or "daemon_exit" in out):
            shutil.rmtree(work)
            shutil.rmtree(upper)
        out["workspace_removed"] = not work.exists() and not upper.exists()
    print(json.dumps(out,sort_keys=True))
    return 0 if out["passed"] and out["workspace_removed"] else 1


if __name__ == "__main__":
    sys.exit(main())
