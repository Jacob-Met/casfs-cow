"""Native Linux observations for journaled regular-file rename and detached export."""
import argparse
import ctypes
import errno
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

from journal_export_contract import export_case, mount_witness, runok, view
from journal_mount_contract import journal_files, logbytes, ref_tree, session, stopped
from wal_frame_contract import digest, need


TMP, SAVE, CROSS = b"left/tmp-\xff", b"left/save-\xfe", b"right/in-\xfd"
OLD, MULTI, ALIAS, THIRD = b"right/old", b"left/victim", b"left/alias", b"right/third"
NEW, PREV, FAMILY = b"new version\x00", b"displaced", b"linked victim"
AT, MT = 1600000001111111111, 1600000002222222222


def setup(root):
    root.mkdir()
    root.chmod(0o751)
    for d in ("left", "right"):
        (root/d).mkdir()
        (root/d).chmod(0o750)
    path = lambda n: os.path.join(os.fsencode(root), n)
    for name, body, mode in ((MULTI, FAMILY, 0o640), (OLD, PREV, 0o660)):
        with open(path(name), "xb") as f:
            f.write(body)
        os.chmod(path(name), mode)
    os.link(path(MULTI), path(ALIAS))
    os.link(path(MULTI), path(THIRD))
    os.symlink(b"left/victim", path(b"ptr"))


def fields(st):
    return dict(ino=st.st_ino, links=st.st_nlink, mode=stat.S_IMODE(st.st_mode),
                atime=st.st_atime_ns, mtime=st.st_mtime_ns, ctime=st.st_ctime_ns)


def observed(point):
    root = os.fsencode(point)
    result = {}
    def walk(name):
        path = os.path.join(root, name)
        st = os.lstat(path)
        row = result[name.hex()] = fields(st)
        if stat.S_ISDIR(st.st_mode):
            row["kind"] = "directory"
            for part in sorted(os.listdir(path)):
                walk(os.path.join(name, part))
        elif stat.S_ISLNK(st.st_mode):
            row.update(kind="symlink", target=os.readlink(path).hex())
        else:
            need(stat.S_ISREG(st.st_mode) and st.st_size < 4096, "unexpected entry")
            with open(path, "rb") as f:
                data = f.read(4096)
            need(len(data) == st.st_size, "short mounted read")
            row.update(kind="regular", size=st.st_size, data=data.hex())
    walk(b"")
    return result


def held(fd):
    st = os.fstat(fd)
    data = os.pread(fd, 4096, 0)
    need(len(data) == st.st_size, "short held read")
    return dict(fields(st), kind="regular", size=st.st_size, data=data.hex())


def rename(path, src, dst, flags):
    if not flags:
        os.rename(path(src), path(dst))
        return
    call = ctypes.CDLL(None, use_errno=True).renameat2
    call.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    call.restype = ctypes.c_int
    if call(-100, path(src), -100, path(dst), flags) < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def edit(point, result):
    path = lambda n: os.path.join(os.fsencode(point), n)
    journal, store = point.parent/"journal", point.parent/"store"
    def capture(fd=None):
        return dict(names=observed(point), held=None if fd is None else held(fd),
                    wal=journal_files(journal), refs=ref_tree(store))
    result["initial"] = capture()
    fd = os.open(path(TMP), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o640)
    with os.fdopen(fd, "wb", buffering=0) as f:
        need(f.write(NEW+b"trim") == len(NEW)+4, "short temporary save")
        os.ftruncate(f.fileno(), len(NEW))
        os.fsync(f.fileno())
    need(observed(point)[TMP.hex()]["mode"] == 0o640, "temporary source mode")
    result["steps"] = []
    def move(label, src, dst, flags=0, expected=0, fd=None):
        row = dict(label=label, source=src.hex(), dest=dst.hex(), flags=flags, before=capture(fd))
        result["steps"].append(row)
        try:
            rename(path, src, dst, flags)
            code = 0
        except OSError as exc:
            code = exc.errno
        row.update(errno=code, after=capture(fd))
        need(code == expected, f"{label} errno {code} expected {expected}")
        if expected or label == "same_inode":
            need(row["before"] == row["after"], f"{label} changed observed state")
    move("same_inode", MULTI, ALIAS)
    move("occupied_alias", MULTI, ALIAS, 1, errno.EEXIST)
    move("occupied_other", TMP, MULTI, 1, errno.EEXIST)
    move("directory", b"left", b"renamed-dir", expected=errno.EOPNOTSUPP)
    move("symlink", b"ptr", b"renamed-link", expected=errno.EOPNOTSUPP)
    move("symlink_victim", TMP, b"ptr", expected=errno.EOPNOTSUPP)
    move("exchange", TMP, MULTI, 2, errno.EOPNOTSUPP)
    move("save", TMP, SAVE)
    move("cross", SAVE, CROSS, 1)
    fd = os.open(path(OLD), os.O_RDWR)
    try:
        move("replace_orphan", CROSS, OLD, fd=fd)
        need(held(fd)["links"] == 0 and bytes.fromhex(held(fd)["data"]) == PREV, "held victim")
        need(os.pwrite(fd, b"OLD!", 0) == 4, "short orphan write")
        os.utime(fd, ns=(AT, MT))
        os.fsync(fd)
        result["orphan_after_edits"] = capture(fd)
        need(held(fd)["data"] == (b"OLD!"+PREV[4:]).hex() and held(fd)["atime"] == AT and held(fd)["mtime"] == MT,
             "lost orphan edits")
        move("replace_linked", OLD, MULTI, fd=fd)
    finally:
        os.close(fd)
    result["final"] = capture()
    rows = result["final"]["names"]
    need(rows[MULTI.hex()]["data"] == NEW.hex() and rows[MULTI.hex()]["links"] == 1 and
         rows[ALIAS.hex()] == rows[THIRD.hex()] and rows[ALIAS.hex()]["links"] == 2, "final bindings")

def native(args, result):
    binary = args.binary.resolve(strict=True)
    result.update(binary_sha256=digest(binary.read_bytes()), version=runok(binary, "--version"))
    fs = subprocess.run(["stat", "-f", "-c", "%T", args.upper_parent], capture_output=True, text=True, timeout=5, check=True)
    need(fs.stdout.strip() == "tmpfs", "upper parent requires tmpfs")
    work = Path(tempfile.mkdtemp(dir=args.work_parent, prefix="rename-wal-")).resolve()
    uppers = Path(tempfile.mkdtemp(dir=args.upper_parent, prefix="rename-upper-")).resolve()
    result.update(work=str(work), uppers=str(uppers), sessions={})
    store, journal, source = work/"store", work/"journal", work/"native"
    journal.mkdir(mode=0o700)
    child = None
    try:
        result["init"] = runok(binary, "init", store)
        setup(source)
        result["snapshot"] = runok(binary, "snapshot", store, source)
        base = result["snapshot"]["stdout"].strip()
        result["pin"] = runok(binary, "publish", store, "rename-pin", "-", base)
        ident = None
        for label in ("new", "resume"):
            row = result["sessions"][label] = {}
            with session(binary, work, uppers, journal, base, ident, label, row) as (point, _, ready):
                need(ready is not None, "journal mount unavailable")
                if ident is None:
                    ident = (ready["workspace"], ready["epoch"])
                out, err = work/(label+".probe.json"), work/(label+".probe.err")
                with out.open("xb") as stdout, err.open("xb") as stderr:
                    child = subprocess.Popen([sys.executable, "-B", __file__, "--probe", label, "--point", point],
                                             stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
                code = child.wait(timeout=35)
                probe = row["probe"] = json.loads(out.read_bytes())
                need(code == 0 and probe["passed"], f"probe {label}: {probe.get('error', 'failed')}")
            raw = logbytes(journal/"wal.log")
            seq = runok(binary, "wal-info", journal)
            row["info"] = seq
            stopped(row, base, ident, json.loads(seq["stdout"])["last_seq"], len(raw))
            if label == "new":
                result["wal_hex"] = raw.hex()
            else:
                need(raw.hex() == result["wal_hex"], "read-only resume changed WAL")
                live = result["sessions"]["new"]["probe"]["final"]["names"]
                need(probe["names"] == live, "fresh upper recovered different reachable state")
        row = result["export"] = {}
        notice = export_case(binary, store, base, uppers, journal, ident, "rename", (), True, row)
        gen = notice["generation"]
        result["generation_hex"] = logbytes(store/"objects"/gen).hex()
        result["checkout"] = runok(binary, "checkout", store, gen, work/"checkout")
        result["view"] = view(work/"checkout")
        rows = result["view"]["entries"]
        need(set(rows) == set(live)-{""} and result["view"]["root_mode"] == live[""]["mode"], "checkout bindings")
        for n, item in rows.items():
            expected = live[n]
            need(item["kind"] == expected["kind"] and item["mode"] == expected["mode"], "checkout type or mode")
            if item["kind"] == "regular":
                need(item["data_hex"] == expected["data"] and item["links"] == expected["links"], "checkout regular")
            elif item["kind"] == "symlink":
                need(item["target_hex"] == expected["target"], "checkout symlink")
        need(rows[ALIAS.hex()]["ino"] == rows[THIRD.hex()]["ino"] != rows[MULTI.hex()]["ino"], "checkout alias grouping")
        result["post_ref"] = runok(binary, "ref", store, "rename-pin")
    finally:
        clean = mount_witness((work, uppers))
        result["cleanup_witness"] = clean
        safe = not clean["fixture_mounts"] and (child is None or child.poll() is not None)
        if safe and all(r.get("cleanup", {}).get("exit") is not None for r in result["sessions"].values()):
            shutil.rmtree(work)
            shutil.rmtree(uppers)
        result["workspace_removed"] = not work.exists() and not uppers.exists()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("binary", "work-parent", "upper-parent", "point"):
        p.add_argument("--"+flag, type=Path)
    p.add_argument("--probe", choices=("new", "resume"), help=argparse.SUPPRESS)
    args = p.parse_args()
    result = dict(schema="casfs.journal-rename-native-contract.v1", passed=False)
    try:
        if args.probe == "new":
            edit(args.point, result)
        elif args.probe == "resume":
            result["names"] = observed(args.point)
        else:
            need(args.binary and args.upper_parent and args.work_parent, "missing fixture path")
            native(args, result)
            need(result["workspace_removed"], "cleanup incomplete")
        result["passed"] = True
    except (OSError, ValueError, AttributeError, TypeError, KeyError, IndexError, StopIteration, subprocess.SubprocessError) as error:
        result["error"] = str(error)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
