"""Three-way merge of real raw-name/alias snapshots, with an independent native result."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3]/"tests"))
from journal_export_contract import object_files, runok
from journal_mount_contract import command, ref_tree
from wal_frame_contract import digest, need

RAW, ALIAS, EQUAL = b"name-\xfe", b"alias", b"equal"
CONFLICTS = (b"clash-\x80", b"clash-\xff")


def exercise(binary, work, out):
    store = work/"store"
    runok(binary, "init", store)
    def snapshot(label, data, mode, edits):
        root = work/label
        root.mkdir()
        root.chmod(0o750)
        paths = {RAW:data, EQUAL:b"new", **dict(zip(CONFLICTS, edits))}
        for name, value in paths.items():
            path = os.path.join(os.fsencode(root), name)
            with open(path, "xb") as stream:
                stream.write(value)
                os.fchmod(stream.fileno(), mode if name == RAW else 0o640)
        os.link(os.path.join(os.fsencode(root), RAW), os.path.join(os.fsencode(root), ALIAS))
        rec = runok(binary, "snapshot", store, root)
        out.setdefault("snapshots",{})[label] = rec
        return rec["stdout"].strip()
    base = snapshot("base", b"old", 0o640, (b"A",b"B"))
    ours = snapshot("ours", b"new", 0o640, (b"A",b"B"))
    theirs = snapshot("theirs", b"old", 0o750, (b"A",b"B"))
    runok(binary, "publish", store, "merge-sentinel", "-", base)
    original_refs = out["refs_before"] = ref_tree(store)
    previous = object_files(store)
    joined = out["merge"] = runok(binary, "merge", store, base, ours, theirs)
    published = out["objects_after_success"] = object_files(store)
    added = published.keys()-previous.keys()
    expected = snapshot("expected", b"new", 0o750, (b"A",b"B"))
    need(expected not in (base,ours,theirs), "fixture merge is not novel")
    need(added == {expected} and published[expected]["sha256"] == expected, "merge failed to install exact full generation")
    target = work/"checkout"
    runok(binary, "checkout", store, expected, target)
    path = lambda n: os.path.join(os.fsencode(target), n)
    a, alias, equal = (os.lstat(path(n)) for n in (RAW, ALIAS, EQUAL))
    need(a.st_ino == alias.st_ino != equal.st_ino and a.st_nlink == 2 and equal.st_nlink == 1 and
         a.st_mode & 0o7777 == 0o750, "merged inode group or mode differs")
    for name in (RAW, ALIAS, EQUAL):
        with open(path(name),"rb") as stream:
            need(stream.read() == b"new", "merged regular bytes differ")
    left = snapshot("left-conflict", b"old", 0o640, (b"ours1",b"ours2"))
    right = snapshot("right-conflict", b"old", 0o640, (b"their1",b"their2"))
    before = out["objects_before_conflict"] = object_files(store)
    conflict = out["conflict"] = command(binary, "merge", store, base, left, right)
    need(before == object_files(store) and original_refs == ref_tree(store), "merge changed refs or conflict stored objects")
    return joined, expected, conflict


def main():
    binary = Path(sys.argv[1]).resolve(strict=True)
    out = dict(schema="casfs.merge-native-contract.v1", binary_sha256=digest(binary.read_bytes()), passed=False)
    try:
        with tempfile.TemporaryDirectory(prefix="casfs-merge-") as tmp:
            joined, expected, conflict = exercise(binary, Path(tmp), out)
            check_receipts(joined, expected, conflict)
        out["workspace_removed"] = not Path(tmp).exists()
        out["passed"] = out["workspace_removed"]
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as e:
        out["error"] = str(e)
    print(json.dumps(out, sort_keys=True))
    return 0 if out["passed"] else 1


def check_receipts(joined, expected, conflict):
    good = json.loads(joined["stdout"])
    need(good["schema"] == "casfs.merge.v1" and good["merged"] is True and
         good["generation"] == expected and good["conflicts"] == [], "wrong success receipt")
    need(conflict["exit"] == 1, "conflict did not use expected exit")
    bad = json.loads(conflict["stdout"])
    need(bad["schema"] == "casfs.merge.v1" and bad["merged"] is False and bad["generation"] is None
         and [r["path_hex"] for r in bad["conflicts"]] == [n.hex() for n in CONFLICTS]
         and all(isinstance(r["reason"], str) and r["reason"] for r in bad["conflicts"]), "conflict paths or publication")


if __name__ == "__main__":
    sys.exit(main())
