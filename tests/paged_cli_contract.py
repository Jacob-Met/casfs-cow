"""Read-only paged CLI checks on independently encoded local objects. No mount or payload is needed."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from paged_directory_contract import AccessWatch, be, descriptor, fixture_name, label, leaf, need, reference, route, sha


def fields(actual, expected):
    """Verify required keys and preserve the distinction between JSON booleans and integers."""
    if isinstance(expected, dict):
        need(isinstance(actual, dict), "expected object")
        for key, value in expected.items():
            need(key in actual, f"required field {key} missing")
            try:
                fields(actual[key], value)
            except ValueError as error:
                raise ValueError(f"{key}: {error}") from error
    elif isinstance(expected, list):
        need(isinstance(actual, list) and len(actual) == len(expected), "array length or type differs")
        for item, wanted in zip(actual, expected):
            fields(item, wanted)
    else:
        need(type(actual) is type(expected) and actual == expected, f"expected {expected!r}, got {actual!r}")


def receipt(objects, size):
    return {"objects": objects, "encoded_bytes": size}


def directory(level, top, entries, subdirs):
    return {"level": level, "top_page": top.hex(), "direct_entries": entries, "direct_subdirs": subdirs}


def file_entry(raw):
    return dict(name_hex=raw.hex(), mode=0o640, kind="file", object=sha(b"absent payload").hex(), declared_bytes=65537)


def put(objects, raw):
    id_ = sha(raw).hex()
    (objects / id_).write_bytes(raw)
    return id_


def populate(objects, node):
    for child in node.children:
        populate(objects, child)
    put(objects, node.body)


def inventory(store):
    result = {}
    for path in store.rglob("*"):
        key = path.relative_to(store).as_posix()
        st = path.lstat()
        result[key] = (st.st_mode, st.st_ino, st.st_mtime_ns,
                       sha(path.read_bytes()).hex() if path.is_file() else None)
    return result


class Cases:
    def __init__(self, binary, store):
        self.binary = binary
        self.store = store
        self.objects = store / "objects"
        self.checked = []

    def run(self, op, args, *, ok):
        cmd = [str(self.binary), "paged-" + op, str(self.store), self.gen, *map(str, args)]
        before = inventory(self.store)
        watch = AccessWatch(self.objects)
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            seen = watch.observed()
        finally:
            os.close(watch.fd)
        need(inventory(self.store) == before, "diagnostic changed store contents or metadata")
        need((result.returncode == 0) == ok, f"{op} {args}: exit {result.returncode}: {result.stderr[-240:]}")
        if not ok:
            self.checked.append({"op": op, "args": list(args), "exit": result.returncode})
            return None, seen
        return json.loads(result.stdout), seen

    def check(self, op, args, pages, expected, limits=(5,327680)):
        actual, seen = self.run(op, args, ok=True)
        size = sum(len(page) for page in pages)
        base = dict(schema=f"casfs.paged.{op}.v1", generation=self.gen, root_mode=0o751,
                    directory=self.dir, local_only=True, complete_tree_verified=False, payloads_checked=False,
                    open_receipt=receipt(1,59), total_receipt=receipt(1+len(pages),59+size),
                    limits=dict(max_objects=limits[0], max_bytes=limits[1]))
        if op != "info":
            base["operation_receipt"] = receipt(len(pages), size)
        fields(actual, {**base, **expected})
        ids = {self.gen, *(sha(page).hex() for page in pages)}
        need(seen == ids, f"{op}: wrong IN_ACCESS hash set")
        self.checked.append({"op": op, "args": list(args), "access": sorted(seen)})

    def invalid(self, op, args):
        self.run(op, args, ok=False)

    def regular(self):
        names = [fixture_name(i) for i in range(129)]
        top = reference(names)
        populate(self.objects, top)
        self.gen = put(self.objects, descriptor(top))
        self.dir = directory(1, top.id, 129, 0)
        self.check("info", [], [], {})
        self.check("info", ["--page-max-bytes",59,"--page-max-objects",1], [], {}, (1,59))
        for budget in [["--page-max-bytes",58],["--page-max-objects",0],["--page-max-bytes",0]]:
            self.invalid("info", budget)
        last = names[-1]
        gap = names[127]+b"x"
        for key in (names[0], names[127], last, gap, b"z", b"p"*255):
            pages = [p.body for p in route(top, key)]
            found = key in names
            self.check("lookup", [key.hex().upper()], pages, dict(found=found, entry=file_entry(key) if found else None))
        hit = [p.body for p in route(top, last)]
        amount = sum(map(len, hit))
        self.check("lookup", [last.hex(),"--page-max-objects","02","--page-max-bytes",amount], hit,
                   dict(found=True,entry=file_entry(last)), (2,amount))
        for opts in (["--page-max-bytes",amount-1],["--page-max-objects",1]):
            self.invalid("lookup", [last.hex(),*opts])
        for after, limit, batch, eof in [(None,128,names[:128],False),(names[126],1,names[127:128],False),
                                       (gap,1,names[-1:],True),(last,1,[],True)]:
            args = ["--limit",limit] if after is None else ["--after-name",after.hex(),"--limit",limit]
            self.check("list", args, [p.body for p in route(top, after, listing=True)],
                       dict(after_name_hex=after.hex() if after else None,
                            next_after_name_hex=batch[-1].hex() if batch else None,
                            entries=[file_entry(x) for x in batch], eof=eof))
        for value in ["", "f", "xz", "6 1", "2e", "2e2e", "00", "612f62", "61"*256]:
            self.invalid("lookup", [value])
            self.invalid("list", ["--after-name",value])
        for value in ("-1","+1"," 1","1.0","18446744073709551616"):
            self.invalid("info", ["--page-max-bytes",value])
        for args in (["--unknown"],["--page-max-objects"],["--page-max-bytes","59","--page-max-bytes","59"]):
            self.invalid("info", args)
        for args in (["--limit",0],["--limit",129],["--limit",1,"--limit",1],["--after-name"]):
            self.invalid("list", args)
        # The absent right leaf cannot turn a read error into a valid miss or EOF.
        (self.objects / top.children[-1].id.hex()).unlink()
        self.check("info", [], [], {})
        self.check("lookup", [names[0].hex()], [p.body for p in route(top,names[0])],
                   dict(found=True,entry=file_entry(names[0])))
        self.invalid("lookup", [last.hex()])
        self.invalid("list", ["--after-name",gap.hex()])
        (self.objects / top.id.hex()).unlink()
        self.check("info", [], [], {})
        self.invalid("lookup", [b"absent".hex()])

    def empty(self):
        top = leaf([])
        put(self.objects, top.body)
        self.gen = put(self.objects, descriptor(top))
        self.dir = directory(0,top.id,0,0)
        self.check("list", [], [top.body], dict(entries=[],eof=True,after_name_hex=None,next_after_name_hex=None))
        self.check("lookup", ["6666"], [top.body], dict(found=False,entry=None))

    def mixed(self):
        child = leaf([])
        symlink_object = sha(b"absent symlink target")
        desc = be("B",0) + child.id + be("QQ",0,0)
        rows = [label(b"d") + be("BH",2,0o700) + desc,
                label(b"s") + be("BH",3,0o777) + be("H",21) + symlink_object]
        body = b"CASFSPD2" + be("BH",0,2) + b"".join(rows)
        top = sha(body)
        put(self.objects, body)
        self.gen = put(self.objects, b"CASFSPG2" + be("HB",0o751,0) + top + be("QQ",2,1))
        self.dir = directory(0,top,2,1)
        entries = [dict(name_hex="64",kind="directory",mode=0o700,directory=directory(0,child.id,0,0)),
                   dict(name_hex="73",kind="symlink",mode=0o777,object=symlink_object.hex(),declared_bytes=21)]
        for entry in entries:
            self.check("lookup", [entry["name_hex"]], [body], dict(found=True,entry=entry))
        self.check("list", ["--limit",2], [body], dict(entries=entries,eof=True,after_name_hex=None,
                                                      next_after_name_hex="73"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    args = parser.parse_args()
    result = dict(passed=False, scope="Local paged diagnostic CLI, independent store bytes and IN_ACCESS name sets.")
    try:
        binary = args.binary.resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="casfs-paged-cli-") as scratch:
            store = Path(scratch)/"store"
            setup = subprocess.run([str(binary),"init",str(store)], capture_output=True, timeout=20)
            need(setup.returncode == 0, "init failed")
            cases = Cases(binary, store)
            cases.regular()
            cases.mixed()
            cases.empty()
            result["cases"] = cases.checked
        result["passed"] = True
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired) as error:
        result["error"] = str(error)
    print(json.dumps(result,sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
