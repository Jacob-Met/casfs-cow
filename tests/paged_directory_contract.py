"""Independent wire/hash and Linux IN_ACCESS checks for the compiled paged_directory_consumer.rs."""

import argparse
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def need(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return sha256(data).digest()


def be(fmt, *values):
    return struct.pack(">" + fmt, *values)


def label(name):
    return be("B", len(name)) + name


def fixture_name(i):
    return f"k{(i+1)//2:04x}".encode() + bytes((0xff - i % 2,))


@dataclass
class Node:
    body: bytes
    level: int
    names: list
    children: list

    @property
    def id(self):
        return sha(self.body)


def leaf(names):
    body = b"CASFSPD2" + be("BH", 0, len(names))
    row = be("BH", 1, 0o640) + sha(b"absent payload") + be("Q", 65537)
    return Node(body + b"".join(label(n) + row for n in names), 0, names, [])


def index(children):
    level = children[0].level + 1
    body = b"CASFSPD2" + be("BH", level, len(children))
    rows = [label(c.names[0]) + label(c.names[-1]) + c.id + be("QQ", len(c.names), 0) for c in children]
    return Node(body + b"".join(rows), level, [n for c in children for n in c.names], children)


def descriptor(top):
    return b"CASFSPG2" + be("HB", 0o751, top.level) + top.id + be("QQ", len(top.names), 0)


def reference(names):
    pages = [leaf(names[i:i+128]) for i in range(0, len(names), 128)] or [leaf([])]
    while len(pages) > 1:
        pages = [index(pages[i:i+64]) for i in range(0, len(pages), 64)]
    return pages[0]


def route(top, key, listing=False):
    pages = [top]
    while pages[-1].level:
        if listing:
            eligible = (c for c in pages[-1].children if key is None or c.names[-1] > key)
        else:
            eligible = (c for c in pages[-1].children if c.names[0] <= key <= c.names[-1])
        child = next(eligible, None)
        if child is None:
            break
        pages.append(child)
    return pages


class AccessWatch:
    def __init__(self, directory):
        libc = ctypes.CDLL(None, use_errno=True)
        self.fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1")
        if libc.inotify_add_watch(self.fd, os.fsencode(directory), 1) < 0:
            os.close(self.fd)
            raise OSError(ctypes.get_errno(), "inotify_add_watch")

    def observed(self):
        names = set()
        while True:
            try:
                buf = os.read(self.fd, 65536)
            except BlockingIOError:
                return names
            need(buf, "inotify EOF")
            pos = 0
            while pos < len(buf):
                _, mask, _, length = struct.unpack_from("=iIII", buf, pos)
                pos += 16
                need(mask == 1 and length > 0, f"incomplete IN_ACCESS observation, mask {mask:#x}")
                names.add(buf[pos:pos+length].rstrip(b"\0").decode("ascii"))
                pos += length


def invoke(binary, store, *args, watch=False):
    events = AccessWatch(store) if watch else None
    try:
        run = subprocess.run([str(binary), str(store), *map(str, args)], capture_output=True,
                             text=True, timeout=60)
        seen = events.observed() if events else set()
        lines = run.stdout.splitlines()
        error = lines.pop().split()[1] if lines and lines[-1].startswith("E ") else None
        need(run.returncode == (1 if error else 0), f"{args[:2]} exit {run.returncode}: {run.stderr[-500:]}")
        return lines, error, seen
    finally:
        if events:
            os.close(events.fd)


class Fixture:
    def __init__(self, binary, directory, nodes):
        self.binary = binary
        self.directory = directory
        self.top = nodes
        self.gen = sha(descriptor(nodes)).hex()
        self.results = []

    def op(self, cmd, args=(), budget=(5, 327680), error=None):
        lines, kind, seen = invoke(self.binary, self.directory, cmd, self.gen, *budget, *args, watch=True)
        need(kind == error, f"{cmd} {args} budget={budget}: expected {error}, got {kind}")
        if lines:
            need(lines.pop(0).split() == ["O","1","59",str(0o751),str(self.top.level),
                                          self.top.id.hex(),str(len(self.top.names)),"0"], "bad open receipt")
        else:
            need(error is not None, "open receipt absent")
        return lines, seen

    def record(self, cmd, seen, expected, **detail):
        need(seen == expected, f"{cmd} expected {sorted(expected)}, observed {sorted(seen)}")
        self.results.append(dict(operation=cmd, observed_ids=sorted(seen), **detail))

    def lookup(self, key, budget=(5, 327680)):
        pages = route(self.top, key)
        size = sum(len(p.body) for p in pages)
        result = key.hex() if key in self.top.names else "-"
        lines, seen = self.op("lookup", (key.hex(),), budget)
        need(lines == [f"L {len(pages)} {size} {result}"], "lookup receipt/value differs")
        self.record("lookup", seen, {self.gen, *(p.id.hex() for p in pages)}, key=key.hex(), budget=budget)

    def listing(self, cookie, size, full=False):
        cmd = "scan" if full else "list"
        start = "-" if cookie is None else cookie.hex()
        lines, seen = self.op(cmd, (start, size))
        need(lines and (full or len(lines) == 1), "unexpected batch count")
        expected = {self.gen}
        for i, line in enumerate(lines):
            prefix, count, total, eof, last, packed = line.split(" ", 5)
            got = [bytes.fromhex(n) for n in packed.split(",")] if packed else []
            pages = route(self.top, cookie, listing=True)
            expected.update(p.id.hex() for p in pages)
            need(prefix == "B" and int(count) == len(pages) and int(total) == sum(len(p.body) for p in pages),
                 "list receipt differs from independently encoded route")
            available = [n for n in pages[-1].names if cookie is None or n > cookie]
            need(got == available[:len(got)] and len(got) <= size and bool(got) == bool(available),
                 "batch invalid or no progress")
            need(not got or not pages[-1].level, "entries returned without reading leaf")
            need(last == (got[-1].hex() if got else "-"), "bad last-name cookie")
            if got:
                cookie = got[-1]
            at_end = not self.top.names or (cookie is not None and cookie >= self.top.names[-1])
            need(eof == str(at_end).lower(), "premature or missing EOF")
            if full:
                need(at_end == (i == len(lines)-1), "early or extra scan batch")
        self.record(cmd, seen, expected, start=start, limit=size, batches=len(lines))

    def check(self):
        names = self.top.names
        n = len(names)
        for _ in range(2):
            lines, err, _ = invoke(self.binary, self.directory, "write", n)
            need(err is None and lines == [f"W {self.gen}"], "writer differs from canonical wire hash")
        for budget in ((1,59), (2,60)):
            lines, seen = self.op("open", budget=budget)
            need(not lines, "unexpected open output")
            self.record("open", seen, {self.gen}, budget=budget)
        for budget in ((0,59), (1,58)):
            self.op("open", budget=budget, error="InvalidData")
        self.listing(None, 101, full=True)
        self.listing(b"z", 2)
        targets = {b"a", b"z", *(names[i] for i in (0,127,128,8191,8192,n-1) if 0 <= i < n)}
        for key in sorted(targets):
            self.lookup(key)
        if n > 128:
            self.lookup(names[127]+b"x")
            self.listing(names[127]+b"x", 1)
            self.listing(names[127], 1)
        if not n:
            return
        self.listing(names[-1], 1)
        key = names[-1]
        pages = route(self.top, key)
        size = sum(len(p.body) for p in pages)
        self.lookup(key, (len(pages), size))
        self.lookup(key, (len(pages)+1, size+1))
        for budget in ((len(pages)-1,size), (len(pages),size-1)):
            self.op("lookup", (key.hex(),), budget, "InvalidData")
        if n == 8193:
            (self.directory / pages[-1].id.hex()).unlink()
            self.lookup(names[0])
            self.listing(None, 1)
            self.op("lookup", (key.hex(),), error="NotFound")
            self.op("list", (names[-2].hex(), 1), error="NotFound")


def check(binary, directory):
    results = {}
    for n in (0,128,129,8192,8193):
        store = directory / str(n)
        store.mkdir()
        f = Fixture(binary, store, reference([fixture_name(i) for i in range(n)]))
        f.check()
        results[str(n)] = dict(generation=f.gen, access_sets=f.results)
    invalid = directory / "invalid"
    invalid.mkdir()
    for names in [[b""],[b"."],[b".."],[b"a/b"],[b"a\0b"],[b"x"*256],[b"a",b"a"],[b"b",b"a"]]:
        _, error, _ = invoke(binary, invalid, "write-names", *(n.hex() for n in names))
        need(error is not None, "invalid writer input accepted")
        if len(names) == 1:
            Fixture(binary, directory / "0", reference([])).op("lookup", (names[0].hex(),), error="InvalidInput")
        if len(names[0]) > 255:
            continue
        malformed = leaf(names)
        root = descriptor(malformed)
        gen = sha(root).hex()
        (invalid / malformed.id.hex()).write_bytes(malformed.body)
        (invalid / gen).write_bytes(root)
        _, error, _ = invoke(binary, invalid, "list", gen, 5, 327680, "-", 128, watch=True)
        need(error == "InvalidData", "invalid persisted name/order accepted or wrong error")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consumer", required=True, type=Path)
    args = parser.parse_args()
    result = dict(passed=False, scope="Linux local IN_ACCESS object-name sets for each command.")
    try:
        with tempfile.TemporaryDirectory(prefix="casfs-page-api-") as scratch:
            result["fixtures"] = check(args.consumer.resolve(strict=True), Path(scratch))
        result["passed"] = True
    except (OSError, ValueError, subprocess.TimeoutExpired, IndexError) as error:
        result["error"] = str(error)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
