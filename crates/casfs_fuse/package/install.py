#!/usr/bin/env python3
"""Verify an offline CASFS release and publish it into a new Linux prefix.

Compare the archive SHA-256 with a trusted, independent release receipt before
executing any Python program obtained from that archive. No package manager,
network connection, service manager or root privileges are used.

Uninstall verifies the prefix, renames it to a private sibling, verifies it
again, and then removes its listed files. If interrupted after the rename,
the public prefix can be absent while .casfs-remove-* contains the whole
installation or a partially removed tree. Inspect that sibling manually.
The installer has no automatic recovery for interrupted removal.
"""
import argparse
import contextlib
import ctypes
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tarfile
import tempfile

MANIFEST = "manifest.json"
RECEIPT = ".casfs-install.json"
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
MAX_FILES = 8192
MAX_MANIFEST = 1024 * 1024
MAX_BYTES = 1024**3
SHA = re.compile(r"[0-9a-f]{64}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def safe_name(name):
    require(isinstance(name, str) and 0 < len(os.fsencode(name)) <= 4095, "invalid path length")
    require(all(c not in ("", ".", "..") for c in name.split("/")), f"unsafe path: {name!r}")
    require("\\" not in name and all(ord(c) >= 32 and ord(c) != 127 for c in name),
            f"invalid filename: {name!r}")
    return name


def parents(files):
    dirs = set()
    for name in files:
        chain = name.split("/")
        for count in range(1, len(chain)):
            dirs.add("/".join(chain[:count]))
    return dirs


def parse_manifest(raw):
    require(len(raw) <= MAX_MANIFEST, "manifest too large")
    m = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(m, dict) and m.get("schema") == "casfs.release.v1", "unknown release manifest")
    for field in ("version", "platform", "revision"):
        require(isinstance(m.get(field), str) and 0 < len(m[field]) <= 256, f"missing {field}")
    require(isinstance(m.get("files"), list) and 0 < len(m["files"]) <= MAX_FILES, "invalid file count")
    items = {}
    for item in m["files"]:
        require(isinstance(item, dict), "invalid manifest file record")
        name = safe_name(item.get("path"))
        require(name.split("/")[0] not in (RECEIPT, MANIFEST) and name not in items,
                f"duplicate or reserved path: {name!r}")
        require(isinstance(item.get("sha256"), str) and SHA.fullmatch(item["sha256"]), "invalid digest")
        require(type(item.get("bytes")) is int and 0 <= item["bytes"] <= MAX_BYTES, "invalid file size")
        require(type(item.get("mode")) is int and item["mode"] in (0o644, 0o755),
                f"unsupported release file mode: {name}")
        items[name] = item
    require({"bin/casfs", "install.py", "prereqs.py"} <= items.keys(), "missing required release file")
    require(items["bin/casfs"]["mode"] & 0o100, "missing executable permission on bin/casfs")
    require(not (items.keys() & parents(items)), "file shadows a directory")
    require(sum(r["bytes"] for r in items.values()) <= MAX_BYTES, "release payload too large")
    return m, items


def transfer(src, dst=None, limit=None):
    digest, length = hashlib.sha256(), 0
    while True:
        block = src.read(131072)
        if not block:
            return digest.hexdigest(), length
        if limit is not None:
            require(length + len(block) <= limit, "input exceeds size bound")
        if dst is not None:
            dst.write(block)
        digest.update(block)
        length += len(block)


@contextlib.contextmanager
def directory(parts, start):
    fd = os.dup(start)
    try:
        for part in parts:
            child = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def prefix_parent(path):
    require(isinstance(path, str) and path.startswith("/") and path != "/", "prefix must be absolute")
    pieces = safe_name(path[1:]).split("/")
    root = os.open("/", DIR)
    try:
        with directory(pieces[:-1], root) as parent:
            yield parent, pieces[-1]
    finally:
        os.close(root)


def rename_new(parent, old, new):
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    if rename(parent, os.fsencode(old), parent, os.fsencode(new), 1) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), new)


def write_file(root, name, mode, writer):
    pieces = name.split("/")
    with directory(pieces[:-1], root) as parent:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(pieces[-1], flags, 0o600, dir_fd=parent), "wb") as dest:
            writer(dest)
            dest.flush()
            os.fchmod(dest.fileno(), mode)
            os.fsync(dest.fileno())
        os.fsync(parent)


def check_content(src, spec, dst=None):
    actual = transfer(src, dst)
    require(actual == (spec["sha256"], spec["bytes"]), f"content mismatch: {spec['path']}")


def load_archive(source, archive, expected):
    require(SHA.fullmatch(expected), "expected a lowercase SHA-256")
    info = os.fstat(source.fileno())
    require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_BYTES + MAX_MANIFEST * 8,
            "invalid archive type or size")
    # Parse the private verified copy, never a shared file whose bytes could
    # change between the outer checksum and interpreting its manifest.
    require(transfer(source, archive, limit=info.st_size)[0] == expected, "archive checksum mismatch")
    archive.seek(0)


def unpack(tar, root):
    entries, dirs, raw = {}, set(), None
    for item in tar:
        name = safe_name(item.name)
        require(len(entries) + len(dirs) < MAX_FILES * 3, "archive entry limit")
        require(name not in entries and name not in dirs, f"duplicate tar member: {name}")
        if item.isdir():
            dirs.add(name)
            continue
        require(item.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not item.sparse,
                f"non-regular archive entry: {name}")
        require(0 <= item.size <= MAX_BYTES, "oversize archive entry")
        entries[name] = item
        if name == MANIFEST:
            require(item.size <= MAX_MANIFEST, "oversize manifest")
            with tar.extractfile(item) as stream:
                raw = stream.read()
    require(raw is not None, "no manifest")
    m, items = parse_manifest(raw)
    expected_dirs = parents(items)
    require(set(entries) == set(items) | {MANIFEST}, "missing or unknown archive file")
    require(dirs <= expected_dirs, "unknown archive directory")
    if root is not None:
        for name in sorted(expected_dirs):
            pieces = name.split("/")
            with directory(pieces[:-1], root) as parent:
                os.mkdir(pieces[-1], 0o700, dir_fd=parent)
                with directory([pieces[-1]], parent) as new:
                    os.fchmod(new, 0o755)
                os.fsync(parent)
        write_file(root, MANIFEST, 0o644, lambda dest: dest.write(raw))
    for name, spec in items.items():
        item = entries[name]
        require(item.size == spec["bytes"] and item.mode == spec["mode"], f"header mismatch: {name}")
        with tar.extractfile(item) as src:
            if root is None:
                check_content(src, spec)
            else:
                write_file(root, name, spec["mode"], lambda dest: check_content(src, spec, dest))
    return m, hashlib.sha256(raw).hexdigest()


def bundle_command(args):
    with os.fdopen(os.open(args.bundle, READ), "rb") as source, tempfile.TemporaryFile() as archive:
        load_archive(source, archive, args.sha256)
        with tarfile.open(fileobj=archive, mode="r:*", ignore_zeros=True) as tar:
            if args.action == "verify":
                manifest, digest = unpack(tar, None)
            else:
                with prefix_parent(args.prefix) as (parent, name):
                    stage = ".casfs-stage-" + secrets.token_hex(16)
                    os.mkdir(stage, 0o700, dir_fd=parent)
                    published = False
                    try:
                        with directory([stage], parent) as root:
                            manifest, digest = unpack(tar, root)
                            inode = os.fstat(root)
                            record = {"schema": "casfs.install.v1", "archive_sha256": args.sha256,
                                      "manifest_sha256": digest, "prefix": args.prefix,
                                      "dev": inode.st_dev, "ino": inode.st_ino, "uid": os.geteuid()}
                            write_file(root, RECEIPT, 0o600,
                                       lambda dest: dest.write(json.dumps(record).encode()))
                            os.fchmod(root, 0o755)
                            os.fsync(root)
                        rename_new(parent, stage, name)
                        published = True
                        os.fsync(parent)
                    finally:
                        if not published:
                            shutil.rmtree(stage, dir_fd=parent)
    return {"action": args.action, "archive_sha256": args.sha256, "manifest_sha256": digest,
            "files": len(manifest["files"]), "version": manifest["version"], "platform": manifest["platform"]}


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        return next(int(line.split()[1]) for line in stream if line.startswith("mnt_id:"))


def regular(root, name, mode, expected_mount):
    fd = os.open(name, READ, dir_fd=root)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) == mode and mount_id(fd) == expected_mount,
                f"changed file type, owner, mode or mount: {name}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def installed(root, path):
    st = os.fstat(root)
    require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o755, "unexpected prefix ownership/mode")
    namespace = mount_id(root)
    with regular(root, RECEIPT, 0o600, namespace) as stream:
        raw_receipt = stream.read(MAX_MANIFEST + 1)
    require(len(raw_receipt) <= MAX_MANIFEST, "oversize receipt")
    receipt = json.loads(raw_receipt, object_pairs_hook=unique_object)
    require(isinstance(receipt, dict) and receipt.get("schema") == "casfs.install.v1"
            and (receipt.get("dev"), receipt.get("ino"), receipt.get("uid"), receipt.get("prefix"))
            == (st.st_dev, st.st_ino, os.geteuid(), path), "prefix does not match installation receipt")
    with regular(root, MANIFEST, 0o644, namespace) as stream:
        raw = stream.read(MAX_MANIFEST + 1)
    require(hashlib.sha256(raw).hexdigest() == receipt.get("manifest_sha256"), "installed manifest changed")
    _, items = parse_manifest(raw)
    allowed = set(items) | {MANIFEST, RECEIPT}
    dirs = parents(items)
    for where in sorted(dirs | {""}):
        pieces = where.split("/") if where else []
        with directory(pieces, root) as d:
            info = os.fstat(d)
            require(mount_id(d) == namespace and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) == 0o755, f"directory ownership/mount/mode changed: {where}")
            prefix = where + "/" if where else ""
            names = {name[len(prefix):] for name in allowed | dirs
                     if name.startswith(prefix) and "/" not in name[len(prefix):]}
            require(set(os.listdir(d)) == names, f"missing or unowned entries under {where!r}")
            for name in names:
                full = prefix + name
                if full in items:
                    with regular(d, name, items[full]["mode"], namespace) as stream:
                        check_content(stream, items[full])
    return allowed, dirs, receipt


def uninstall(path):
    with prefix_parent(path) as (parent, name), directory([name], parent) as root:
        installed(root, path)
        stage = ".casfs-remove-" + secrets.token_hex(16)
        rename_new(parent, name, stage)
        deleting = False
        try:
            require(os.path.samestat(os.fstat(root), os.stat(stage, dir_fd=parent, follow_symlinks=False)),
                    "prefix identity changed during uninstall")
            files, dirs, receipt = installed(root, path)
            # Never recursively remove unknown entries. Recheck the entire tree
            # after detaching it from the public prefix and remove exact names.
            deleting = True
            for member in sorted(files):
                pieces = member.split("/")
                with directory(pieces[:-1], root) as d:
                    os.unlink(pieces[-1], dir_fd=d)
            for member in sorted(dirs, reverse=True):
                pieces = member.split("/")
                with directory(pieces[:-1], root) as d:
                    os.rmdir(pieces[-1], dir_fd=d)
            os.rmdir(stage, dir_fd=parent)
        except BaseException as error:
            if deleting:
                error.add_note(f"partial cleanup retained under {stage}")
            else:
                rename_new(parent, stage, name)
            raise
        os.fsync(parent)
    return {"action": "uninstall", "prefix": path, "manifest_sha256": receipt["manifest_sha256"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    for action in ("install", "verify"):
        mode = modes.add_parser(action)
        mode.add_argument("bundle")
        mode.add_argument("--sha256", required=True)
        if action == "install":
            mode.add_argument("--prefix", required=True)
    modes.add_parser("uninstall").add_argument("--prefix", required=True)
    args = parser.parse_args()
    try:
        result = uninstall(args.prefix) if args.action == "uninstall" else bundle_command(args)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, EOFError) as exc:
        print(json.dumps({"action": args.action, "error": str(exc), "notes": getattr(exc, "__notes__", [])}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
