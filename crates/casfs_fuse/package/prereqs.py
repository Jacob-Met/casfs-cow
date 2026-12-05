#!/usr/bin/env python3
"""Report offline prerequisites for the CASFS CLI, FUSE mounting and systemd units.

--binary probes an explicitly trusted CLI. Without it, check the default OpenSSL ABI.
--fuse checks the userspace helper, low-level library ABI, /dev/fuse and tmpfs.
--systemd also queries a manager's Version without starting or installing units.
A mount requires an empty, private, caller-owned tmpfs upper and a disjoint,
empty mountpoint visible to the intended client. Only a real mount verifies the
worker's namespace, permissions and kernel configuration end to end.
"""
import argparse
import ctypes
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
from pathlib import Path


def library(name, symbols):
    lib = ctypes.CDLL(name)
    for symbol in symbols:
        getattr(lib, symbol)
    return {"soname": name, "symbols": symbols}


def binary_identity(path):
    """Hash and query the same open executable, even if its path is replaced."""
    path = path.absolute()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
        fd = stream.fileno()
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not before.st_mode & 0o111:
            raise ValueError(f"expected a regular executable: {path}")
        sha = hashlib.file_digest(stream, "sha256").hexdigest()
        probe = subprocess.run([f"/proc/self/fd/{fd}", "--version"], pass_fds=(fd,),
                               capture_output=True, timeout=4)
        if probe.returncode:
            detail = os.fsdecode(probe.stderr[-1000:])
            raise ValueError(f"CASFS --version exited {probe.returncode}: {detail}")
        identity = json.loads(probe.stdout)
        if (not isinstance(identity, dict) or identity.get("schema") != "casfs.version.v1"
                or any(not isinstance(identity.get(k), str) or not identity[k]
                       for k in ("version", "revision", "target"))):
            raise ValueError("invalid CASFS --version identity")
        # Releases predating portable SHA-256 did not report a backend.
        legacy = "digest_backend" not in identity
        backend = identity.get("digest_backend", "openssl-evp")
        if backend not in ("openssl-evp", "portable-sha256"):
            raise ValueError(f"unsupported binary digest_backend: {backend!r}")
        after = os.fstat(fd)
        if ((before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError("binary changed during prerequisite check")
    return {"path": str(path), "sha256": sha, "version": identity,
            "digest_backend": backend, "backend_source": "legacy-default" if legacy else "binary-version"}


def executable(name, *args):
    path = shutil.which(name)
    if not path:
        raise OSError(f"{name} not found on PATH")
    result = subprocess.run([path, *args], capture_output=True, text=True, timeout=4)
    if result.returncode:
        raise OSError((result.stderr or result.stdout).strip()[:1000])
    return {"path": path, "output": result.stdout.strip().splitlines()[:1]}


def device():
    fd = os.open("/dev/fuse", os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        numbers = os.major(info.st_rdev), os.minor(info.st_rdev)
        if not stat.S_ISCHR(info.st_mode) or numbers != (10, 229):
            raise OSError("/dev/fuse is not the FUSE character device")
        return {"path": "/dev/fuse", "major": numbers[0], "minor": numbers[1], "opened_rw": True}
    finally:
        os.close(fd)


def tmpfs():
    if "tmpfs" not in Path("/proc/filesystems").read_text().split():
        raise OSError("kernel does not report tmpfs")
    return {"supported": True, "mount_namespace": os.readlink("/proc/self/ns/mnt")}


def systemd(scope):
    args = ["--" + scope, "show", "--property=Version", "--value"]
    result = executable("systemctl", *args)
    if not result["output"] or not result["output"][0]:
        raise OSError("systemd manager returned no Version")
    return {"scope": scope, "manager_version": result["output"][0]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="trusted CASFS executable to query with --version")
    parser.add_argument("--fuse", action="store_true")
    parser.add_argument("--systemd", action="store_true")
    parser.add_argument("--user", action="store_true", help="query a user manager with --systemd")
    args = parser.parse_args()
    if args.user and not args.systemd:
        parser.error("--user requires --systemd")
    checks = {}
    checks["platform"] = {"ok": sys.platform == "linux" and platform.machine() == "x86_64",
                          "os": sys.platform, "machine": platform.machine(), "kernel": platform.release()}
    checks["python"] = {"ok": sys.version_info >= (3, 11), "version": platform.python_version()}
    observed = None
    backend = "openssl-evp"
    source = "default"
    if args.binary is not None:
        try:
            observed = binary_identity(args.binary)
            backend, source = observed["digest_backend"], observed["backend_source"]
            checks["binary"] = {"ok": True}
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            backend, source = None, "unavailable"
            checks["binary"] = {"ok": False, "path": str(args.binary), "detail": str(exc)}
    requests = []
    if backend == "openssl-evp":
        requests.append(("libcrypto", lambda: library("libcrypto.so.3",
                         ["SHA256", "EVP_MD_CTX_new", "EVP_MD_CTX_free", "EVP_sha256",
                          "EVP_DigestInit_ex", "EVP_DigestUpdate", "EVP_DigestFinal_ex"])))
    if args.fuse or args.systemd:
        requests += [("libfuse", lambda: library("libfuse3.so.3",
                                                 ["fuse_session_new", "fuse_session_mount",
                                                  "fuse_session_loop", "fuse_reply_data"])),
                     ("device", device), ("fusermount3", lambda: executable("fusermount3", "--version")),
                     ("tmpfs", tmpfs)]
    if args.systemd:
        requests += [("systemctl", lambda: executable("systemctl", "--version")),
                     ("manager", lambda: systemd("user" if args.user else "system"))]
    for name, call in requests:
        try:
            checks[name] = {"ok": True, **call()}
        except (OSError, AttributeError, subprocess.SubprocessError) as exc:
            checks[name] = {"ok": False, "detail": str(exc)}
    ok = all(r["ok"] for r in checks.values())
    print(json.dumps({"schema": "casfs.prerequisites.v1", "ok": ok, "checks": checks,
                      "binary": observed, "digest_backend": backend, "backend_source": source}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
