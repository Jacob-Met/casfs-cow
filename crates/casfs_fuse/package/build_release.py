#!/usr/bin/env python3
"""Build a deterministic offline CASFS release from a clean tracked Git revision."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

TARGET = "x86_64-unknown-linux-gnu"
DIGEST_BACKENDS = ("openssl-evp", "portable-sha256")
SOURCES = {
    "install.py": "crates/casfs_fuse/package/install.py",
    "prereqs.py": "crates/casfs_fuse/package/prereqs.py",
    "README.md": "packaging/README.md", "LICENSE": "LICENSE",
    **{f"docs/{name}.md": f"docs/{name}.md"
       for name in ("MOUNTS", "GENERATIONS", "RECOVERY", "GAUNTLET", "LIFECYCLE")},
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def command(args, fds=()):
    env = dict(os.environ, LANG="C", LC_ALL="C", TZ="UTC")
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(key, None)
    p = subprocess.run(args, env=env, capture_output=True, pass_fds=fds, timeout=30)
    if p.returncode:
        raise RuntimeError(f"{args[0]} exit {p.returncode}: {os.fsdecode(p.stderr[-1200:])}")
    return p.stdout


def git(repo, *args):
    return command(["git", "--no-optional-locks", "-C", repo, *args])


def clean(repo, rev):
    actual = Path(os.fsdecode(git(repo, "rev-parse", "--show-toplevel")).strip()).resolve()
    require(actual == repo, "--repo must identify the repository root")
    require(git(repo, "rev-parse", "HEAD").decode().strip() == rev, "HEAD does not match revision")
    require(not git(repo, "status", "--porcelain=v1", "-z", "--untracked-files=no"), "dirty tracked checkout")
    return git(repo, "rev-parse", "HEAD^{tree}").decode().strip()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def runtime(binary, version, revision, expected_backend):
    fd = binary.fileno()
    pinned = f"/proc/self/fd/{fd}"
    identity = json.loads(command([pinned, "--version"], (fd,)))
    require(isinstance(identity, dict) and
            (identity.get("schema"), identity.get("version"), identity.get("revision"), identity.get("target"))
            == ("casfs.version.v1", version, revision, TARGET), "binary version/revision/target mismatch")
    backend = identity.get("digest_backend")
    require(backend in DIGEST_BACKENDS, f"missing or unsupported binary digest_backend: {backend!r}")
    if expected_backend is not None:
        require(backend == expected_backend,
                f"binary digest_backend mismatch: expected {expected_backend}, observed {backend}")

    def inspect(option):
        return command(["readelf", "--wide", option, pinned], (fd,)).decode()
    header = inspect("--file-header")
    require(re.search(r"Class:\s*ELF64", header) and re.search(r"Machine:\s*Advanced Micro Devices X86-64", header),
            "expected ELF64 x86-64")
    libs = sorted(set(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", inspect("--dynamic"))))
    symbols = sorted(set(re.findall(r"\bName:\s+([a-zA-Z0-9_.-]+)", inspect("--version-info"))))
    glibc = [v[6:] for v in symbols if re.fullmatch(r"GLIBC_(?:[0-9]+\.)+[0-9]+", v)]
    require(libs and glibc, "missing ELF SONAME or glibc symbol version requirements")
    requirements = {
        "needed_sonames": libs, "required_symbol_versions": symbols, "target": TARGET,
        "glibc_max_required": max(glibc, key=lambda s: tuple(map(int, s.split(".")))),
        "fuse_mount": {"library": "libfuse3.so.3", "helper": "fusermount3",
                       "device": "/dev/fuse", "upper": "caller-owned tmpfs"},
        "systemd": "reachable manager for service operation", "installer_python": ">=3.11",
    }
    return backend, requirements


def digest(stream):
    stream.seek(0)
    value = hashlib.file_digest(stream, "sha256").hexdigest()
    stream.seek(0)
    return value


def record(raw, mode):
    return io.BytesIO(raw), len(raw), mode, hashlib.sha256(raw).hexdigest()


def write_archive(out, files):
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, compresslevel=9, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
            for name, (src, size, mode, _) in sorted(files.items()):
                entry = tarfile.TarInfo(name)
                entry.type, entry.size, entry.mode, entry.mtime = tarfile.REGTYPE, size, mode, 0
                entry.uid, entry.gid, entry.uname, entry.gname = 0, 0, "", ""
                src.seek(0)
                archive.addfile(entry, src)


def build(args):
    repo, outpath = args.repo.resolve(), args.output.absolute()
    require(re.fullmatch(r"[0-9a-f]{40}", args.revision), "revision must be a full lowercase Git SHA")
    tree = clean(repo, args.revision)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(args.binary, flags), "rb") as binary:
        info = os.fstat(binary.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_mode & 0o111, "expected regular executable")
        binary_sha = digest(binary)
        backend, requirements = runtime(binary, args.version, args.revision, args.expect_digest_backend)
        build_info = {
            "schema": "casfs.release-build.v1", "version": args.version, "revision": args.revision,
            "source_tree": tree, "target": TARGET, "binary_sha256": binary_sha, "digest_backend": backend,
            "rustc_vv": command(["rustc", "-Vv"]).decode().strip(),
            "cargo_version": command(["cargo", "-V"]).decode().strip(), "runtime_requirements": requirements,
            "experimental": True, "physical_sharing_qualified": False,
            "whole_operation_zero_copy_qualified": False, "b2_available": False,
        }
        files = {"bin/casfs": (binary, info.st_size, 0o755, binary_sha),
                 "BUILD.json": record(canonical(build_info), 0o644)}
        for name, src in SOURCES.items():
            raw = git(repo, "cat-file", "blob", f"{args.revision}:{src}")
            files[name] = record(raw, 0o755 if name.endswith(".py") else 0o644)
        manifest = {"schema": "casfs.release.v1", "version": args.version, "revision": args.revision,
                    "digest_backend": backend, "platform": TARGET,
                    "files": [{"path": n, "bytes": f[1], "mode": f[2], "sha256": f[3]}
                              for n, f in sorted(files.items())]}
        files["manifest.json"] = record(canonical(manifest), 0o644)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=outpath.parent, prefix=".casfs-release-",
                                             suffix=".partial", delete=False) as out:
                temporary = out.name
                write_archive(out, files)
                out.flush()
                os.fchmod(out.fileno(), 0o644)
                os.fsync(out.fileno())
                size, sha = out.tell(), digest(out)
            final = os.fstat(binary.fileno())
            require((final.st_size, final.st_mtime_ns, final.st_ctime_ns) ==
                    (info.st_size, info.st_mtime_ns, info.st_ctime_ns) and digest(binary) == binary_sha,
                    "binary changed while building release")
            clean(repo, args.revision)
            os.link(temporary, outpath, follow_symlinks=False)
            os.unlink(temporary)
            temporary = None
            parent = os.open(outpath.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        finally:
            if temporary:
                os.unlink(temporary)
    return {"schema": "casfs.release-receipt.v1", "version": args.version, "revision": args.revision,
            "source_tree": tree, "archive_sha256": sha, "archive_bytes": size,
            "binary_sha256": binary_sha, "digest_backend": backend, "manifest_sha256": files["manifest.json"][3],
            "runtime_requirements": requirements}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "binary", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--expect-digest-backend", choices=DIGEST_BACKENDS,
                        help="require the pinned binary to report this backend")
    try:
        receipt = build(parser.parse_args())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, tarfile.TarError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    print(canonical(receipt).decode(), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
