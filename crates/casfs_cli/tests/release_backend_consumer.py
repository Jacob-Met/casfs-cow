#!/usr/bin/env python3
"""Install two independently pinned CASFS 0.1.1 archives and cross-read their stores.

Pass the EVP and portable archives, both archive SHA-256 pins from your trusted
release channel, both separate builder receipt JSON files, and the expected full
source revision. Run outside a package build using Python 3.11+, readelf, FUSE3
and private user/mount namespaces. Writes the full consumer receipt to stdout.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from brick_consumer import digest
from hash_backend_consumer import BACKENDS, require

VERSION = "0.1.1"
TARGET = "x86_64-unknown-linux-gnu"
TESTS = Path(__file__).resolve().parent
INSTALLER = TESTS.parents[1] / "casfs_fuse/package/install.py"


def command(argv, work, report, timeout=30):
    completed = subprocess.run(argv, cwd=work, capture_output=True, timeout=timeout,
                               env={**os.environ, "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"})
    row = {"argv": list(map(str, argv)), "exit": completed.returncode, "stderr": os.fsdecode(completed.stderr)}
    report["commands"].append(row)
    if completed.returncode:
        row["stdout"] = os.fsdecode(completed.stdout)
        raise ValueError(f"{Path(argv[0]).name} exited {completed.returncode}: {row['stderr'][-500:]}")
    return completed.stdout


def metadata_identity(metadata, schema, revision, backend):
    for key, expected in (("schema", schema), ("version", VERSION), ("revision", revision), ("digest_backend", backend)):
        require(metadata.get(key) == expected, f"{schema} {key} differs from expected {expected!r}")


def inspect_elf(binary, work, report):
    dynamic = command(["readelf", "--wide", "--dynamic", binary], work, report).decode()
    needed = sorted(set(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic)))
    require(needed, "installed binary has no dynamic ELF requirements")
    symbols = command(["readelf", "--wide", "--version-info", binary], work, report).decode()
    versions = sorted(set(re.findall(r"\bName:\s+([a-zA-Z0-9_.-]+)", symbols)))
    require(versions, "installed binary has no ELF version requirements")
    return {"needed_sonames": needed, "required_symbol_versions": versions}


def check_install(archive, pin, receipt_path, backend, revision, work, stack, report):
    recorded = report["packages"][backend] = {"archive_sha256": digest(archive), "expected_archive_sha256": pin}
    require(recorded["archive_sha256"] == pin, f"{backend} archive differs from the independent pin")
    release = json.loads(receipt_path.read_bytes())
    metadata_identity(release, "casfs.release-receipt.v1", revision, backend)
    require(release["archive_sha256"] == pin and release["archive_bytes"] == archive.stat().st_size,
            "builder receipt disagrees with archive pin or size")
    recorded["release_receipt"] = release
    prefix = work / backend
    installer = [sys.executable, "-B", INSTALLER]
    verified = json.loads(command([*installer, "verify", archive, "--sha256", pin], work, report))
    installed = json.loads(command([*installer, "install", archive, "--sha256", pin, "--prefix", prefix], work, report))

    def uninstall():
        try:
            outcome = json.loads(command([sys.executable, "-B", prefix / "install.py", "uninstall", "--prefix", prefix],
                                         work, report))
            require(not os.path.lexists(prefix) and outcome["manifest_sha256"] == release["manifest_sha256"],
                    "uninstall did not remove the expected installation")
            recorded["uninstall"] = outcome
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            report["cleanup_errors"].append(str(error))
    stack.callback(uninstall)
    recorded.update(verify=verified, install=installed)
    binary = prefix / "bin/casfs"
    manifest_path = prefix / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    metadata_identity(manifest, "casfs.release.v1", revision, backend)
    require(manifest["platform"] == TARGET, "wrong installed platform")
    build = json.loads((prefix / "BUILD.json").read_bytes())
    metadata_identity(build, "casfs.release-build.v1", revision, backend)
    identity = json.loads(command([binary, "--version"], work, report))
    metadata_identity(identity, "casfs.version.v1", revision, backend)
    binary_hash = digest(binary)
    manifest_hash = digest(manifest_path)
    install_receipt = json.loads((prefix / ".casfs-install.json").read_bytes())
    require(all(record["manifest_sha256"] == manifest_hash and record["archive_sha256"] == pin
                for record in (verified, installed, install_receipt, release)), "manifest/install receipt mismatch")
    manifest_files = {f["path"]: f["sha256"] for f in manifest["files"]}
    require(manifest_files["BUILD.json"] == digest(prefix / "BUILD.json"), "installed BUILD.json mismatch")
    require(manifest_files["bin/casfs"] == binary_hash == build["binary_sha256"] == release["binary_sha256"],
            "installed binary differs from the build provenance")
    require(identity["target"] == build["target"] == TARGET and
            build["source_tree"] == release["source_tree"] and re.fullmatch("[0-9a-f]{40}", build["source_tree"]),
            "build target or source tree mismatch")
    elf = inspect_elf(binary, work, report)
    require(build["runtime_requirements"] == release["runtime_requirements"], "published runtime requirements differ")
    for key in elf:
        require(build["runtime_requirements"][key] == elf[key], f"actual ELF {key} differs from metadata")
    crypto = [lib for lib in elf["needed_sonames"] if re.fullmatch(r"libcrypto\.so(?:\..+)?", lib)]
    require(bool(crypto) == (backend == "openssl-evp"), "direct ELF libcrypto requirement differs from the backend")
    prereqs = json.loads(command([sys.executable, "-B", prefix / "prereqs.py", "--binary", binary, "--fuse"],
                                 work, report))
    require(prereqs["schema"] == "casfs.prerequisites.v1" and prereqs["ok"] is True
            and prereqs["backend_source"] == "binary-version" and prereqs["digest_backend"] == backend
            and prereqs["binary"]["version"] == identity
            and prereqs["binary"]["sha256"] == binary_hash, "prerequisite probe binary identity mismatch")
    checks = prereqs["checks"]
    require(all(checks[key]["ok"] is True for key in ("device", "libfuse", "fusermount3", "tmpfs")),
            "FUSE prerequisites incomplete")
    require(("libcrypto" in checks) == bool(crypto), "prerequisite checks differ from actual ELF dependencies")
    if crypto:
        require(checks["libcrypto"]["ok"] is True, "EVP libcrypto prerequisite is unavailable")
    recorded.update(binary_sha256=binary_hash, source_tree=build["source_tree"], binary_version=identity,
                    elf=elf, prerequisites=prereqs, install_receipt=install_receipt)
    return binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evp_archive", type=Path)
    parser.add_argument("portable_archive", type=Path)
    parser.add_argument("--revision", required=True)
    for prefix in ("evp", "portable"):
        parser.add_argument(f"--{prefix}-sha256", required=True)
        parser.add_argument(f"--{prefix}-receipt", required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.revision):
        parser.error("expected full lowercase source revision")
    pins = (args.evp_sha256, args.portable_sha256)
    if pins[0] == pins[1] or not all(re.fullmatch("[0-9a-f]{64}", pin) for pin in pins):
        parser.error("expected distinct lowercase SHA-256 archive pins")
    report = {"schema": "casfs.release-backend-consumer.v1", "passed": False, "revision": args.revision,
              "packages": {}, "commands": [], "cleanup_errors": []}
    try:
        with tempfile.TemporaryDirectory(prefix="casfs-release-pair-") as tmp, contextlib.ExitStack() as owned:
            work = Path(tmp).resolve()
            inputs = ((args.evp_archive, args.evp_receipt), (args.portable_archive, args.portable_receipt))
            binaries = []
            for backend, pin, (archive, receipt) in zip(BACKENDS, pins, inputs):
                binaries.append(check_install(archive.resolve(strict=True), pin, receipt.resolve(strict=True),
                                               backend, args.revision, work, owned, report))
            packages = list(report["packages"].values())
            require(packages[0]["source_tree"] == packages[1]["source_tree"], "archives have different source trees")
            data = command([sys.executable, "-B", TESTS / "hash_backend_consumer.py", *binaries,
                            "--revision", args.revision], work, report, timeout=100)
            paired = json.loads(data)
            report["paired_consumer"] = paired
            require(paired["passed"] is True and paired["revision"] == args.revision
                    and all(paired["binaries"][backend]["sha256"] == report["packages"][backend]["binary_sha256"]
                            for backend in BACKENDS), "paired consumer did not verify both installed binaries")
        report["passed"] = not report["cleanup_errors"]
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    print(json.dumps(report, sort_keys=True))
    return int(not report["passed"])


if __name__ == "__main__":
    sys.exit(main())
