"""Validate two CASFS release archives as data using their external SHA-256 digests."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON field: {key}")
        result[key] = value
    return result


def inspect_elf(binary):
    with binary.open("rb") as stream:
        header = stream.read(20)
    require(header[:6] == b"\x7fELF\x02\x01" and header[18:20] == b"\x3e\x00"
            and header[16:18] in (b"\x02\x00", b"\x03\x00"), "expected an x86-64 Linux executable")
    result = subprocess.run(["readelf", "--wide", "--dynamic", binary],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True,
                            env={**os.environ, "LC_ALL": "C"}, timeout=30, check=True)
    entries = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]\n]+)\]", result.stdout)
    require(entries and result.stdout.count("(NEEDED)") == len(entries),
            "missing or unrecognized ELF NEEDED records")
    return sorted(entries)


def read_members(snapshot, binary):
    records, documents = {}, {}
    with tarfile.open(fileobj=snapshot, mode="r|gz") as archive:
        for member in archive:
            name = member.name
            path = PurePosixPath(name)
            require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    and name not in records and path.parts and not path.is_absolute()
                    and ".." not in path.parts and str(path) == name,
                    f"nonregular, ambiguous or duplicate archive member: {name!r}")
            with archive.extractfile(member) as stream:
                checksum, size = hashlib.sha256(), 0
                if name in ("BUILD.json", "manifest.json"):
                    raw = stream.read()
                    checksum.update(raw)
                    size = len(raw)
                    document = json.loads(raw, object_pairs_hook=unique_object)
                    require(isinstance(document, dict), f"{name}: expected JSON object")
                    documents[name] = document
                else:
                    sink = binary.open("xb") if name == "bin/casfs" else None
                    try:
                        for block in iter(lambda: stream.read(1 << 17), b""):
                            checksum.update(block)
                            size += len(block)
                            if sink is not None:
                                sink.write(block)
                    finally:
                        if sink is not None:
                            sink.close()
            require(size == member.size, f"{name}: member size mismatch")
            records[name] = {"sha256": checksum.hexdigest(), "bytes": size, "mode": member.mode}
    require(set(documents) == {"manifest.json", "BUILD.json"} and "bin/casfs" in records,
            "archive missing manifest, build metadata or binary")
    return records, documents


def check_files(manifest, records):
    rows = manifest.get("files")
    require(isinstance(rows, list), "manifest.files is not an array")
    seen = set()
    for row in rows:
        require(isinstance(row, dict), "invalid manifest file row")
        name = row.get("path")
        require(isinstance(name, str) and name in records and name not in seen
                and name != "manifest.json", f"unexpected manifest path: {name!r}")
        seen.add(name)
        for field, value in records[name].items():
            require(type(row.get(field)) is type(value) and row[field] == value,
                    f"{name}: manifest {field} disagrees with archive")
    require(seen == set(records) - {"manifest.json"}, "archive contains unlisted files")
    require(records["manifest.json"]["mode"] == 0o644 and records["bin/casfs"]["mode"] == 0o755,
            "unexpected manifest or executable mode")


def check_archive(path, expected_sha, backend, version, revision):
    require(re.fullmatch("[0-9a-f]{64}", expected_sha), f"{backend}: invalid expected SHA-256")
    with tempfile.TemporaryDirectory() as temporary, tempfile.TemporaryFile() as snapshot:
        binary = Path(temporary) / "casfs.elf"
        checksum = hashlib.sha256()
        with path.open("rb") as archive:
            for chunk in iter(lambda: archive.read(1 << 17), b""):
                checksum.update(chunk)
                snapshot.write(chunk)
        require(checksum.hexdigest() == expected_sha, f"{backend}: archive SHA-256 mismatch")
        snapshot.seek(0)
        records, docs = read_members(snapshot, binary)
        build, manifest = docs["BUILD.json"], docs["manifest.json"]
        for doc, schema in ((build, "casfs.release-build.v1"), (manifest, "casfs.release.v1")):
            require(doc.get("schema") == schema and doc.get("version") == version
                    and doc.get("revision") == revision and doc.get("digest_backend") == backend,
                    f"{backend}: {schema} identity mismatch")
        check_files(manifest, records)
        qualifications = {"experimental": True, "physical_sharing_qualified": False,
                          "whole_operation_zero_copy_qualified": False}
        for field, expected in qualifications.items():
            require(build.get(field) is expected and (field not in manifest or manifest[field] is expected),
                    f"{backend}: missing or contradictory {field} declaration")
        source_tree = build.get("source_tree")
        require(isinstance(source_tree, str) and re.fullmatch("[0-9a-f]{40}", source_tree),
                f"{backend}: invalid source tree")
        require(build.get("binary_sha256") == records["bin/casfs"]["sha256"],
                f"{backend}: binary digest mismatch")
        require(build.get("target") == manifest.get("platform") == "x86_64-unknown-linux-gnu",
                f"{backend}: target mismatch")
        needed = inspect_elf(binary)
        requirements = build.get("runtime_requirements")
        recorded = requirements.get("needed_sonames") if isinstance(requirements, dict) else None
        require(isinstance(recorded, list) and all(isinstance(s, str) for s in recorded)
                and sorted(recorded) == needed, f"{backend}: recorded and ELF NEEDED libraries differ")
        crypto = any(re.fullmatch(r"libcrypto\.so(?:\.[0-9]+)*", name) for name in needed)
        require(crypto == (backend == "openssl-evp"), f"{backend}: unexpected libcrypto dependency")
        return {"archive_sha256": expected_sha, "binary_sha256": build["binary_sha256"],
                "source_tree": source_tree, "digest_backend": backend, "needed_sonames": needed,
                "build_declarations": qualifications}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evp_archive", type=Path)
    parser.add_argument("portable_archive", type=Path)
    for flag in ("revision", "version", "evp-sha256", "portable-sha256"):
        parser.add_argument("--" + flag, required=True)
    args = parser.parse_args()
    receipt = {"scope": "release artifact metadata and direct ELF dependencies", "passed": False,
               "version": args.version, "revision": args.revision, "archives": []}
    try:
        require(re.fullmatch("[0-9a-f]{40}", args.revision), "expected a full lowercase Git revision")
        for path, expected, backend in ((args.evp_archive, args.evp_sha256, "openssl-evp"),
                                        (args.portable_archive, args.portable_sha256, "portable-sha256")):
            receipt["archives"].append(check_archive(path, expected, backend, args.version, args.revision))
        require(len({r["source_tree"] for r in receipt["archives"]}) == 1, "release source trees differ")
        receipt["passed"] = True
    except (EOFError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as exc:
        receipt["artifact_error"] = str(exc)
    except (OSError, subprocess.TimeoutExpired) as exc:
        receipt["passed"] = None
        receipt["environment_error"] = str(exc)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
