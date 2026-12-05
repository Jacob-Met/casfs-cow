"""Compare two CASFS command-line executables with Python's SHA-256 oracle."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


LENGTHS = (0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129,
           4097, 65535, 65536, 65537, 131101)
BACKENDS = {"openssl-evp", "portable-sha256"}
CLI_TIMEOUT_SECONDS = 30


def invoke(binary, *args):
    result = subprocess.run([binary, *args], capture_output=True, stdin=subprocess.DEVNULL,
                            timeout=CLI_TIMEOUT_SECONDS)
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        raise ValueError(f"{binary} {args[0]} exited {result.returncode}: {detail}")
    return result.stdout


def write_fixture(path, length):
    data = bytes((index * 29 + (index >> 8) + (index >> 16)) % 256
                 for index in range(length))
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def identify(binary, result):
    with binary.open("rb") as stream:
        checksum = hashlib.sha256()
        for chunk in iter(lambda: stream.read(65536), b""):
            checksum.update(chunk)
    result["binary_sha256"] = checksum.hexdigest()
    version = json.loads(invoke(binary, "--version"))
    backend = version.get("digest_backend") if isinstance(version, dict) else None
    if not isinstance(backend, str) or not backend.strip():
        raise ValueError(f"{binary} --version omitted digest_backend")
    result["digest_backend"] = backend


def check_cli(binary, store, fixtures, result):
    invoke(binary, "init", store)
    for source, length, expected in fixtures:
        actual = invoke(binary, "put", store, source)
        if actual != (expected + "\n").encode("ascii"):
            raise ValueError(f"{binary} put disagrees with hashlib for {length} bytes: {actual!r}")
        target = store.parent / f"restored-{store.name}-{length}.bin"
        invoke(binary, "get", store, expected, target)
        restored = target.read_bytes()
        if restored != source.read_bytes() or hashlib.sha256(restored).hexdigest() != expected:
            raise ValueError(f"{binary} get returned different bytes for length {length}")
        invoke(binary, "verify", store, expected)
        result["completed"].append({"bytes": length, "sha256": expected})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first_binary", type=Path)
    parser.add_argument("second_binary", type=Path)
    parser.add_argument("scratch_root", type=Path, help="new directory in an existing parent")
    args = parser.parse_args()
    receipt = {"passed": False, "executables": []}
    try:
        for path in (args.first_binary, args.second_binary):
            result = {"path": str(path.absolute()), "completed": []}
            receipt["executables"].append(result)
            try:
                identify(path.resolve(strict=True), result)
            except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                result["setup_error"] = str(error)
        backends = [result.get("digest_backend") for result in receipt["executables"]]
        if set(backends) != BACKENDS:
            raise ValueError(f"expected one openssl-evp and one portable-sha256, observed {backends!r}")
        root = args.scratch_root.absolute()
        root.mkdir(mode=0o700)
        fixtures = []
        for length in LENGTHS:
            source = root / f"input-{length}.bin"
            fixtures.append((source, length, write_fixture(source, length)))
        for index, result in enumerate(receipt["executables"], start=1):
            try:
                check_cli(Path(result["path"]), root / f"store-{index}", fixtures, result)
            except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                result["check_error"] = str(error)
        receipt["passed"] = all("check_error" not in result for result in receipt["executables"])
    except (OSError, ValueError) as error:
        receipt["setup_error"] = str(error)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
