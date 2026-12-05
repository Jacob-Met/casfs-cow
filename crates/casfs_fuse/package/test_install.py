#!/usr/bin/env python3
"""Exercise the offline installer in fresh prefixes with a real, pinned CASFS binary."""
import argparse
import concurrent.futures
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
INSTALL = HERE / "install.py"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(*args, success=True, reason=None):
    p = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=30)
    if (p.returncode == 0) != success:
        raise AssertionError({"argv": list(map(str, args)), "rc": p.returncode,
                              "stdout": p.stdout[-800:], "stderr": p.stderr[-800:]})
    if reason is not None and reason not in p.stderr:
        raise AssertionError({"expected_error": reason, "actual_stderr": p.stderr})
    return p.stdout.strip()


def make_bundle(path, binary, defect=None):
    files = {"install.py": INSTALL.read_bytes(), "prereqs.py": (HERE/"prereqs.py").read_bytes(),
             "bin/casfs": binary.read_bytes(), "docs/example.txt": b"fixture manual\n"}
    modes = {k: (0o644 if k.startswith("docs/") else 0o755) for k in files}
    if defect == "world_writable":
        # Both the manifest and USTAR header agree; only the mode policy can reject it.
        modes["bin/casfs"] = 0o777
    m = {"schema": "casfs.release.v1", "version": "test", "platform": "linux-x86_64",
         "revision": "fixture", "files": [{"path": k, "bytes": len(v), "sha256": sha(v), "mode": modes[k]}
                                       for k, v in files.items()]}
    if defect == "payload":
        files["docs/example.txt"] = b"fixture change\n"
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as tar:
        def add(k, v, mode):
            h = tarfile.TarInfo(k)
            h.size, h.mode = len(v), mode
            tar.addfile(h, io.BytesIO(v))
        add("manifest.json", json.dumps(m, sort_keys=True).encode(), 0o644)
        for k, v in files.items():
            add(k, v, modes[k])
        if defect == "extra":
            add("unlisted", b"unknown", 0o644)
        if defect == "duplicate":
            add("docs/example.txt", files["docs/example.txt"], 0o644)
        if defect == "noncanonical":
            add("docs/../docs/sentinel", b"invalid member", 0o644)
        if defect in ("symlink", "hardlink"):
            h = tarfile.TarInfo("link")
            h.type = tarfile.SYMTYPE if defect == "symlink" else tarfile.LNKTYPE
            h.linkname = "docs/example.txt"
            tar.addfile(h)
    return sha(path.read_bytes())


def test(binary, mount_smoke):
    python = sys.executable
    with tempfile.TemporaryDirectory(prefix="casfs-release-check-") as temporary:
        root = Path(temporary)
        tar = root / "bundle.tar"
        prefix = root / "installation with spaces"
        digest = make_bundle(tar, binary)
        args = [python, "-B", INSTALL, "install", tar, "--sha256", digest, "--prefix", prefix]
        assert json.loads(run(python, INSTALL, "verify", tar, "--sha256", digest))["files"] == 4
        run(python, INSTALL, "install", tar, "--sha256", "0"*64, "--prefix", prefix,
            success=False, reason="archive checksum mismatch")
        assert not prefix.exists()
        other = root / "existing"
        other.mkdir()
        run(*args[:-1], other, success=False)
        assert not list(other.iterdir())
        alias = root / "linked-parent"
        alias.symlink_to(other, target_is_directory=True)
        run(*args[:-1], alias/"new", success=False)
        assert not (other/"new").exists()
        for defect in ("payload", "extra", "duplicate", "noncanonical", "symlink", "hardlink"):
            damaged = root / "damaged.tar"
            pin = make_bundle(damaged, binary, defect)
            run(python, INSTALL, "install", damaged, "--sha256", pin, "--prefix", prefix, success=False)
            assert not prefix.exists() and not list(root.glob(".casfs-stage-*"))
            damaged.unlink()
        writable = root / "unsafe-mode.tar"
        pin = make_bundle(writable, binary, "world_writable")
        for subcommand, extra in (("verify", []), ("install", ["--prefix", prefix])):
            run(python, INSTALL, subcommand, writable, "--sha256", pin, *extra, success=False,
                reason="unsupported release file mode: bin/casfs")
        assert not prefix.exists() and not list(root.glob(".casfs-stage-*"))
        # Both publishers verified identical bytes; exactly one may own the new prefix.
        def publish():
            return subprocess.run(args, capture_output=True, text=True, timeout=30).returncode
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: publish(), range(2)))
        assert sorted(outcomes) == [0, 1], outcomes
        installed = prefix / "bin/casfs"
        assert sha(installed.read_bytes()) == sha(binary.read_bytes())
        run(python, prefix/"prereqs.py")
        tree = root / "tree"
        tree.mkdir()
        (tree/"input").write_bytes(b"offline CASFS release\n")
        store, checkout = root/"store", root/"checkout"
        run(installed, "init", store)
        generation = run(installed, "snapshot", store, tree)
        run(installed, "checkout", store, generation, checkout)
        assert (checkout/"input").read_bytes() == (tree/"input").read_bytes()
        if mount_smoke is not None:
            run(python, prefix/"prereqs.py", "--fuse")
            run(python, mount_smoke, installed)
        un = [python, "-B", prefix/"install.py", "uninstall", "--prefix", prefix]
        manual = prefix/"docs/example.txt"
        reference = manual.read_bytes()
        manual.write_bytes(b"operator edit\n")
        run(*un, success=False)
        assert installed.is_file() and manual.read_bytes() == b"operator edit\n"
        manual.write_bytes(reference)
        external = root/"keep"
        external.write_bytes(reference)
        manual.unlink()
        manual.symlink_to(external)
        run(*un, success=False)
        assert external.read_bytes() == reference and manual.is_symlink()
        manual.unlink()
        manual.write_bytes(reference)
        unrelated = prefix/"operator-file"
        unrelated.write_bytes(b"keep")
        run(*un, success=False)
        assert unrelated.read_bytes() == b"keep"
        unrelated.unlink()
        copy = root/"copied"
        shutil.copytree(prefix, copy)
        run(python, copy/"install.py", "uninstall", "--prefix", copy, success=False)
        assert (copy/"bin/casfs").is_file()
        res = json.loads(run(*un))
        assert res["action"] == "uninstall" and not prefix.exists() and not list(root.glob(".casfs-remove-*"))
        return {"schema":"casfs.release.install-test.v1","archive_sha256":digest,"generation":generation,
                "headless_roundtrip":True,"mounted":mount_smoke is not None,"race_exits":outcomes,
                "incorrect_archive_digest_rejected":True,"changed_file_preserved":True,"copied_receipt_refused":True,"clean_uninstall":True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--mount-smoke", type=Path)
    options = parser.parse_args()
    print(json.dumps(test(options.binary.resolve(), options.mount_smoke), sort_keys=True))
