"""Check backend selection without depending on the test host's libcrypto installation."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import build_release
import prereqs


class BackendTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.binary = Path(self.tmp.name) / "trusted casfs"
        self.identity = {"schema": "casfs.version.v1", "version": "0.1.0", "revision": "a" * 40,
                         "target": build_release.TARGET, "experimental": True}

    def write_identity(self, **fields):
        version = {**self.identity, **fields}
        self.binary.write_text("#!/bin/sh\n[ \"$1\" = --version ] || exit 2\n"
                               f"printf '%s\\n' '{json.dumps(version)}'\n")
        self.binary.chmod(0o755)
        return version

    def check_without_libcrypto(self, *args):
        stdout = io.StringIO()
        with mock.patch.object(prereqs, "library", side_effect=OSError("libcrypto unavailable")) as lib:
            with mock.patch.object(sys, "argv", ["prereqs.py", *map(str, args)]):
                with contextlib.redirect_stdout(stdout):
                    code = prereqs.main()
        return code, json.loads(stdout.getvalue()), lib.call_count

    def test_portable_provenance_and_absent_openssl(self):
        version = self.write_identity(digest_backend="portable-sha256")
        code, report, library_calls = self.check_without_libcrypto("--binary", self.binary)
        self.assertEqual((code, library_calls), (0, 0))
        self.assertNotIn("libcrypto", report["checks"])
        self.assertEqual(report["digest_backend"], "portable-sha256")
        self.assertEqual(report["binary"]["sha256"], hashlib.sha256(self.binary.read_bytes()).hexdigest())
        self.assertEqual(report["binary"]["version"], version)

    def test_default_explicit_and_historical_evp(self):
        for source, fields in [("default", None), ("binary-version", {"digest_backend": "openssl-evp"}),
                               ("legacy-default", {})]:
            with self.subTest(source=source):
                args = []
                if fields is not None:
                    self.write_identity(**fields)
                    args = ["--binary", self.binary]
                code, report, calls = self.check_without_libcrypto(*args)
                self.assertEqual((code, calls), (1, 1))
                self.assertEqual(report["digest_backend"], "openssl-evp")
                self.assertEqual(report["backend_source"], source)
                self.assertFalse(report["checks"]["libcrypto"]["ok"])

    def test_explicit_invalid_identity(self):
        for fields in [{"schema": "other"}, {"digest_backend": None}, {"digest_backend": "unrecognized"}]:
            with self.subTest(fields=fields):
                self.write_identity(**fields)
                code, report, _ = self.check_without_libcrypto("--binary", self.binary)
                self.assertEqual(code, 1)
                self.assertFalse(report["checks"]["binary"]["ok"])
                self.assertIsNone(report["digest_backend"])

    def test_release_builder_requires_observed_backend_and_expected_match(self):
        for fields, expected, detail in [({}, None, "missing or unsupported"),
                                         ({"digest_backend": "unrecognized"}, None, "missing or unsupported"),
                                         ({"digest_backend": "openssl-evp"}, "portable-sha256", "mismatch")]:
            with self.subTest(fields=fields, expected=expected):
                self.write_identity(**fields)
                with self.binary.open("rb") as binary, self.assertRaisesRegex(ValueError, detail):
                    build_release.runtime(binary, self.identity["version"], self.identity["revision"], expected)


if __name__ == "__main__":
    unittest.main()
