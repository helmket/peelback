import gzip
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from unpack_formats import BUNDLE_SIGNATURE, FormatError, decode_stream, detect_format, dotnet_members


def bundle(major=6, size=5):
    prefix = b"MZ" + bytes(62)
    payload = zlib.compress(b"hello")[2:-4] if major >= 6 else b"hello"
    start = len(prefix) + 8 + len(BUNDLE_SIGNATURE)
    header = struct.pack("<III", major, 0, 1) + b"\x02id"
    if major >= 2:
        header += bytes(40)
    entry = struct.pack("<QQ", start, size)
    if major >= 6:
        entry += struct.pack("<Q", len(payload))
    entry += b"\x00\x05a.txt"
    return prefix + struct.pack("<Q", start + len(payload)) + BUNDLE_SIGNATURE + payload + header + entry


class ExecutableTests(unittest.TestCase):
    def test_bundle_versions(self):
        for version in (1, 2, 6):
            data = bundle(version)
            self.assertEqual(detect_format(data), "dotnet-bundle")
            self.assertEqual(list(dotnet_members(data, 5)), [("a.txt", b"hello")])
        self.assertEqual(detect_format(b"MZ" + bytes(16) + BUNDLE_SIGNATURE + bytes(32)), "pe")

    def test_incomplete_or_oversized_bundle(self):
        for data in (bundle()[:-1], bundle(major=10), bundle(size=4), bundle(size=6)):
            with self.assertRaises(FormatError):
                list(dotnet_members(data, 5))

    def test_gzexe_output_and_bounds(self):
        payload = b"plain bytes"
        wrapper = b"#!/bin/sh -\n# compressed by gzexe\nlines=4\n" + gzip.compress(payload)
        self.assertEqual(detect_format(wrapper), "gzexe")
        self.assertEqual(decode_stream(wrapper, "gzexe", 11), payload)
        with self.assertRaises(FormatError):
            decode_stream(wrapper, "gzexe", 10)
        with self.assertRaises(EOFError):
            decode_stream(wrapper[:-1], "gzexe", 11)
        self.assertEqual(detect_format(b"#!/bin/sh\necho gzip\n"), "unknown")

    def test_blocked_upx_is_not_success(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sample = root / "example"
            sample.write_bytes(b"MZ" + bytes(80) + b"UPX0\0UPX1\0")
            proc = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve().parents[1] / "unpack.py"),
                                   str(sample), "-o", str(root / "out"), "--upx", str(root / "missing")],
                                  capture_output=True)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            result = json.loads((root / "out/report.json").read_text())["extraction"]
            self.assertEqual(result["status"], "blocked")
            self.assertEqual(result["members"], 0)
            self.assertIn("reason", result)
