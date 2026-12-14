import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from types import SimpleNamespace

from unpack import PE, automatic_mergen, automatic_vmp

ROOT = Path(__file__).resolve().parents[1]


def pe_fixture(section_name=b".text"):
    """Build a minimal x64 PE with one function that returns a constant."""
    file = bytearray(0x400)
    file[:2] = b"MZ"
    struct.pack_into("<I", file, 0x3C, 0x80)
    file[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", file, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", file, 0x98, 0x20B)
    struct.pack_into("<II", file, 0xA8, 0x1000, 0x1000)
    struct.pack_into("<QII", file, 0xB0, 0x140000000, 0x1000, 0x200)
    struct.pack_into("<II", file, 0xD0, 0x2000, 0x200)
    struct.pack_into("<H", file, 0xDC, 3)
    struct.pack_into("<I", file, 0x104, 16)
    struct.pack_into("<8sIIIIIIHHI", file, 0x188, section_name, 0x200, 0x1000, 0x200,
                     0x200, 0, 0, 0, 0, 0x60000020)
    file[0x200:0x206] = bytes.fromhex("b82a000000c3")
    return file


def vmp_fixture(directory, source):
    directory.mkdir()
    mapped = bytearray(0x2000)
    mapped[:0x200] = source[:0x200]
    mapped[0x1000:0x1200] = source[0x200:0x400]
    (directory / "unpacked.bin").write_bytes(mapped)
    struct.pack_into("<I", mapped, 0x19C, 0x1000)
    (directory / "fixture.unpacked.exe").write_bytes(mapped)
    (directory / "unpacked.meta").write_text(
        "base=0x140000000\nsize_of_image=0x2000\nentry_rva=0x1000\noep_rva=0x1000\n",
        encoding="ascii",
    )
    (directory / "iocs.txt").write_text(f"# sha256: {sha256(source).hexdigest()}\n", encoding="ascii")


def packed_renamed_vmp_fixture():
    """Build a minimal x64 PE with a zero-raw .text, renamed .text1 entry, and VMProtect marker."""
    file = bytearray(0x600)
    file[:2] = b"MZ"
    struct.pack_into("<I", file, 0x3C, 0x80)
    file[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", file, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", file, 0x98, 0x20B)
    struct.pack_into("<II", file, 0xA8, 0x2000, 0x1000)
    struct.pack_into("<QII", file, 0xB0, 0x140000000, 0x1000, 0x200)
    struct.pack_into("<II", file, 0xD0, 0x3000, 0x200)
    struct.pack_into("<H", file, 0xDC, 3)
    struct.pack_into("<I", file, 0x104, 16)
    struct.pack_into("<8sIIIIIIHHI", file, 0x188, b".text\0\0\0", 0x1000, 0x1000, 0,
                     0, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", file, 0x1B0, b".text1\0\0", 0x200, 0x2000, 0x400,
                     0x200, 0, 0, 0, 0, 0x60000020)
    file[0x200:0x206] = bytes.fromhex("b82a000000c3")
    file[0x220:0x22E] = b"VMProtectBegin"
    return file


class CliTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="unpacker test ")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "fixture with spaces.exe"
        self.source.write_bytes(pe_fixture())

    def run_unpack(self, source, name, *flags, code=0):
        output = self.root / name
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "unpack.py"), str(source), "-o", str(output), *map(str, flags)],
            text=True, capture_output=True, timeout=90,
        )
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return output, json.loads((output / "report.json").read_text(encoding="utf-8"))

    def test_nested_archive(self):
        archive = self.root / "nested.zip"
        with zipfile.ZipFile(archive, "w") as zip_file:
            zip_file.writestr("other/notes.txt.gz", gzip.compress(b"fixture text"))
        output, report = self.run_unpack(archive, "archive result")
        self.assertEqual([layer["format"] for layer in report["layers"]], ["zip", "gzip", "unknown"])
        self.assertEqual((output / report["layers"][-1]["path"]).read_bytes(), b"fixture text")

    def test_automatic_hex_decoding(self):
        payload = gzip.compress(b"hex wrapped payload").hex().encode("ascii")
        wrapped = self.root / "payload.txt"
        wrapped.write_bytes(payload)
        output, report = self.run_unpack(wrapped, "hex result")
        self.assertEqual([layer["format"] for layer in report["layers"]], ["hex", "gzip", "unknown"])
        self.assertEqual((output / report["layers"][-1]["path"]).read_bytes(), b"hex wrapped payload")

    def test_automatic_renamed_packed_vmprotect(self):
        renamed = self.root / "renamed_vmp.exe"
        renamed.write_bytes(packed_renamed_vmp_fixture())
        _, report = self.run_unpack(renamed, "renamed_vmp")
        self.assertEqual(report["backend_mode"], "auto")
        self.assertEqual(report["status"], "partial")
        by_name = {item["backend"]: item for item in report["backends"]}
        self.assertIn("vmpunpack", by_name)
        self.assertIn("novmp", by_name)
        self.assertNotIn("mergen", by_name)

    def test_automatic_vmprotect_sidecar(self):
        self.source.write_bytes(pe_fixture(b".vmp0"))
        producer = self.source.with_name(f"{self.source.stem}_unpacked")
        vmp_fixture(producer, self.source.read_bytes())
        _, report = self.run_unpack(self.source, "auto")
        self.assertEqual(report["backend_mode"], "auto")
        self.assertEqual([(item["backend"], item["status"]) for item in report["backends"]],
                         [("vmpunpack", "completed"), ("novmp", "skipped")])

        _, report = self.run_unpack(self.source, "built-ins", "--no-backends")
        self.assertEqual(report["backend_mode"], "off")
        self.assertFalse(report.get("backends"))

    def test_automatic_mergen_checks_entry_and_budget(self):
        with patch("unpack_backends.executable", return_value="lifter"):
            self.assertEqual(automatic_mergen(PE.parse(pe_fixture()), True)["status"], "pending")
            self.assertIsNone(automatic_mergen(PE.parse(pe_fixture(b".vmp0")), True))
            self.assertEqual(automatic_mergen(PE.parse(pe_fixture()), False)["status"], "skipped")

    def test_automatic_vmp_checks_setup(self):
        digest = sha256(self.source.read_bytes()).hexdigest()
        opts = SimpleNamespace(dump=None)
        with patch("unpack_backends.vmp_setup_problem", return_value=None):
            _, result = automatic_vmp(self.source, digest, opts, True, False, [])
            self.assertEqual(result["status"], "pending")
            _, result = automatic_vmp(self.source, digest, opts, True, True, [])
            self.assertEqual(result["status"], "skipped")
        with patch("unpack_backends.vmp_setup_problem", return_value="Engine unavailable"):
            _, result = automatic_vmp(self.source, digest, opts, True, False, [])
            self.assertEqual(result, {"status": "skipped", "reason": "Engine unavailable"})

    def test_vmp_import_and_mismatch(self):
        producer = self.root / "Windows output"
        vmp_fixture(producer, self.source.read_bytes())
        _, report = self.run_unpack(self.source, "matched", "--vmpunpack-output", producer)
        self.assertEqual(report["backends"][0]["status"], "completed")
        self.assertEqual(report["analysis_image"]["entry_rva"], 0x1000)

        changed = self.source.read_bytes() + b"different overlay"
        self.source.write_bytes(changed)
        _, report = self.run_unpack(self.source, "mismatched", "--backend", "vmpunpack",
                                    "--vmpunpack-output", producer, code=1)
        self.assertIn("different input", report["backends"][0]["error"])

    @unittest.skipUnless(os.name == "nt", "vmpunpack process dispatch is Windows-only")
    def test_windows_python_runner(self):
        producer = self.root / "producer"
        vmp_fixture(producer, self.source.read_bytes())
        adapter = self.root / "controlled runner.py"
        adapter.write_text(
            "import pathlib, shutil, sys\n"
            "assert sys.argv[2] == '-o' and sys.argv[4:] == ['--timeout', '300']\n"
            "assert pathlib.Path(sys.argv[1]).read_bytes()[:2] == b'MZ'\n"
            "shutil.copytree(pathlib.Path(__file__).parent / 'producer', sys.argv[3])\n",
            encoding="utf-8",
        )
        _, report = self.run_unpack(self.source, "ran", "--backend", "vmpunpack", "--vmpunpack", adapter)
        self.assertEqual(report["backends"][0]["status"], "completed")


if __name__ == "__main__":
    unittest.main()
