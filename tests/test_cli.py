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

    def test_asar_standalone_and_overlay(self):
        payload = b"console.log('hello asar');\n"
        header_json = json.dumps({"files": {"app": {"files": {"main.js": {"size": len(payload), "offset": "0"}}}}}).encode("utf-8")
        pad = (4 - (len(header_json) % 4)) % 4
        str_field = struct.pack("<I", len(header_json)) + header_json + (b"\x00" * pad)
        asar = struct.pack("<III", 4, len(str_field) + 4, len(str_field)) + str_field + payload

        asar_file = self.root / "app.asar"
        asar_file.write_bytes(asar)
        out, report = self.run_unpack(asar_file, "asar_out")
        self.assertEqual(report["format"], "asar")
        self.assertTrue((out / "summary.md").is_file())
        self.assertTrue(any(l["name"] == "app/main.js" for l in report["layers"]))

        pe_with_asar = self.root / "with_asar.exe"
        pe_with_asar.write_bytes(pe_fixture() + asar)
        out2, rep2 = self.run_unpack(pe_with_asar, "pe_asar_out", "--no-backends")
        self.assertEqual(rep2["wrappers"]["asar"]["extracted_count"], 1)
        self.assertEqual((out2 / "wrappers" / "asar" / "app" / "main.js").read_bytes(), payload)

    def test_pyinstaller_overlay_extraction(self):
        import zlib
        script = b"print('from pyinstaller')\n"
        comp = zlib.compress(script)
        name_b = b"main.py\x00"
        entry_len = 18 + len(name_b)
        toc = struct.pack(">iIIIbb", entry_len, 0, len(comp), len(script), 1, ord("s")) + name_b
        pkg_len = len(comp) + len(toc) + 88
        cookie = (
            b"MEI\x0c\x0b\x0a\x0b\x0e"
            + struct.pack(">iiii", pkg_len, len(comp), len(toc), 311)
            + b"python311.dll".ljust(64, b"\x00")
        )
        pe_pyi = self.root / "pyi_sample.exe"
        pe_pyi.write_bytes(pe_fixture() + comp + toc + cookie)
        out, report = self.run_unpack(pe_pyi, "pyi_out", "--no-backends")
        self.assertEqual(report["wrappers"]["pyinstaller"]["extracted_count"], 1)
        self.assertEqual((out / "wrappers" / "pyinstaller" / "main.py").read_bytes(), script)

    def test_triage_iocs_byovd_and_annotations(self):
        # Build a minimal embedded native kernel driver (subsystem=1) with gdrv markers
        drv = pe_fixture()
        struct.pack_into("<H", drv, 0xDC, 1)  # IMAGE_SUBSYSTEM_NATIVE
        drv[0x240:0x260] = b"\\Device\\GIO\x00gdrv.sys\x00".ljust(32, b"\x00")

        host = bytearray(0xA00)
        host[:0x400] = pe_fixture()
        # Expand .text raw_size & virtual_size to hold IOCs + embedded driver
        struct.pack_into("<II", host, 0xD0, 0x3000, 0x200)
        struct.pack_into("<II", host, 0x190, 0x800, 0x1000)
        struct.pack_into("<II", host, 0x198, 0x800, 0x200)
        host[0x260:0x2C0] = b"https://c2.example.invalid/api\x00\\\\.\\pipe\\test_pipe\x00".ljust(0x60, b"\x00")
        host[0x400:0x800] = drv

        sample = self.root / "triage_host.exe"
        sample.write_bytes(bytes(host))
        out, report = self.run_unpack(sample, "triage_out", "--no-backends")
        self.assertIn("https://c2.example.invalid/api", report["iocs"]["urls"])
        self.assertIn("\\\\.\\pipe\\test_pipe", report["iocs"]["devices"])
        self.assertEqual(len(report["drivers"]), 1)
        self.assertIsNotNone(report["drivers"][0]["known_byovd"])
        self.assertTrue((out / "drivers" / "rva-00001200.sys").is_file())
        self.assertTrue((out / "annotations" / "apply_ida.py").is_file())
        self.assertTrue((out / "annotations" / "apply_ghidra.py").is_file())
        self.assertTrue((out / "summary.md").is_file())

    def test_batch_directory_mode(self):
        batch_dir = self.root / "samples"
        batch_dir.mkdir()
        (batch_dir / "a.exe").write_bytes(pe_fixture())
        (batch_dir / "b.gz").write_bytes(gzip.compress(b"hello batch"))
        out, report = self.run_unpack(batch_dir, "batch_out", "--no-backends")
        self.assertEqual(report["format"], "batch")
        self.assertEqual(report["total_files"], 2)
        self.assertEqual(report["status"], "completed")
        self.assertTrue((out / "summary.md").is_file())

    def test_unicorn_self_unpacking_pe(self):
        import unpack_unicorn
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        # Build a 2-section x64 PE: .text (RawSize=0 at RVA 0x1000), .stub (EP at RVA 0x2000)
        # Stub writes `mov eax, 0x1337; ret` (b8 37 13 00 00 c3) to 0x140001000 and jumps to 0x140001000!
        pe = bytearray(0x600)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
        struct.pack_into("<H", pe, 0x98, 0x20B)
        struct.pack_into("<II", pe, 0xA8, 0x2000, 0x1000)  # EP = 0x2000 (.stub)
        struct.pack_into("<QII", pe, 0xB0, 0x140000000, 0x1000, 0x200)
        struct.pack_into("<II", pe, 0xD0, 0x3000, 0x200)
        struct.pack_into("<H", pe, 0xDC, 3)
        struct.pack_into("<I", pe, 0x104, 16)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x188, b".text\0\0\0", 0x1000, 0x1000, 0, 0, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x1B0, b".stub\0\0\0", 0x200, 0x2000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
        # Stub machine code at file offset 0x200 (VA 0x140002000):
        # 48 bf 00 10 00 40 01 00 00 00  mov rdi, 0x140001000
        # 48 b8 b8 37 13 00 00 c3 90 90  mov rax, 0x9090c300001337b8
        # 48 89 07                       mov [rdi], rax
        # ff e7                          jmp rdi
        stub = bytes.fromhex("48bf001000400100000048b8b837130000c39090488907ffe7")
        pe[0x200:0x200 + len(stub)] = stub

        packed = self.root / "self_unpack.exe"
        packed.write_bytes(bytes(pe))
        out, report = self.run_unpack(packed, "unicorn_out")
        self.assertEqual(report["status"], "sections-recovered")
        self.assertEqual(report["analysis_image"]["origin"], "unicorn")
        self.assertEqual(report["analysis_image"]["entry_rva"], 0x1000)
        self.assertTrue((out / "images" / "rebuilt.exe").is_file())
        self.assertEqual((out / "sections" / "rva-00001000.bin").read_bytes()[:6], bytes.fromhex("b837130000c3"))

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
