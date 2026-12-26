import os
import gzip
import json
import lzma
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
import zlib

from tests.test_cli import pe_fixture
from tests.test_recovery import build_pe
from unpack import PE
from unpack_carve import load_image, pe_at, relocations
from unpack_decode import find_packed
from unpack_formats import BUNDLE_SIGNATURE, FormatError, archive_members, decode_stream, detect_format, dotnet_members
from unpack_iat import rebuild_with_imports
from unpack_resources import Resources
from unpack_triage import parse_delay_imports, parse_tls_callbacks
from unpack_unicorn_ext import carve_dynamic_payloads
# These tests run the internal CLI on the host with synthetic fixtures only.
os.environ["PEELBACK_UNSAFE_HOST_CLI"] = "1"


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


def delay_fixture(wide, rva_form, *, merged=False):
    base = 0x140000000 if wide else 0x400000
    bias = 0 if rva_form else base
    thunk = struct.Struct("<Q" if wide else "<I")
    instruction = b"\x48\x8d\x05" + struct.pack("<i", 0x3010 - 0x1007) if wide else b"\xb8" + struct.pack("<I", base + 0x3010)
    code = instruction + b"\xeb\0\xc3"
    metadata = bytearray(0x100)
    struct.pack_into("<8I", metadata, 0, rva_form, bias + 0x2060, bias + 0x3000, bias + 0x3010, bias + 0x2080, 0, 0, 0)
    metadata[0x60:0x6B] = b"user32.dll\0"
    thunk.pack_into(metadata, 0x80, bias + 0x2090)
    metadata[0x90:0xA3] = b"\0\0GetSystemMetrics\0"
    data = bytearray(0x40)
    thunk.pack_into(data, 0, 0x76000000)
    thunk.pack_into(data, 0x10, 0x76010000)
    if merged:
        thunk.pack_into(data, 0, 0)
        sections = [(b".merged", 0x1000, code.ljust(0x1000, b"\0") + metadata.ljust(0x1000, b"\0") + data, 0x40000080)]
    else:
        sections = [(b".text", 0x1000, code, 0x60000020), (b".rdata", 0x2000, metadata, 0x40000040),
                    (b".data", 0x3000, data, 0xC0000040)]
    source = build_pe(sections, wide=wide, entry=0x1001, base=base)
    return bytearray(load_image(source)), PE.parse(source), thunk


class ExecutableTests(unittest.TestCase):
    def test_rebuild_recovers_delay_table_and_resets_resolved_thunks(self):
        for wide, rva_form, merged in ((False, False, False), (False, True, False), (True, True, False), (False, True, True)):
            with self.subTest(wide=wide, rva_form=rva_form, merged=merged):
                image, pe, thunk = delay_fixture(wide, rva_form, merged=merged)
                apis = {0x76010000: ("USER32.dll", "GetSystemMetrics")}
                rebuilt, details = rebuild_with_imports(image, pe, 0x1000, apis)
                repaired = PE.parse(rebuilt)
                self.assertEqual(parse_delay_imports(rebuilt, repaired), {"user32.dll": ["GetSystemMetrics"]})
                if merged:
                    self.assertEqual(repaired.sections[0].flags & 0xA0000000, 0xA0000000)
                self.assertEqual(thunk.unpack_from(rebuilt, 0x3000)[0], 0)
                self.assertEqual(thunk.unpack_from(rebuilt, 0x3010)[0], pe.image_base + 0x1000)
                self.assertEqual(details["entries"], 0)

    def test_rebuild_refuses_invalid_or_ambiguous_delay_tables(self):
        for offset, replacement in ((0x2000, b"\x02"), (0x2020, b"\xff"), (0x2088, b"\x90\x20"),
                                    (0x20C0, None)):
            with self.subTest(offset=hex(offset)):
                image, pe, thunk = delay_fixture(True, True)
                replacement = bytes(image[0x2000:0x2040]) if replacement is None else replacement
                image[offset:offset + len(replacement)] = replacement
                rebuilt, _ = rebuild_with_imports(image, pe, 0x1000, {0x76010000: ("USER32.dll", "GetSystemMetrics")})
                self.assertEqual(parse_delay_imports(rebuilt, PE.parse(rebuilt)), {})
                self.assertEqual(thunk.unpack_from(rebuilt, 0x3000)[0], 0x76000000)

    def test_mapping_uses_windows_section_offsets(self):
        source = pe_fixture()
        struct.pack_into("<I", source, 0x19C, 0x202)
        self.assertEqual(load_image(source)[0x1000:0x1006], source[0x200:0x206])
        struct.pack_into("<I", source, 0x19C, 0)
        self.assertEqual(load_image(source)[0x1000:0x1200], bytes(0x200))

    def test_carve_file_with_zero_filled_prefix_and_mapped_copy(self):
        source = pe_fixture() + bytes(0xE00)
        code = source[0x200:0x206]
        source[0x200:0x206] = bytes(len(code))
        source[0x1020:0x1026] = code
        struct.pack_into("<I", source, 0xA8, 0x1E20)
        struct.pack_into("<III", source, 0x190, 0x1000, 0x1000, 0x1000)
        self.assertEqual(pe_at(b"prefix" + source, 6), (source, len(source), "file"))
        image = load_image(source)
        carved, consumed, layout = pe_at(b"prefix" + image, 6)
        pe = PE.parse(carved)
        self.assertEqual((consumed, layout), (len(image), "loaded image"))
        self.assertEqual(pe.headers_size % pe.file_alignment, 0)
        self.assertEqual(carved[pe.file_offset(pe.entry_rva, len(code)):][:len(code)], code)

    def test_carve_complete_streams_with_payload_overlay(self):
        payload = bytes(pe_fixture()) + b"payload overlay"
        for method, stream in (
            ("LZNT1", struct.pack("<H", 0x3000 | len(payload) - 1) + payload),
            ("zlib", zlib.compress(payload)),
            ("gzip", gzip.compress(payload)),
            ("XZ", lzma.compress(payload)),
            ("LZMA", lzma.compress(payload, format=lzma.FORMAT_ALONE)),
        ):
            with self.subTest(method=method):
                self.assertEqual(list(find_packed(b"prefix" + stream + b"trailer")), [(6, payload, method)])
                self.assertEqual(list(find_packed(stream[:-1])), [])

    def test_rebuild_restores_wiped_dos_signature(self):
        source = pe_fixture()
        pe = PE.parse(source)
        image = b"\0\0" + load_image(source)[2:]
        rebuilt, _ = rebuild_with_imports(image, pe, pe.entry_rva, {}, original=source)
        self.assertEqual(PE.parse(rebuilt).entry_rva, pe.entry_rva)

    def test_rebuilt_image_clears_the_unmapped_certificate_directory(self):
        source = build_pe([(b".text", 0x1000, b"\xc3", 0x60000020)], directories={4: (0x600, 0x20)}) + bytes(0x20)
        pe = PE.parse(source)
        rebuilt, _ = rebuild_with_imports(load_image(source), pe, pe.entry_rva, {})
        self.assertEqual(struct.unpack_from("<II", rebuilt, 0x58 + 96 + 32), (0, 0))

    def test_rebuilt_image_preserves_the_file_alignment(self):
        source = bytearray(build_pe([(b".text", 0x20000, b"\xc3", 0x60000020)], entry=0x20000))
        struct.pack_into("<I", source, 0x58 + 32, 0x20000)
        struct.pack_into("<I", source, 0x58 + 56, 0x40000)
        pe = PE.parse(source)
        rebuilt, _ = rebuild_with_imports(load_image(source), pe, pe.entry_rva, {})
        self.assertEqual(PE.parse(rebuilt).file_alignment, 0x200)

    def test_carve_saves_one_copy_of_an_image_captured_at_entry(self):
        source = pe_fixture()
        struct.pack_into("<H", source, 0x86, 2)
        struct.pack_into("<I", source, 0xD0, 0x3000)
        struct.pack_into("<8sIIIIIIHHI", source, 0x1B0, b".bss", 0x200, 0x2000, 0, 0, 0, 0, 0, 0, 0xC0000080)
        pe = PE.parse(source)
        mapped = load_image(source)
        rebuilt, _ = rebuild_with_imports(mapped, pe, pe.entry_rva, {})
        mapped = mapped[:0x2000] + b"runtime data" * 8 + mapped[0x2060:]
        block = SimpleNamespace(base=pe.image_base, size=len(mapped), contents=mapped, start=None)
        captured = [("program started from memory", pe.image_base, rebuilt, True)]
        with tempfile.TemporaryDirectory() as folder:
            found, missed = carve_dynamic_payloads(None, [block], [pe.image_base + pe.entry_rva], Path(folder), captured)
            self.assertEqual(missed, 0)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["copies"], ["loaded image in memory"])
            self.assertTrue(found[0]["started"])
            self.assertEqual((Path(folder) / found[0]["path"]).read_bytes(), rebuilt)

    def test_find_resource_ex_uses_requested_language(self):
        root = 0x1000
        tree = bytearray(112)
        for directory, label, target in ((0, 10, 24), (24, 7, 48)):
            struct.pack_into("<HII", tree, directory + 14, 1, label, 0x80000000 | target)
        struct.pack_into("<HIIII", tree, 62, 2, 1031, 80, 1033, 96)
        model = Resources()
        model.base = 0x400000
        model._resource_directory = lambda: root
        model.mu = SimpleNamespace(mem_read=lambda address, size: tree[address - root:address - root + size])
        model.win32 = SimpleNamespace(fail=lambda error: 0)
        self.assertEqual(model.api_FindResourceEx((0, 10, 7, 1033), True), root + 96)
        self.assertEqual(model.api_FindResourceEx((0, 10, 7, 1031), True), root + 80)
        self.assertEqual(model.api_FindResourceEx((0, 10, 7, 1036), True), 0)

    def test_rebuild_restores_cleared_startup_directories(self):
        compilers = ("i686-w64-mingw32-gcc", "x86_64-w64-mingw32-gcc")
        with tempfile.TemporaryDirectory() as folder:
            source, exe = Path(folder) / "tls.c", Path(folder) / "tls.exe"
            source.write_text(
                '#include <windows.h>\n#include <stdio.h>\nstatic int seen;\n'
                'static void NTAPI callback(PVOID h, DWORD reason, PVOID r) { seen = reason == DLL_PROCESS_ATTACH; }\n'
                'PIMAGE_TLS_CALLBACK slot __attribute__((section(".CRT$XLB"), used)) = callback;\n'
                'int main(void) { printf("TLS %d\\n", seen); return 0; }\n'
            )
            for compiler in compilers:
                with self.subTest(compiler=compiler):
                    if not shutil.which(compiler):
                        self.skipTest(f"{compiler} is not installed")
                    subprocess.run([compiler, "-s", source, "-o", exe], check=True, capture_output=True)
                    data = exe.read_bytes()
                    pe = PE.parse(data)
                    nt = struct.unpack_from("<I", data, 0x3C)[0]
                    optional = nt + 24
                    directories = optional + (112 if pe.machine == 0x8664 else 96)
                    image = bytearray(load_image(data))
                    entry = pe.entry_rva
                    struct.pack_into("<I", image, optional + 16, entry + 1)
                    struct.pack_into("<H", image, nt + 22, pe.characteristics | 1)
                    for index in (5, 9):
                        struct.pack_into("<II", image, directories + index * 8, 0, 0)
                    rebuilt, _ = rebuild_with_imports(image, PE.parse(image, mapped=True), entry, {})
                    repaired = PE.parse(rebuilt)
                    self.assertFalse(repaired.characteristics & 1)
                    callbacks = parse_tls_callbacks(data, pe)
                    self.assertTrue(callbacks)
                    self.assertEqual(parse_tls_callbacks(rebuilt, repaired), callbacks)
                    self.assertEqual(list(relocations(rebuilt, optional)), list(relocations(load_image(data), optional)))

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

    def test_bad_bundle_member_does_not_cost_the_next_one(self):
        blob = bundle()
        header = struct.unpack_from("<Q", blob, 64)[0]
        entry = blob[header + 55:]
        for offset in (len(blob), 0):
            bad = struct.pack("<Q", offset) + entry[8:-5] + b"b.txt"
            data = blob[:header + 8] + struct.pack("<I", 2) + blob[header + 12:header + 55] + bad + entry
            warnings = []
            self.assertEqual(list(archive_members(data, "dotnet-bundle", 5, None, warnings)), [("a.txt", b"hello")])
            self.assertIn("b.txt", warnings[0])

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
