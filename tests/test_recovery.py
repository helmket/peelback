"""Finding hidden executables, turning memory images back into files and rebuilding imports."""

import base64
from collections import Counter
import gzip
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import random
import signal
import struct
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile
import zlib

import unpack
import unpack_child
import unpack_describe
import unpack_network
import unpack_triage
import unpack_unicorn
from unpack import PE, REPACKED, EmulationTime, LayerWalker, Output, Payload
from unpack_carve import (changes_since_loading, find_pes, image_identity, is_itself, load_image, loaded_from, pe_at,
                          repeats_loaded_image, restore_signatures, runs_the_same, same_program, wrap_image)
from unpack_decode import Budget, find_encoded, find_packed, lznt1, xpress, xpress_huffman
from unpack_dotnet import inspect_dotnet
from unpack_formats import FormatError
from unpack_iat import rebuild_with_imports
import unpack_oep
from unpack_oep import NothingUnpacked
from unpack_start import Launch, MAX_WAYS, Start, WRITTEN_TO
from unpack_triage import encoded_managed_resource, loader_signs, packing_signs, parse_pe_imports
from unpack_loader import Child
from unpack_network import NetworkCapture
from unpack_memory import Block
from unpack_unicorn_ext import (
    ATOMIC_DIR, BackendLog, HOST_DEADLINE, HostDeadline, PayloadJournal, _read_cstr, _read_wstr, atomic_write, carve_dynamic_payloads,
    strongest_lost,
)
from unpack_wincrypt import Aes, Rc4, hash_guest

CODE, DATA, WRITABLE_CODE = 0x60000020, 0xC0000040, 0xE0000020
IMAGE_BASE = 0x400000


def build_pe(sections, wide=False, entry=0x1000, directories=None, base=IMAGE_BASE):
    """Build a PE from (name, rva, bytes, flags) tuples with the usual 0x200 file alignment."""
    table = 0x40 + 24 + (240 if wide else 224)
    headers = bytearray(0x400)
    headers[:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x40)
    size = max(rva + max(len(data), 1) for _, rva, data, _ in sections) + 0xFFF & ~0xFFF
    struct.pack_into("<4sHHIIIHH", headers, 0x40, b"PE\0\0", 0x8664 if wide else 0x14C, len(sections), 0, 0, 0,
                     table - 0x58, 0x102)
    struct.pack_into("<H", headers, 0x58, 0x20B if wide else 0x10B)
    struct.pack_into("<I", headers, 0x58 + 16, entry)
    struct.pack_into("<Q" if wide else "<I", headers, 0x58 + (24 if wide else 28), base)
    struct.pack_into("<II", headers, 0x58 + 32, 0x1000, 0x200)
    struct.pack_into("<II", headers, 0x58 + 56, size, 0x400)
    struct.pack_into("<H", headers, 0x58 + 68, 3)
    first = 0x58 + (112 if wide else 96)
    struct.pack_into("<I", headers, first - 4, 16)
    for index, (rva, length) in (directories or {}).items():
        struct.pack_into("<II", headers, first + 8 * index, rva, length)
    body = bytearray()
    for index, (name, rva, data, flags) in enumerate(sections):
        raw = data + bytes(-len(data) % 0x200)
        struct.pack_into("<8sIIIIIIHHI", headers, table + 40 * index, name, max(len(data), 0x1000 if not data else 0), rva,
                         len(raw), 0x400 + len(body) if raw else 0, 0, 0, 0, 0, flags)
        body += raw
    return bytes(headers + body)


def load(data):
    """Map a PE like the Windows loader, without its imports."""
    pe = PE.parse(data)
    image = bytearray(pe.image_size)
    image[:pe.headers_size] = data[:pe.headers_size]
    for section in pe.sections:
        blob = data[section.raw_offset:section.raw_offset + section.raw_size]
        image[section.rva:section.rva + len(blob)] = blob
    return bytes(image[:pe.image_size])


def noise(size, seed=1):
    return random.Random(seed).getrandbits(8 * size).to_bytes(size, "little")


def make_zip(*files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files:
            archive.writestr(name, data)
    return stream.getvalue()


PROGRAM = build_pe([(b".text", 0x1000, b"\x55\x8b\xec" + noise(0x700), CODE), (b".data", 0x2000, b"settings" * 40, DATA)])


class CarvingTests(unittest.TestCase):
    def test_only_writable_data_can_drift_between_rebuilds(self):
        for wide in (False, True):
            base = 0x140000000 if wide else IMAGE_BASE
            program = build_pe([(b".text", 0x1000, b"\x90" * 0x200, CODE),
                                (b".more", 0x8000, b"\x90" * 0x200, WRITABLE_CODE),
                                (b".data", 0x9000, b"x" * 0x200, DATA)], wide, base=base,
                               directories={12: (0x8000, 16)})  # An IAT range alone does not identify written thunks.
            pe = PE.parse(program)
            self.assertFalse(same_program(program + b"old overlay", program + b"new overlay"))
            self.assertIsNone(changes_since_loading(program + b"old overlay", program + b"new overlay"))
            self.assertFalse(loaded_from(program, wrap_image(load(program) + b"extra", base, base + pe.entry_rva, wide)))
            for rva, data_only in ((0x8000, False), (0x9000, True), (0x1001, False)):
                with self.subTest(wide=wide, rva=hex(rva)):
                    image = bytearray(load(program))
                    image[rva] ^= 1
                    rebuilt = pe_at(image, mapped=True)[0]
                    wrapped = wrap_image(image, base, base + pe.entry_rva, wide)
                    self.assertEqual(repeats_loaded_image(program, pe, image), data_only)
                    self.assertEqual(changes_since_loading(program, rebuilt), 1 if data_only else None)
                    self.assertEqual(is_itself(rebuilt, "loaded image in memory", program), data_only)
                    self.assertEqual(loaded_from(program, wrapped), data_only)
                    self.assertFalse(same_program(program, rebuilt))
                    # Where only the emulator can have changed the bytes, a program may also have written over its spare code.
                    self.assertEqual(runs_the_same(program, rebuilt), rva != 0x1001)

    def test_files_and_loaded_images_are_told_apart(self):
        for wide in (False, True):
            program = build_pe([(b".text", 0x1000, b"\x90" * 0x300, CODE), (b".data", 0x2000, b"x" * 0x50, DATA)], wide)
            blob, size, layout = pe_at(b"junk" + program + b"tail", 4)
            self.assertEqual((blob, size, layout), (program, len(program), "file"))
            blob, _, layout = pe_at(load(program))
            self.assertEqual(layout, "loaded image")
            self.assertEqual(load(blob), load(program)[:0x7C] + load(blob)[0x7C:0x1000] + load(program)[0x1000:])

    def test_layout_is_decided_by_the_tables_when_the_first_section_does_not_move(self):
        # Some linkers place the first section at file offset 0x1000, where it also is in memory.
        resources = struct.pack("<IIIHH", 0, 0, 0, 0, 1) + bytes(0x100)
        program = bytearray(build_pe([(b".text", 0x1000, b"\x90" * 0x200, CODE), (b".bss", 0x2000, b"", DATA),
                                      (b".rsrc", 0x3000, resources, 0x40000040)], directories={2: (0x3000, 0x110)}))
        table = 0x58 + 224
        for index, offset in ((0, 0x1000), (2, 0x1200)):
            struct.pack_into("<I", program, table + 40 * index + 20, offset)
        program[0x400:0x400] = bytes(0xC00)
        self.assertEqual(pe_at(bytes(program))[2], "file")
        self.assertEqual(pe_at(load(bytes(program)))[2], "loaded image")

    def test_zero_filled_file_prefix_does_not_prove_loaded_layout(self):
        for wide in (False, True):
            program = build_pe([(b".text", 0x1000, bytes(0xC00) + b"x" * 0x2700, CODE),
                                (b".data", 0x5000, b"key" * 0x100, DATA)], wide, entry=0x1C00)
            padded = program.ljust(0x6000, b"\0")
            self.assertEqual(pe_at(padded)[1:], (len(program), "file"))
            mapped = load(program)
            self.assertEqual(pe_at(mapped)[2], "loaded image")
            for payload in (padded, mapped):
                initial = bytes(0x1000) + payload
                memory = SimpleNamespace(mem_read=lambda *_: initial)
                with tempfile.TemporaryDirectory() as folder:
                    self.assertEqual(carve_dynamic_payloads(memory, (), (), Path(folder),
                                                           others=[("inside the image", IMAGE_BASE, len(initial), initial)]), ([], 0))

    def test_nested_and_truncated_images_are_not_reported_twice(self):
        outer = build_pe([(b".text", 0x1000, b"\x90" * 16, CODE), (b".rsrc", 0x2000, PROGRAM, 0x40000040)])
        self.assertEqual([offset for offset, _, _ in find_pes(outer + PROGRAM)], [0, len(outer)])
        self.assertIsNone(pe_at(PROGRAM[:0x300]))
        self.assertEqual(image_identity(PROGRAM), image_identity(load(PROGRAM)))
        damaged = bytearray(PROGRAM)
        struct.pack_into("<I", damaged, 0x58 + 56, 0x40)  # An image smaller than its own headers.
        self.assertEqual(list(find_pes(b"junk" + damaged)), [])

    def test_wiped_signatures_come_back_only_for_consistent_headers(self):
        image = bytearray(load(PROGRAM))
        image[:2], image[0x40:0x44] = bytes(2), bytes(4)
        self.assertEqual(restore_signatures(bytes(image)), load(PROGRAM))
        image[0x58:0x5A] = b"\0\0"
        self.assertEqual(restore_signatures(bytes(image)), bytes(image))
        self.assertEqual(restore_signatures(noise(0x1000)), noise(0x1000))

    def test_memory_without_headers_keeps_its_addresses(self):
        for wide in (False, True):
            memory = bytes(0x1000) + noise(0x2345)
            program = PE.parse(wrap_image(memory, 0x20000000, 0x20001010, wide))
            self.assertEqual((program.image_base, program.entry_rva), (0x20000000, 0x1010))
            self.assertEqual(load(wrap_image(memory, 0x20000000, 0x20001010, wide))[0x1000:len(memory)], memory[0x1000:])
            code = PE.parse(wrap_image(noise(0x800), 0x20000000, 0x20000004, wide))
            self.assertEqual(code.image_base + code.entry_rva, 0x20000004)
        self.assertIsNone(wrap_image(memory, 0x20001000, 0x20002000, False))


class HiddenFileTests(unittest.TestCase):
    def test_guest_crypto_hashing_and_decompression_observe_the_same_deadline(self):
        context = HOST_DEADLINE.set(0)
        try:
            operations = (lambda: Aes(bytes(16)).crypt(bytes(16), encrypt=True),
                          lambda: Aes(bytes(16)).crypt(bytes(16)), lambda: Rc4(b"fixture").crypt(b"data"),
                          lambda: hash_guest(sha256(), None, 0x1000, 1), lambda: lznt1(b"\0\x30a", 16),
                          lambda: xpress(b"\0" * 5, 16), lambda: xpress_huffman(b"\0", 16))
            for operation in operations:
                with self.assertRaises(HostDeadline):
                    operation()
        finally:
            HOST_DEADLINE.reset(context)

    def test_repeating_and_counting_keys(self):
        padded = noise(0x111) + PROGRAM + noise(0x80)
        for key in (b"\x5a", b"key", b"sixteen byte key", noise(32)):
            stream = (key * len(PROGRAM))[:len(PROGRAM)]
            for name, encode in (("XOR", lambda a, b: a ^ b), ("ADD", lambda a, b: a + b & 0xFF)):
                with self.subTest(key=key, operation=name):
                    hidden = noise(0x111) + bytes(map(encode, PROGRAM, stream)) + noise(0x80)
                    offset, blob, method, found = next(find_encoded(hidden))
                    self.assertEqual((offset, blob, found), (0x111, PROGRAM, key))
                    self.assertIn(name, method)
        counting = bytes(value ^ (7 + 3 * index & 0xFF) for index, value in enumerate(PROGRAM))
        self.assertEqual(next(find_encoded(counting))[1], PROGRAM)
        self.assertEqual(list(find_encoded(padded)), [])
        self.assertEqual(list(find_encoded(noise(0x4000))), [])

    def test_compressed_and_text_forms(self):
        lines, digits = base64.encodebytes(PROGRAM), PROGRAM.hex().encode()
        for name, stored in (("zlib", zlib.compress(PROGRAM)), ("gzip", gzip.compress(PROGRAM)), ("Base64 text", lines),
                             ("Base64 text", base64.b64encode(PROGRAM).decode().encode("utf-16le")),
                             ("hexadecimal text", digits), ("hexadecimal text", digits.decode().encode("utf-16le"))):
            with self.subTest(name, start=stored[:4]):
                self.assertEqual([(blob, method) for _, blob, method in find_packed(b"\0\0" + stored + b"\0\0")],
                                 [(PROGRAM, name)])

    def test_lznt1(self):
        # The example from the LZNT1 section of the MS-XCA specification.
        packed = bytes.fromhex("38b08846232000204720410010a24701a045204400084501507900c045200524138805b4024a44ef0358028c0916014845"
                               "00be009e000401189000")
        self.assertEqual(lznt1(packed, 4096), b"F# F# G A A G F# E D D E F# F# E E F# F# G A A G F# E D D E F# E D D E E F# D E F# G F# D "
                                              b"E F# G F# E D E A F# F# G A A G F# E D D E F# E D D\0")
        for damaged in (packed[:20], b"\x05\x00" + packed[2:], b"\x02\xb0\x01\x00\x00"):  # The last one copies from nothing.
            with self.assertRaises(ValueError):
                lznt1(damaged, 4096)
        # Like Windows, it stops when the output is full, whatever follows.
        self.assertEqual(lznt1(packed + b"\xff\xff\xff", 20), lznt1(packed, 4096)[:20])

    def test_runs_that_repeat_a_record_give_it_once(self):
        details = {}
        runs = [(None, {"anti_checks": ["debugger", "sleep"]}), (None, {"anti_checks": ["debugger"]})]
        unpack_child._merge_evidence(details, runs)
        self.assertEqual(details["anti_checks"], ["debugger", "sleep"])

    def test_xpress(self):
        # The examples from the same specification.
        letters = b"abcdefghijklmnopqrstuvwxyz"
        self.assertEqual(xpress(bytes.fromhex("3f000000") + letters, 26), letters)
        self.assertEqual(xpress(bytes.fromhex("ffffff1f61626317000fff2601"), 1000), b"abc" * 100)
        table = bytearray(256)
        table[48:62], table[128] = bytes.fromhex("5055555555555555555555454404"), 4
        packed = bytes(table) + bytes.fromhex("d8523ed794115be9195ff9d67cdf8d0400000000")
        self.assertEqual(xpress_huffman(packed, 26), letters)
        table = bytearray(256)
        table[48:50], table[128], table[143] = b"\x30\x23", 2, 0x20
        self.assertEqual(xpress_huffman(bytes(table) + bytes.fromhex("a8dc0000ff2601"), 1000), b"abc" * 100)
        for decompress, damaged in ((xpress, b"\0\0\0\x80\x08\0"), (xpress, b"\0\0"), (xpress_huffman, packed[:262]),
                                    (xpress_huffman, bytes(300))):
            with self.assertRaises(ValueError):
                decompress(damaged, 1000)

    def test_windows_ciphers_match_published_vectors(self):
        self.assertEqual(Rc4(b"Key").crypt(b"Plaintext").hex(), "bbf316e8d940af0ad3")
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        for size, expected in ((16, "69c4e0d86a7b0430d8cdb78070b4c55a"), (32, "8ea2b7ca516745bfeafc49904b496089")):
            encrypted = Aes(bytes(range(size))).crypt(plain, encrypt=True)
            self.assertEqual(encrypted.hex(), expected)
            self.assertEqual(Aes(bytes(range(size))).crypt(encrypted), plain)


class SignsTests(unittest.TestCase):
    def test_packed_layouts_score_and_ordinary_programs_do_not(self):
        code = b"\x55\x8b\xec\x83\xec\x10\x8b\x45\x08" * 600
        ordinary = build_pe([(b".text", 0x1000, code, CODE), (b".data", 0x4000, b"text " * 900, DATA)])
        self.assertEqual(packing_signs(ordinary, PE.parse(ordinary), 60), (0, []))
        packed = build_pe([(b"a", 0x1000, b"", WRITABLE_CODE), (b"b", 0x8000, noise(0x9000), WRITABLE_CODE)], entry=0x8000)
        score, reasons = packing_signs(packed, PE.parse(packed), 3)
        self.assertGreaterEqual(score, 8)
        self.assertIn("First section has no data in the file", reasons)
        # Go stores its debug information compressed. The same label on random data is still a sign.
        text = noise(0x9000).hex().encode()
        for block, expected in ((zlib.compress(text), 0), (noise(0x9000), 3)):
            debug = build_pe([(b".text", 0x1000, code, CODE), (b".data", 0x4000, b"text " * 900, DATA),
                              (b"/19", 0x8000, b"ZLIB" + struct.pack(">Q", len(text)) + block, 0x42000040)])
            self.assertEqual(packing_signs(debug, PE.parse(debug), 60)[0], expected)

    def test_loaders_are_recognized_by_what_they_carry(self):
        code = (b".text", 0x1000, b"\x90" * 64, CODE)
        plain = build_pe([code, (b".data", 0x2000, b"text " * 4000, DATA)])
        self.assertEqual(loader_signs(plain, PE.parse(plain), {}), [])
        identifiers = b"".join(noise(11, seed) + b"\0\xaa\0\xbd\xce" for seed in range(2000))
        table = build_pe([code, (b".rdata", 0x2000, identifiers, 0x40000040)])
        self.assertEqual(loader_signs(table, PE.parse(table), {}), [])
        powers = b"".join((5 ** n << 1200 >> (5 ** n << 1200).bit_length() - 128).to_bytes(16, "little") for n in range(600))
        checksums = []
        for value in range(256):
            for _ in range(8):
                value = value >> 1 ^ (0xEDB88320 if value & 1 else 0)
            checksums.append(value)
        slices = [checksums]
        for _ in range(11):
            slices.append([value >> 8 ^ checksums[value & 0xFF] for value in slices[-1]])
        numbers = powers + struct.pack("<3072I", *(value for part in slices for value in part))
        constants = build_pe([code, (b".rdata", 0x2000, numbers, 0x40000040)])
        self.assertEqual(loader_signs(constants, PE.parse(constants), {}), [])
        signature = struct.pack("<IHH", 0x3000, 0x200, 2) + b"\x30\x82" + noise(0x2FF6)
        self.assertEqual(loader_signs(plain + signature, PE.parse(plain), {}), [])
        carrying = build_pe([code, (b".data", 0x2000, noise(0x6000), DATA)])
        self.assertIn(".data", loader_signs(carrying, PE.parse(carrying), {})[0])
        appended = plain + noise(0x3000)
        self.assertIn("appended", loader_signs(appended, PE.parse(appended), {})[0])
        self.assertEqual(loader_signs(plain + b"PK\x03\x04" + noise(0x3000), PE.parse(plain), {}), [])
        self.assertIn("another process", loader_signs(plain, PE.parse(plain),
                                                      {"kernel32.dll": ["WriteProcessMemory", "ResumeThread"]})[0])

    def test_encrypted_net_resources_stand_out_from_media(self):
        container = b"\xce\xca\xef\xbe" + bytes(200)
        for blob, expected in ((noise(5000), True), (b"\x89PNG\r\n" + noise(5000), False), (b"text " * 1000, False),
                               (container + noise(0x3000), True), (container + b"\x89PNG\r\n" + noise(0x3000), False)):
            with self.subTest(blob[:8]):
                self.assertEqual(encoded_managed_resource(blob), expected)

    def test_header_rules_that_packers_bend(self):
        # A section without a file pointer has no data in the file, whatever size it states.
        program = bytearray(PROGRAM)
        struct.pack_into("<II", program, 0x58 + 224 + 40 + 16, 0x4000, 0)
        self.assertEqual(PE.parse(bytes(program)).sections[1].raw_size, 0)
        for position, value in ((0x3C, 0x7FFFFFFF), (0x46, 0), (0x58, 0x107), (0x58 + 224 + 16, 0x7FFFFFF0)):
            with self.subTest(position=position), self.assertRaises(FormatError):
                broken = bytearray(PROGRAM)
                struct.pack_into("<H" if position in (0x46, 0x58) else "<I", broken, position, value)
                PE.parse(bytes(broken))


class DotNetTests(unittest.TestCase):
    def assembly(self, resources, heap_sizes=0):
        """A .NET image with nothing in it but named resources."""
        names, rows, blobs = b"\0", b"", b""
        for name, data in resources.items():
            rows += struct.pack("<IIHH", len(blobs), 1, len(names), 0)
            names += name.encode() + b"\0"
            blobs += struct.pack("<I", len(data)) + data
            blobs += bytes(-len(blobs) % 8)
        names += bytes(-len(names) % 4)
        counts = struct.pack("<I", len(resources)) + bytes(4 if heap_sizes & 0x40 else 0)
        tables = struct.pack("<IBBBBQQ", 0, 2, 0, heap_sizes, 1, 1 << 0x28, 0) + counts + rows
        tables += bytes(-len(tables) % 4)
        start = 32 + 12 + 20
        metadata = (b"BSJB" + struct.pack("<HHII", 1, 1, 0, 12) + b"v4.0.30319\0\0" + struct.pack("<HH", 0, 2) +
                    struct.pack("<II4s", start, len(tables), b"#~") +
                    struct.pack("<II12s", start + len(tables), len(names), b"#Strings"))
        self.assertEqual(len(metadata), start)
        metadata += tables + names
        header = struct.pack("<IHHIIIIII", 72, 2, 5, 0x1000 + 72, len(metadata), 1, 0, 0x1000 + 72 + len(metadata), len(blobs))
        return build_pe([(b".text", 0x1000, header.ljust(72, b"\0") + metadata + blobs, CODE)], directories={14: (0x1000, 72)})

    def test_resources_are_inflated_or_reported_as_encrypted(self):
        packer = zlib.compressobj(9, zlib.DEFLATED, -15)
        program = PROGRAM + noise(3000)
        data = self.assembly({"program": packer.compress(program) + packer.flush(), "secret": noise(4000),
                              "picture": b"\x89PNG\r\n" + noise(4000), "text": b"hello " * 900})
        with tempfile.TemporaryDirectory() as folder:
            found = inspect_dotnet(data, PE.parse(data), stage=Path(folder))
            self.assertEqual([Path(folder, item["path"]).read_bytes() for item in found["inflated"]], [program])
        self.assertEqual([item["name"] for item in found["manifest_resources"] if item.get("encoded")], ["secret"])

    def test_the_extra_field_of_the_table_header_does_not_move_the_rows(self):
        data = self.assembly({"first": b"x", "second": b"y"}, heap_sizes=0x40)
        found = inspect_dotnet(data, PE.parse(data))
        self.assertEqual([item["name"] for item in found["manifest_resources"]], ["first", "second"])
        self.assertEqual(inspect_dotnet(data, PE.parse(data), warnings=[], deadline=0)["resources_omitted"], 2)

    def test_native_clr_entry_is_reported_as_an_rva(self):
        data = bytearray(self.assembly({}))
        struct.pack_into("<II", data, 0x410, 0x10, 0x1100)
        found = inspect_dotnet(data, PE.parse(data))
        self.assertEqual(found["native_entry_point_rva"], 0x1100)
        self.assertNotIn("entry_point_token", found)

    def test_a_string_index_cannot_escape_the_metadata_heap(self):
        data = bytearray(self.assembly({"original": b"x"}))
        struct.pack_into("<H", data, 0x400 + 72 + 64 + 28 + 8, 12)
        start = 0x400 + 72 + 64 + 40 + 12
        data[start:start + 11] = b"unexpected\0"
        found = inspect_dotnet(data, PE.parse(data))
        self.assertEqual(found["manifest_resources"][0]["name"], "")


class ImportTests(unittest.TestCase):
    APIS = {0x7000_0000 + 16 * i: ("kernel32.dll", name) for i, name in
            enumerate(("ReadFile", "WriteFile", "Sleep", "CloseHandle", "GetTickCount", "ExitProcess"))}

    def program(self, slots, extra=b""):
        """A program whose code calls through a pointer table at 0x2000."""
        code = b"".join(b"\xff\x15" + struct.pack("<I", IMAGE_BASE + 0x2000 + 4 * i) for i in range(len(slots)))
        table = b"".join(struct.pack("<I", value) for value in slots) + bytes(8)
        return build_pe([(b".text", 0x1000, code + b"\xc3", CODE), (b".data", 0x2000, table.ljust(0x100, b"\0") + extra, DATA)])

    def rebuild(self, data, **options):
        blob, details = rebuild_with_imports(load(data), PE.parse(data), 0x1000, self.APIS, original=data, **options)
        names = [str(name) for functions in parse_pe_imports(blob, PE.parse(blob)).values() for name in functions]
        return names, details

    def test_resolved_pointers_become_a_new_import_table(self):
        names, details = self.rebuild(self.program(list(self.APIS)))
        self.assertEqual(names, [name for _, name in self.APIS.values()])
        self.assertEqual((details["entries"], details["source"]), (6, "resolved API pointers"))

    def test_import_rebuild_advertises_a_previously_undeclared_directory(self):
        data = bytearray(self.program(list(self.APIS)))
        struct.pack_into("<I", data, 0x58 + 92, 0)
        found, details = self.rebuild(bytes(data))
        self.assertEqual(found, [name for _, name in self.APIS.values()])
        self.assertEqual(details["entries"], 6)

        compact = bytearray(build_pe([(b".tiny", 0x200, b"\0", DATA), (b".text", 0x1000, data[0x400:0x600], CODE),
                                      (b".data", 0x2000, data[0x600:], DATA), (b".last", 0x3000, b"\0", DATA)]))
        # The short header cannot grow to the standard size before the first section.
        struct.pack_into("<H", compact, 0x40 + 20, 96)
        struct.pack_into("<I", compact, 0x58 + 92, 0)
        compact[0x58 + 96:0x58 + 96 + 160] = compact[0x58 + 224:0x58 + 224 + 160]
        found, details = self.rebuild(bytes(compact))
        self.assertEqual((found, details["entries"], details["source"]), ([], 0, "no room for an import directory header"))

    def test_data_that_looks_like_an_address_is_left_alone(self):
        apis = list(self.APIS)
        text = struct.pack("<II", apis[3], apis[4])  # Nothing refers to these, and there are only two.
        data = self.program(apis[:3], b"left" + text + b"right")
        blob, details = rebuild_with_imports(load(data), PE.parse(data), 0x1000, self.APIS, original=data)
        self.assertEqual(details["entries"], 3)
        self.assertIn(b"left" + text + b"right", blob)

    def test_redirected_pointers_are_traced(self):
        apis = list(self.APIS)
        slots = [apis[0], 0x500000, apis[2], apis[3], 0x500010, apis[5]]
        names, details = self.rebuild(self.program(slots), trace={0x500000: apis[1]}.get,
                                      trace_exit={0x500010: apis[4]}.get)
        self.assertEqual(names, [name for _, name in self.APIS.values()])
        self.assertEqual(details["redirected"], 2)

    def test_original_table_without_lookup_entries_is_kept(self):
        # The slots themselves name the functions, as in a program that Windows has not bound yet.
        names = ["ReadFile", "WriteFile", "Sleep", "CloseHandle", "GetTickCount", "ExitProcess", "HeapAlloc", "HeapFree"]
        strings, slots = b"", []
        for name in names:
            slots.append(0x2180 + len(strings))
            strings += b"\0\0" + name.encode() + b"\0"
        table = struct.pack("<5I", 0, 0, 0, 0x2180 + len(strings), 0x2000).ljust(0x80, b"\0")
        found, details = self.rebuild(self.program(slots, table + strings + b"KERNEL32.dll\0"))
        self.assertEqual((found, details["source"]), (names, "original import directory"))

    def test_functions_missing_from_the_original_table_are_added(self):
        apis = list(self.APIS)
        names, strings, lookups = [name for _, name in self.APIS.values()], b"", b""
        for name in names[:4]:
            lookups += struct.pack("<I", 0x21A0 + len(strings))
            strings += b"\0\0" + name.encode() + b"\0"
        table = struct.pack("<5I", 0x2180, 0, 0, 0x21A0 + len(strings), 0x2000).ljust(0x80, b"\0") + lookups.ljust(0x20, b"\0")
        data = self.program([*apis[:4], 0, *apis[4:]], table + strings + b"KERNEL32.dll\0")
        code, rest = data[0x400:0x418], data[0x418:0x42A]  # The missing functions may be used in another section only.
        split = build_pe([(b".text", 0x1000, code, CODE), (b".data", 0x2000, data[0x600:], DATA), (b".more", 0x3000, rest, CODE)])
        for program in (data, split):
            found, details = self.rebuild(program)
            self.assertEqual((found, details["source"]), (names, "original import directory and resolved API pointers"))


class LimitTests(unittest.TestCase):
    def test_output_limit_keeps_the_started_program_before_diagnostics(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            payloads = [{"path": "decoy", "kind": "pe", "origin": ""}, {"path": "started", "kind": "pe", "started": True}]
            for name in ("decoy", "started", "unpacked.bin", "backend.log"):
                (path / name).write_bytes(b"data")
            artifacts = [{"name": "unpacked.bin"}]
            warnings = []
            unpack.fit_emulator_output(path, payloads, artifacts, 4, 1, warnings)
            self.assertEqual([item.name for item in path.iterdir()], ["started"])
            self.assertFalse(payloads[0]["retained"])
            self.assertFalse(artifacts)
            self.assertIn("backend.log", warnings[0])

    def test_an_image_without_a_rebuilt_file_comes_before_plain_files(self):
        for only_image, kept in ((True, "unpacked.bin"), (False, "assets.dat")):
            with tempfile.TemporaryDirectory() as folder:
                for name in ("assets.dat", "unpacked.bin"):
                    (Path(folder) / name).write_bytes(b"data")
                payloads = [{"path": "assets.dat", "kind": "file", "origin": WRITTEN_TO + "assets.dat"}]
                unpack.fit_emulator_output(Path(folder), payloads, [], 4, 9, [], only_image)
                self.assertEqual([item.name for item in Path(folder).iterdir()], [kept])

    def test_programs_without_signs_leave_time_for_packed_ones(self):
        clock = EmulationTime(85, follow=True)
        self.assertEqual((clock.allow(False, True), clock.allow(True, False)), (unpack.MAX_EMULATION, unpack.PROBE_SECONDS))
        clock.probed(unpack.MAX_PROBING)
        self.assertEqual((clock.allow(True, True), clock.allow(True, False)), (unpack.MAX_EMULATION, 0))
        self.assertEqual(EmulationTime(1, follow=True).allow(True, True), 0)
        self.assertEqual((clock.reading(20), EmulationTime(-60, follow=True).reading(20)), (20, 1))

    def test_output_that_does_not_fit_is_described_and_counted(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Output(Path(folder), 1000, 2)
            self.assertEqual(output.save("a/one.bin", bytes(600))["path"], "a/one.bin")
            row = output.save("a/two.bin", bytes(600))
            self.assertEqual((row["retained"], row["size"], "path" in row, output.left_out), (False, 600, False, 1))
            self.assertEqual((output.left(), [p.name for p in Path(folder, "a").iterdir()]), (400, ["one.bin"]))
            full = Output(Path(folder, "files"), 100, 1)
            self.assertEqual(full.save("first", b"ab")["path"], "first")
            self.assertFalse(full.save("second", b"c")["retained"])
            self.assertEqual((full.left_out, [p.name for p in full.folder.iterdir()]), (1, ["first"]))


class LayerTests(unittest.TestCase):
    def test_legacy_tar_name_keeps_its_report_and_other_members(self):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w", format=tarfile.USTAR_FORMAT, encoding="cp1252") as tar:
            for name, data in (("café.txt", b"hello"), ("notes.txt", b"notes")):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, output = root / "legacy.tar", root / "out"
            source.write_bytes(archive.getvalue())
            with patch("sys.argv", ["unpack.py", str(source), "--unpack-only", "--recursive", "-o", str(output)]), \
                    patch("unpack.host_allowed", return_value=True):
                self.assertEqual(unpack.main(), 0)
            report = json.loads((output / "report.json").read_text(encoding="utf-8"))
            self.assertEqual([(output / item["path"]).read_bytes() for item in report["layers"][1:]], [b"hello", b"notes"])
            self.assertIn(r"caf\udce9.txt", (output / "summary.md").read_text(encoding="utf-8"))

    def walker(self, *layers):
        walker = LayerWalker(None, SimpleNamespace(max_output=1, time_limit=1, recursive=True, max_depth=8), None)
        for index, (parent, status, more) in enumerate(layers):
            walker.layers.append({"id": index, "parent": parent, "format": "pe", "status": status, "path": f"layers/{index}",
                                  "name": f"layer {index}", "size": index, "sha256": str(index), "executable": True, **more})
        return walker

    def test_final_result_follows_packers_and_loaders(self):
        inner = {"path": "pe/0002/images/rebuilt.exe", "size": 9, "sha256": "9"}
        walker = self.walker((None, "sections-recovered", {}), (0, "payload-extracted", {"origin": REPACKED}),
                             (1, "sections-recovered", {"result": inner, "run": "started"}), (2, "inspected", {}))
        self.assertEqual(walker.final_result(), {"layer": 2, "status": "sections-recovered", **inner})
        self.assertIsNone(self.walker((None, "inspected", {}), (0, "inspected", {"origin": "section .rsrc"})).final_result())
        helper = self.walker((None, "sections-recovered", {}), (0, "payload-extracted", {"origin": REPACKED}),
                             (1, "inspected", {"run": "released"}))
        self.assertEqual(helper.final_result()["layer"], 1)
        # Both runs started one file, with other arguments.
        again = self.walker((None, "sections-recovered", {}), (0, "payload-extracted", {"origin": REPACKED, "run": "started"}),
                            *[(at, "inspected", {"run": "started", "sha256": "child"}) for at in (0, 1)])
        self.assertEqual((again.final_result()["layer"], "uncertain" in again.final_result()), (3, False))
        # Only the one that the packed form started, with its own arguments, went on to another program.
        inside = (2, "inspected", {"run": "started"})
        further = self.walker(*[(layer["parent"], "payload-extracted", layer) for layer in again.layers], inside)
        self.assertEqual((further.final_result()["layer"], "uncertain" in further.final_result()), (4, False))
        # The packed form also started a library. That stays known when the unpacked form does nothing.
        packed = (None, "sections-recovered", {}), (0, "inspected", {"origin": REPACKED, "run": "started"})
        library = self.walker(*packed, (0, "inspected", {"run": "started", "dll": True}))
        self.assertEqual(library.final_result()["layer"], 2)
        damaged = self.walker((None, "decoded", {"format": "zip"}), (0, "invalid", {}))
        self.assertIsNone(damaged.final_result())

    def test_what_a_reopened_program_did_goes_to_the_file_it_came_from(self):
        """The layer of an unpacked program that holds nothing more is dropped, but not what the emulator saw there."""
        seen = [{"what": "Started a program", "detail": detail} for detail in ("a.exe", "b.exe")]

        def recover(data, name, opts, output, clock, *, found, reopened, **_):
            if not reopened:
                found.append(Payload("rebuilt.exe", REPACKED, PROGRAM + b"inner", "started", None, None))
            else:
                output.dropped.append("digest of a file that did not fit")
            return {"format": "pe", "input": {"name": str(name)}, "status": "inspected", "warnings": [], "layers": [],
                    "actions": seen[:1] if not reopened else seen}

        opts = SimpleNamespace(recursive=True, max_output=16, max_depth=6, time_limit=60, libarchive=None)
        with tempfile.TemporaryDirectory() as folder, patch.object(unpack, "recover_pe", side_effect=recover):
            stage = Path(folder)
            (stage / "layers").mkdir()
            walker = LayerWalker(stage, opts, None)
            entry = walker.visit(PROGRAM, "a.exe", None, 0)
            room = walker.output_left
            report = json.loads((stage / entry["pe_report"]).read_text(encoding="utf-8"))
            used = sum(path.stat().st_size for path in stage.rglob("*") if path.is_file())
        self.assertEqual((len(walker.layers), report["actions"]), (1, seen))
        self.assertEqual([(layer, lost[0]) for layer, (lost,) in walker.lost.items()], [(0, "digest of a file that did not fit")])
        self.assertLessEqual(room, LayerWalker(None, opts, None).output_left - used)

    def test_the_network_log_of_a_reopened_program_is_kept(self):
        def recover(data, name, opts, output, clock, *, found, reopened, **_):
            hosts = [f"host{number}.example" for number in range(40)] if reopened else ["first.example"]
            events = [{"api": "connect", "host": host, "sequence": number} for number, host in enumerate(hosts, 1)]
            log = output.folder / unpack.NETWORK_LOG
            log.parent.mkdir(parents=True)
            saved = unpack_network.write_merged(log.parent, [{"events": events, "dropped_events": 0}])
            if not reopened:
                found.append(Payload("rebuilt.exe", REPACKED, PROGRAM + b"inner", "started", None, None))
            report = {"format": "pe", "input": {"name": str(name)}, "status": "inspected", "warnings": [], "layers": [],
                      "backends": [{"backend": "unicorn", "status": "completed", "artifacts": [saved]}],
                      "network": unpack.network_record(output.folder)}
            return {**report, "actions": unpack_describe.actions(report)}

        opts = SimpleNamespace(recursive=True, max_output=16, max_depth=6, time_limit=60, libarchive=None)
        with tempfile.TemporaryDirectory() as folder, patch.object(unpack, "recover_pe", side_effect=recover):
            stage = Path(folder)
            (stage / "layers").mkdir()
            walker = LayerWalker(stage, opts, None)
            entry = walker.visit(PROGRAM, "a.exe", None, 0)
            place = (stage / entry["pe_report"]).parent
            report = json.loads((place / "report.json").read_text(encoding="utf-8"))
            log = (place / report["network"]["path"]).read_bytes()
        self.assertEqual(len(walker.layers), 1)
        self.assertEqual([(event["run"], event["host"]) for event in json.loads(log)["events"]][:2],
                         [(1, "first.example"), (2, "host0.example")])
        self.assertEqual({report["network"]["sha256"], report["backends"][0]["artifacts"][0]["sha256"]}, {sha256(log).hexdigest()})
        self.assertEqual([item["detail"] for item in report["actions"][::32]],
                         ["first.example", "Peelback lists 9 more places only in network.json"])

    def test_the_network_record_tells_attempts_from_preparations(self):
        names = ["WinHttpConnect", "WinHttpOpenRequest", "WinHttpCloseHandle"]
        events = [{"api": f"winhttp.dll!{name}", "host": "Only.test", **({"url": "http://Only.test/a"} if number else {})}
                  for number, name in enumerate(names)]
        events += [{"api": f"winhttp.dll!{name}", "host": "sent.test", "url": "http://sent.test/b"}
                   for name in ("WinHttpOpenRequest", "WinHttpSendRequest")]
        events += [{"api": "wininet.dll!InternetConnectA", "host": "ftp.test", "service": "ftp"},
                   {"api": "wininet.dll!InternetConnectA", "host": "web.test"}]
        events += [{"api": "urlmon.dll!URLDownloadToFileA", "url": "http://get.test/", "file": f"C:\\{number}"} for number in range(33)]
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / unpack.NETWORK_LOG
            log.parent.mkdir(parents=True)
            unpack_network.write_merged(log.parent, [{"events": events, "dropped_events": 0}])
            network = unpack.network_record(Path(folder))
        self.assertEqual(network["destinations"], ["http://sent.test/b", "ftp.test", "http://get.test/"])
        self.assertEqual(network["prepared"], ["http://Only.test/a", "web.test"])
        said = [(item["what"], item["detail"]) for item in unpack_describe.actions({"network": network})]
        self.assertEqual(said[32:], [
            ("Tried to reach", "http://sent.test/b"), ("Tried to reach", "ftp.test"),
            ("Prepared to contact, but sent nothing", "http://Only.test/a"), ("Prepared to contact, but sent nothing", "web.test"),
            ("This list is not complete", "Peelback lists 1 more download only in network.json")])
        # An event that was not recorded may be the request.
        said = unpack_describe.network_actions({"network": {"prepared": ["web.test"], "dropped_events": 1}})
        self.assertEqual(said[0], {"what": "Prepared to contact", "detail": "web.test"})

    def test_many_copies_of_one_program_hide_no_other(self):
        found = [(None, b"", {"sha256": name}) for name in ["same"] * 600 + ["other"]]
        listed = [item[2] for item in unpack.different(found, [])]
        self.assertEqual(Counter(item["sha256"] for item in listed), {"same": 4, "other": 1})
        self.assertEqual(listed[0]["places_left_out"], 596)
        warnings = []
        self.assertEqual(len(list(unpack.different([(None, b"", {"sha256": number}) for number in range(600)], warnings))), 512)
        self.assertEqual(len(warnings), 1)
        other = build_pe([(b".text", 0x1000, b"\x31\xc0\xc3" + b"other" * 9, CODE)])
        key = bytes(range(1, 8))
        hide = lambda data: bytes(value ^ key[index % len(key)] for index, value in enumerate(data))
        for store in (gzip.compress, zlib.compress, base64.b64encode, hide):
            data = b"\1".join([*[store(PROGRAM)] * 20, store(other)]) + b"\1"
            budget = Budget()
            found = {item[2]["sha256"] for item in unpack.encoded_candidates([unpack.Region("", 0, data, "file", 0)], budget)}
            self.assertLessEqual({sha256(blob).hexdigest() for blob in (PROGRAM, other)}, found, store)
            self.assertFalse(budget.full)
        appended = [item.data for item in unpack.overlay_payloads(b"\1" * 64 + PROGRAM * 30 + other, "", Budget())]
        self.assertEqual([appended.count(PROGRAM), appended.count(other)], [1, 1])
        with patch("unpack_carve.MAX_PLACES", 20):
            list(unpack.overlay_payloads(b"\1" * 64 + PROGRAM * 30 + other, "", budget := Budget()))
        self.assertTrue(budget.full)

    def test_a_layer_that_may_be_set_to_run_later_says_so(self):
        walker = self.walker((None, "decoded", {"format": "zip", "depth": 0}))
        way = Launch("C:\\a.exe", "a.exe", run=None, uncertain=True, later=True, how="Scheduled task")
        with patch.object(walker, "analyze_pe"), tempfile.TemporaryDirectory() as folder:
            walker.stage = Path(folder)
            (walker.stage / "layers").mkdir()
            entry = walker.visit(PROGRAM, "a.exe", 0, 1, start=Start(PROGRAM, way, {}))
        self.assertEqual([(item["run"], item["uncertain"]) for item in entry["launches"]], [("scheduled", True)])

    def test_reusing_a_result_at_the_launch_context_limit_is_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            walker = self.walker((None, "decoded", {"format": "zip", "depth": 0}))
            walker.stage = Path(folder)
            with patch.object(walker, "analyze_pe") as analyze, patch.object(unpack, "MAX_STARTS", 1):
                first, second = [walker.visit(PROGRAM, name, 0, 1, start=Start.archive_member(PROGRAM, Start.archive_path(name), {}))
                                 for name in ("first.exe", "second.exe")]
        analyze.assert_called_once()
        self.assertEqual(second["duplicate_of"], first["id"])
        self.assertIn("launch-context limit", second["reason"])

    def test_a_decoded_program_keeps_its_place_in_the_archive(self):
        """Copies packed with UPX in two folders find different files next to them, also once they are decoded."""
        walker = self.walker((None, "decoded", {"format": "zip", "depth": 0}), *[(0, "decoded", {"format": "upx", "depth": 1})] * 2)
        paths = [Start.archive_path(f"{folder}/main.exe") for folder in "ab"]
        with patch.object(walker, "analyze_pe") as analyze, tempfile.TemporaryDirectory() as folder:
            walker.stage = Path(folder)
            (walker.stage / "layers").mkdir()
            for parent, path in ((1, paths[0]), (2, paths[1]), (2, paths[1])):
                walker.visit(PROGRAM, "main.exe", parent, 2, start=Start.archive_member(b"packed", path, {}).of(PROGRAM))
        self.assertEqual([call.args[3].program for call in analyze.call_args_list], paths)

    def test_final_result_is_what_the_loader_started(self):
        loader = (None, "payload-extracted", {})
        decoy, program = (0, "inspected", {"run": "released"}), (0, "inspected", {"run": "started"})
        found = self.walker(loader, decoy, program, decoy).final_result()
        self.assertEqual((found["layer"], "uncertain" in found), (2, False))
        self.assertTrue(self.walker(loader, decoy, decoy).final_result()["uncertain"])
        compressed = (0, "decoded", {"run": "started", "format": "upx"})
        self.assertEqual(self.walker(loader, decoy, compressed, (2, "inspected", {})).final_result()["layer"], 3)

    def test_final_result_weighs_what_a_limit_left_out(self):
        loader = (None, "payload-extracted", {})
        helper = (0, "inspected", {"run": "released"})
        walker = self.walker(loader, helper, (0, "partial", {"run": "started", "reason": unpack.LAYER_LIMIT}))
        del walker.layers[2]["path"]
        self.assertEqual(walker.final_result()["layer"], 1)
        self.assertIn("that was started", walker.final_note)
        walker = self.walker(loader, (0, "inspected", {"run": "started"}))
        walker.lose(0, "other", "released")
        self.assertEqual((walker.final_result()["layer"], walker.final_note), (1, None))
        walker = self.walker(loader)
        walker.lose(0, "other", "scheduled")
        self.assertIsNone(walker.final_result())
        self.assertIn("may be missing", walker.final_note)
        for kind, missing in (("pe", False), ("zip", True)):  # Only of an archive any part can be the program.
            walker = self.walker((None, "partial", {"format": kind}))
            walker.lose(0)
            self.assertIsNone(walker.final_result())
            self.assertEqual(bool(walker.final_note), missing, kind)

    def test_an_archive_with_several_programs_says_that_none_is_chosen(self):
        archive, inner = (None, "decoded", {"format": "zip"}), (0, "decoded", {"format": "zip"})
        walker = self.walker(archive, (0, "inspected", {}), (0, "inspected", {}))
        del walker.layers[0]["executable"]
        self.assertIsNone(walker.final_result())
        self.assertIn("holds 2 programs", walker.final_note)
        walker = self.walker(archive, inner, inner, (1, "inspected", {}), (2, "duplicate", {"duplicate_of": 3}))
        for layer in walker.layers[:3]:
            del layer["executable"]
        self.assertEqual((walker.final_result()["layer"], walker.final_note), (3, None))
        # A copy that lies next to other files can release a program that the first one does not.
        copies = (1, "inspected", {"sha256": "copy"}), (2, "payload-extracted", {"sha256": "copy"})
        for kind, extra in (("zip", {}), ("pe", {"origin": "file in the PyInstaller archive"})):
            walker = self.walker((None, "inspected", {"format": kind}), *[(0, "decoded", {"format": "zip", **extra})] * 2, *copies,
                                 (4, "inspected", {"run": "started"}))
            for layer in walker.layers[kind == "pe":3]:
                del layer["executable"]
            self.assertEqual((walker.final_result()["layer"], walker.final_note), (5, None), kind)
        # What was seen to start counts more than what only lies there, wherever it comes in the archive.
        for first, second, layer, uncertain in (("released", "started", 6, False), ("started", "released", 5, False),
                                                ("started", "started", 5, True)):
            walker = self.walker((None, "decoded", {"format": "zip"}), inner, inner,
                                 *[(at, "payload-extracted", {"sha256": "copy"}) for at in (1, 2)],
                                 *[(at, "inspected", {"run": run}) for at, run in ((3, first), (4, second))])
            for item in walker.layers[:3]:
                del item["executable"]
            found = walker.final_result()
            self.assertEqual((found["layer"], "uncertain" in found), (layer, uncertain))
        both = [(at, "inspected", {"run": run, "sha256": name}) for at, name, run in
                ((3, "A", "started"), (3, "B", "released"), (4, "A", "released"), (4, "B", "started"))]
        walker = self.walker((None, "decoded", {"format": "zip"}), inner, inner,
                             *[(at, "payload-extracted", {"sha256": "copy"}) for at in (1, 2)], *both)
        for item in walker.layers[:3]:
            del item["executable"]
        self.assertTrue(walker.final_result()["uncertain"])
        # Each copy started another program. That one of them also wrote a file does not settle it.
        helper = (4, "inspected", {"run": "released", "sha256": "helper"})
        started = [(at, "inspected", {"run": "started", "sha256": name}) for at, name in ((3, "A"), (4, "B"))]
        copies = [(at, "payload-extracted", {"sha256": "copy"}) for at in (1, 2)]
        walker = self.walker((None, "decoded", {"format": "zip"}), inner, inner, *copies, *started, helper)
        for item in walker.layers[:3]:
            del item["executable"]
        found = walker.final_result()
        self.assertEqual((found["layer"], found["uncertain"]), (5, True))
        # What the unpacked copy did counts, and not that it was unpacked.
        unpacked = [(at, "payload-extracted", {"origin": REPACKED, "run": "started", "sha256": "unpacked"}) for at in (3, 4)]
        children = [(at, "inspected", {"run": run, "sha256": name}) for at, run, name in
                    ((5, "released", "A"), (5, "released", "B"), (6, "started", "C"))]
        walker = self.walker((None, "decoded", {"format": "zip"}), inner, inner, *copies, *unpacked, *children)
        for item in walker.layers[:3]:
            del item["executable"]
        found = walker.final_result()
        self.assertEqual((found["layer"], "uncertain" in found), (9, False))

    def test_the_copy_that_was_unpacked_is_the_result(self):
        inner, rebuilt = (0, "decoded", {"format": "zip"}), {"path": "rebuilt.exe", "size": 9, "sha256": "9"}
        for first, second, layer in (({"still_packed": True}, {"result": rebuilt}, 4), ({"result": rebuilt}, {}, 3), ({}, {}, 3)):
            walker = self.walker((None, "decoded", {"format": "zip"}), inner, inner,
                                 *[(at, "sections-recovered", {"sha256": "copy", **more}) for at, more in ((1, first), (2, second))])
            for item in walker.layers[:3]:
                del item["executable"]
            found = walker.final_result()
            self.assertEqual((found["layer"], "still_packed" in found, "uncertain" in found), (layer, False, False))

    def test_only_programs_on_the_way_count_for_a_copy(self):
        inner = (0, "decoded", {"format": "zip"})
        walker = self.walker((None, "decoded", {"format": "zip"}), inner, inner, (1, "inspected", {"sha256": "copy"}),
                             (2, "payload-extracted", {"sha256": "copy"}), (3, "payload-extracted", {"origin": "section .rsrc"}),
                             (5, "inspected", {"run": "started"}), (5, "inspected", {"run": "started"}), (4, "inspected", {"run": "started"}))
        for item in walker.layers[:3]:
            del item["executable"]
        found = walker.final_result()
        self.assertEqual((found["layer"], "uncertain" in found), (8, False))
        # Both copies start the same loader. What that one does next to other files decides.
        for runs, layer, uncertain in ((("released", "scheduled"), 8, False), (("scheduled", "released"), 7, False),
                                       (("scheduled", "scheduled"), 7, True)):
            walker = self.walker((None, "decoded", {"format": "zip"}), inner, inner,
                                 *[(at, "payload-extracted", {"sha256": "copy"}) for at in (1, 2)],
                                 *[(at, "payload-extracted", {"sha256": "loader", "run": "started"}) for at in (3, 4)],
                                 *[(at, "inspected", {"run": run}) for at, run in zip((5, 6), runs)])
            for item in walker.layers[:3]:
                del item["executable"]
            found = walker.final_result()
            self.assertEqual((found["layer"], "uncertain" in found), (layer, uncertain), runs)

    def test_archives_that_share_their_contents_are_followed_once(self):
        layers, last = [(None, "decoded", {"format": "zip"})], [0]
        for level in range(12):
            first = len(layers)
            layers += [(last[0], "decoded", {"format": "zip"}) for _ in range(4)]
            layers += [(parent, "duplicate", {"format": "zip", "duplicate_of": first + number})
                       for parent in last[1:] for number in range(4)]
            last = range(first, first + 4)
        layers += [(last[0], "inspected", {})] + [(parent, "duplicate", {"duplicate_of": len(layers)}) for parent in last[1:]]
        walker = self.walker(*layers)
        for item in walker.layers:
            if item["format"] == "zip":
                del item["executable"]
        started = time.monotonic()
        self.assertIsNotNone(walker.final_result())
        self.assertLess(time.monotonic() - started, 5)

    def test_a_bundled_library_alone_is_not_the_main_program(self):
        walker = self.walker((None, "decoded", {"format": "dotnet-bundle"}), (0, "extracted", {"dll": True}))
        self.assertIsNone(walker.final_result())

    def test_final_result_survives_a_file_that_contains_itself(self):
        walker = self.walker((None, "payload-extracted", {}), (0, "payload-extracted", {}), (1, "duplicate", {"duplicate_of": 0}))
        self.assertEqual(walker.final_result()["layer"], 1)
        self.assertIn("lead back to each other", walker.final_note)
        started = {"run": "started"}
        # The packed program starts a changed copy of itself, which unpacks to the same program.
        walker = self.walker((None, "sections-recovered", {}), (0, "sections-recovered", {**started, "unpacked": True}),
                             (1, "payload-extracted", {**started, "origin": REPACKED, "sha256": "plain"}), (2, "inspected", started),
                             (0, "duplicate", {**started, "origin": REPACKED, "duplicate_of": 2, "sha256": "plain"}))
        found = walker.final_result()
        self.assertEqual((found["layer"], "uncertain" in found, walker.final_note), (3, False, None))

    def test_programs_that_all_start_each_other_do_not_take_long(self):
        number = 14
        layers = [(None, "payload-extracted", {})] + [(0, "payload-extracted", {"run": "started"}) for _ in range(number)]
        layers += [(parent, "duplicate", {"run": "started", "duplicate_of": other, "sha256": str(other)})
                   for parent in range(1, number + 1) for other in range(1, number + 1) if other != parent]
        walker = self.walker(*layers)
        started = time.monotonic()
        self.assertTrue(walker.final_result()["uncertain"])
        self.assertLess(time.monotonic() - started, 10)

    def test_copies_of_one_program_are_visited_once(self):
        walker = self.walker((None, "payload-extracted", {"depth": 0, "name": "loader.exe"}))
        visited = []

        def visit(data, name, *_, run=None, **__):
            visited.append({"name": name, "run": run})
            return visited[-1]
        walker.visit = visit
        # One other byte in the code makes another program, and one in the data makes a less likely origin.
        twin, near = bytearray(PROGRAM), bytearray(PROGRAM)
        twin[0x500] ^= 1
        near[0xC10] ^= 1
        loaded, other = (pe_at(load(bytes(program)))[0] for program in (PROGRAM, twin))
        walker.follow([Payload("near.exe", "resource 3", bytes(near)), Payload("file.exe", "file in memory", PROGRAM),
                       Payload("loaded.exe", "loaded image in memory", loaded, "started"),
                       Payload("same.exe", "resource 1", PROGRAM), Payload("other.bin", "resource 2", noise(600, seed=2)),
                       Payload("twin.exe", "loaded image in memory", other)], walker.layers[0])
        self.assertEqual([(entry["name"], entry["run"]) for entry in visited],
                         [("file.exe", "started"), ("near.exe", None), ("other.bin", None), ("twin.exe", None)])
        self.assertEqual([item["size"] for item in visited[0]["copies"]], [len(loaded)])
        # Copies in different folders of an archive find different files next to them, so each way to start counts.
        paths = [Start.archive_path(f"{folder}/main.exe") for folder in "abcdef"]
        walker.visit = lambda *_, start=None, **__: visited.append(start) or {}
        walker.follow([Payload("main.exe", unpack.IN_WRAPPER[0], PROGRAM, start=Start.archive_member(PROGRAM, path, {}))
                       for path in paths[:1] + paths], walker.layers[0])
        self.assertEqual([way.program for way in (visited[-1], *visited[-1].others)], paths[:MAX_WAYS])

    def test_a_program_started_without_headers_gives_way_to_its_intact_file(self):
        for wide in (False, True):
            directory = bytearray(noise(0x400, seed=3))
            struct.pack_into("<IIIII", directory, 0, 0x2040, 0, 0, 0x2080, 0x2060)  # One import, bound by the loader.
            directory[20:40], directory[0x40:0x70] = bytes(20), struct.pack("<QQQQ", 0x2090, 0, 0x2090, 0) + bytes(16)
            pointer = struct.pack("<Q" if wide else "<I", IMAGE_BASE + 0x1234)
            program = build_pe([(b".text", 0x1000, noise(0x100) + pointer + noise(0x600, seed=4), CODE),
                                (b".rdata", 0x2000, bytes(directory), 0x40000040), (b".data", 0x3000, b"settings" * 40, DATA),
                                (b".reloc", 0x4000, struct.pack("<IIHH", 0x1000, 12, (10 if wide else 3) << 12 | 0x100, 0),
                                 0x42000040)], wide, 0x1010, {1: (0x2000, 40), 5: (0x4000, 12)})
            memory = bytearray(load_image(program, 0x20000000))
            memory[:0x1000], memory[0x2060:0x2064], memory[0x3000] = bytes(0x1000), b"\x10\x20\x30\x70", 1
            started = Payload("memory.exe", "program without headers, started from memory",
                              wrap_image(memory, 0x20000000, 0x20001010, wide), "started")
            twin = bytearray(program)
            twin[0x500] ^= 1
            for files, expected in (([program, bytes(twin)], [("0.exe", "started"), ("1.exe", "released")]),
                                    ([bytes(twin)], [("memory.exe", "started"), ("0.exe", "released")])):
                walker, visited = self.walker((None, "payload-extracted", {"depth": 0, "name": "loader.exe"})), []
                walker.visit = lambda data, name, *_, run=None, **__: visited.append({"name": name, "run": run}) or visited[-1]
                walker.follow([started, *(Payload(f"{index}.exe", "file in memory", data, "released")
                                          for index, data in enumerate(files))], walker.layers[0])
                self.assertEqual([(entry["name"], entry["run"]) for entry in visited], expected)


class EmulatedLayerTests(unittest.TestCase):
    """Whole reports, with a stand-in for the emulator."""

    PACKED = build_pe([(b"a", 0x1000, b"", WRITABLE_CODE), (b"b", 0x8000, noise(0x9000), WRITABLE_CODE)], entry=0x8000)

    def report(self, data, emulate, max_output=50):
        options = SimpleNamespace(max_output=max_output, time_limit=60, recursive=True, max_depth=8, backend=[], no_backends=False,
                                  unpack_only=True, vmpunpack_output=None, dump=None, dump_layout="file", backend_timeout=5,
                                  sys32=None, xor_key=[], yara=None, libarchive=None, upx=None, decode_xor=None, results_only=False)
        def run(pe, start, folder, *rest):
            return emulate(start.data, pe, start.name, folder, *rest)
        with tempfile.TemporaryDirectory() as folder, patch("unpack_child.run_unicorn", run), \
                patch("unpack_unicorn.unicorn_problem", lambda: None):
            report = unpack.analyze(data, Path("a.exe"), unpack.identify(data, options), None, options, Path(folder), None)
            return {**report, "test_size": unpack.folder_size(Path(folder))}

    def test_a_broken_off_run_without_an_entry_point_is_a_partial_result(self):
        for ended, status in (("crash", "partial"), ("returned", "sections-recovered")):
            def emulate(data, pe, name, folder, *rest):
                image, rebuilt, _, artifacts, _ = self.restored(data, folder)
                return image, rebuilt, None, artifacts, {"ended": ended}

            report = self.report(self.PACKED, emulate)
            record, = (item for item in report["backends"] if item["backend"] == "unicorn")
            with self.subTest(ended):
                self.assertNotIn("oep_rva", record)
                self.assertTrue(report["rebuilt_pe"]["entry_unknown"])
                self.assertEqual(report["status"], status)

    @staticmethod
    def restored(data, folder, code=b"\x31\xc0\xc3"):
        """What the emulator returns for a packed program that restored its first section."""
        folder.mkdir(parents=True)
        image = bytearray(load(data))
        image[0x1000:0x1000 + len(code)] = code
        (folder / "unpacked.bin").write_bytes(image)
        return bytes(image), pe_at(bytes(image), entry_rva=0x1000, mapped=True)[0], 0x1000, [], {}

    @staticmethod
    def released(data, folder, payload, kind, origin, **more):
        """What the emulator returns for a loader that released one payload."""
        folder.mkdir(parents=True)
        (folder / "payload.bin").write_bytes(payload)
        return load(data), None, None, [], {"dumped_payloads": [{"path": "payload.bin", "kind": kind, "origin": origin, **more}]}

    def test_the_probe_is_the_only_run_of_the_restored_program(self):
        runs = []
        clean = build_pe([(b".text", 0x1000, b"\x31\xc0\xc3", CODE)])

        def emulate(data, pe, name, folder, *_):
            if data == self.PACKED:
                return self.restored(data, folder)[0], clean, 0x1000, [], {}
            if data == PROGRAM:
                raise FormatError("nothing was unpacked")
            runs.append(data)
            if len(runs) > 1:
                raise FormatError("time limit")
            return self.released(data, folder, PROGRAM, "pe", r"written to C:\next.exe", started=True)
        report = self.report(self.PACKED, emulate)
        self.assertEqual(len(runs), 1)
        self.assertNotIn("entry_unknown", report["rebuilt_pe"])
        self.assertEqual(report["final_result"]["sha256"], sha256(PROGRAM).hexdigest())

        runs.clear()
        with patch.object(unpack, "MAX_PROBING", 0):
            report = self.report(self.PACKED, emulate)
        self.assertFalse(runs)
        self.assertEqual(report["final_result"]["sha256"], sha256(clean).hexdigest())
        self.assertTrue(report["final_result"]["not_emulated"])

    def test_a_program_started_by_both_runs_stays_the_result(self):
        other = build_pe([(b".text", 0x1000, b"\x31\xc0\xc3" + b"other" * 9, CODE)])

        def emulate(data, pe, name, folder, *_):
            if data in (PROGRAM, other):
                raise FormatError("nothing was unpacked")
            image, rebuilt, oep, artifacts, details = self.restored(data, folder)
            files = {"child.exe": PROGRAM} if data == self.PACKED else again
            for path, blob in files.items():
                (folder / path).write_bytes(blob)
            details["dumped_payloads"] = [dict(path=path, kind="pe" if blob[:2] == b"MZ" else "file", origin="written to C:\\" + path,
                                               started=blob[:2] == b"MZ") for path, blob in files.items()]
            return (image, rebuilt, oep, artifacts, details) if data == self.PACKED else (image, None, None, artifacts, details)

        for again, uncertain in (({"child.exe": PROGRAM}, None), ({"child.exe": PROGRAM, "readme.txt": b"hello"}, None),
                                 ({"readme.txt": b"hello"}, None), ({"other.exe": other}, True)):
            with self.subTest(list(again)):
                report = self.report(self.PACKED, emulate)
                final = report["final_result"]
                self.assertIn(final["sha256"], {sha256(blob).hexdigest() for blob in (PROGRAM, *([other] if uncertain else []))})
                self.assertEqual(final.get("uncertain"), uncertain)
                self.assertNotIn("opened again, started", unpack_triage.render_summary_markdown(report))

    def test_an_error_of_the_reopened_program_is_reported(self):
        def emulate(data, pe, name, folder, *_):
            if data == self.PACKED:
                return self.restored(data, folder)
            raise NothingUnpacked("nothing", {"emulator_error": "KeyError: 'model'", "behavior": {"printed": ["hello"]}})
        report = self.report(self.PACKED, emulate)
        self.assertEqual(report["status"], "sections-recovered")
        self.assertNotIn("layers", report)
        self.assertIn("rebuilt.exe: KeyError: 'model'", report["warnings"])
        self.assertIn({"what": "Printed text", "detail": "hello"}, report["actions"])
        self.assertIn("The emulator stopped early with an error, so more may be hidden.", unpack_triage.reservations(report))

    def test_the_network_log_of_a_reopened_program_stays_within_the_output_limit(self):
        def emulate(data, pe, name, folder, *_):
            if data == PROGRAM:
                raise FormatError("nothing was unpacked")
            events = [{"api": "send", "host": f"host{len(data)}.test", "text": "x" * 500_000}]
            if data != self.PACKED:
                folder.mkdir(parents=True)
                raise NothingUnpacked("nothing", {"artifacts": [unpack_network.write_merged(folder, [{"events": events, "dropped_events": 0}])]})
            image, rebuilt, oep, _, details = self.restored(data, folder)
            (folder / "fill.gz").write_bytes(gzip.compress(bytes(400_000)))
            details["dumped_payloads"] = [dict(path="fill.gz", kind="file", origin="written to C:\\fill.gz")]
            return image, rebuilt, oep, [unpack_network.write_merged(folder, [{"events": events[:0], "dropped_events": 0}])], details

        report = self.report(self.PACKED, emulate, max_output=1)
        self.assertLessEqual(report["test_size"], 1 << 20)
        self.assertGreater(report["network"]["size"], 500_000)
        with patch.object(unpack.Later, "merge_log", lambda later, log, room: None):
            report = self.report(self.PACKED, emulate, max_output=1)
        self.assertIn("rebuilt.exe: The network log did not fit in the output limit.", report["warnings"])
        self.assertIn("Tried to reach", [item["what"] for item in report["actions"]])
        cut = {"destinations_left_out": 1, "dropped_events": 2, "retained": False}
        self.assertEqual([item["detail"] for item in unpack_describe.network_actions({"network": cut})],
                         ["Peelback leaves out 1 more place", "Peelback did not record 2 further network events"])

    def test_a_merged_network_log_keeps_what_is_new(self):
        busy = {"events": [{"api": "send", "host": "a.test"}] * 2048, "dropped_events": 0}
        late = {"events": [{"api": "winhttp.dll!WinHttpConnect", "host": "b.test"}, {"api": "send", "host": "b.test"}], "dropped_events": 0}
        with tempfile.TemporaryDirectory() as folder:
            unpack_network.write_merged(Path(folder), [busy, late])
            log = json.loads((Path(folder) / "network.json").read_text())
        self.assertEqual((log["event_count"], log["dropped_events"]), (2048, 2))
        self.assertEqual([(item["host"], item["run"], item["sequence"]) for item in log["events"][-3:]],
                         [("a.test", 1, 2046), ("b.test", 2, 2047), ("b.test", 2, 2048)])

    def test_a_network_log_without_room_leaves_the_first_one_as_it_was(self):
        log = {"events": [{"api": "send", "host": "a.test"}], "dropped_events": 0}
        with tempfile.TemporaryDirectory() as folder:
            later = unpack.Later(Path(folder))
            path = Path(folder) / unpack.NETWORK_LOG
            self.assertIsNone(later.merge_log(log, 10))
            self.assertFalse(path.exists())
            grown = later.merge_log(log, 10_000)
            self.assertEqual(grown, path.stat().st_size)
            first = path.read_bytes()
            self.assertIsNone(later.merge_log(log, 10))
            self.assertEqual(path.read_bytes(), first)

    def test_the_report_says_when_a_limit_left_out_the_started_program(self):
        large = PROGRAM + noise(2 << 20)

        def emulate(data, pe, name, folder, *_):
            if data != self.PACKED:
                raise FormatError("nothing was unpacked")
            result = self.released(data, folder, large, "pe", r"written to C:\main.exe", started=True,
                                   sha256=sha256(large).hexdigest(), size=len(large))
            (folder / "helper.exe").write_bytes(PROGRAM)
            result[4]["dumped_payloads"].append(dict(path="helper.exe", kind="pe", origin="memory of a.exe"))
            return result
        report = self.report(self.PACKED, emulate, max_output=1)
        self.assertEqual(report["final_result"]["sha256"], sha256(PROGRAM).hexdigest())
        self.assertIn("that was started was left out", report["final_result_note"])
        self.assertNotIn("final_result_note", self.report(self.PACKED, emulate))

    def test_decoys_in_a_section_do_not_hide_an_appended_program(self):
        def emulate(*_):
            raise NothingUnpacked("nothing", {})
        host = build_pe([(b".text", 0x1000, b"\xc3", CODE), (b".data", 0x2000, (b"\1" * 64 + PROGRAM) * 3, DATA)])
        with patch.object(unpack, "MAX_SEARCH", len(PROGRAM)):
            report = self.report(host + b"\1" * 64 + PROGRAM + b"other", emulate)
        self.assertEqual(len(report["embedded_pe"]), 1)
        self.assertIn("overlay-00000040.exe", [layer["name"] for layer in report["layers"]])
        self.assertRegex(" ".join(report["warnings"]), "hidden executables reached a limit")

    def test_a_written_archive_offers_the_program_in_it(self):
        def emulate(data, pe, name, folder, *_):
            if data != self.PACKED:
                raise FormatError("nothing was unpacked")
            return self.released(data, folder, make_zip(("x.exe", PROGRAM)), "file", r"written to C:\a.zip")
        self.assertEqual(self.report(self.PACKED, emulate)["final_result"]["sha256"], sha256(PROGRAM).hexdigest())

    def test_separate_launches_keep_both_files_and_the_first_wins(self):
        def emulate(data, pe, name, folder, *_):
            if data != self.PACKED:
                raise FormatError("nothing was unpacked")
            result = self.released(data, folder, PROGRAM + b"configuration", "pe", r"written to C:\second.exe", started=True)
            (folder / "first.exe").write_bytes(PROGRAM)
            result[4]["dumped_payloads"].append(dict(path="first.exe", kind="pe", origin=r"written to C:\first.exe", started=True))
            result[4]["started_files"] = [vars(Launch(path, path, order=i))
                                          for i, path in enumerate((r"C:\first.exe", r"C:\second.exe"))]
            return result
        report = self.report(self.PACKED, emulate)
        self.assertEqual([row["name"] for row in report["layers"][1:]], ["first.exe", "second.exe"])
        self.assertTrue(report["final_result"]["uncertain"])
        self.assertEqual(report["final_result"]["sha256"], sha256(PROGRAM).hexdigest())

    def test_possible_launch_is_released_until_confirmed(self):
        for extra in ({}, {"scheduled": True}):
            report = self.report(self.PACKED, lambda data, pe, name, folder, *_: self.released(
                data, folder, PROGRAM, "pe", r"written to C:\stage.dat", launch_uncertain=True, **extra))
            layer = report["layers"][1]
            self.assertEqual((layer["run"], bool(layer.get("launch_uncertain"))),
                             ("scheduled", False) if extra else ("released", True))

    def test_a_possible_launch_beats_programs_without_any(self):
        other = build_pe([(b".text", 0x1000, b"\x31\xc0\xc3" + b"other" * 9, CODE)])

        def emulate(data, pe, name, folder, *_):
            if data != self.PACKED:
                raise FormatError("nothing was unpacked")
            result = self.released(data, folder, other, "pe", r"written to C:\other.exe")
            (folder / "stage.exe").write_bytes(PROGRAM)
            result[4]["dumped_payloads"].append(dict(path="stage.exe", kind="pe", origin="memory of a.exe", launch_uncertain=True))
            return result
        final = self.report(self.PACKED, emulate)["final_result"]
        self.assertEqual((final["sha256"], final.get("uncertain")), (sha256(PROGRAM).hexdigest(), None))

    def test_rebuild_precedes_plain_files_and_an_interrupted_rebuild_keeps_the_image(self):
        def emulate(data, pe, name, folder, *_):
            if data != self.PACKED:
                raise FormatError("nothing was unpacked")
            image, rebuilt, oep, artifacts, details = self.restored(data, folder)
            if interrupted:
                return image, None, None, artifacts, {"emulator_error": "stopped"}
            (folder / "assets.dat").write_bytes(bytes(1 << 20))
            details["dumped_payloads"] = [dict(path="assets.dat", kind="file", origin=r"written to C:\assets.dat")]
            return image, rebuilt, oep, artifacts, details
        interrupted = False
        report = self.report(self.PACKED, emulate, 1)
        self.assertIn("rebuilt_pe", report)
        self.assertFalse(report["backends"][0]["dumped_payloads"][0]["retained"])
        self.assertIn("assets.dat", " ".join(report["warnings"]))
        interrupted = True
        report = self.report(self.PACKED, emulate, 1)
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["analysis_image"]["path"], "backends/unicorn/unpacked.bin")
        self.assertNotIn("rebuilt_pe", report)
        self.assertIn("rebuild", " ".join(report["warnings"]).lower())

    def test_data_behind_a_packed_program_stays_with_the_rebuilt_file(self):
        def emulate(data, pe, name, folder, *_):
            if name != "a.exe":
                raise FormatError("nothing was unpacked")
            return self.restored(data, folder)
        archive = make_zip(("readme.txt", b"text"))
        bare = self.report(self.PACKED, emulate)["rebuilt_pe"]
        for data in (b"key=value\n" * 7, archive):
            report = self.report(self.PACKED + data, emulate)
            self.assertEqual((report["status"], report["rebuilt_pe"]["size"], report["rebuilt_pe"]["appended_size"]),
                             ("sections-recovered", bare["size"] + len(data), len(data)))
        self.assertEqual([(layer["format"], layer["parent"]) for layer in report["layers"]],
                         [("pe", None), ("zip", 0), ("unknown", 1)])

    def test_data_in_front_of_a_signature_counts_as_appended(self):
        def signed(data):
            return build_pe([(b".text", 0x1000, noise(0x600), CODE)], directories={4: (0xA00 + len(data), 0x200)}) + data + noise(0x200)
        archive = make_zip(("readme.txt", b"text"))
        archive += bytes(-len(archive) % 8)
        for data, expected in ((archive, (0xA00, archive)), (bytes(8), (0xC08, b"")), (b"", (0xC00, b""))):
            file = signed(data)
            self.assertEqual(PE.parse(file).appended(file), expected)

    def test_twins_from_separate_packed_files_are_both_kept(self):
        twins = [build_pe([(b".text", 0x1000, bytes([0xB8, number]) + noise(0x100), CODE)]) for number in (1, 2)]
        packed = [build_pe([(b"a", 0x1000, b"", WRITABLE_CODE), (b"b", 0x8000, noise(0x9000, seed=seed), WRITABLE_CODE)],
                           entry=0x8000) for seed in (1, 2)]

        def emulate(data, pe, name, folder, *_):
            if data in packed:
                return self.restored(data, folder, bytes([packed.index(data)]))
            if data in twins:
                raise FormatError("nothing was unpacked")
            return self.released(data, folder, twins[load(data)[0x1000]], "pe", "written to C:\\b.exe", started=True)
        layers = self.report(make_zip(("1.exe", packed[0]), ("2.exe", packed[1])), emulate)["layers"]
        self.assertLessEqual({sha256(twin).hexdigest() for twin in twins}, {layer["sha256"] for layer in layers})

    def test_a_large_program_in_an_archive_is_analyzed(self):
        def emulate(data, pe, name, folder, *_):
            return self.restored(data, folder)
        layers = self.report(make_zip(("large.exe", self.PACKED + bytes(5 << 20))), emulate, 12)["layers"]
        self.assertEqual((layers[1]["status"], layers[1]["result"]["appended_size"]), ("sections-recovered", 5 << 20))
        sparse = build_pe([(b"a", 0x1000, b"", WRITABLE_CODE), (b"b", 0x500000, noise(0x9000), WRITABLE_CODE)], entry=0x500000)
        rebuilt = build_pe([(b"a", 0x1000, bytes(3 << 20), CODE)])  # Does not fit in the 2 MiB of this job.
        report = self.report(make_zip(("sparse.exe", sparse)), lambda data, pe, name, folder, *_: (
            self.restored(data, folder)[0], rebuilt, 0x1000, [], {}), 2)
        self.assertEqual((report["layers"][1]["status"], report["final_result"]["status"]), ("extracted", "extracted"))

    def test_writing_an_ordinary_file_does_not_make_a_loader(self):
        for started, status in ((False, "inspected"), (True, "payload-extracted")):
            report = self.report(PROGRAM, lambda data, pe, name, folder, *_: self.released(
                data, folder, b"color=blue", "file", "written to C:\\settings.ini", **({"started": True} if started else {})))
            self.assertEqual((report["status"], report["layers"][1]["run"]), (status, "started" if started else "released"))

    def test_an_ordinary_program_that_only_writes_another_one_stays_the_result(self):
        driver = build_pe([(b".text", 0x1000, noise(0x200), CODE)])
        for program, more, status in ((PROGRAM, {}, "inspected"), (PROGRAM, {"started": True}, "payload-extracted"),
                                      (self.PACKED, {}, "payload-extracted")):
            report = self.report(program, lambda data, pe, name, folder, *_: self.released(
                data, folder, driver, "pe", "written to C:\\driver.sys", **more))
            self.assertEqual((report["status"], "final_result" in report), (status, status == "payload-extracted"))

    def test_a_program_that_leads_back_to_itself_is_not_opened_again(self):
        runs = []
        packed = build_pe([(b"a", 0x1000, b"", WRITABLE_CODE), (b"b", 0x8000, noise(0x9000), WRITABLE_CODE),
                           (b".data", 0x12000, bytes(0x200), DATA)], entry=0x8000)

        def emulate(data, pe, name, folder, *_):
            runs.append(name)
            folder.mkdir(parents=True)
            image = bytearray(load(data))
            image[0x1000:0x1003] = b"\x31\xc0\xc3"
            image[0x12000] = len(runs)
            (folder / "unpacked.bin").write_bytes(image)
            return bytes(image), pe_at(bytes(image), mapped=True)[0], pe.entry_rva, [], {}
        report = self.report(packed, emulate)
        self.assertEqual((len(runs), report["status"], "layers" in report, "final_result" in report),
                         (2, "sections-recovered", False, False))

    def test_reconstructing_imports_does_not_create_a_second_layer(self):
        fixture = ImportTests()
        clean = fixture.program(list(fixture.APIS))
        runs = []

        def emulate(data, pe, name, folder, *_):
            runs.append(data)
            if data == self.PACKED:
                return self.restored(data, folder)[0], clean, 0x1000, [], {}
            folder.mkdir(parents=True)
            mapped = load(data)
            (folder / "unpacked.bin").write_bytes(mapped)
            rebuilt, _ = rebuild_with_imports(mapped, pe, pe.entry_rva, fixture.APIS, original=data)
            self.assertIn(".iatfix", [section.name for section in PE.parse(rebuilt).sections])
            return mapped, rebuilt, pe.entry_rva, [], {}

        report = self.report(self.PACKED, emulate)
        self.assertEqual(runs, [self.PACKED, clean])
        self.assertNotIn("layers", report)

    def test_a_second_same_entry_rebuild_is_kept_when_code_changes(self):
        runs = []

        def emulate(data, pe, name, folder, *_):
            folder.mkdir(parents=True)
            image = bytearray(load(data))
            image[pe.entry_rva] = 0x22 if runs else 0x11
            mapped = bytes(image)
            (folder / "unpacked.bin").write_bytes(mapped)
            rebuilt = pe_at(mapped, mapped=True)[0]
            runs.append(sha256(rebuilt).hexdigest())
            return mapped, rebuilt, pe.entry_rva, [], {}

        report = self.report(self.PACKED, emulate)
        layers = report["layers"]
        self.assertEqual(len(runs), 3)
        self.assertEqual(len(layers), 2)
        self.assertEqual(report["final_result"]["sha256"], runs[1])

    def test_a_program_that_copies_itself_is_not_a_loader(self):
        def emulate(data, pe, name, folder, *_):
            folder.mkdir(parents=True)
            (folder / "copy.exe").write_bytes(data)
            payload = {"path": "copy.exe", "kind": "pe", "origin": "written to C:\\copy.exe", "started": True}
            return load(data), None, None, [], {"dumped_payloads": [payload]}
        report = self.report(PROGRAM, emulate)
        self.assertEqual((report["status"], report["backends"][0]["copies_itself"], "layers" in report), ("inspected", True, False))


class GuestTextTests(unittest.TestCase):
    def test_strings_may_end_right_before_unmapped_memory(self):
        class Memory:
            def mem_read(self, address, size):
                if address + size > 0x2000:
                    raise OSError("unmapped")
                return (b"\xcc" * 0xFF9 + b"abc\0" + b"xyz")[address - 0x1000:address - 0x1000 + size]
        self.assertEqual(_read_cstr(Memory(), 0x1FF9), "abc")
        self.assertEqual(_read_cstr(Memory(), 0x1FFD), "xyz")
        self.assertEqual(_read_wstr(Memory(), 0x3000), "")


class EmulatorTests(unittest.TestCase):
    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "requires Unicorn")
    def test_a_child_opens_the_named_objects_at_launch(self):
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
        from unpack_x86 import Sandbox32

        for wide in (False, True):
            data = build_pe([(b".text", 0x1000, b"\xc3", CODE)], wide)
            pe = PE.parse(data)

            def emulator(start):
                if wide:
                    return unpack_unicorn._Sandbox(Uc(UC_ARCH_X86, UC_MODE_64), data, pe, start)
                return Sandbox32(data, pe, start, unpack_unicorn.BASE_DLL_EXPORTS)

            def names(box):
                addresses = [box._heap(32) for _ in range(4)]
                for address, name in zip(addresses, ("event", "mutex", "semaphore", "timer")):
                    box._store_text(address, name, True)
                return addresses

            parent = emulator(Start.first(data, "parent.exe"))
            event, mutex, semaphore, timer = names(parent)
            parent.api_CreateEvent((0, 1, 1, event), True)
            lock = parent.api_CreateMutex((0, 1, mutex), True)
            parent._consume(lock, parent._this_thread())
            sem = parent.api_CreateSemaphore((0, 2, 3, semaphore), True)
            parent._advance(parent.tick + 80)
            time_handle = parent.api_CreateWaitableTimer((0, 0, timer), True)
            due = parent._heap(8)
            parent.mu.mem_write(due, struct.pack("<q", -50 * 10000))
            parent.api_SetWaitableTimer((time_handle, due, 30, 0x1234, 0))
            path = parent.win32.full_path("child.exe")
            parent.win32.write(parent.win32.open_created(path, 0x40000000, 2), data)
            with self.subTest(wide=wide):
                self.assertIsNotNone(parent._start_child("child.exe", "", False)[2])
                launch, = parent.win32.disk[path.casefold()]["launches"]
                parent.api_ReleaseSemaphore((sem, 1, 0))
                child = emulator(Start(data, launch))
                event, mutex, semaphore, timer = names(child)
                self.assertEqual(child.api_OpenEvent((0, 0, timer), True), 0)
                self.assertEqual(child.win32.last_error, 6)
                handle = child.api_OpenEvent((0, 0, event), True)
                self.assertTrue(child._signaled(handle))
                self.assertTrue(child.objects[handle]["manual"])
                event_handle = handle
                handle = child.api_OpenMutex((0, 0, mutex), True)
                self.assertFalse(child._signaled(handle, child._this_thread()))
                self.assertEqual(child.objects[handle]["depth"], 2)
                handle = child.api_OpenSemaphore((0, 0, semaphore), True)
                self.assertEqual(child.objects[handle]["count"], 2)
                self.assertFalse(child.api_ReleaseSemaphore((handle, 2, 0)))
                self.assertEqual(child.win32.last_error, 298)
                self.assertEqual(child.nt_CancelWaitCompletionPacket((handle, 0)), 0xC0000024)
                self.assertFalse(child.api_SetEvent((handle,)))
                self.assertEqual(child.win32.last_error, 6)
                self.assertTrue(child.api_ReleaseSemaphore((handle, 1, 0)))
                self.assertEqual(child.api_SignalObjectAndWait((handle, event_handle, 0, 0)), 0xFFFFFFFF)
                self.assertEqual(child.win32.last_error, 298)
                child.api_CloseHandle((handle,))
                self.assertTrue(child.api_OpenSemaphore((0, 0, semaphore), True))
                handle = child.api_OpenWaitableTimer((0, 0, timer), True)
                self.assertEqual(child.objects[handle]["due"], child.tick + 50)
                self.assertFalse(child._signaled(handle))
                child._advance(child.tick + 50)
                self.assertTrue(child._signaled(handle))
                child._consume(handle)
                self.assertEqual(child.objects[handle]["due"], child.tick + 30)
                self.assertFalse(child.timer_calls)

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "requires Unicorn")
    def test_a_resumed_child_keeps_its_environment_and_sees_the_current_objects(self):
        from unpack_x86 import Sandbox32

        data = build_pe([(b".text", 0x1000, b"\xc3", CODE)])
        box = Sandbox32(data, PE.parse(data), Start.first(data, "parent.exe"), {})
        file = box.win32.open_created("child.exe", 0x40000000, 2)
        box.win32.write(file, data)
        box.environment["TOKEN"] = "before"
        _, thread, child = box._start_child("child.exe", "", True)
        self.assertIsNotNone(child)
        box.environment["TOKEN"] = "after"
        box.registry["software\\fixture"] = {"": (3, b"after")}
        box._open_object("ready", "event", manual=True, signaled=True)
        self.assertEqual(box.api_ResumeThread((thread,)), 1)
        launch, = box.win32.created("child.exe")["launches"]
        self.assertTrue(json.loads(launch.context)["objects"]["ready"]["signaled"])
        self.assertNotIn("replace_environment", json.loads(launch.context))
        environment, registry = Start(data, launch).windows_state(box.ENVIRONMENT, {})
        self.assertEqual(environment["TOKEN"], "before")
        self.assertEqual(registry["software\\fixture"], {"": (3, b"after")})
        self.assertEqual(box.suspended_state_bytes, 0)

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "requires Unicorn")
    def test_helper_in_first_code_section_is_not_an_entry_point(self):
        for wide in (False, True):
            call = b"\xe8" + struct.pack("<i", 0x1000 - 0x3005) + b"\xc3"
            store = b"\xc6\x05" + struct.pack("<i", 0x2000 - 0x3007 if wide else IMAGE_BASE + 0x2000) + b"\x01"
            jump = store + b"\xe9" + struct.pack("<i", 0x1000 - 0x300C)
            for transfer in (call, jump):
                data = build_pe([(b".text", 0x1000, b"\x31\xc0\xc3", CODE), (b".data", 0x2000, bytes(8), DATA),
                                 (b".start", 0x3000, transfer, CODE)], wide, entry=0x3000)
                with self.subTest(wide=wide, call=transfer == call), tempfile.TemporaryDirectory() as folder:
                    with self.assertRaises(NothingUnpacked) as caught:
                        unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "a.exe"), Path(folder))
                    self.assertEqual(caught.exception.details["ended"], "returned")

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "requires Unicorn")
    def test_dynamic_execution_alone_does_not_end_export_search(self):
        def exports(box):
            hits = box.dyn_exec_hits if box.PTR == 8 else box.dyn_exec
            hits.append(box.base + 0x10000)
            return [(name, 0x1000, []) for name in ("First", "Second")]

        for wide, module in ((False, "unpack_x86"), (True, "unpack_unicorn")):
            data = build_pe([(b".text", 0x1000, b"\xc3", CODE)], wide)
            with self.subTest(wide=wide), tempfile.TemporaryDirectory() as folder, \
                    patch(module + ".dll_export_calls", exports):
                with self.assertRaises(NothingUnpacked) as caught:
                    unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "a.dll"), Path(folder))
                self.assertEqual(caught.exception.details["exports_run"], 2)

    def test_backend_log_limits_repeats_and_utf8_bytes(self):
        log = BackendLog()
        for status in range(8):
            log.append(f"Syscall NtClose -> {status:#x}", ("syscall", "NtClose"))
        for number in range(200):
            log.append(f"{number} " + "é" * log.LINE)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "backend.log"
            log.write(path)
            result = path.read_bytes()
        self.assertLessEqual(len(result), log.LIMIT)
        self.assertEqual(result.count(b"Syscall NtClose"), 3)
        self.assertTrue(result.decode("utf-8").splitlines()[-1].startswith(f"{log.omitted} log lines omitted"))
        self.assertGreater(log.omitted, 5)

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")
    def test_thread_turn_and_guest_clock_follow_guest_work(self):
        from unpack_x86 import Sandbox32

        main, worker, flag = IMAGE_BASE + 0x1000, IMAGE_BASE + 0x1040, IMAGE_BASE + 0x2000
        data = build_pe([(b".text", 0x1000, b"\x90" * 0x80, CODE), (b".data", 0x2000, bytes(8), DATA)])
        outcomes = []
        for call_seconds in (0, 0.01):
            box = Sandbox32(data, PE.parse(data), Start.first(data, "a.exe"), unpack_unicorn.BASE_DLL_EXPORTS)
            process_id = box._module_address("kernel32.dll", "GetCurrentProcessId")
            # Make 64 ordinary API calls, then record whether the worker has run.
            box.mu.mem_write(main, b"\xb9\x40\0\0\0\xb8" + struct.pack("<I", process_id) +
                             b"\xff\xd0\xe2\xf7\xa1" + struct.pack("<I", flag) + b"\xa3" + struct.pack("<I", flag + 4) + b"\xc3")
            box.mu.mem_write(worker, b"\xc7\x05" + struct.pack("<II", flag, 1) + b"\xc3")
            box._new_thread(worker, [0])
            start_tick = box.tick
            with patch("unpack_x86.time", SimpleNamespace(monotonic=lambda: box.api_calls * call_seconds)):
                box.execute(10)
            self.assertEqual(box._u32(flag), 1)
            outcomes.append((box.api_calls, box._u32(flag + 4), box.tick - start_tick))
        self.assertEqual(outcomes, [(64, 0, 2)] * 2)

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")
    def test_clock_polling_finishes_with_or_without_yielding(self):
        for wide in (False, True):
            for pause, milliseconds in ((None, 0), ("Sleep", 0), ("Sleep", 1), ("SwitchToThread", 0)):
                names = ("GetTickCount", "ExitProcess", pause or "Sleep")
                imports = struct.pack("<5I", 0x2040, 0, 0, 0x2030, 0x2060).ljust(48, b"\0") + b"kernel32.dll\0"
                entries = (0x2080, 0x20A0, 0x20C0, 0)
                thunks = struct.pack("<4Q" if wide else "<4I", *entries).ljust(32, b"\0")
                imports = imports.ljust(64, b"\0") + thunks * 2
                imports += b"".join((b"\0\0" + name.encode()).ljust(32, b"\0") for name in names)
                code = bytearray(b"\x48\x83\xec\x28" if wide else b"")

                def call(index):
                    slot = 0x2060 + index * (8 if wide else 4)
                    code.extend(b"\xff\x15" + struct.pack("<I", slot - 0x1000 - len(code) - 6 if wide else IMAGE_BASE + slot))

                call(0)
                code += b"\x89\xc7\xbb\xe8\x03\0\0"  # Save the first tick, allow at most 1,000 reads.
                loop = len(code)
                call(0)
                code += b"\x29\xf8\x3d" + struct.pack("<I", 60_000) + b"\x73\0"
                reached = len(code) - 1
                if pause:
                    if pause == "Sleep":
                        code += bytes((0xB9, milliseconds, 0, 0, 0) if wide else (0x6A, milliseconds))
                    call(2)
                code += b"\xff\xcb\x75" + struct.pack("<b", loop - len(code) - 4)
                code[reached] = len(code) - reached - 1
                call(0)
                code += b"\x89\xc7"
                call(0)
                code += b"\x29\xf8\x83\xf8\x01\x0f\x97\xc2"  # Two reads at new sites may differ by at most one tick.
                code += b"\x31\xc9\x85\xdb\x0f\x94\xc1\x08\xd1"  # Exit 1 for a large jump or an exhausted limit.
                if not wide:
                    code += b"\x51"
                call(1)
                data = build_pe([(b".text", 0x1000, bytes(code), CODE), (b".idata", 0x2000, imports, DATA)], wide,
                                directories={1: (0x2000, 40)})
                with self.subTest(wide=wide, pause=pause, milliseconds=milliseconds), tempfile.TemporaryDirectory() as folder:
                    with self.assertRaises(NothingUnpacked) as caught:
                        unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "a.exe"), Path(folder))
                    details = caught.exception.details
                    self.assertEqual((details["ended"], details["exit_code"]), ("exit", 0))

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")
    def test_emulator_timeout_has_its_own_report_reason(self):
        from unicorn import Uc

        start = Uc.emu_start
        for wide in (False, True):
            data = build_pe([(b".text", 0x1000, b"\xeb\xfe", CODE)], wide)
            with self.subTest(wide=wide), tempfile.TemporaryDirectory() as folder, \
                    patch.object(Uc, "emu_start", lambda mu, pc, end, **_: start(mu, pc, end, timeout=2_000)):
                with self.assertRaisesRegex(NothingUnpacked, "reached its time limit") as caught:
                    unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "a.exe"), Path(folder), timeout=5)
                self.assertEqual(caught.exception.details["ended"], "time")
                self.assertNotIn("emulator_error", caught.exception.details)

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")
    def test_the_window_after_a_payload_is_not_called_the_time_limit(self):
        init = unpack_oep.EntryWatch._init_watch

        def started(box):
            init(box)
            box.settle = time.monotonic() + 0.2

        for wide in (False, True):
            data = build_pe([(b".text", 0x1000, b"\xeb\xfe", CODE)], wide)
            with self.subTest(wide=wide), tempfile.TemporaryDirectory() as folder, \
                    patch.object(unpack_oep.EntryWatch, "_init_watch", started):
                with self.assertRaises(NothingUnpacked) as caught:
                    unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "a.exe"), Path(folder))
                self.assertEqual(caught.exception.details["ended"], "settled")
                self.assertNotIn("time limit", str(caught.exception))

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")
    def test_the_entry_point_is_watched_after_the_callbacks(self):
        from unpack_x86 import Sandbox32

        data = build_pe([(b".text", 0x1000, b"\xc3", CODE), (b".stub", 0x2000, b"\xc3", CODE)])
        # As under Enigma Virtual Box, whose callback in a section of its own unpacks the program.
        for callbacks, watched in (((), False), ([("TLS callback", 0x1000, [])], False), ([("TLS callback", 0x2000, [])], True)):
            box = Sandbox32(data, PE.parse(data), Start.first(data, "a.exe"), unpack_unicorn.BASE_DLL_EXPORTS)
            self.assertEqual(box.watch, {})  # Nothing is judged while the TLS callbacks run.
            box._watch_sections(box.stack_top - 0xB0, callbacks)
            with self.subTest(callbacks=callbacks):
                self.assertEqual(box.entry_section in box.watch, watched)

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")
    def test_an_entry_point_that_a_callback_left_alone_is_no_proof(self):
        from unpack_x86 import Sandbox32

        data = build_pe([(b".text", 0x1000, b"\x55\x8b\xec\x90", CODE), (b".stub", 0x2000, b"\xc3", CODE)])
        box = Sandbox32(data, PE.parse(data), Start.first(data, "a.exe"), unpack_unicorn.BASE_DLL_EXPORTS)
        sp = box.stack_top - 0xB0
        box.mu.reg_write(box.SP, sp)
        box._watch_sections(sp, [("TLS callback", 0x2000, [])])
        box.mu.mem_write(box.base + 0x2000, b"\x90")
        box._on_image_code(box.mu, box.entry, 1, box.entry_section)
        self.assertEqual((box.oep, box.stopped, len(box.candidates), box.settle is None), (None, False, 1, False))
        box.settle_best()  # Nothing else followed.
        self.assertEqual(box.oep, box.entry)


        for wide in (False, True):
            # Store one byte in the section that the file lacks, then fault.
            store = b"\xc6\x05" + struct.pack("<i", 0x1000 - 0x2007 if wide else IMAGE_BASE + 0x1000) + b"\x90\x0f\x0b"
            data = build_pe([(b"UPX0", 0x1000, b"", 0xE0000080), (b"UPX1", 0x2000, store, WRITABLE_CODE)], wide, entry=0x2000)
            with self.subTest(wide=wide), tempfile.TemporaryDirectory() as folder:
                image, rebuilt, oep, _, details = unpack_unicorn.run_unicorn_unpack(
                    data, PE.parse(data), Start.first(data, "a.exe"), Path(folder))
                self.assertEqual((image[0x1000], oep, details["oep_reason"], details["ended"]), (0x90, None, None, "crash"))
                self.assertIsNotNone(rebuilt)

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")
    def test_an_exception_without_a_stack_is_a_guest_crash(self):
        for wide in (False, True):
            data = build_pe([(b".text", 0x1000, b"\x31\xe4\x0f\x0b", CODE)], wide)  # xor esp, esp; ud2
            with self.subTest(wide=wide), tempfile.TemporaryDirectory() as folder:
                with self.assertRaises(NothingUnpacked) as caught:
                    unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "a.exe"), Path(folder))
                self.assertEqual(caught.exception.details["ended"], "crash")
                self.assertNotIn("emulator_error", caught.exception.details)

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")
    def test_a_failed_model_returns_to_the_guest(self):
        imports = struct.pack("<5I", 0x2040, 0, 0, 0x2030, 0x2050).ljust(48, b"\0") + b"msvcrt.dll\0"
        imports = imports.ljust(64, b"\0") + struct.pack("<Q", 0x2060) + bytes(24) + b"\0\0sscanf\0"
        for wide in (False, True):
            # Call the imported function and return. x64 addresses the import relative to the next instruction.
            code = b"\xff\x15" + struct.pack("<I", 0x2050 - 0x1006 if wide else IMAGE_BASE + 0x2050) + b"\xc3"
            data = build_pe([(b".text", 0x1000, code, CODE), (b".idata", 0x2000, imports, DATA)], wide,
                            directories={1: (0x2000, 40)})
            with self.subTest(wide=wide), tempfile.TemporaryDirectory() as folder, \
                    patch("unpack_loader.CRuntime.crt_sscanf", side_effect=StopIteration("scan")):
                with self.assertRaises(NothingUnpacked) as caught:
                    unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "a.exe"), Path(folder))
                self.assertEqual(caught.exception.details["ended"], "returned")
                self.assertIn("StopIteration: scan", caught.exception.details["model_errors"]["sscanf"])
                self.assertNotIn("emulator_error", caught.exception.details)

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")
    def test_emulator_faults_preserve_earlier_results(self):
        launch = Launch(r"C:\child.exe", "child.exe")
        file = {"path": launch.path, "data": PROGRAM, "launches": [launch]}
        from unicorn import Uc
        start = Uc.emu_start

        def broken(guest, begin, until, timeout=0, count=0):
            if count != 2:  # Setting up the processor takes two instructions.
                raise StopIteration("guest loop")
            return start(guest, begin, until, timeout, count)

        for wide in (False, True):
            data = build_pe([(b".text", 0x1000, b"\xc3", CODE)], wide)
            for files in ([], [file]):
                with self.subTest(wide=wide, dropped=bool(files)), tempfile.TemporaryDirectory() as folder, \
                        patch("unicorn.Uc.emu_start", broken), \
                        patch("unpack_loader.ChildProcesses._changed_files", return_value=files), \
                        patch("unpack_loader.ChildProcesses.collect_children", side_effect=KeyError("view")):
                    path = Path(folder)
                    args = data, PE.parse(data), Start.first(data, "a.exe"), path
                    if files:
                        details = unpack_unicorn.run_unicorn_unpack(*args)[4]
                        item, = details["dumped_payloads"]
                        self.assertTrue(item["started"])
                        self.assertEqual((path / item["path"]).read_bytes(), PROGRAM)
                        self.assertEqual(details["behavior"]["files_written"][0]["path"], launch.path)
                    else:
                        with self.assertRaises(NothingUnpacked) as caught:
                            unpack_unicorn.run_unicorn_unpack(*args)
                        details = caught.exception.details
                    self.assertEqual(details["emulator_error"], "StopIteration: guest loop")
                    self.assertTrue((path / "network.json").is_file())
                    log = (path / "backend.log").read_text()
                    self.assertIn("StopIteration: guest loop", log)
                    self.assertIn("KeyError: 'view'", log)

    def test_what_the_sample_started_is_saved_before_anything_it_scattered(self):
        captured = [("written by a.exe", f"junk{index}.exe", PROGRAM + noise(64, seed=index), False) for index in range(40)]
        image = load(PROGRAM)
        memory = SimpleNamespace(mem_read=lambda address, size: image[address - 0x10000:][:size])
        with tempfile.TemporaryDirectory() as folder:
            saved, missed = carve_dynamic_payloads(
                memory, [Block(0x10000, len(image), start=0x11000)], [0x11000], Path(folder),
                captured=[*captured, ("written by a.exe", "run.exe", PROGRAM, True)])
            self.assertEqual((Path(folder) / saved[0]["path"]).read_bytes(), PROGRAM)
        self.assertEqual([item["origin"] for item in saved if item.get("started")],
                         ["written by a.exe", "loaded image in memory"])
        self.assertEqual(len(saved) + missed, 42)

    def test_completed_run_uses_final_payloads_and_ignores_missing_files(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            journal = PayloadJournal(path / "early", "x86", "a.exe")
            origin = WRITTEN_TO + r"C:\stage.part"
            journal.add([(origin, "stage.part", PROGRAM, None)])
            current = PROGRAM + b"appended"
            items, _ = carve_dynamic_payloads(None, (), (), path, [(origin, "stage.part", current, None)], journal=journal)
            details = {"dumped_payloads": [*items, dict(items[0], path="missing.exe")]}
            unpack_child._checkpoint(path, (b"", None, None, [], details), "a.exe", True)
            record = unpack_child._read_run(path, b"sample", "crash")
            item, = record["details"]["dumped_payloads"]
            self.assertEqual((path / item["path"]).read_bytes(), current)

    @unittest.skipUnless(unpack_child.METHOD == "fork", "the patched emulator only reaches a forked process")
    def test_a_rebuilt_file_left_before_the_journal_is_recovered(self):
        def emulate(data, pe, start, path, **_):
            journal = PayloadJournal(path / "early", "x86", start.command)
            journal.publish({"oep": pe.entry_rva})
            atomic_write(path / "unpacked.bin", load(data))
            atomic_write(path / "rebuilt.exe", PROGRAM)
            atomic_write(path / "dumped/orphan.bin", b"payload")
            atomic_write(path / "backend.log", b"log")
            (path / ATOMIC_DIR).mkdir()
            (path / ATOMIC_DIR / "partial").write_bytes(b"partial")
            os._exit(1)

        with tempfile.TemporaryDirectory() as folder, patch("unpack_unicorn.run_unicorn_unpack", emulate):
            path = Path(folder)
            pe = PE.parse(PROGRAM)
            image, rebuilt, oep, artifacts, details = unpack_child.run_unicorn(pe, Start.first(PROGRAM, "a.exe"), path, 5)
            self.assertEqual((rebuilt, oep), (PROGRAM, pe.entry_rva))
            self.assertIn("exit code 1", details["emulator_error"])
            warnings = []
            unpack.fit_emulator_output(path, [], artifacts, len(image) + 50, 2, warnings)
            self.assertEqual({item["name"] for item in artifacts}, {"unpacked.bin", "backend.log"})
            self.assertEqual({item.relative_to(path).as_posix() for item in path.rglob("*") if item.is_file()},
                             {item["name"] for item in artifacts})
            self.assertIn("dumped/orphan.bin", warnings[0])

    def test_an_unfinished_run_keeps_each_file_as_it_was_last(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            journal = PayloadJournal(path / "early", "x86", "a.exe")
            origin = WRITTEN_TO + r"C:\stage.part"
            row = (origin, "stage.part", PROGRAM + b"new", None)
            journal.add([row], replace_files=True)
            # A snapshot from an earlier launch comes after the current contents, and a wipe before deleting is no payload.
            journal.add([(origin, "stage.part", PROGRAM, None)])
            journal.add([(origin, "stage.part", bytes(64), None)], replace_files=True)
            (path / "early" / ATOMIC_DIR).mkdir()
            (path / "early" / ATOMIC_DIR / "evidence.json").write_bytes(b"{")
            items = unpack_child._read_run(path, b"sample", "crash")["details"]["dumped_payloads"]
            self.assertEqual({(path / item["path"]).read_bytes() for item in items}, {PROGRAM, PROGRAM + b"new"})
            self.assertEqual(list(path.rglob(ATOMIC_DIR)), [])

    def test_journal_replaces_obsolete_closes_under_its_limit(self):
        with tempfile.TemporaryDirectory() as folder, patch("unpack_unicorn_ext.MAX_DUMPS", 2):
            path = Path(folder)
            journal = PayloadJournal(path / "early", "x86", "a.exe")
            origin = WRITTEN_TO + r"C:\stage.exe"
            for blob, run in ((PROGRAM, "started"), (PROGRAM + b"old", None), (PROGRAM + b"new", None)):
                journal.add([(origin, "stage.exe", blob, run)], replace_files=True)
            record = unpack_child._read_run(path, b"sample", "time")
            items = record["details"]["dumped_payloads"]
            self.assertEqual({(path / item["path"]).read_bytes() for item in items}, {PROGRAM, PROGRAM + b"new"})
            self.assertEqual(sum(bool(item.get("started")) for item in items), 1)

    def test_journal_drops_obsolete_file_when_replacement_exceeds_limit(self):
        with tempfile.TemporaryDirectory() as folder, patch("unpack_unicorn_ext.MAX_DUMP_BYTES", len(PROGRAM)):
            path = Path(folder)
            journal = PayloadJournal(path / "early", "x86", "a.exe")
            origin = WRITTEN_TO + r"C:\stage.exe"
            for blob in (PROGRAM, PROGRAM + b"replacement"):
                journal.add([(origin, "stage.exe", blob, None)], replace_files=True)
            details = unpack_child._read_run(path, b"sample", "time")["details"]
            self.assertEqual((details["dumped_payloads"], details["payloads_left_out"]), ([], 1))

    def test_a_started_program_too_large_to_keep_stays_known(self):
        large = PROGRAM + b"large" * 100
        with tempfile.TemporaryDirectory() as folder, patch("unpack_unicorn_ext.MAX_DUMP_BYTES", len(PROGRAM)):
            path = Path(folder)
            journal = PayloadJournal(path / "early", "x86", "a.exe")
            captured = [("written", "main.exe", large, "started"), ("written", "helper.exe", PROGRAM, None)]
            journal.add(captured)
            carve_dynamic_payloads(None, (), (), path, captured, journal=journal)
            details = unpack_child._read_run(path, b"sample", "time")["details"]
            lost, = details["lost_payloads"]
            self.assertEqual((lost["sha256"], lost["started"]), (sha256(large).hexdigest(), True))

    def test_a_later_sighting_does_not_weaken_a_lost_program(self):
        started, scheduled, seen = ({"sha256": name, "size": 9, "kind": "pe", "origin": "", **run} for name, run in
                                    (("a", {"started": True}), ("b", {"scheduled": True}), ("a", {})))
        with tempfile.TemporaryDirectory() as folder, patch("unpack_unicorn_ext.MAX_DUMPS", 1):
            journal = PayloadJournal(Path(folder), "x86", "a.exe")
            for item in (started, seen):
                journal.lose(item)
            self.assertTrue(journal.lost["a"]["started"])
            self.assertEqual([item["sha256"] for item in strongest_lost([started, scheduled, seen])], ["a"])

    def test_only_the_executed_snapshot_claims_execution(self):
        first, later = b"first contents", b"later contents"
        blocks = [Block(0x10000, len(blob), contents=blob, start=start)
                  for blob, start in ((first, 0x10000), (later, None))]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            saved, _ = carve_dynamic_payloads(None, blocks, [0x10000], path)
            self.assertEqual({(path / item["path"]).read_bytes(): item["origin"] for item in saved},
                             {first: "executed memory", later: "contents from a previously executed address"})

    def test_payloads_from_other_runs_compete_for_the_limit(self):
        with tempfile.TemporaryDirectory() as folder, patch("unpack_child.MAX_DUMPS", 1):
            path = Path(folder)
            chosen, later = path / "run1", path / "run2"
            first, _ = carve_dynamic_payloads(None, (), (), chosen, [
                ("written", "helper.exe", PROGRAM, None), ("written", "config.txt", b"config", None)])
            second, _ = carve_dynamic_payloads(None, (), (), later, [
                ("scheduled", "stage.exe", PROGRAM + b"stage", "scheduled")])
            details = {"dumped_payloads": first}
            unpack_child._gather(details, chosen, [(chosen, details), (later, {"dumped_payloads": second})], b"sample")
            item = details["dumped_payloads"][0]
            self.assertTrue(item["scheduled"])
            self.assertEqual((chosen / item["path"]).read_bytes(), PROGRAM + b"stage")
            self.assertEqual(details["payloads_left_out"], 1)
            self.assertEqual(len(list((chosen / "dumped").iterdir())), 2)

    @unittest.skipUnless(unpack_child.METHOD == "fork", "the patched emulator only reaches a forked process")
    def test_partial_rebuild_follows_restart_and_keeps_its_overlay(self):
        original = b"original overlay"
        for overlay, crash in ((b"replacement overlay", False), (b"", True), (original, False)):
            start = Start.first(PROGRAM + original, "a.exe")
            restart = Start(PROGRAM + overlay, Launch(start.program, "a.exe --second"))

            def emulate(data, pe, run, folder, **_):
                first = run.command == start.command
                atomic_write(folder / "unpacked.bin", load(data))
                atomic_write(folder / "rebuilt.exe", PROGRAM)
                if not first and crash:
                    PayloadJournal(folder / "early", "x86", run.command).publish(
                        {"oep": pe.entry_rva, "oep_reason": "fixture entry point"})
                    os._exit(1)
                return load(data), PROGRAM, pe.entry_rva, [], {
                    "oep_reason": None if first else "fixture entry point", "starts": [restart] if first else []}

            with self.subTest(overlay=overlay), tempfile.TemporaryDirectory() as folder, \
                    patch("unpack_unicorn.run_unicorn_unpack", emulate):
                details = unpack_child.run_unicorn(PE.parse(start.data), start, Path(folder), 15)[4]
                expected = None if overlay == original else overlay
                self.assertEqual((details["oep_reason"], details.get("source_overlay")), ("fixture entry point", expected))

    def test_uncertain_payload_evidence_is_upgraded_without_changing_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            early = PayloadJournal(path / "early", "x86", "a.exe")
            early.add([("in process", 0x1000, PROGRAM, "uncertain")])
            item, = early.items.values()
            self.assertTrue(item["launch_uncertain"])
            saved, _ = carve_dynamic_payloads(None, (), (), path, [("scheduled", 0x2000, PROGRAM, "scheduled")])
            details = {"dumped_payloads": saved}
            unpack_child._gather(details, path, [(path, details), (early.folder, {"dumped_payloads": [item]})], b"sample")
            self.assertTrue(saved[0]["scheduled"])
            self.assertNotIn("launch_uncertain", saved[0])
            items, _ = carve_dynamic_payloads(None, (), (), path, [("in process", 0x1000, PROGRAM, "uncertain")])
            self.assertTrue(items[0]["launch_uncertain"])

    @unittest.skipIf(unpack_unicorn.unicorn_problem() or unpack_child.METHOD != "fork", "requires Unicorn and fork")
    def test_a_rebuild_that_ends_the_process_or_fails_preserves_the_memory_image(self):
        from unpack_oep import recover_run

        def emulate(data, pe, start, destination, **kwargs):
            box = unpack_unicorn.unpack_x86.Sandbox32(data, pe, start, {})

            def execute():
                box.oep = box.base + pe.entry_rva
                box.oep_reason = "fixture entry point"

            return recover_run(box, execute, destination, 0)

        def die(*_, **__):
            os._exit(1)

        for failure, error in ((die, "exit code 1"), (ValueError("no imports"), "no imports")):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as folder, \
                    patch("unpack_unicorn.run_unicorn_unpack", emulate), \
                    patch("unpack_oep.rebuild_with_imports", side_effect=failure):
                path = Path(folder)
                pe = PE.parse(PROGRAM)
                mapped, rebuilt, oep, artifacts, details = unpack_child.run_unicorn(pe, Start.first(PROGRAM, "a.exe"), path, 5)
                self.assertEqual(mapped, (path / "unpacked.bin").read_bytes())
                self.assertIsNone(rebuilt)
                self.assertEqual((oep, details["oep_reason"]), (pe.entry_rva, "fixture entry point"))
                self.assertIn(error, details["emulator_error"])
                self.assertIn("unpacked.bin", [item["name"] for item in artifacts])

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "requires Unicorn")
    def test_a_started_program_that_is_wiped_in_the_other_process_is_kept(self):
        data = build_pe([(b".text", 0x1000, b"\xc3", CODE)])
        box = unpack_unicorn.unpack_x86.Sandbox32(data, PE.parse(data), Start.first(data, "a.exe"), {})

        def execute():
            child = Child("b.exe", 4242)
            box.children[child.pid] = child
            address = child.allocate(0x10000000, len(PROGRAM))
            self.assertTrue(child.write(address, PROGRAM))
            box._child_start(child, address)
            self.assertTrue(child.write(address, bytes(64)))

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            details = unpack_oep.recover_run(box, execute, path, 0)[4]
            started = [(path / item["path"]).read_bytes() for item in details["dumped_payloads"]
                       if item.get("started") and item["kind"] == "pe"]
            self.assertEqual(started, [PROGRAM])

    @unittest.skipIf(unpack_unicorn.unicorn_problem(), "requires Unicorn")
    def test_network_attempts_are_saved_before_the_run_ends(self):
        data = build_pe([(b".text", 0x1000, b"\xc3", CODE)])
        box = unpack_unicorn.unpack_x86.Sandbox32(data, PE.parse(data), Start.first(data, "a.exe"), {})
        saved = []

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)

            def execute():
                box.network.events.append({"sequence": 1, "api": "WinHttpOpen"})
                box.checkpoint_payloads([(WRITTEN_TO + "c:\\b.exe", "b.exe", PROGRAM + b"b", None)])
                saved.append(json.loads((path / "network.json").read_text(encoding="utf-8"))["event_count"])

            with self.assertRaises(unpack_oep.NothingUnpacked):
                unpack_oep.recover_run(box, execute, path, 0)
        self.assertEqual(saved, [1])

    @unittest.skipUnless(unpack_child.METHOD == "fork", "the patched emulator only reaches a forked process")
    def test_a_dead_emulator_is_reported_as_an_error(self):
        def killed(*_, **__):
            os.kill(os.getpid(), signal.SIGKILL)
        with patch("unpack_unicorn.run_unicorn_unpack", killed), self.assertRaisesRegex(RuntimeError, "killed"):
            unpack_child.run_unicorn(PE.parse(PROGRAM), Start.first(PROGRAM, "a.exe"), Path("unused"), 5)

    @unittest.skipUnless(unpack_child.METHOD == "fork", "the patched emulator only reaches a forked process")
    def test_a_dead_restart_keeps_the_finished_run(self):
        payload = PROGRAM + b"fixture overlay"
        start = Start.first(PROGRAM, "a.exe")
        start.others = (Start(PROGRAM, Launch(start.program, "second")),)

        def emulate(data, pe, launch, folder, **kwargs):
            if launch.command == "second":
                os._exit(1)
            folder.mkdir(parents=True)
            (folder / "child.exe").write_bytes(payload)
            return b"", None, None, [], {"dumped_payloads": [
                {"path": "child.exe", "kind": "pe", "origin": "in memory", "started": True,
                 "sha256": sha256(payload).hexdigest()}
            ]}

        with tempfile.TemporaryDirectory() as folder, patch("unpack_unicorn.run_unicorn_unpack", emulate):
            path = Path(folder)
            details = unpack_child.run_unicorn(PE.parse(PROGRAM), start, path, 40)[4]
            self.assertIn("exit code 1", details["emulator_error"])
            item, = details["dumped_payloads"]
            self.assertTrue(item["started"])
            self.assertEqual((path / item["path"]).read_bytes(), payload)

    @unittest.skipUnless(unpack_child.METHOD == "fork", "the patched emulator only reaches a forked process")
    def test_the_report_of_several_runs_holds_the_network_record_of_all(self):
        start = Start.first(PROGRAM, "a.exe")
        start.others = (Start(PROGRAM, Launch(start.program, "second")),)

        def emulate(data, pe, launch, folder, **kwargs):
            folder.mkdir(parents=True)
            capture = NetworkCapture(None, 32)
            capture.events = [{"sequence": 1, "api": launch.command}]
            capture.dropped_events = 2
            return b"", None, None, [capture.write(folder)], {"oep_reason": None}

        with tempfile.TemporaryDirectory() as folder, patch("unpack_unicorn.run_unicorn_unpack", emulate):
            path = Path(folder)
            artifacts = unpack_child.run_unicorn(PE.parse(PROGRAM), start, path, 40)[3]
            record = json.loads((path / "network.json").read_text(encoding="utf-8"))
            self.assertEqual([(event["sequence"], event["api"]) for event in record["events"]],
                             [(1, start.command), (2, "second")])
            self.assertEqual((record["event_count"], record["dropped_events"]), (2, 4))
            self.assertEqual([item["sha256"] for item in artifacts], [sha256((path / "network.json").read_bytes()).hexdigest()])

    @unittest.skipIf(unpack_unicorn.unicorn_problem() or unpack_child.METHOD != "fork", "requires Unicorn and fork")
    def test_a_killed_run_keeps_an_already_launched_program(self):
        from unpack_oep import recover_run

        def emulate(data, pe, start, destination, **kwargs):
            if pe.machine == 0x8664:
                from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
                box = unpack_unicorn._Sandbox(Uc(UC_ARCH_X86, UC_MODE_64), data, pe, start)
            else:
                box = unpack_unicorn.unpack_x86.Sandbox32(data, pe, start, {})

            def execute():
                path = box.win32.full_path("child.exe")
                file = box.win32.open_created(path, 0x40000000, 2)
                self.assertTrue(box.win32.write(file, PROGRAM))
                box._launch("child.exe --test", application=path)
                os.kill(os.getpid(), signal.SIGKILL)

            return recover_run(box, execute, destination, 0)

        for wide in (False, True):
            data = build_pe([(b".text", 0x1000, b"\xc3", CODE)], wide)
            with self.subTest(wide=wide), tempfile.TemporaryDirectory() as folder, \
                    patch("unpack_unicorn.run_unicorn_unpack", emulate):
                path = Path(folder)
                details = unpack_child.run_unicorn(PE.parse(data), Start.first(data, "a.exe"), path, 5)[4]
                self.assertIn("killed", details["emulator_error"])
                item, = details["dumped_payloads"]
                launch, = details["started_files"]
                self.assertTrue(item["started"])
                self.assertEqual(item["origin"], WRITTEN_TO + launch["path"])
                self.assertEqual(launch["command"], "child.exe --test")
                self.assertEqual((path / item["path"]).read_bytes(), PROGRAM)


class SectionTests(unittest.TestCase):
    def missing(self, *sections):
        pe = PE.parse(build_pe([(name, 0x1000 * index, data, flags) for index, (name, data, flags) in enumerate(sections, 1)]))
        return [s.name for s in pe.missing_sections]

    def test_sections_that_start_empty_are_not_missing(self):
        code = (b".text", b"\xc3", CODE)
        self.assertEqual(self.missing(code, (b".data", b"", DATA), (b".tls", b"", DATA), (b"zero", b"", 0xC0000080)), [])
        self.assertEqual(self.missing((b".textbss", b"", 0xE00000A0), code, (b".bss", b"", DATA)), [])

    def test_empty_data_counts_next_to_code_or_constants_that_are_gone(self):
        data = (b".data", b"", DATA)
        self.assertEqual(self.missing((b"UPX0", b"", 0xE0000080), data, (b".tls", b"", DATA), (b"UPX1", b"\xc3", CODE)), ["UPX0", ".data"])
        self.assertEqual(self.missing((b".text", b"\xc3", CODE), (b".rdata", b"", 0x40000040), data), [".rdata", ".data"])


if __name__ == "__main__":
    unittest.main()
