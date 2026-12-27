#!/usr/bin/env python3
"""Peelback unpacks layered files and recovers executable analysis data offline."""

import argparse
from dataclasses import asdict, dataclass, field, replace
from functools import cached_property
from hashlib import sha256
from itertools import chain, count, groupby
import json
import lzma
import ntpath
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import traceback
from typing import Optional
import zlib

import unpack_backends
import unpack_decode
import unpack_describe
import unpack_diff
import unpack_integrity
import unpack_network
from unpack_pyarmor import LIMIT as PYARMOR_LIMIT, runtime_entries, runtime_file, runtime_key, runtime_name
import unpack_score
import unpack_session
import unpack_dotnet
from unpack_carve import (
    LOADED_ORIGINS, changes_since_loading, find_pes, image_identity, is_dll, is_itself, loaded_from, repeats_loaded_image, runs_the_same,
    same_program,
)
import unpack_child
from unpack_formats import (
    ARCHIVE_FORMATS, DECODER_ERRORS, INPUT_FORMATS, MAX_MEMBER, QUIET_NOTES, STREAM_FORMATS,
    FormatError, LimitError, archive_members, auto_base64, auto_hex, decode_stream, decode_text,
    detect_format, find_archive, upx_decode, zip_start,
)
import unpack_source
from unpack_source import SOURCE_FORMATS
from unpack_start import MAX_WAYS, RUN_RANK, Start, WRITTEN_TO
import unpack_triage
from unpack_triage import REPACKED
import unpack_unicorn
from unpack_unicorn_ext import lost_record
import unpack_wrappers
import unpack_yara


MAX_INPUT = 512 * 1024 * 1024
MAX_BATCH_FILES = 128
MAX_LAYER_FILES = 256
READING_SECONDS = 15  # For the archives that one program carries, and again for its .NET resources.
READING_GRACE = 10  # Seconds after the time limit in which archives and streams are still read.
MAX_OUTPUT_FILES = 900
REPORT_FILES = "report.json", "summary.md"
NETWORK_LOG = "backends/unicorn/network.json"
NOT_ANALYZED = "Saved without analysis because a time or output limit was reached"
NOT_EMULATED = "Saved with static analysis because the emulation time budget was exhausted"
REBUILD_LIMIT = "The unpacked program did not fit in the output limit"
LAYER_LIMIT = "The file did not fit in the output limit"
MAX_NESTED_LIFTS = 4
MAX_SOURCES, MAX_SOURCE_SECONDS = 40, 30  # For the scripts inside one input. The input itself has its own time.
LIBRARY_PATHS = re.compile(r"(?:^|[\\/])(?:node_modules|site-packages|dist-packages)[\\/]", re.I)
MAX_REGION = 128 * 1024 * 1024
MAX_DICTIONARY = 32 * 1024 * 1024
MAX_QML = 1024 * 1024
MAX_CANDIDATES = 512
MAX_COPIES = 4  # Places of one embedded program that the report lists.
MAX_OVERLAY_PES = 16
MAX_WALKS = 5000  # Layers followed for the final result. Programs that start each other lead to many ways.
MAX_INFLATED = 512 * 1024 * 1024  # Bytes that the compressed resources of one file may decompress to.
MIN_SEARCH, MAX_SEARCH = 64 * 1024 * 1024, 384 * 1024 * 1024  # Bytes that the search for embedded files may copy.
# How a payload showed up while the loader ran, from the strongest evidence to the weakest.
IN_WRAPPER = "file in the PyInstaller archive", "file in the ASAR archive"
NO_SIGNS = "No signs of packing. Emulated to make sure."
INJECTION_IMPORT_SIGN = "Imports the calls that start code in another process"
REPORT_ROOM = 256 * 1024  # For the reports themselves.
MAX_EMULATION = 45
MIN_EMULATION = 5
# A program without signs of packing runs as well, since a small loader shows none. Most of them end within a second.
PROBE_SECONDS = 15
MAX_PROBING = 40  # For all such programs of one job together.
MAX_STARTS = 6  # Ways in which one program is analyzed when several others start it.
# Formats that end a branch: nothing further is unpacked out of them.
FINAL_FORMATS = {"elf", "mach-o", "wasm", "png", "pdf", "unknown"}
QLZ_HEADER = re.compile(rb"\x78[\x01\x5e\x9c\xda]")
QML_START = re.compile(rb"(?:\xef\xbb\xbf)?import (?:Qt|\.)")
GZIP_HEADER = re.compile(rb"\x1f\x8b\x08")
PACKER_PREFIXES = (
    ".themida", ".winlice", ".vmp", ".eac", "upx", ".upx",
    ".mpress", ".aspack", ".pec", ".petite", ".upack", ".enigma",
)
# Sections that hold zeros until the program runs, whatever their flags say. ".textbss" is a gap that debug builds leave.
EMPTY_SECTIONS = {"bss", ".bss", ".tls", ".textbss"}
# Sections a packer adds and leaves empty, mapped to the stub section that proves it did.
PACKER_SCRATCH_SECTIONS = {".adata": ".aspack"}
EMULATED_PACKER_PREFIXES = (".mpress", ".aspack", ".pec", ".petite", ".upack", ".enigma")


def plain_text(data):
    """Whether the data reads as text, as a configuration file or a list does."""
    text = data[:65536].decode("utf-8", "replace")
    return bool(text) and sum(c != "\ufffd" and (c.isprintable() or c in "\t\r\n\f") for c in text) >= 0.97 * len(text)


@dataclass(frozen=True)
class Section:
    name: str
    rva: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    flags: int

    @property
    def starts_empty(self):
        """Whether it is declared to hold zeros at the start. Delphi and debug builds only show that by the name."""
        return self.name.lower() in EMPTY_SECTIONS or bool(self.flags & 0x80 and not self.flags & 0x20000060)


@dataclass(frozen=True)
class PE:
    machine: int
    image_base: int
    image_size: int
    headers_size: int
    entry_rva: int
    file_alignment: int
    subsystem: int
    characteristics: int
    cli_rva: int
    certificate_size: int
    extent: int
    sections: tuple

    @classmethod
    def parse(cls, headers, available=None, mapped=False):
        available = len(headers) if available is None else available
        if len(headers) < 64 or headers[:2] != b"MZ":
            raise FormatError("Missing DOS header")
        nt = struct.unpack_from("<I", headers, 0x3C)[0]
        # Packers overlap the NT header with the DOS header, as early as offset 4. The
        # signature and all subsequent headers are still validated.
        if nt < 4 or nt + 24 > len(headers) or headers[nt:nt + 4] != b"PE\0\0":
            raise FormatError("Invalid PE signature")
        machine, count, _, _, _, opt_size, flags = struct.unpack_from(
            "<HHIIIHH", headers, nt + 4
        )
        opt = nt + 24
        table = opt + opt_size
        if not (1 <= count <= 96) or table + count * 40 > len(headers) or opt_size < 96:
            raise FormatError("Invalid optional header or section table")
        magic = struct.unpack_from("<H", headers, opt)[0]
        if magic == 0x10B:
            image_base = struct.unpack_from("<I", headers, opt + 28)[0]
            directory = 96
        elif magic == 0x20B and opt_size >= 112:
            image_base = struct.unpack_from("<Q", headers, opt + 24)[0]
            directory = 112
        else:
            raise FormatError("Unsupported PE optional header")
        entry_rva = struct.unpack_from("<I", headers, opt + 16)[0]
        section_alignment, alignment = struct.unpack_from("<II", headers, opt + 32)
        image_size, headers_size = struct.unpack_from("<II", headers, opt + 56)
        subsystem = struct.unpack_from("<H", headers, opt + 68)[0]
        directories = struct.unpack_from("<I", headers, opt + directory - 4)[0]
        if table + count * 40 > headers_size or not 0 < alignment <= 0x10000:
            raise FormatError("Invalid PE alignment or header size")
        if headers_size > available or image_size < headers_size:
            raise FormatError("Truncated PE headers or invalid image size")
        sections = []
        extent = headers_size
        for index in range(count):
            section_at = table + index * 40
            name, vsize, rva, raw_size, raw_offset = struct.unpack_from(
                "<8sIIII", headers, section_at
            )
            section_flags = struct.unpack_from("<I", headers, section_at + 36)[0]
            if rva + vsize > (image_size + 0xFFF) & ~0xFFF:
                raise FormatError("Section extends beyond the image")
            if not mapped and section_alignment >= 0x1000:
                # Match the Windows loader: a section without a file pointer has no file data,
                # and pointers round down to a 512-byte sector even when that reaches the headers.
                raw_size = raw_size + (raw_offset & 0x1FF) if raw_offset and raw_size else 0
                raw_offset &= ~0x1FF
            if raw_size and not mapped:
                if raw_offset + raw_size > available:
                    raise FormatError("Truncated or invalid section data")
                extent = max(extent, raw_offset + raw_size)
            sections.append(Section(name.rstrip(b"\0").decode("ascii", "replace"),
                                    rva, vsize, raw_offset, raw_size, section_flags))
        certificate_size = 0
        cli_rva = 0
        if directories > 4 and directory + 40 <= opt_size and not mapped:
            cert, certificate_size = struct.unpack_from("<II", headers, opt + directory + 32)
            if certificate_size and (cert < extent or cert + certificate_size > available):
                # Packers commonly copy a signed file's security directory
                # without copying its certificate. Treat it as unsigned.
                certificate_size = 0
            if certificate_size:
                extent = cert + certificate_size
        if directories > 14 and directory + 120 <= opt_size:
            cli_rva, cli_size = struct.unpack_from("<II", headers, opt + directory + 112)
            if cli_size < 72:
                cli_rva = 0
        return cls(
            machine, image_base, image_size, headers_size, entry_rva, alignment,
            subsystem, flags, cli_rva, certificate_size, extent, tuple(sections),
        )

    def file_offset(self, rva, length=1):
        if 0 <= rva and length > 0 and rva + length <= self.headers_size:
            return rva
        for section in self.sections:
            delta = rva - section.rva
            if 0 <= delta and delta + length <= section.raw_size:
                return section.raw_offset + delta
        return None

    @property
    def is_dll(self):
        return bool(self.characteristics & 0x2000)

    @cached_property
    def missing_sections(self):
        """The sections whose contents a packer or some damage took out of the file."""
        empty = [s for s in self.sections if s.virtual_size and not s.raw_size and not s.starts_empty]
        # Linkers leave out writable data that is all zeros. It only counts as missing next to missing code or constants.
        return tuple(empty) if any(s.flags & 0x20000000 or not s.flags & 0x80000000 for s in empty) else ()

    def appended(self, data):
        """Where the data behind the sections starts, and that data without the signature of a signed file."""
        if not self.certificate_size:
            return self.extent, data[self.extent:]
        start = max(self.headers_size, *(s.raw_offset + s.raw_size for s in self.sections if s.raw_size), 0)
        before = data[start:self.extent - self.certificate_size]
        # A signature starts at a multiple of 8 bytes, so zeros alone are padding.
        return (start, before + data[self.extent:]) if before.strip(b"\0") else (self.extent, data[self.extent:])

    def layout(self):
        return (
            self.machine, self.image_base,
            tuple((s.name, s.rva, s.virtual_size) for s in self.sections),
        )


@dataclass(frozen=True)
class Region:
    section: str
    rva: int
    data: bytes
    source: str
    offset: int

    def location(self, displacement):
        return {
            "section": self.section, "rva": self.rva + displacement,
            "source": self.source, "region_offset": displacement,
            "source_offset": None if self.source == "lzma1" else self.offset + displacement,
        }


@dataclass(frozen=True)
class Payload:
    """Something found inside an executable that is worth unpacking on its own."""

    name: str
    origin: str
    data: bytes
    run: str = None  # "started", "scheduled" or "released" by the emulated loader. None for what was found without running it.
    saved: str = None  # Its path in the folder of the parent, or "" for a part of the input that needs no copy.
    start: Start = None  # Its command line and the files around it, when the emulated loader decided those.

    def has_launch(self):
        return self.run in ("started", "scheduled") or bool(self.start and self.start.launch.uncertain)


@dataclass
class Found:
    """A payload that recursion will visit, together with the lesser copies of the same program."""

    payload: Payload
    digest: bytes
    identity: tuple
    run: str
    copies: list


def read_input(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise FormatError(f"{path.name} exceeds the {MAX_INPUT // (1024 * 1024)} MiB input limit")
    return data


def file_regions(data, pe, source="file"):
    return [
        Region(s.name, s.rva, data[s.raw_offset:s.raw_offset + s.raw_size], source, s.raw_offset)
        for s in pe.sections if s.raw_size
    ]


def dump_regions(data, pe, original, packed_data, mapped):
    regions = []
    recovered = []
    zero_filled = []
    for current, before in zip(pe.sections, original.sections):
        offset = current.rva if mapped else current.raw_offset
        length = (current.virtual_size or current.raw_size) if mapped else current.raw_size
        if not length:
            continue
        if offset + length > len(data):
            raise FormatError(f"Truncated analyst dump section {current.name}")
        region = Region(current.name, current.rva, data[offset:offset + length], "dump", offset)
        regions.append(region)
        useful_size = current.virtual_size or length
        changed = region.data[:useful_size]
        old = packed_data[before.raw_offset:before.raw_offset + min(before.raw_size, useful_size)]
        if changed != old and changed.count(0) != len(changed):
            recovered.append((region, "analyst-dump", changed))
        elif before in original.missing_sections and changed.count(0) == len(changed):
            zero_filled.append(region)
    return regions, recovered, zero_filled


def lzma_descriptor_recovery(data, pe):
    """Recover raw LZMA1-packed PE sections (both .NET and native VMProtect 3.x descriptor layouts)."""
    missing_list = pe.missing_sections
    missing = {s.rva: s for s in missing_list}
    if not missing:
        return []

    recovered = {}
    regions = file_regions(data, pe)
    if pe.cli_rva:
        for region in regions:
            for match in re.finditer(rb"\x05\x00\x00\x00", region.data):
                entry = match.start() - 4
                if entry < 0 or entry + 16 > len(region.data):
                    continue
                props_rva, _, _, dst = struct.unpack_from("<IIII", region.data, entry)
                if dst not in missing:
                    continue
                props_at = pe.file_offset(props_rva, 5)
                if props_at != region.offset + entry - 5:
                    continue
                prop, dictionary = struct.unpack_from("<BI", data, props_at)
                pb, rest = divmod(prop, 45)
                lp, lc = divmod(rest, 9)
                if pb > 4 or lc + lp > 4 or not 4096 <= dictionary <= MAX_DICTIONARY:
                    continue

                streams = []
                seen = set()
                for cursor in range(entry + 8, len(region.data) - 7, 8):
                    src, dst = struct.unpack_from("<II", region.data, cursor)
                    start = pe.file_offset(src)
                    if (dst not in missing or dst in seen or start is None or
                            not region.offset <= start < props_at):
                        break
                    seen.add(dst)
                    streams.append((start, missing[dst]))
                    if seen == missing.keys():
                        break

                streams.sort(key=lambda item: item[0])
                for i, (start, section) in enumerate(streams):
                    if section.rva in recovered:
                        continue
                    end = streams[i + 1][0] if i + 1 < len(streams) else props_at
                    maximum = ((section.virtual_size + pe.file_alignment - 1)
                               // pe.file_alignment * pe.file_alignment)
                    if start >= end or maximum > MAX_REGION:
                        continue
                    try:
                        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[{
                            "id": lzma.FILTER_LZMA1, "dict_size": dictionary,
                            "lc": lc, "lp": lp, "pb": pb,
                        }])
                        decoded = decoder.decompress(data[start:end], max_length=maximum + 1)
                    except lzma.LZMAError:
                        continue
                    if not decoder.eof or not section.virtual_size <= len(decoded) <= maximum:
                        continue
                    recovered[section.rva] = Region(section.name, section.rva, decoded, "lzma1", start)
        if recovered:
            return [recovered[rva] for rva in sorted(recovered)]

    # Pattern 2: Native VMProtect 3.x LZMA1 packing descriptor
    # Locate 5-byte LZMA1 properties (prop=0x5D + power-of-2 dict_size), then xref props_rva ->
    # table of [props_rva, (src_rva_i, tag_i) * len(missing_list)].
    dict_sizes = (0x10000, 0x40000, 0x100000, 0x200000, 0x400000, 0x800000, 0x1000000, 0x2000000)
    props_candidates = []
    for region in regions:
        for dct in dict_sizes:
            pat = struct.pack("<BI", 0x5D, dct)
            pos = region.data.find(pat)
            while pos != -1 and len(props_candidates) < 32:
                props_candidates.append((region.rva + pos, 0x5D, dct))
                pos = region.data.find(pat, pos + 1)

    for props_rva, prop, dictionary in props_candidates:
        pb, rest = divmod(prop, 45)
        lp, lc = divmod(rest, 9)
        needle = struct.pack("<I", props_rva)
        for region in regions:
            pos = region.data.find(needle)
            while pos != -1:
                tbl = pos + 4
                if tbl + len(missing_list) * 8 <= len(region.data):
                    stream_offs = []
                    valid = True
                    for idx, sec in enumerate(missing_list):
                        src_rva = struct.unpack_from("<I", region.data, tbl + idx * 8)[0]
                        src_off = pe.file_offset(src_rva, 6)
                        if src_off is None or data[src_off] != 0x00:
                            valid = False
                            break
                        stream_offs.append((src_off, sec))
                    if valid:
                        trial = {}
                        all_ok = True
                        for src_off, sec in stream_offs:
                            maximum = ((sec.virtual_size + pe.file_alignment - 1)
                                       // pe.file_alignment * pe.file_alignment)
                            if maximum > MAX_REGION:
                                all_ok = False
                                break
                            try:
                                decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[{
                                    "id": lzma.FILTER_LZMA1, "dict_size": dictionary,
                                    "lc": lc, "lp": lp, "pb": pb,
                                }])
                                decoded = decoder.decompress(data[src_off:], max_length=maximum + 1)
                            except lzma.LZMAError:
                                all_ok = False
                                break
                            if not decoder.eof or not (0 < len(decoded) <= maximum):
                                all_ok = False
                                break
                            trial[sec.rva] = Region(sec.name, sec.rva, decoded, "lzma1", src_off)
                        if all_ok and len(trial) == len(missing_list):
                            return [trial[rva] for rva in sorted(trial)]
                pos = region.data.find(needle, pos + 1)
    return []


def pe_candidates(regions, xor_keys, budget):
    tables = {
        key: bytes(value ^ key for value in range(256))
        for key in xor_keys
    }
    for region in regions:
        for key, table in tables.items():
            marker = b"MZ".translate(table)
            cursor = 0
            while True:
                pos = region.data.find(marker, cursor)
                if pos < 0 or pos + 64 > len(region.data):
                    break
                cursor = pos + len(marker)
                if not budget.spend():
                    return
                view = memoryview(region.data)[pos:]
                dos = bytes(view[:64]).translate(table) if key else view
                nt = struct.unpack_from("<I", dos, 0x3C)[0]
                if not 4 <= nt <= 0x10000 or nt + 24 > len(view):
                    continue
                sig = bytes(view[nt:nt + 4])
                if sig != b"PE\0\0".translate(table):
                    continue
                # An embedded file needs its whole header table, not its whole body, to validate.
                if key:
                    coff = bytes(view[nt + 4:nt + 24]).translate(table)
                    _, count, _, _, _, opt_size, _ = struct.unpack("<HHIIIHH", coff)
                    header_end = nt + 24 + opt_size + count * 40
                    if not 1 <= count <= 96 or header_end > len(view):
                        continue
                    headers = bytes(view[:header_end]).translate(table)
                else:
                    headers = view
                try:
                    pe = PE.parse(headers, available=len(view))
                except FormatError:
                    continue
                blob = view[:pe.extent]
                if not budget.spend(len(blob)):
                    return
                if key:
                    blob = bytes(blob).translate(table)
                yield pe, blob, embedded_record(region, pos, pe, blob, "single-byte-xor" if key else "plain", key)


def embedded_record(region, pos, pe, blob, transform, key=0):
    kind = "managed" if pe.cli_rva else (
        "native-system" if pe.subsystem == 1 else (
            "native-dll" if pe.characteristics & 0x2000 else "native-executable"
        )
    )
    return {
        **region.location(pos), "size": len(blob), "sha256": sha256(blob).hexdigest(),
        "kind": kind, "machine": pe.machine, "certificate_table_size": pe.certificate_size,
        "transform": transform, "xor_key": key or None,
    }


def encoded_candidates(regions, budget):
    """PEs that are compressed, stored as text or behind a key that nobody had to supply."""
    for region in regions:
        blob = bytes(region.data)
        packed = ((pos, plain, method, None) for pos, plain, method in unpack_decode.find_packed(blob, budget=budget))
        for pos, plain, method, key in chain(unpack_decode.find_encoded(blob, budget=budget), packed):
            try:
                pe = PE.parse(plain)
            except FormatError:
                continue
            record = embedded_record(region, pos, pe, plain, method)
            yield pe, plain, {**record, "key": key.hex()} if key else record


def different(candidates, warnings):
    """What one search found, without the rest of many copies. Neither those nor decoys take the place of the next search."""
    copies = {}
    for found in candidates:
        item = found[2]
        if item["sha256"] not in copies and len(copies) >= MAX_CANDIDATES:
            warnings.append("Embedded PE candidate limit reached")
            return
        places = copies.setdefault(item["sha256"], [])
        if len(places) < MAX_COPIES:
            places.append(item)
            yield found
        else:
            places[0]["places_left_out"] = places[0].get("places_left_out", 0) + 1


def gzip_resources(data, pe, limit, spent):
    """Yield (offset, stored size, bytes) for each compressed .NET resource. The bytes are None above limit.

    spent holds what was decompressed for all images of a file, so that many compression bombs cannot add up.
    """
    if not pe.cli_rva:
        return
    cli = pe.file_offset(pe.cli_rva, 72)
    if cli is None:
        return
    rva, size = struct.unpack_from("<II", data, cli + 24)
    if not rva or not 0 < size <= MAX_REGION:
        return
    start = pe.file_offset(rva, size)
    if start is None:
        return
    for match in GZIP_HEADER.finditer(data, start + 4, start + size):
        offset = match.start() - 4
        stored = struct.unpack_from("<I", data, offset)[0]
        if stored < 18 or offset + 4 + stored > start + size:
            continue
        if spent[0] >= MAX_INFLATED:
            yield offset, stored, None
            return
        # The one byte more tells a stream that goes on from one that ends at the limit.
        allowed = min(limit, MAX_INFLATED - spent[0])
        position, end, tail = offset + 4, offset + 4 + stored, b""
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        pieces, length, more = [], 0, False
        try:
            while not decoder.eof and length <= allowed and (tail or more or position < end):
                if not tail and position < end:
                    tail = data[position:min(position + 0x1000, end)]
                    position += len(tail)
                wanted = min(0x100000, allowed + 1 - length)
                piece = decoder.decompress(tail, wanted)
                tail, more = decoder.unconsumed_tail, len(piece) == wanted
                pieces.append(piece)
                length += len(piece)
                spent[0] += len(piece)
        except zlib.error:
            spent[0] += 0x100000  # A damaged stream costs the piece that could not be counted.
            continue
        if length > allowed:
            yield offset, stored, None
        elif decoder.eof and not decoder.unused_data and position >= end:
            yield offset, stored, b"".join(pieces)


def is_qml(data):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return False
    return text.startswith("import ") and "{" in text and text.rstrip().endswith("}")


def qml_candidates(regions, budget):
    for region in regions:
        data = region.data
        for match in QML_START.finditer(data):
            start = match.start()
            if start < 4:
                continue
            size = struct.unpack_from(">I", data, start - 4)[0]
            if 0 < size <= MAX_QML and start + size <= len(data):
                if not budget.spend(size):
                    return
                plain = data[start:start + size]
                if is_qml(plain):
                    yield region, start - 4, "qt-plain", plain
        for match in QLZ_HEADER.finditer(data):
            start = match.start()
            if start < 8:
                continue
            stored, size = struct.unpack_from(">II", data, start - 8)
            end = start + stored - 4
            if not (4 < stored <= MAX_QML and 0 < size <= MAX_QML and end <= len(data)):
                continue
            if not budget.spend(stored + size):
                return
            try:
                decoder = zlib.decompressobj()
                plain = decoder.decompress(data[start:end], size + 1)
            except zlib.error:
                continue
            if decoder.eof and not decoder.unused_data and len(plain) == size and is_qml(plain):
                yield region, start - 8, "qt-zlib", plain


def write_artifact(stage, name, data):
    path = stage / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)
    return {"path": name, "size": len(data), "sha256": sha256(data).hexdigest()}


class Output:
    """The files that belong to one report. What does not fit is described in the report and not saved."""

    def __init__(self, folder, room, files):
        self.folder, self.room, self.files, self.left_out = folder, room, files, 0
        self.dropped = []  # Digests of the programs that did not fit.

    def left(self):
        return max(0, self.room - folder_size(self.folder))

    def members_left(self):
        return max(0, self.files - sum(1 for path in self.folder.rglob("*") if path.is_file()))

    def save(self, name, data):
        """Save one file. Names come from the file that is analyzed, so a name that is taken gets a number."""
        if len(data) > self.left() or self.members_left() <= 0:
            self.left_out += 1
            if data[:2] == b"MZ":
                self.dropped.append(sha256(data).hexdigest())
            return {"retained": False, "size": len(data), "sha256": sha256(data).hexdigest()}
        path, number = Path(name), 1
        while (self.folder / name).exists():
            number += 1
            name = path.with_name(f"{path.stem}-{number}{path.suffix}").as_posix()
        return write_artifact(self.folder, name, data)


class EmulationTime:
    """Hands out the seconds that each program of a job may run in the emulator."""

    def __init__(self, seconds, follow):
        self.deadline, self.follow, self.probing = time.monotonic() + seconds, follow, MAX_PROBING

    def nested_seconds(self):
        left = self.deadline - time.monotonic() - MIN_EMULATION
        return min(MAX_EMULATION, left) if self.follow and left >= MIN_EMULATION else 0

    def allow(self, nested, suspected):
        """Seconds for the next program. Zero means that it must not run."""
        limit = self.nested_seconds() if nested else MAX_EMULATION
        if not suspected:
            limit = min(limit, PROBE_SECONDS, self.probing)
        return limit if limit >= 1 else 0

    def reading(self, seconds):
        """Seconds for a step that reads what a file holds. All steps after the time limit share the grace period."""
        return max(1, min(seconds, self.deadline + READING_GRACE - time.monotonic()))

    def probed(self, seconds):
        self.probing -= seconds


def save_partial_sections(output, data, report):
    """Keep available section bytes at their RVAs without fabricating a PE or a successful recovery."""
    if (report["status"] != "partial" or report.get("rebuilt_pe") or (report.get("analysis_image") or {}).get("path")
            or not report["sections_without_file_data"]):
        return
    pe = PE.parse(data)
    # A large virtual extent in an untrusted header must not crowd out the other results.
    if pe.image_size > min(output.left(), MAX_REGION) or not output.members_left():
        report["warnings"].append("The section map would exceed the output limit.")
        return
    recovered = {row["rva"]: row for row in report["recovered_sections"] if "path" in row}
    ranges = []
    end = pe.headers_size
    for section in sorted(pe.sections, key=lambda s: s.rva):
        length = section.virtual_size or section.raw_size
        if not length:
            continue
        if section.rva < end or section.rva + length > pe.image_size:
            report["warnings"].append("Cannot map overlapping or out-of-bounds sections.")
            return
        end = section.rva + length
        row = recovered.get(section.rva)
        size = min(length, row["size"] if row else section.raw_size)
        if size:
            ranges.append({"section": section.name, "rva": section.rva, "size": size,
                           "source": "recovered" if row else "input", "offset": section.raw_offset if not row else 0})
    if not ranges:
        return
    image = bytearray(pe.image_size)
    for span in ranges:
        start, size, offset = span["rva"], span["size"], span["offset"]
        row = recovered.get(start)
        source = (output.folder / row["path"]).read_bytes() if row else data
        image[start:start + size] = memoryview(source)[offset:offset + size]
    report["section_map"] = {**output.save("images/sections.bin", image),
                             "layout": "rva", "ranges": ranges, "gap_fill": 0}


def mapped_file_view(data, pe):
    """Make a file-layout copy for tools that cannot read an RVA-indexed dump."""
    view = bytearray(data)
    nt = struct.unpack_from("<I", view, 0x3C)[0]
    opt = nt + 24
    optional_size = struct.unpack_from("<H", view, nt + 20)[0]
    table = opt + optional_size
    unpack_triage.clear_mapped_certificate(view)
    for index, section in enumerate(pe.sections):
        size = section.virtual_size or section.raw_size
        struct.pack_into("<II", view, table + index * 40 + 16, size, section.rva if size else 0)
    return view


def run_vmp_backend(data, input_name, original, digest, opts, stage, record, import_dir):
    output = stage / "backends" / "vmpunpack"
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="unpack-vmp-") as temporary:
        work = Path(temporary)
        source = work / "input" / input_name
        if not import_dir:
            source.parent.mkdir()
            source.write_bytes(data)
        image_name, artifacts = unpack_backends.vmpunpack(opts, source, work, output, digest, import_dir)
    record["artifacts"] = artifacts
    meta_path = output / "unpacked.meta"
    if meta_path.stat().st_size > 4096:
        raise FormatError("vmpunpack metadata is oversized")
    raw = read_input(output / "unpacked.bin")
    image = read_input(output / image_name)
    raw_pe = PE.parse(raw, mapped=True)
    if original.certificate_size:
        PE.parse(image, mapped=True)
        image = bytearray(image)
        unpack_triage.clear_mapped_certificate(image)
    pe = PE.parse(image)
    try:
        metadata = dict(line.split("=", 1) for line in meta_path.read_text().splitlines() if "=" in line)
        oep, entry, size, base = (int(metadata[key], 16)
                                  for key in ("oep_rva", "entry_rva", "size_of_image", "base"))
    except (KeyError, ValueError) as exc:
        raise FormatError("Invalid vmpunpack entry or image size metadata") from exc
    if (entry != original.entry_rva or raw_pe.entry_rva != entry or pe.entry_rva != oep or
            size not in (original.image_size, (original.image_size + 0xFFF) & ~0xFFF) or
            len(raw) != size or pe.layout() != original.layout() or raw_pe.layout() != pe.layout() or
            not 0 < oep < original.image_size or pe.file_offset(oep) is None):
        raise FormatError("vmpunpack image, entry point, or section layout did not match the input")
    record.update(oep_rva=oep, mapped_base=base)
    return output / image_name, raw, image


def lift_backend(name, opts, image, stage, record):
    pe = PE.parse(image)
    va = opts.lift_va if opts.lift_va is not None else pe.image_base + pe.entry_rva
    if name == "mergen" and pe.file_offset(va - pe.image_base) is None:
        raise FormatError("Mergen needs a file-backed function address; select one with --lift-va")
    output = stage / "backends" / name
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix=f"unpack-{name}-") as temporary:
        work = Path(temporary)
        source = work / "input.exe"
        source.write_bytes(image)
        record["input_sha256"] = sha256(image).hexdigest()
        if name == "mergen":
            record["function_va"] = va
        record["artifacts"] = unpack_backends.lift(name, opts, source, work, output, va)
    record["status"] = "completed" if record["artifacts"] else "no-results"


def entry_section(pe):
    return next((s for s in pe.sections if 0 <= pe.entry_rva - s.rva < max(s.virtual_size, s.raw_size)), None)


def automatic_vmp(path, digest, opts, needs_recovery, nested, warnings):
    if opts.dump:
        return None, None
    if not nested:
        candidate = path.with_name(f"{path.stem}_unpacked")
        if candidate.is_dir():
            try:
                unpack_backends.vmp_artifact_names(candidate, digest)
            except (FormatError, OSError) as exc:
                warnings.append(f"Skipped vmpunpack output beside the input: {exc}")
            else:
                return candidate, {"status": "pending", "reason": "Matching vmpunpack output beside the input"}
    if not needs_recovery:
        return None, None
    problem = ("Live vmpunpack is available for top-level inputs." if nested else
               unpack_backends.vmp_setup_problem())
    if problem:
        return None, {"status": "skipped", "reason": problem}
    return None, {"status": "pending", "reason": "VMProtect sections and a packed PE layout"}


def automatic_mergen(pe, allow_lift, packed_entry=False):
    section = entry_section(pe)
    if (packed_entry or not pe.entry_rva or section is None or not section.flags & 0x20000000 or
            pe.file_offset(pe.entry_rva) is None or
            section.name.lower().startswith(PACKER_PREFIXES)):
        return None
    if not allow_lift:
        return {"status": "skipped", "reason": "Reached the automatic function-lift limit for nested files"}
    try:
        unpack_backends.executable(None, "mergen")
    except (FormatError, OSError) as exc:
        return {"status": "skipped", "reason": str(exc)}
    return {"status": "pending", "reason": "File-backed native x64 entry point"}


def resource_payloads(items, stage):
    for item in items:
        if item.get("path") and item["format"] not in FINAL_FORMATS:
            name = Path(item["path"]).name
            if item["format"] == "zip" and (item["id"].lower().endswith(".jar") or item["type"].casefold() in ("jar", "java_archive")):
                name = name.removesuffix(".bin")
                if not name.lower().endswith(".jar"):
                    name += ".jar"
            yield Payload(name, f"resource {item['id']}", (stage / item["path"]).read_bytes(), saved=item["path"])


def overlay_payloads(overlay, saved, budget):
    """Data appended to a PE: an archive, another executable, or an encoded one."""
    archive = find_archive(overlay)
    if archive:
        yield Payload("overlay.bin", "archive appended to the file", overlay[archive:], saved="")
        return
    if detect_format(overlay) not in FINAL_FORMATS:
        yield Payload("overlay.bin", "data appended to the file", overlay, saved=saved)
        return
    once = unpack_decode.once
    for number, (offset, blob, _) in enumerate(once(budget.timed(find_pes(overlay, MAX_OVERLAY_PES + 1, budget=budget)))):
        if number == MAX_OVERLAY_PES:
            budget.full = True
            break
        yield Payload(f"overlay-{offset:08x}.exe", "data appended to the file", blob)
    for offset, blob, method, _ in once(unpack_decode.find_encoded(overlay, budget=budget)):
        yield Payload(f"overlay-{offset:08x}.exe", f"data appended to the file, {method}", blob)
    for offset, blob, method in once(unpack_decode.find_packed(overlay, budget=budget)):
        yield Payload(f"overlay-{offset:08x}.exe", f"data appended to the file, {method}", blob)


def is_program(data):
    try:
        return data.startswith(b"MZ") and not PE.parse(data).is_dll
    except FormatError:
        return False


def holds_program(data, opts, budget, depth=3):
    """Whether an archive can have a program in it. Most that belong to Python or a web page only hold modules or pictures."""
    kind, room, lost = identify(data, opts), max(0, min(budget.left, MAX_MEMBER)), []
    if kind not in ARCHIVE_FORMATS | STREAM_FORMATS:
        return False
    if not budget.spend():
        return True
    try:
        for _, blob in ([("", decode_stream(data, kind, room, opts.libarchive))] if kind in STREAM_FORMATS else
                        archive_members(data, kind, room, None, [], opts.libarchive, lost, deadline=budget.deadline)):
            if not budget.spend(len(blob)) or not depth or is_program(blob) or holds_program(blob, opts, budget, depth - 1):
                return True
    except DECODER_ERRORS as exc:  # The layer of a damaged archive says what is wrong with it.
        return kind != "zlib" or isinstance(exc, LimitError)
    return bool(lost)


def member_payloads(wrapper, kind, stage, opts, seconds):
    """The programs among the files of a PyInstaller or ASAR archive, and archives with one. Libraries belong to its runtime."""
    label = {"asar": "ASAR", "pyinstaller": "PyInstaller"}[kind]
    files, disk, budget = [], {}, unpack_decode.Budget(MAX_SEARCH)
    scripts, pyz, python_files = [], [], []
    budget.deadline = time.monotonic() + seconds
    for item in wrapper["items"]:
        saved = f"wrappers/{kind}/{item['path']}"
        blob = (stage / saved).read_bytes()
        path = Start.archive_path(item["name"]) if not item.get("incomplete") else ""
        if path:
            disk[path.casefold()] = Start.archive_file(path, blob)
        if runtime_file(path, blob):
            continue
        if is_program(blob):
            files.append((item, blob, path, saved))
        elif kind == "pyinstaller" and item.get("type") == "s" and blob[:1] in (b"c", b"\xe3") and path:
            name = Path(item["path"]).name
            if not name.startswith(("pyiboot", "pyimod", "pyi_rth_")):
                scripts.append((name if name.endswith(".pyc") else name + ".pyc", blob, saved))
        elif kind == "pyinstaller" and path and unpack_source.ENDINGS.get(Path(item["path"]).suffix.lower()) in (
                "python", "python-bytecode"):
            python_files.append((item, blob, path, saved))
        elif kind == "pyinstaller" and item.get("type") == "z":
            if path and blob.startswith(b"PYZ\0"):
                pyz.append(blob)
        elif not item.get("incomplete") and holds_program(blob, opts, budget):
            yield Payload(Path(item["path"]).name, f"file in the {label} archive", blob, saved=saved)
    runtimes = runtime_entries(disk) if kind == "pyinstaller" else {}
    if scripts:
        from unpack_pyc import bundled_python
        for name, blob, saved in bundled_python(scripts, pyz, wrapper.get("python_version"), wrapper.get("legacy_pyz_key"),
                                                budget.deadline):
            yield Payload(name, "Python program in the PyInstaller archive", blob, saved=saved,
                          start=Start.archive_member(blob, Start.archive_path(name), runtimes) if runtimes else None)
    for item, blob, path, saved in python_files:
        yield Payload(Path(item["path"]).name, "Python program in the PyInstaller archive", blob, saved=saved,
                      start=Start.archive_member(blob, path, runtimes) if runtimes else None)
    for item, blob, path, saved in files:
        yield Payload(Path(item["path"]).name, f"file in the {label} archive", blob, saved=saved,
                      start=Start.archive_member(blob, path, disk))


def folder_size(folder):
    return sum(path.stat().st_size for path in folder.rglob("*") if path.is_file())


def is_released_code(item, suspected=True):
    """Whether a dumped payload makes the program a loader.

    A plain file that nothing started does not. Ordinary programs, without signs of packing, also write programs
    that they do not start, such as a driver.
    """
    return bool(item.get("started") or item.get("scheduled")) or item["kind"] != "file" and (
        suspected or item.get("launch_uncertain") or not item["origin"].startswith(WRITTEN_TO))


def fit_emulator_output(folder, payloads, artifacts, room, files, warnings, image_first=False, label="Emulator"):
    """Keep released programs first when the emulator used more than its share of the output.

    image_first says that the memory image is all there is of the unpacked program, so plain files come after it.
    """
    paths = {item["path"]: item for item in payloads}
    ordered = sorted(payloads, key=lambda item: (not item.get("started"), not item.get("scheduled"),
                                                item.get("kind") == "file", not item.get("launch_uncertain")))
    names = [item["path"] for item in ordered] + ["unpacked.bin", "network.json", "backend.log"]
    if image_first:
        programs = sum(is_released_code(item) for item in ordered)
        names.insert(programs, names.pop(len(ordered)))
    for temporary in list(folder.rglob(unpack_child.ATOMIC_DIR)):
        shutil.rmtree(temporary, ignore_errors=True)
    inventory = {path.relative_to(folder).as_posix(): path for path in sorted(folder.rglob("*")) if path.is_file()}
    recorded = {item["name"]: item for item in artifacts}
    artifacts.clear()
    omitted = []
    for name in dict.fromkeys(chain(names, inventory)):
        path = inventory.get(name)
        if path is None:
            if name in paths:
                paths[name]["retained"] = False
                warnings.append(f"The emulator recorded {name} but its file is missing.")
            continue
        size = path.stat().st_size
        if size <= room and files > 0:
            room -= size
            files -= 1
            if name in recorded:
                artifacts.append(recorded[name])
            elif name not in paths:
                artifacts.append({"name": name, "size": size, "sha256": unpack_integrity.file_digest(path)})
        else:
            omitted.append(name)
            path.unlink()
            if name in paths:
                paths[name]["retained"] = False
    if omitted:
        warnings.append(f"{label} files left out because of the output limit: {', '.join(omitted[:20])}" +
                        (f" and {len(omitted) - 20} more" if len(omitted) > 20 else ""))
    return bool(omitted)


def program_name(stem, data):
    """A file name with the extension that fits the program in data."""
    return stem + (".dll" if PE.parse(data).is_dll else ".exe")


def drop_records(stage, report):
    """Leave out what only describes the run: the logs of the backends and a network record without an event."""
    names = ["backend.log"]
    if (report.get("network") or {}).get("event_count") == 0:
        names.append("network.json")
        del report["network"]
    for record in report.get("backends", ()):
        folder = stage / "backends" / record["backend"]
        for name in names:
            (folder / name).unlink(missing_ok=True)
        if record.get("artifacts"):
            record["artifacts"] = [item for item in record["artifacts"] if item["name"] not in names]


def network_record(stage):
    """What the report says about the network log of the emulator."""
    path = stage / NETWORK_LOG
    log = json.loads(path.read_text(encoding="utf-8"))
    places = {True: {}, False: {}}  # By whether the program tried to reach the place. An ordered set each.
    for event in log["events"]:
        if place := event.get("url") or event.get("host"):
            places[unpack_network.reaches_out(event)][place] = None
    downloads = dict.fromkeys((event["url"], event["file"]) for event in log["events"] if event.get("url") and event.get("file"))
    named = {*places[True], *(unpack_describe.host_of(place) for reached in places.values() for place in reached if "://" in place)}
    connections = dict.fromkeys(event["host"] for event in log["events"] if event.get("host") and
                                event["api"].rpartition("!")[2] in ("connect", "WSAConnect", "ConnectEx"))
    lists = {"destinations": list(places[True]),
             "prepared": [place for place in places[False] if place not in named and place.casefold() not in named],
             "connections": list(connections),
             "sent": list(dict.fromkeys(place for event in log["events"] if (event.get("payload") or {}).get("requested_bytes")
                                        and (place := event.get("url") or event.get("host")))),
             "downloads": [{"url": url, "file": file} for url, file in downloads]}
    return {"path": NETWORK_LOG, "sha256": unpack_integrity.file_digest(path), "size": path.stat().st_size,
            **{key: log[key] for key in ("mode", "scope", "event_count", "dropped_events", "captured_payload_bytes")},
            **{key: items[:32] for key, items in lists.items() if items or key == "destinations"},
            **{key + "_left_out": len(items) - 32 for key, items in lists.items() if len(items) > 32}}


@dataclass
class Way:
    """What following the contents of a layer came to."""
    programs: list = field(default_factory=list)  # The programs on it. The last one is the innermost.
    missed: list = field(default_factory=list)  # Digest and evidence of what a limit left out next to it.
    path: set = field(default_factory=set)  # The digests of all layers on it.
    uncertainty: dict = field(default_factory=dict)
    several: Optional[str] = None  # Why it ends in front of several programs.
    loops: bool = False  # Whether it ends because everything further leads back to a layer before it.
    turned: bool = False  # Whether something was passed over for that reason. From another layer the way can differ.


@dataclass
class Later:
    """What an unpacked program did when it was opened again without a layer of its own, for the file that it came from."""
    folder: Path  # Of the report on that file.
    actions: list = field(default_factory=list)
    log: Optional[dict] = None  # The record of the network log that holds both runs.
    stopped: bool = False  # Whether an error of the emulator ended the run.

    def merge_log(self, log, room):
        """Write the events of the program behind those of the file, if they fit. Returns how much the file grew."""
        path = self.folder / NETWORK_LOG
        before = path.read_bytes() if path.is_file() else b""
        path.parent.mkdir(parents=True, exist_ok=True)
        saved = unpack_network.write_merged(path.parent, [*([json.loads(before)] if before else []), log])
        if saved["size"] - len(before) > room:
            path.write_bytes(before) if before else path.unlink()
            return None
        self.log = saved
        return saved["size"] - len(before)

    def add_to(self, report):
        before = unpack_describe.network_actions(report)
        if self.log:
            for record in report["backends"]:
                if record["backend"] == "unicorn":
                    record["artifacts"] = [item for item in record.get("artifacts", ()) if item["name"] != self.log["name"]]
                    record["artifacts"].append(self.log)
            report["network"] = network_record(self.folder)
        own = [item for item in report.get("actions", ()) if item not in before]
        found = [*own, *self.actions, *unpack_describe.network_actions(report)]
        if found:
            report["actions"] = list({tuple(item.values()): item for item in found}.values())
        if self.stopped:
            report["emulator_stopped"] = True


def save_rebuilt(output, rebuilt, appended, warnings):
    """Save a rebuilt program with the data that followed the packed one, because the program may read it."""
    omitted = 0
    if appended and len(rebuilt) + len(appended) > output.left():
        omitted = len(appended)
        warnings.append(f"The rebuilt file does not include the {len(appended)} bytes that were appended to the packed "
                        "file, because of the output limit.")
        appended = b""
    saved = output.save("images/" + program_name("rebuilt", rebuilt), bytes(rebuilt) + appended)
    if not saved.get("path"):
        warnings.append("The rebuilt file did not fit in the output limit and was not saved.")
        return None
    saved["contents"] = unpack_describe.contents(unpack_triage.section_entropies(rebuilt, PE.parse(rebuilt)), len(appended))
    if appended:
        saved["appended_size"] = len(appended)
    if omitted:
        saved["appended_omitted"] = omitted
    return saved


def recover_pe(data, path, opts, output, clock, *, nested=False, reopened=False, allow_lift=True, found=None, start=None,
               depth_limited=False):
    """Analyze one PE into output. Payloads worth unpacking further are appended to found.

    clock is the EmulationTime of the job, which limits automatic emulation only. reopened says that data is a
    program that Peelback has just unpacked. start is how another program started this one.
    """
    start = start or Start.first(data, path.name)
    original, stage = PE.parse(data), output.folder
    _, appended = original.appended(data)
    overlay_data, overlay_pe = data, original
    digest = sha256(data).hexdigest()
    warnings = []
    report = {
        "format": "pe",
        "input": {"name": path.name, "size": len(data), "sha256": digest},
        "image": asdict(original),
        "analysis_image": None,
        "recovered_sections": [],
        "embedded_pe": [],
        "gzip_resources": [],
        "qml": [],
        "warnings": warnings,
    }
    indicators = [s.name for s in original.sections if s.name.lower().startswith(PACKER_PREFIXES)]
    has_zero_raw_exec = any(s.flags & 0x20000000 for s in original.missing_sections)
    vmp_markers = b"VMProtectBegin" in data or b"VMProtectEnd" in data
    vmprotect = any(name.lower().startswith(".vmp") for name in indicators) or vmp_markers
    entry = entry_section(original)
    renamed_packed_entry = (
        entry is not None and len(original.sections) > 1 and
        entry != original.sections[0] and has_zero_raw_exec
    )
    protected_entry = (entry is not None and entry.name in indicators) or renamed_packed_entry
    entry_offset = original.file_offset(original.entry_rva)
    pecompact_entry_marker = (entry_offset is not None and
                              b"PECompact2" in data[entry_offset:entry_offset + 128])
    first_executable = next((s for s in original.sections if s.flags & 0x20000000), None)
    compact_upack_stub = False
    if first_executable is not None and first_executable.raw_offset < original.headers_size:
        mapped_raw = first_executable.raw_offset - first_executable.raw_offset % original.file_alignment
        stub_offset = mapped_raw + original.entry_rva - first_executable.rva
        stub = data[stub_offset:stub_offset + 7]
        compact_upack_stub = (stub[:1] == b"\xbe" and stub[5:7] == b"\xad\x50")
    enigma_entry_marker = bool(entry and entry.raw_size and b"Enigma Protector" in data[
        entry.raw_offset:entry.raw_offset + min(entry.raw_size, 65536)
    ])
    original_imports = unpack_triage.parse_pe_imports(data, original)
    packed_score, packed_signs = unpack_triage.packing_signs(data, original, sum(map(len, original_imports.values())))
    protected_entry = (protected_entry or pecompact_entry_marker or compact_upack_stub or enigma_entry_marker or
                       packed_score >= unpack_triage.PACKED_SCORE)
    if packed_signs:
        report["packing_signs"] = {"score": packed_score, "reasons": packed_signs}
    payload_signs = unpack_triage.loader_signs(data, original, original_imports)
    if payload_signs:
        report["loader_signs"] = payload_signs
    needs_vmp_recovery = vmprotect and (
        (entry is not None and entry.name.lower().startswith(".vmp")) or
        renamed_packed_entry or
        (not protected_entry and has_zero_raw_exec)
    )
    automatic = not opts.backend and not opts.no_backends
    auto_native = automatic and original.machine == 0x8664 and not original.cli_rva
    auto_x86 = automatic and original.machine == 0x14C and not original.cli_rva
    report["backend_mode"] = ("unpack-only" if opts.unpack_only else "auto" if automatic else
                              "off" if opts.no_backends else "manual")

    backend_order = sorted(opts.backend, key=lambda name: (0 if name == "vmpunpack" else 1 if name == "unicorn" else 2))
    backend_records = {name: {"backend": name, "status": "pending"} for name in backend_order}
    import_dir = opts.vmpunpack_output
    if auto_native and not opts.unpack_only:
        import_dir, choice = automatic_vmp(path, digest, opts, needs_vmp_recovery, nested, warnings)
        if choice:
            backend_records["vmpunpack"] = {"backend": "vmpunpack", **choice}

    dump = dump_data = lifted_image = None
    vmp_record = backend_records.get("vmpunpack")
    if vmp_record is not None and vmp_record["status"] == "pending":
        vmp_record["input_sha256"] = digest
        room, files = output.left(), output.members_left()
        try:
            if original.machine != 0x8664:
                raise FormatError("vmpunpack expects a native x64 PE")
            dump, dump_data, lifted_image = run_vmp_backend(
                data, path.name, original, digest, opts, stage, vmp_record, import_dir
            )
        except (FormatError, OSError) as exc:
            vmp_record.update(status="failed", error=str(exc))
        else:
            vmp_record["status"] = "completed"
            room -= len(lifted_image) if len(lifted_image) <= room else 0
            files -= 1
        fit_emulator_output(stage / "backends" / "vmpunpack", [], vmp_record.setdefault("artifacts", []),
                            room, files, warnings, label="vmpunpack")
    vmp_recovered = lifted_image is not None

    # Fast static offline VMProtect raw LZMA1 section recovery before falling back to live emulation
    static_lzma = []
    if opts.dump is None and not vmp_recovered and has_zero_raw_exec:
        static_lzma = lzma_descriptor_recovery(data, original)
    static_lzma_complete = bool(static_lzma) and all(
        s.rva in {r.rva for r in static_lzma} for s in original.missing_sections
    )

    # These packers can retain raw bytes in the original code section. An entry
    # stub in a named packer section is enough to attempt bounded emulation;
    # Unicorn still requires an observed OEP or recovered payload to succeed.
    named_packer_stub = (entry is not None and first_executable is not None and
                         entry.rva > first_executable.rva and
                         entry.name.lower().startswith(EMULATED_PACKER_PREFIXES))
    suspected = bool(packed_score >= unpack_triage.TRY_SCORE or payload_signs or protected_entry and
                     (has_zero_raw_exec or named_packer_stub or pecompact_entry_marker or compact_upack_stub or
                      enigma_entry_marker))
    emulate = clock.allow(nested, suspected)
    # Kernel drivers have no process to run in, so only signs of packing make one worth trying.
    if ((auto_native or auto_x86) and opts.dump is None and not vmp_recovered and
            not static_lzma_complete and "unicorn" not in backend_records and
            (not nested or clock.follow) and
            (suspected or original.subsystem in (2, 3))):
        reason = unpack_unicorn.unicorn_problem() if emulate else NOT_EMULATED
        if reason:
            backend_records["unicorn"] = {"backend": "unicorn", "status": "skipped", "reason": reason}
        elif emulate:
            backend_records["unicorn"] = {
                "backend": "unicorn", "status": "pending",
                "reason": (NO_SIGNS if not suspected else
                           "Enigma Protector entry marker" if enigma_entry_marker else
                           "UPack compact header stub" if compact_upack_stub else
                           "PECompact entry stub marker" if pecompact_entry_marker else
                           "Named packer entry stub" if named_packer_stub and not has_zero_raw_exec else
                           packed_signs[0] if packed_score >= unpack_triage.TRY_SCORE else
                           payload_signs[0] if payload_signs else
                           "Packed native PE with missing executable section data"),
            }

    unicorn_recovered = interrupted = cut_short = False
    zero_filled = []
    u_rebuilt = None
    uni_dumped_payloads, started_files = [], []
    source_overlay = None
    uni_record = backend_records.get("unicorn")
    if uni_record is not None and uni_record["status"] == "pending":
        uni_record["input_sha256"] = digest
        started = time.monotonic()
        room, files = output.left(), output.members_left()
        uni_dir = stage / "backends" / "unicorn"
        try:
            uni_timeout = min(opts.backend_timeout, emulate) if automatic else opts.backend_timeout
            u_mapped, u_rebuilt, u_oep, u_artifacts, u_extra = unpack_child.run_unicorn(
                original, start, uni_dir, uni_timeout, opts.sys32
            )
        except (FormatError, OSError) as exc:
            fault_details = getattr(exc, "details", {})
            source_overlay = fault_details.get("source_overlay")
            if automatic and not fault_details.get("emulator_error"):
                uni_record.update(status="no-results", reason=str(exc))
            else:
                uni_record.update(status="failed", error=fault_details.get("emulator_error") or str(exc))
            uni_record.update({k: v for k, v in fault_details.items() if v and k not in ("started_files", "source_overlay")})
            fit_emulator_output(uni_dir, [], uni_record.setdefault("artifacts", []), room, files, warnings)
        except RuntimeError as exc:
            uni_record.update(status="failed", error=str(exc))
            fit_emulator_output(uni_dir, [], uni_record.setdefault("artifacts", []), room, files, warnings)
        else:
            same = reopened and "source_overlay" not in u_extra and u_oep == original.entry_rva and (
                u_rebuilt == data[:original.extent] or repeats_loaded_image(data, original, u_mapped))
            interrupted = u_rebuilt is None and not same and (uni_dir / "unpacked.bin").is_file()
            if same:
                u_rebuilt = None  # What the packer left behind ran again and led to the same program.
            uni_record.update(status="completed", artifacts=u_artifacts)
            if u_extra.get("ended") == "time":
                uni_record["reason"] = "Unicorn emulation reached its time limit"
            elif u_extra.get("ended") == "settled":
                uni_record["reason"] = "Unicorn emulation stopped a few seconds after it found the program or a payload"
            # Without a known entry point, a run that broke off may have restored only a part.
            cut_short = u_rebuilt is not None and u_oep is None and u_extra.get("ended") in ("time", "crash")
            if u_extra.get("emulator_error"):
                warnings.append(u_extra["emulator_error"])
            if u_oep is not None:
                uni_record["oep_rva"] = u_oep
            for k in ("arch", "ended", "emulator_error", "exit_code", "exports_run", "oep_reason", "import_source", "resolved_redirects", "veh_handlers", "veh_dispatches", "anti_checks", "unimplemented_apis", "model_errors", "threads_executed",
                      "rebuilt_iat_entries", "rebuilt_iat_dlls", "dumped_payloads", "lost_payloads", "behavior", "restarts"):
                if u_extra.get(k):
                    uni_record[k] = u_extra[k]
            if "exports_run" in uni_record:
                uni_record["exports_total"] = unpack_triage.exports_to_run(data, original)[1]
            uni_dumped_payloads, started_files = u_extra.get("dumped_payloads") or [], u_extra.get("started_files") or []
            source_overlay = u_extra.get("source_overlay")
            if source_overlay is not None:
                appended = source_overlay
            for item in list(uni_dumped_payloads):
                dumped = uni_dir / item["path"]
                if item["kind"] != "pe" or not dumped.is_file():
                    continue
                blob = dumped.read_bytes()
                if is_itself(blob, item["origin"], data):
                    dumped.unlink()
                    uni_dumped_payloads.remove(item)
                    uni_record["copies_itself"] = True
                elif item["origin"].startswith("file ") and not any(
                        item.get(key) for key in ("started", "scheduled", "launch_uncertain")) and any(
                        disk_file["data"].startswith(blob) for disk_file in start.disk.values()):
                    dumped.unlink()
                    uni_dumped_payloads.remove(item)
            # The rebuilt program is in memory until save_rebuilt. Reserve its space before keeping lesser files.
            rebuilt_fits = u_rebuilt is not None and len(u_rebuilt) <= room and files > 0
            if rebuilt_fits:
                room -= len(u_rebuilt)
                files -= 1
                if len(appended) <= room:
                    room -= len(appended)
            fit_emulator_output(uni_dir, uni_dumped_payloads, u_artifacts, room, files, warnings,
                                interrupted or u_rebuilt is not None and not rebuilt_fits)
            if not any(item.get("retained") is not False for item in uni_dumped_payloads):
                if not uni_dumped_payloads:
                    uni_record.pop("dumped_payloads", None)
                if u_rebuilt is None and not interrupted:
                    reason = ("The released payloads did not fit the output limit"
                              if uni_dumped_payloads or u_extra.get("lost_payloads") else
                              "The program only released copies of itself" if uni_record.get("copies_itself") else
                              "The program released no new payloads")
                    if uni_record.get("emulator_error"):
                        uni_record.update(status="failed", error=uni_record["emulator_error"])
                    else:
                        uni_record.update(status="no-results", reason=reason)
            if u_extra.get("payloads_left_out"):
                warnings.append(f"The sample released more payloads than Peelback keeps. {u_extra['payloads_left_out']} "
                                "of them were not saved.")
            if interrupted:
                warnings.append("The emulator did not finish rebuilding the program.")
                report["rebuild_incomplete"] = True
            if u_rebuilt is not None or interrupted:
                dump = uni_dir / "unpacked.bin"
                dump_data = u_mapped
                lifted_image = u_rebuilt
                unicorn_recovered = True
        if not suspected:
            clock.probed(time.monotonic() - started)

        if (stage / NETWORK_LOG).is_file():
            report["network"] = network_record(stage)

    if source_overlay is not None:
        appended = source_overlay
        if original.certificate_size:
            end = max([original.headers_size] + [s.raw_offset + s.raw_size for s in original.sections if s.raw_size])
            prefix = bytearray(data[:end])
            unpack_triage.clear_mapped_certificate(prefix)
            overlay_data = bytes(prefix) + appended
            overlay_pe = PE.parse(overlay_data)
        else:
            overlay_data = data[:original.extent] + appended
        payload_signs = unpack_triage.loader_signs(overlay_data, overlay_pe, original_imports)
        if payload_signs:
            report["loader_signs"] = payload_signs
        else:
            report.pop("loader_signs", None)

    if opts.dump:
        dump, dump_data = opts.dump, read_input(opts.dump)
    if dump_data is not None:
        emu_recovered = vmp_recovered or unicorn_recovered
        emu_origin = "vmpunpack" if vmp_recovered else "unicorn" if unicorn_recovered else "supplied"
        mapped = emu_recovered or opts.dump_layout == "mapped"
        pe = original if emu_recovered else PE.parse(dump_data, mapped=mapped)
        if pe.layout() != original.layout():
            raise FormatError("Analysis image does not match the source PE's section layout")
        regions, recovered, zero_regions = dump_regions(dump_data, pe, original, data, mapped)
        # Only sections the packer added for itself may stay empty. Any other empty section can be
        # original data the packer never restores, such as .pdata under Enigma Protector.
        if emu_recovered and (vmp_recovered or uni_record.get("oep_rva") is not None):
            names = {s.name.lower() for s in original.sections}
            zero_filled = [{"section": r.section, "rva": r.rva, "virtual_size": len(r.data)} for r in zero_regions
                           if PACKER_SCRATCH_SECTIONS.get(r.section.lower()) in names]
        if emu_recovered:
            recovered = [(region, emu_origin, blob) for region, _, blob in recovered]
            image_record = {"sha256": sha256(dump_data).hexdigest()}
            if (stage / f"backends/{emu_origin}/unpacked.bin").is_file():
                image_record["path"] = f"backends/{emu_origin}/unpacked.bin"
        else:
            image_record = {"sha256": sha256(dump_data).hexdigest()}
        entry_val = (vmp_record["oep_rva"] if vmp_recovered else
                     uni_record.get("oep_rva", pe.entry_rva) if unicorn_recovered else pe.entry_rva)
        report["analysis_image"] = {
            "name": "unpacked.bin" if emu_recovered else dump.name,
            "layout": "mapped" if mapped else "file",
            "origin": emu_origin,
            "entry_rva": entry_val,
            **image_record,
        }
        if mapped and not interrupted:
            try:
                rebuilt_bytes = (u_rebuilt if unicorn_recovered and u_rebuilt is not None
                                 else unpack_triage.rebuild_pe_image(dump_data, pe, oep_rva=entry_val))
                rebuilt_file = save_rebuilt(output, rebuilt_bytes, appended, warnings)
                if rebuilt_file:
                    report["rebuilt_pe"] = rebuilt_file
                    if unicorn_recovered and u_oep is None:
                        rebuilt_file["entry_unknown"] = True
                else:
                    report["rebuild_omitted"] = True
            except (FormatError, ValueError) as exc:
                warnings.append(f"Could not write rebuilt PE: {exc}")
        if lifted_image is None and (auto_native or any(name in backend_records for name in ("mergen", "novmp"))):
            lifted_image = mapped_file_view(dump_data, pe) if mapped else dump_data
    else:
        decoded = static_lzma if static_lzma else lzma_descriptor_recovery(data, original)
        regions = file_regions(data, original) + decoded
        recovered = [(r, "raw-lzma1", r.data) for r in decoded]
        if decoded and original.image_size > min(output.left(), MAX_REGION):
            warnings.append("The image of this program is larger than the output limit and was not rebuilt.")
            report["rebuild_omitted"] = True
        elif decoded:
            try:
                mapped_img = bytearray(original.image_size)
                mapped_img[:original.headers_size] = data[:original.headers_size]
                for s in original.sections:
                    if s.raw_size and s.raw_offset + s.raw_size <= len(data):
                        end = min(s.raw_size, original.image_size - s.rva)
                        mapped_img[s.rva:s.rva + end] = data[s.raw_offset:s.raw_offset + end]
                for r in decoded:
                    end = min(len(r.data), original.image_size - r.rva)
                    mapped_img[r.rva:r.rva + end] = r.data[:end]
                rebuilt_bytes = unpack_triage.rebuild_pe_image(bytes(mapped_img), original)
                rebuilt_file = save_rebuilt(output, rebuilt_bytes, appended, warnings)
                if rebuilt_file:
                    report["rebuilt_pe"] = rebuilt_file
                    if not original.cli_rva and entry and entry.rva not in {r.rva for r in decoded}:
                        rebuilt_file["entry_unknown"] = True  # It still starts in the code of the packer.
                else:
                    report["rebuild_omitted"] = True
                if lifted_image is None:
                    lifted_image = rebuilt_bytes
            except (FormatError, ValueError) as exc:
                warnings.append(f"Could not build LZMA rebuilt PE: {exc}")

    # Automatic .NET ilspycmd decompilation if available on PATH and assembly is not missing code sections
    if automatic and not opts.unpack_only and original.cli_rva and not has_zero_raw_exec and "ilspy" not in backend_records:
        ilspy_bin = unpack_dotnet.find_ilspy(None)
        if ilspy_bin:
            backend_records["ilspy"] = {
                "backend": "ilspy", "status": "pending",
                "reason": "Managed .NET assembly with ilspycmd installed",
            }

    if auto_native and not opts.unpack_only:
        if lifted_image is not None or not needs_vmp_recovery:
            try:
                lift_pe = PE.parse(lifted_image) if lifted_image is not None else original
            except FormatError as exc:
                choice = {"status": "skipped", "reason": f"Analysis image could not be lifted: {exc}"}
            else:
                # A recovered image whose entry is still the packer stub (no OEP found) is not worth
                # lifting: symbolic execution of protector code exhausts memory.
                stub_entry = protected_entry or (
                    entry is not None and entry != original.sections[0] and any(
                        s.flags & 0x20000020 and s.rva < entry.rva for s in original.missing_sections))
                lift_packed = stub_entry and (lifted_image is None or lift_pe.entry_rva == original.entry_rva)
                choice = automatic_mergen(lift_pe, allow_lift, packed_entry=lift_packed)
            if choice:
                backend_records["mergen"] = {"backend": "mergen", **choice}
        if vmprotect:
            backend_records["novmp"] = {
                "backend": "novmp", "status": "skipped",
                "reason": "VMProtect sections detected. NoVmp evaluates VM-handler code in its process and requires explicit selection.",
            }
    if backend_records:
        report["backends"] = list(backend_records.values())

    for name, record in backend_records.items():
        if name in ("vmpunpack", "unicorn") or record["status"] != "pending":
            continue
        room, files = output.left(), output.members_left()
        if not room or not files:
            record.update(status="skipped", reason="No room left for backend artifacts")
            continue
        try:
            if name == "ilspy":
                if not original.cli_rva:
                    raise FormatError("ilspy expects a managed .NET PE")
                ilspy_bin = unpack_dotnet.find_ilspy(opts.ilspy)
                if not ilspy_bin:
                    raise FormatError("ilspycmd not found on PATH; pass --ilspy to set its path")
                out_dir = stage / "backends" / "ilspy"
                out_dir.mkdir(parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(prefix="unpack-ilspy-") as tmp_dir:
                    src_pe = Path(tmp_dir) / path.name
                    src_pe.write_bytes(lifted_image if lifted_image is not None else data)
                    record["input_sha256"] = sha256(src_pe.read_bytes()).hexdigest()
                    record["artifacts"] = unpack_dotnet.run_ilspy(ilspy_bin, src_pe, out_dir, opts.backend_timeout)
                record["status"] = "completed" if record["artifacts"] else "no-results"
                continue
            if original.machine != 0x8664:
                raise FormatError(f"{name} expects a native x64 PE")
            lift_backend(name, opts, lifted_image if lifted_image is not None else data, stage, record)
        except (FormatError, OSError) as exc:
            record.update(status="failed", error=str(exc))
        finally:
            omitted = fit_emulator_output(stage / "backends" / name, [], record.setdefault("artifacts", []),
                                          room, files, warnings, label=name)
            if omitted and record["status"] == "completed" and not any(
                    item["name"] != "backend.log" for item in record["artifacts"]):
                record.update(status="no-results", reason="Backend artifacts did not fit within the output limit")

    # The rebuilt file holds the same sections, so separate copies are only a convenience.
    for region, method, blob in recovered:
        report["recovered_sections"].append({
            "section": region.section, "rva": region.rva, "method": method, "source_offset": region.offset,
            **output.save(f"sections/rva-{region.rva:08x}.bin", blob)})

    # Triage: section entropies, fingerprints, imports/exports/imphash/Rich/TLS, .rsrc, Authenticode, wrappers, .NET
    sec_stats = unpack_triage.section_entropies(data, original)
    report["section_entropies"] = sec_stats
    report["packer_candidates"] = unpack_triage.packer_evidence(data, original)
    report["fingerprints"] = unpack_triage.fingerprint_pe(overlay_data, overlay_pe, regions, sec_stats)
    try:
        imp_pe = PE.parse(lifted_image) if lifted_image is not None else original
        imp_blob = lifted_image if lifted_image is not None else data
    except FormatError:
        imp_pe, imp_blob = original, data
    imports = unpack_triage.parse_pe_imports(imp_blob, imp_pe)
    delay_imports = unpack_triage.parse_delay_imports(imp_blob, imp_pe)
    merged_imports = {k: list(v) for k, v in imports.items()}
    for dll, fns in delay_imports.items():
        merged_imports.setdefault(dll, [])
        for fn in fns:
            if fn not in merged_imports[dll]:
                merged_imports[dll].append(fn)
    if imports:
        report["imports"] = imports
        imphash = unpack_triage.compute_imphash(imports)
        if imphash:
            report["imphash"] = imphash
    if delay_imports:
        report["delay_imports"] = delay_imports
    exports = unpack_triage.parse_pe_exports(imp_blob, imp_pe)
    if exports:
        report["exports"] = exports
    tls_cbs = unpack_triage.parse_tls_callbacks(data, original)
    if tls_cbs:
        report["tls_callbacks"] = tls_cbs
    rich_hdr = unpack_triage.parse_rich_header(data)
    if rich_hdr:
        report["rich_header"] = rich_hdr
    pe_res = unpack_triage.parse_pe_resources(data, original, save=output.save)
    if pe_res:
        report["resources"] = pe_res
    if original.certificate_size:
        auth = unpack_triage.inspect_authenticode(data, original)
        if auth:
            report["authenticode"] = auth
    wrappers = unpack_wrappers.inspect_pe_overlay(overlay_data, overlay_pe, stage, warnings, output.left(), output.members_left(),
                                                  time.monotonic() + clock.reading(READING_SECONDS))
    if "overlay" in wrappers and overlay_data is not data:
        wrappers["overlay"]["source"] = "emulator restart"
    if wrappers:
        report["wrappers"] = wrappers
    if original.cli_rva:
        with tempfile.TemporaryDirectory(prefix="unpack-dotnet-") as scratch:
            dn_info = unpack_dotnet.inspect_dotnet(data, original, stage=Path(scratch), warnings=warnings,
                                                   limit=min(unpack_dotnet.MAX_RESOURCE_OUT, output.left()),
                                                   deadline=time.monotonic() + clock.reading(READING_SECONDS))
            if dn_info:
                saved = {}
                for key in ("costura_extracted", "inflated", "embedded_images"):
                    for item in dn_info[key]:
                        relative = item.pop("path")
                        if relative not in saved:
                            saved[relative] = output.save(relative, (Path(scratch) / relative).read_bytes())
                        if item["sha256"] == saved[relative]["sha256"]:
                            item.update(saved[relative])
                        else:
                            item["retained"] = False
                            warnings.append(f".NET resource {item['resource']} was not saved under its colliding file name.")
        if dn_info:
            report["dotnet"] = dn_info
            for name in dn_info["pinvokes"]:
                dll, _, function = name.partition("!")
                merged_imports.setdefault(dll, []).append(function)
        payload_signs = unpack_triage.managed_resource_signs(data, original, dn_info and dn_info["manifest_resources"])
        if payload_signs:
            report["loader_signs"] = payload_signs
    report["about"] = unpack_describe.about(
        imp_blob, imp_pe, (report.get("authenticode") or {}).get("signer_cn"),
        ((report.get("resources") or {}).get("manifest") or {}).get("uac_level") == "requireAdministrator")
    report["contents"] = unpack_describe.contents(sec_stats, len(original.appended(data)[1]))
    if merged_imports:
        report["capabilities"] = unpack_describe.capabilities(merged_imports)

    keys = dict.fromkeys([0, 0xA7] + opts.xor_key)
    managed_images = [(original, data, None)]
    drivers = []
    yara_targets = [(path.name, data)] + [(f"section:{r.section}", blob) for r, _, blob in recovered]
    if original.subsystem == 1:
        drivers.append({"origin": "input", **unpack_triage.inspect_driver_pe(data, original, digest)})
    embedded_payloads = []
    embedded_at = set()
    budgets = []

    def search_budget(size=len(data)):
        """Each search gets its own, so that decoys in one place hide nothing in another."""
        budgets.append(unpack_decode.Budget(min(max(4 * size, MIN_SEARCH), MAX_SEARCH), clock.reading(unpack_decode.SEARCH_SECONDS)))
        return budgets[-1]

    searches = (lambda budget: budget.timed(pe_candidates(regions, keys, budget)), lambda budget: encoded_candidates(regions, budget))
    for embedded, blob, item in chain.from_iterable(different(search(search_budget()), warnings) for search in searches):
        location = item["rva"], item["source"], item["source_offset"]
        if location in embedded_at:
            continue
        embedded_at.add(location)
        if embedded.subsystem == 1:
            drv_path = f"drivers/rva-{item['rva']:08x}.sys"
            art = output.save(drv_path, blob)
            if "path" in art:
                item["extracted_path"] = art["path"]
            yara_targets.append((art.get("path", drv_path), blob))
            drivers.append({
                "origin": "embedded", "rva": item["rva"], "xor_key": item["xor_key"],
                **art, **unpack_triage.inspect_driver_pe(blob, embedded, item["sha256"]),
            })
        if found is not None:
            where = item["section"] or "an unnamed section"
            embedded_payloads.append(Payload(
                f"embedded-{item['rva']:08x}.{'dll' if item['kind'] == 'native-dll' else 'exe'}",
                f"section {where}" + ("" if item["transform"] == "plain" else f", {item['transform']}"), bytes(blob)))
        report["embedded_pe"].append(item)
        if embedded.cli_rva:
            managed_images.append((embedded, blob, item))
    if drivers:
        report["drivers"] = drivers

    inflated = [0]
    compressed = ((parent, *item) for embedded, image, parent in managed_images
                  for item in gzip_resources(image, embedded, output.left(), inflated))
    for parent, offset, stored, blob in compressed:
        if len(report["gzip_resources"]) >= MAX_CANDIDATES:
            warnings.append("GZip resource limit reached")
            break
        if blob is None:
            output.left_out += 1
            output.dropped.append(None)  # It was not decompressed, so nothing tells whether it is a program.
            continue
        prefix = f"rva-{parent['rva']:08x}" if parent else "input"
        report["gzip_resources"].append({
            "parent_rva": parent["rva"] if parent else None,
            "parent_file_offset": offset, "stored_size": stored,
            **output.save(f"resources/{prefix}-file-{offset:08x}.bin", blob),
        })

    qml_seen, qml_budget = set(), unpack_decode.Budget(MAX_SEARCH, clock.reading(unpack_decode.SEARCH_SECONDS))
    for region, pos, encoding, blob in qml_budget.timed(qml_candidates(regions, qml_budget)):
        qml_digest = sha256(blob).hexdigest()
        if qml_digest in qml_seen:
            continue
        if len(qml_seen) >= MAX_CANDIDATES:
            warnings.append("QML candidate limit reached")
            break
        qml_seen.add(qml_digest)
        name = f"rva-{region.rva+pos:08x}.qml"
        report["qml"].append({
            **region.location(pos), "encoding": encoding,
            **output.save(f"qml/{name}", blob),
        })
    if qml_budget.exhausted:
        warnings.append("The search for QML files reached a limit of time or size. Some may be missing.")

    restored = {item["rva"] for item in report["recovered_sections"]}
    if zero_filled:
        report["zero_filled_sections"] = zero_filled
    zeroed = {item["rva"] for item in zero_filled}
    report["sections_without_file_data"] = [
        {"section": s.name, "rva": s.rva, "virtual_size": s.virtual_size}
        for s in original.missing_sections if s.rva not in restored | zeroed
    ]
    report["packer_section_indicators"] = indicators
    address_budget = unpack_decode.Budget(MAX_SEARCH, clock.reading(unpack_decode.SEARCH_SECONDS))
    report["iocs"] = unpack_triage.extract_iocs(regions, xor_keys=tuple(k for k in keys if k), budget=address_budget)
    if address_budget.exhausted:
        warnings.append("The search for web addresses reached its time limit. Some may be missing.")
    rec_strings = unpack_triage.recover_stack_and_xorstr_strings(regions)
    if rec_strings:
        report["recovered_strings"] = rec_strings
    crypto_hits = unpack_triage.scan_crypto_constants(regions)
    if crypto_hits:
        report["crypto_constants"] = crypto_hits
    yara_res = unpack_yara.scan_targets(yara_targets, explicit_path=opts.yara)
    if yara_res is not None:
        report["yara"] = yara_res
        if yara_res.get("matches"):
            report["yara_matches"] = yara_res["matches"]
        if yara_res["status"] == "failed":
            warnings.append(f"YARA scan failed: {yara_res['error']}")
        elif yara_res["status"] == "skipped" and opts.yara:
            warnings.append(yara_res["reason"])
        elif skipped := yara_res.get("targets_skipped"):
            warnings.append(f"The YARA rules did not cover {skipped} part{'s' if skipped != 1 else ''} of this file because of size "
                            "and number limits.")

    if found is not None:
        # Complete files come first: the same payload carved out of a section or out of memory is a lesser copy.
        found += resource_payloads(pe_res.get("rcdata") or (), stage)
        archives = [kind for kind in ("asar", "pyinstaller") if kind in wrappers]
        for kind in archives:
            found += member_payloads(wrappers[kind], kind, stage, opts, clock.reading(unpack_decode.SEARCH_SECONDS))
        if appended and not archives:
            found += overlay_payloads(appended, wrappers["overlay"].get("path", ""), search_budget(len(appended)))
        found += [Payload(Path(item["path"]).name, "Costura resource", (stage / item["path"]).read_bytes(), saved=item["path"])
                  for item in (report.get("dotnet") or {}).get("costura_extracted") or () if item.get("path")]
        managed = report.get("dotnet") or {}
        found += [Payload(Path(item["path"]).name + ".dll", f".NET resource {item['resource']}, {item['method']}",
                          (stage / item["path"]).read_bytes(), saved=item["path"])
                  for item in (*(managed.get("inflated") or ()), *(managed.get("embedded_images") or ())) if item.get("path")]
        found += embedded_payloads
        for item in report["gzip_resources"]:
            if "path" in item:
                found.append(Payload(Path(item["path"]).name, "compressed resource", (stage / item["path"]).read_bytes(),
                                     saved=item["path"]))
        # A complete file beats an image that the loader has already changed.
        released = sorted((item for item in uni_dumped_payloads if item.get("retained") is not False),
                          key=lambda item: item["origin"].startswith(LOADED_ORIGINS))
        blobs = [(stage / "backends" / "unicorn" / item["path"]).read_bytes() for item in released]
        starts = Start.of_payloads([(item["origin"], Path(item["path"]).name, blob) for item, blob in zip(released, blobs)],
                                   started_files, [(origin[len(WRITTEN_TO):], blob) for item, blob in zip(released, blobs)
                                   for origin in item.get("copies", ()) if origin.startswith(WRITTEN_TO) and
                                   ntpath.splitdrive(origin[len(WRITTEN_TO):])[0]],
                                   start.disk_for_children())
        memory_budget = search_budget()
        for item, blob, begin in zip(released, blobs, starts):
            if item["kind"] in ("pe", "file"):
                run = "started" if item.get("started") else begin.launch.run or ("scheduled" if item.get("scheduled") else "released")
                if run == "released" and item.get("launch_uncertain"):
                    begin.launch = replace(begin.launch, uncertain=True)
                origin = WRITTEN_TO + begin.program if begin.launch.run and item["origin"].startswith(WRITTEN_TO) else item["origin"]
                found.append(Payload(begin.name, origin, blob, run, saved="backends/unicorn/" + item["path"], start=begin))
            else:
                found += [Payload(f"{Path(item['path']).stem}-{offset:x}.exe", f"executed memory, {method}", plain, "released")
                          for offset, plain, method, _ in unpack_decode.once(
                              unpack_decode.find_encoded(blob, budget=memory_budget))]
        if u_rebuilt is not None and report.get("rebuilt_pe"):
            # The restored program may read data appended to its own file.
            program = bytes(u_rebuilt) + appended
            pe = PE.parse(program)
            again, _ = unpack_triage.packing_signs(program, pe, sum(map(len, merged_imports.values())))
            # Probe clean programs in their own layer so a successful run never needs to be repeated.
            if (not (reopened and runs_the_same(data, program)) and (
                    again >= unpack_triage.TRY_SCORE or unpack_triage.loader_signs(program, pe, merged_imports) or
                    not depth_limited and not opts.no_backends)):
                kept = report["rebuilt_pe"]
                found.append(Payload(program_name("rebuilt", program), REPACKED, program, "started",
                                     kept["path"] if kept["size"] == len(program) else None, start.of(program)))
    if any(budget.exhausted or budget.full for budget in budgets):
        warnings.append("The search for hidden executables reached a limit of time, size or number. Some may be missing.")

    if done := unpack_describe.actions(report):
        report["actions"] = done
    if opts.results_only:
        drop_records(stage, report)
    else:
        report["annotations"] = unpack_triage.export_re_scripts(stage, report, save=output.save)
    if output.left_out:
        warnings.append(f"Files left out because of the output limit: {output.left_out}")
    unrecovered = automatic and (protected_entry or needs_vmp_recovery) and dump_data is None and not restored
    released_code = dump_data is None and any(item.get("retained") is not False and is_released_code(item, suspected)
                                               for item in uni_dumped_payloads)
    payloads_omitted = any(item.get("retained") is False for item in uni_dumped_payloads) or bool(
        uni_record and uni_record.get("lost_payloads"))
    incomplete = (interrupted or cut_short or report.get("rebuild_omitted") or
                  (report.get("dotnet") or {}).get("resources_omitted") or
                  uni_record and uni_record.get("reason") == NOT_EMULATED or
                  (report.get("rebuilt_pe") or {}).get("appended_omitted") or
                  any(wrapper.get("limit_reached") or wrapper.get("members_lost") for wrapper in wrappers.values()))
    report["status"] = ("payload-extracted" if released_code else
                        "partial" if report["sections_without_file_data"] or unrecovered or payloads_omitted or incomplete else
                        "sections-recovered" if restored or report.get("rebuilt_pe") else "inspected")
    if report["status"] in ("partial", "inspected") and dump_data is None and (
            packed_score >= unpack_triage.TRY_SCORE or indicators or report["packer_candidates"] or
            any(sign != INJECTION_IMPORT_SIGN for sign in payload_signs)):
        report["still_packed"] = True
    return report


def valid_pe(data):
    try:
        PE.parse(data)
    except FormatError:
        return False
    return True


def managed_entry(data):
    """Detect a bundled assembly with a CLR entry point."""
    try:
        pe = PE.parse(data)
    except FormatError:
        return False
    header = pe.file_offset(pe.cli_rva, 72) if pe.cli_rva else None
    return header is not None and any(data[header + 20:header + 24])


def identify(data, opts, name="", outer=False):
    """The format to unpack data as. A program with an archive behind it is a program, which opens the archive too.

    Code is known by its name. Only for the outer file, which can be pasted text, does the content alone decide.
    """
    kind = detect_format(data)
    # A few signatures are letters that a script can begin with. A compressed stream or a program has other bytes too.
    if kind in ("zlib", "bzip2", "pe", "tar") and not re.search(rb"[\0-\x08\x0b\x0e-\x1a\x1c-\x1f]", data[:65536]):
        if kind == "zlib":
            stream = zlib.decompressobj()
            try:
                stream.decompress(data, 1)
                stream.decompress(stream.unconsumed_tail, 65536)
                kind = kind if stream.eof else "unknown"
            except zlib.error:
                kind = "unknown"
        elif kind == "bzip2" and data[4:10] not in (b"1AY&SY", b"\x17rE8P\x90") or \
                kind in ("pe", "tar") and unpack_source.language_of(data, name, guess=outer):
            kind = "unknown"
    if kind == "unknown" and zip_start(data, followed=True) is not None:
        kind = "zip"
    if kind == "zip":
        if opts.recursive and data.startswith(b"MZ") and valid_pe(data):
            return "pe"
        from unpack_java import is_jar
        return "java" if is_jar(data, name) else "zip"
    if kind == "unknown":
        return unpack_source.language_of(data, name, guess=outer) or kind
    return kind


class LayerWalker:
    """Track each container, decoded stream, and executable in one manifest."""

    def __init__(self, stage, opts, password):
        self.stage = stage
        self.opts = opts
        self.password = password
        self.layers = []
        self.warnings = []
        self.seen = {}
        self.starts = {}  # Analysis by digest, input format and launch state.
        self.remaining = MAX_INPUT
        room = opts.max_output * 1024 * 1024
        self.output_left = room - min(REPORT_ROOM, room // 8)
        self.files_left = MAX_OUTPUT_FILES - len(REPORT_FILES) - 2  # Session and integrity index.
        self.known = {}  # The payloads of each layer. A program that was unpacked from it may give them again.
        self.lost = {}  # By layer: digest and evidence of what a limit left out, which the final result must weigh.
        self.depth_limited = set()  # Includes ancestors of a layer stopped by the depth limit.
        self.later = {}  # By layer: what its unpacked program did when it was opened again without a layer of its own.
        self.final_note = None
        self.passed_over = 0
        self.clock = EmulationTime(opts.time_limit, opts.recursive)
        self.nested_lifts = 0
        self.sources_left, self.source_seconds = MAX_SOURCES, MAX_SOURCE_SECONDS
        self.contexts = {}  # What a script was started with by the one that holds it, by its digest.
        self.source = {}  # What the report says about an input that is code itself.

    def visit_pe(self, entry, data, name, folder, *, nested=True, start=None):
        """Analyze a PE, then follow whatever came out of it. Returns the PE's own report."""
        deepest = entry["depth"] >= self.opts.max_depth
        payloads = [] if self.opts.recursive else None
        before = time.monotonic()
        room = self.output_left - min(REPORT_ROOM, self.output_left // 8) if nested else self.output_left
        files = self.files_left - len(REPORT_FILES) if nested else self.files_left
        output = Output(folder, room, files)
        report = recover_pe(data, Path(name), self.opts, output, self.clock, nested=nested,
                            reopened=entry.get("origin") == REPACKED, allow_lift=self.nested_lifts < MAX_NESTED_LIFTS, found=payloads,
                            start=start, depth_limited=deepest)
        entry["seconds"] = round(time.monotonic() - before, 1)
        if self.opts.recursive:
            for record in report.get("backends", ()):
                dropped = (item for item in record.get("dumped_payloads", ()) if item.get("retained") is False)
                for item in chain(record.get("lost_payloads", ()), filter(None, map(lost_record, dropped))):
                    run = "started" if item.get("started") else "scheduled" if item.get("scheduled") else "released"
                    self.lose(entry["id"], item["sha256"], run, item.get("launch_uncertain"))
            for digest in output.dropped:
                self.lose(entry["id"], digest)
            if (report.get("resources") or {}).get("left_out") or (report.get("dotnet") or {}).get("resources_omitted") or any(
                    item.get("limit_reached") or item.get("members_lost") for item in report.get("wrappers", {}).values()):
                self.lose(entry["id"])
        # A clean program that the emulator cannot run is still a complete result.
        attempted = [item for item in report.get("backends", ())
                     if item["status"] != "skipped" and item.get("reason") != NO_SIGNS]
        if nested:
            self.nested_lifts += sum(item["backend"] != "unicorn" for item in attempted)
        entry["status"] = "partial" if any(item["status"] == "failed" for item in attempted) else report["status"]
        if any(item.get("reason") == NOT_EMULATED for item in report.get("backends", ())):
            entry.update(reason=NOT_EMULATED, status="partial", not_emulated=True)
        if report.get("rebuilt_pe") or (report.get("analysis_image") or {}).get("origin") in ("unicorn", "vmpunpack"):
            entry["unpacked"] = True
        if report.get("still_packed"):
            entry["still_packed"] = True
        if any(item["backend"] == "unicorn" and (item.get("emulator_error") or item["status"] == "failed" and item.get("error"))
               for item in report.get("backends", ())):
            entry["emulator_stopped"] = True
        if nested:
            write_report(folder, report)
        sizes = [p.stat().st_size for p in folder.rglob("*") if p.is_file()]
        self.output_left -= sum(sizes)
        self.files_left -= len(sizes)
        if entry.get("origin") == REPACKED:
            payloads = [item for item in payloads or () if not self.is_known(item, entry)]
        changed = False
        later = self.later[entry["id"]] = Later(folder)
        if payloads and not deepest:
            self.follow(payloads, entry)
            if report["status"] == "inspected" and any(
                    child["parent"] == entry["id"] and child["format"] in ARCHIVE_FORMATS | STREAM_FORMATS
                    and child["status"] in ("blocked", "partial") for child in self.layers):
                entry["status"] = report["status"] = "partial"
                changed = True
        elif payloads and any(item.has_launch() or identify(item.data, self.opts, item.name) not in FINAL_FORMATS
                              for item in payloads):
            self.limit_depth(entry)
            self.warnings.append(f"Nesting depth limit reached inside {name}")
        del self.later[entry["id"]]
        if later.actions or later.log or later.stopped:
            later.add_to(report)
            if later.stopped:
                entry["emulator_stopped"] = True
            changed = True
        score_layers = self.subtree(entry) if nested else ()
        if nested and (changed or len(score_layers) > 1):
            before = sum((folder / name).stat().st_size for name in REPORT_FILES)
            write_report(folder, report, score_layers=score_layers, score_root=self.stage)
            self.output_left -= sum((folder / name).stat().st_size for name in REPORT_FILES) - before
        return report

    def subtree(self, entry):
        ids = {entry["id"]}
        layers = [entry]
        for layer in self.layers[entry["id"] + 1:]:
            if layer["parent"] in ids:
                ids.add(layer["id"])
                layers.append(layer)
        return layers

    def is_known(self, payload, layer):
        """Whether what this program was unpacked from already gave the payload, with evidence at least as strong."""
        identity = image_identity(payload.data)
        while layer.get("origin") == REPACKED:
            layer = self.layers[layer["parent"]]
            for item in self.known.get(layer["id"], ()):
                if RUN_RANK[payload.run] > RUN_RANK[item.run] or payload.has_launch() and not item.payload.has_launch():
                    continue
                if payload.data == item.payload.data:
                    if payload.start and payload.start.launch.run and (not item.payload.start or
                            payload.start.state() not in {way.state() for way in (item.payload.start, *item.payload.start.others)}):
                        continue
                    return True
                if payload.has_launch() or payload.origin.startswith(WRITTEN_TO):
                    continue
                if payload.data in item.payload.data or (identity is not None and identity == item.identity and
                                                         same_program(item.payload.data, payload.data)):
                    return True
        return False

    def lose(self, layer, digest=None, run=None, uncertain=False):
        """Note that something of a layer was left out. Without digest, members of an archive or a like."""
        self.lost.setdefault(layer, []).append((digest, (RUN_RANK[run], bool(uncertain))))

    def limit_depth(self, entry):
        entry["depth_limit"] = True
        layer = entry["id"]
        while layer is not None and layer not in self.depth_limited:
            self.depth_limited.add(layer)
            layer = self.layers[layer]["parent"]

    def follow(self, payloads, parent):
        """Visit the payloads of one executable, leaving out weaker copies of the same program."""
        carved = ("file in memory", "file on the ", "file decoded inside the image", "file written over a system DLL")
        records, files = [], {}
        for payload in payloads:
            digest = sha256(payload.data).digest()
            identity = image_identity(payload.data) if payload.origin != REPACKED else None
            item = Found(payload, digest, identity, payload.run, [])
            records.append(item)
            if identity is not None and not payload.origin.startswith(LOADED_ORIGINS + carved):
                files.setdefault(identity, {}).setdefault(digest, item)

        def evidence(target, source):
            start, prior = source.payload.start, target.payload.start
            if start and (not prior or start.launch.run and (not prior.launch.run or
                          (RUN_RANK[source.run], -start.launch.order) > (RUN_RANK[target.run], -prior.launch.order)) or
                          start.launch.uncertain and not prior.launch.run and not prior.launch.uncertain):
                target.payload = replace(target.payload, start=start.of(target.payload.data))
            elif start and prior and {source.payload.origin, target.payload.origin} <= {*IN_WRAPPER}:
                # A copy in another folder finds other files next to it.
                ways = {way.state(): way for way in (prior, *prior.others, start)}
                both = prior.of(prior.data)
                both.others = tuple(ways.values())[1:MAX_WAYS]
                target.payload = replace(target.payload, start=both)
            target.run = max(target.run, source.run, key=RUN_RANK.get)
            if target.run != target.payload.run:
                target.payload = replace(target.payload, run=target.run)

        def copy_of(item):
            return {"origin": item.payload.origin, "size": len(item.payload.data), "sha256": item.digest.hex()}

        # A memory carve stops at the last section. An exact prefix identifies its original file only if unique.
        prefixes, ambiguous = set(), set()
        for item in records:
            payload = item.payload
            if not payload.origin.startswith(carved):
                continue
            matches = [file for file in files.get(item.identity, {}).values()
                       if len(file.payload.data) > len(payload.data) and file.payload.data.startswith(payload.data)]
            if len(matches) == 1:
                full = matches[0]
                full.copies.append(copy_of(item))
                evidence(full, item)
                prefixes.add(id(item))
            elif matches:
                ambiguous.add(item.digest)
                ambiguous.update(file.digest for file in matches)

        # A program that started without its headers is damaged. The intact file it was loaded from is the better result.
        for item in records:
            if item.payload.origin.startswith("program without headers"):
                sources = {file.digest: file for file in records if file.identity is not None and
                           not file.payload.origin.startswith(LOADED_ORIGINS) and loaded_from(file.payload.data, item.payload.data)}
                if len(sources) == 1:
                    file, = sources.values()
                    file.copies.append(copy_of(item))
                    evidence(file, item)
                    prefixes.add(id(item))

        kept = []
        for item in records:
            if id(item) in prefixes:
                continue
            payload, digest, identity = item.payload, item.digest, item.identity
            loaded = identity is not None and payload.origin.startswith(LOADED_ORIGINS)
            same = next((prior for prior in kept if prior.digest == digest), None)
            if same is None and loaded:
                changes = [(changes_since_loading(prior.payload.data, payload.data), prior)
                           for prior in kept if prior.identity == identity]
                changes = sorted((pair for pair in changes if pair[0] is not None), key=lambda pair: pair[0])
                # With a tie, nothing tells which file this image was loaded from.
                if len(changes) == 1 or changes and changes[0][0] < changes[1][0]:
                    same = changes[0][1]
                    same.copies.append(copy_of(item))
            if (same is None and digest not in ambiguous and not payload.has_launch() and
                    not payload.origin.startswith(WRITTEN_TO)):
                # Static finds inside a larger file turn up again when it is opened.
                same = next((prior for prior in kept if payload.data in prior.payload.data and
                             RUN_RANK[item.run] <= RUN_RANK[prior.run]), None)
            if same is None:
                kept.append(item)
            else:
                if (same.digest == digest and payload.origin != REPACKED and same.payload.origin != REPACKED and (
                        RUN_RANK[item.run], payload.has_launch()) > (RUN_RANK[same.run], same.payload.has_launch())):
                    same.copies.append(copy_of(same))
                    same.payload = replace(payload, saved=payload.saved or same.payload.saved,
                                           start=payload.start or same.payload.start)
                elif same.digest == digest and payload.saved and not same.payload.saved:
                    same.payload = replace(same.payload, saved=payload.saved)
                same.copies.extend(item.copies)
                if same.digest == digest or loaded:
                    evidence(same, item)
                else:
                    same.run = max(same.run, item.run, key=RUN_RANK.get)
        self.known[parent["id"]] = [item for item in kept if item.payload.origin != REPACKED]
        skipped = 0

        # What the loader started comes first, in case a limit cuts the rest short.
        def priority(item):
            start = item.payload.start
            order = start.launch.order if start and start.launch.run else float("inf")
            return -RUN_RANK[item.run], not item.payload.has_launch(), order

        for item in sorted(kept, key=priority):
            payload = item.payload
            if len(self.layers) >= MAX_LAYER_FILES:
                skipped += 1
                start = payload.start
                self.lose(parent["id"], item.digest.hex() if payload.data.startswith(b"MZ") else None, item.run,
                          start and start.launch.uncertain)
                continue
            saved = payload.saved
            if saved and parent["id"]:
                saved = f"pe/{parent['id']:04d}/{saved}"
            mapped = bool(payload.start and payload.start.launch.mapped_dll)
            entry = self.visit(payload.data, payload.name, parent["id"], parent["depth"] + 1, origin=payload.origin,
                               run=item.run, saved=saved, start=payload.start, member_only=mapped)
            if entry.get("reason") == LAYER_LIMIT:
                skipped += 1
            if mapped:
                entry["mapped_dll"] = True
            if item.copies:
                entry["copies"] = item.copies
        del self.known[parent["id"]]
        if skipped:
            self.warnings.append(f"Layer-count or output limit reached inside {parent['name']}. Payloads not saved: {skipped}")

    def forget(self, entry, output_left, files_left):
        """Drop the newest layer, an unpacked program that its parent already holds as the final result."""
        self.layers.pop()
        self.output_left, self.files_left = output_left, files_left
        digest = entry["sha256"]
        if self.seen.get(digest) is entry:
            prior = next((item for item in self.layers if item["sha256"] == digest), None)
            if prior is None:
                del self.seen[digest]
            else:
                self.seen[digest] = prior
        for analyzed in self.starts.get(digest, {}).values():
            for state in [state for state, item in analyzed.items() if item is entry]:
                del analyzed[state]
        if lost := self.lost.pop(entry["id"], None):
            self.lost.setdefault(entry["parent"], []).extend(lost)
        if entry.get("path", "").startswith(f"layers/{entry['id']:04d}-"):
            (self.stage / entry["path"]).unlink()
            self.output_left += entry["size"]
            self.files_left += 1
            self.remaining += entry["size"]

    def analyze_pe(self, entry, data, name, start=None):
        layer_id = entry["id"]
        before = self.output_left, self.files_left
        if (self.opts.recursive and time.monotonic() >= self.clock.deadline or self.output_left <= 0 or
                self.files_left < len(REPORT_FILES)):
            entry.update(status="extracted", reason=NOT_ANALYZED)
            return
        folder = self.stage / f"pe/{layer_id:04d}"
        folder.mkdir(parents=True)
        try:
            report = self.visit_pe(entry, data, name, folder, start=start)
        except FormatError as exc:
            shutil.rmtree(folder)
            entry.update(status="invalid", reason=str(exc))
            return
        except Exception:
            # The report exists when the failure came while following what the program holds.
            if (folder / "report.json").is_file():
                entry["pe_report"] = f"pe/{layer_id:04d}/report.json"
            else:
                shutil.rmtree(folder, ignore_errors=True)
            raise
        if (entry.get("origin") == REPACKED and not entry.get("unpacked") and
                not entry.get("not_emulated") and not entry.get("depth_limit") and len(self.layers) == layer_id + 1):
            errors = [item["error"] for item in report.get("backends", ()) if item["status"] == "failed" and item.get("error")]
            self.warnings.extend(f"{name}: {warning}" for warning in dict.fromkeys([*report["warnings"], *errors]))
            log = None
            if (report.get("network") or {}).get("event_count"):
                log = json.loads((folder / NETWORK_LOG).read_text(encoding="utf-8"))
            network = unpack_describe.network_actions(report)
            actions = [item for item in report.get("actions", ()) if item not in network]
            shutil.rmtree(folder)
            self.forget(entry, *before)
            later = self.later[entry["parent"]]
            later.stopped = later.stopped or entry.get("emulator_stopped", False)
            if log:
                grown, new = None, not (later.folder / NETWORK_LOG).is_file()
                if self.files_left > new:
                    grown = later.merge_log(log, self.output_left)
                if grown is None:
                    self.warnings.append(f"{name}: The network log did not fit in the output limit.")
                    actions += unpack_describe.network_actions({"network": {**report["network"], "retained": False}})
                else:
                    self.output_left -= grown
                    self.files_left -= new
            later.actions += actions
            return
        entry["pe_report"] = f"pe/{layer_id:04d}/report.json"
        if report.get("rebuilt_pe"):
            entry["result"] = {**report["rebuilt_pe"], "path": f"pe/{layer_id:04d}/{report['rebuilt_pe']['path']}"}
        elif report.get("rebuild_incomplete"):
            entry.update(status="partial", reason="The emulator did not finish rebuilding the program")
        elif report.get("rebuild_omitted"):
            entry.update(status="extracted", reason=REBUILD_LIMIT)

    def analyze_source(self, entry, data, name, start=None):
        """Read a program that is code, and follow the code and the files that it holds."""
        layer_id, kind, outer = entry["id"], entry["format"], entry["parent"] is None
        if not outer and LIBRARY_PATHS.search(name):
            entry.update(status="extracted", reason="Part of a library, so Peelback only saved it")
            return
        seconds = min(unpack_source.SECONDS if outer else min(unpack_source.SECONDS / 2, self.source_seconds),
                      self.clock.deadline - time.monotonic())
        if seconds < 1 or self.output_left <= 0 or self.files_left < len(REPORT_FILES) + 1 or not outer and self.sources_left <= 0:
            entry.update(status="extracted", reason=NOT_ANALYZED)
            return
        before = time.monotonic()
        inherited = self.contexts.get(entry["sha256"], {})
        if kind in ("python", "python-bytecode") and start and start.disk:
            runtimes = runtime_entries(start.disk).values()
            inherited = {**inherited, "pyarmor_runtimes": [item["path"] for item in runtimes],
                         "pyarmor_keys": [runtime_key(item["data"]) for item in runtimes]}
        found = unpack_source.read(data, kind, name, seconds, min(self.output_left, self.remaining, MAX_MEMBER) // 2,
                                   inherited)
        entry["seconds"] = round(time.monotonic() - before, 1)
        if not outer:
            self.sources_left -= 1
            self.source_seconds -= entry["seconds"]
        report = {**found.report(kind), "warnings": []}
        if found.failed:
            entry.update(status="partial", reason=found.notes[-1] if found.notes else "Peelback could not read this code")
        elif found.ended or "layer" in found.left_out:
            entry.update(status="partial", reason=found.notes[-1] if found.ended else "Some of the code inside was left out")
            report["warnings"] += [f"{name}: {entry['reason']}"]
        elif PYARMOR_LIMIT in found.notes:
            entry.update(status="partial", reason=PYARMOR_LIMIT)
        else:
            entry["status"] = "decoded" if any(item["format"] for item in found.layers) else "inspected"
        folder = self.stage if outer else self.stage / f"scripts/{layer_id:04d}"
        folder.mkdir(parents=True, exist_ok=True)
        if found.readable and len(found.readable[1]) <= self.output_left:
            report["code_result"] = write_artifact(folder, *found.readable)
            self.output_left -= len(found.readable[1])
            self.files_left -= 1
        started = " ".join(item["detail"] for item in found.actions if item["action"] == "run" and not item["may"]).casefold()
        above = [layer_id]  # The code that is being read at each level.
        world = found.hands_on(data, name, inherited)  # For the code that this one starts.
        java = kind in ("java", "java-class")
        for item in found.layers:
            if java and entry["depth"] >= self.opts.max_depth:
                self.limit_depth(entry)
                self.lose(layer_id)
                break
            if len(self.layers) >= MAX_LAYER_FILES:
                self.warnings.append(f"Layer-count or output limit reached inside {name}. Some contents were not saved.")
                self.lose(layer_id)
                break
            parent = above[min(item["level"], len(above) - 1)]
            path, handed = item.get("path"), item.get("handed")
            began = found.started.get(path.casefold()) if path else None  # A command of the script starts this file.
            if item["format"] is None or item["format"] in SOURCE_FORMATS:
                self.contexts[sha256(item["data"]).hexdigest()] = {**world, "arguments": began["arguments"] if began else []}
            # The process has worked through code of its own language already, but not through what a command line holds.
            walked = item["format"] == kind and not java and not handed
            bundled_library = java and item.get("library")
            sure = began and not began["may"] or path and path.casefold() in started
            child = self.visit(item["data"], item["name"], parent, self.layers[parent]["depth"] + 1,
                               forced=item["format"] or began and began["format"], member_only=walked or bundled_library,
                               origin=WRITTEN_TO + path if path else item["what"],
                               run=("started" if sure else "released") if path else
                               ("released" if item["may"] else "started") if handed else None)
            if bundled_library and child["status"] == "extracted":
                child["reason"] = "Bundled Fabric libraries saved together"
            if began:
                child.setdefault("launches", [{"method": "command", "path": path, "command": began["command"], "cwd": "",
                                               "run": None if began["may"] else "started"}])
            if walked:
                del above[item["level"] + 1:]
                above.append(child["id"])
                if "code_result" not in report and "path" in child:
                    report["code_result"] = {key: child[key] for key in ("path", "size", "sha256")}
        if outer:
            self.warnings += report.pop("warnings")
            self.source = report
            return
        report = {"format": kind, "input": {key: entry[key] for key in ("name", "size", "sha256")}, "status": entry["status"], **report}
        if (report.get("code_result") or {}).get("path", "").startswith("layers/"):
            del report["code_result"]
        write_report(folder, report, score_layers=self.subtree(entry), score_root=self.stage)
        self.output_left -= sum((folder / item).stat().st_size for item in REPORT_FILES)
        self.files_left -= len(REPORT_FILES)
        entry["pe_report"] = f"scripts/{layer_id:04d}/report.json"

    def archive_children(self, outputs, parent, depth, kind, lost):
        """Collect siblings before starting programs, and defer deeper archives until siblings have their slots."""
        budget = unpack_wrappers.MemberBudget(min(self.remaining, self.output_left),
                                              min(MAX_LAYER_FILES - len(self.layers), self.files_left), self.passed_over)
        archive_error = None
        try:
            for name, blob in outputs:
                # Most files of a .NET bundle are libraries, so there only the program itself comes first.
                budget.add(blob, (name, Start.archive_path(name)), managed_entry(blob) if kind == "dotnet-bundle" else None)
                if budget.count <= 0 or budget.passed_over > unpack_wrappers.MAX_PASSED_OVER:
                    break
        except DECODER_ERRORS as exc:
            archive_error = exc
        finally:
            outputs.close()
        self.passed_over = budget.passed_over
        full = bool(budget.limit)
        disk = {path.casefold(): Start.archive_file(path, blob) for _, blob, (_, path) in budget.kept if path}
        runtimes = runtime_entries(disk)
        # Give programs first claim on layers, and reserve siblings' layers before opening their contents.
        budget.kept.sort(key=lambda member: not member[0])
        for programs, siblings in groupby(budget.kept, key=lambda member: member[0]):
            pending = []
            for _, blob, (name, path) in siblings:
                if len(self.layers) >= MAX_LAYER_FILES or self.files_left <= 0:
                    full = True
                    break
                if len(blob) > min(self.remaining, self.output_left):
                    full = True
                    continue
                member_only = kind == "dotnet-bundle" and not (self.opts.recursive and managed_entry(blob))
                member_only = member_only or runtime_file(name, blob)
                start = Start.archive_member(blob, path, disk) if self.opts.recursive and programs and not member_only else None
                if not start and not member_only and runtimes and unpack_source.ENDINGS.get(ntpath.splitext(path)[1].lower()) in (
                        "python", "python-bytecode"):
                    start = Start.archive_member(blob, path, runtimes)
                self.visit(blob, name, parent, depth, member_only=member_only, start=start, pending=pending)
            for child in pending:
                self.open_child_layer(*child)
        if full:
            self.warnings.append("Archive extraction reached the layer-count or output limit.")
        if full or lost or archive_error is not None:
            self.lose(parent)
        if archive_error is not None:
            raise archive_error

    def visit(self, data, name, parent=None, depth=0, forced=None, *, member_only=False, origin=None, run=None, saved=None,
              start=None, pending=None):
        """Add one layer, analyze it, and follow what it contains. Returns its entry in the manifest.

        saved is the path of a copy that exists already, or "" for data that needs none.
        """
        layer_id = len(self.layers)
        digest = sha256(data).hexdigest()
        kind = forced or identify(data, self.opts, name, outer=parent is None)
        runtime = runtime_file(name, data)
        member_only = member_only or runtime
        entry = {
            "id": layer_id, "parent": parent, "depth": depth, "name": name,
            "format": kind, "size": len(data), "sha256": digest, "status": "inspected",
        }
        if origin:
            entry["origin"] = origin
        if run:
            entry["run"] = run
        if start:
            observed = start.recorded_launches or (way.launch for way in (start, *start.others))
            launches = []
            for way in observed:
                if way.how or way.run or way.uncertain:
                    event = {"method": way.how, "path": way.path, "command": way.command, "cwd": way.cwd,
                             "run": way.run or ("scheduled" if way.later else None)}
                    if way.uncertain:
                        event["uncertain"] = True
                    if way.dll_calls:
                        event["dll_calls"] = way.dll_calls
                    if event not in launches:
                        launches.append(event)
            if launches:
                entry["launches"] = launches
        if start and start.launch.uncertain and run not in ("started", "scheduled"):
            entry["launch_uncertain"] = True
        if data.startswith(b"MZ") and kind != "tar" and not runtime:  # A TAR begins with the name of its first file.
            entry["executable"] = True
            if kind in ("pe", "upx") and is_dll(data):
                entry["dll"] = True
        self.layers.append(entry)
        prior = self.seen.get(digest)
        if prior and prior.get("path"):
            saved = prior["path"]
        if parent is not None and saved is None and (self.files_left <= 0 or len(data) > min(self.remaining, self.output_left)):
            entry.update(status="partial", retained=False, reason=LAYER_LIMIT)
            return entry
        # A program can do something else when it gets other arguments or finds other files.
        python = kind in ("python", "python-bytecode")
        if python:
            states = [tuple(sorted(runtime_entries(start.disk))) if start else ()]
        else:
            states = [way.state() for way in (start, *start.others)] if start and (start.launch.run or start.in_archive) else [None]
        analyzed = self.starts.setdefault(digest, {}).setdefault(kind, {})
        reused = next((analyzed[state] for state in states if state in analyzed), None)
        program = not member_only and kind in ("pe", "upx")
        start_limit = program and len(analyzed) >= MAX_STARTS
        use_prior = not (program or python) or start_limit
        if use_prior or states == [None]:
            reused = reused or next(iter(analyzed.values()), None)
        if reused is None and member_only and prior is not None and prior["format"] == kind:
            reused = prior
        if (reused is not None and not member_only and depth < reused["depth"] and
                (reused.get("depth_limit") or reused["id"] in self.depth_limited)):
            reused = None  # Open it again when there is room to follow what came out of it.
        if reused is not None and (use_prior or all(state is None or state in analyzed for state in states)):
            entry.update(status="duplicate", duplicate_of=reused["id"])
            if not member_only and reused["id"] in self.depth_limited:
                self.limit_depth(entry)
            if start_limit and any(state is not None and state not in analyzed for state in states):
                entry["reason"] = "Reused an earlier analysis because the launch-context limit was reached"
                self.warnings.append(f"{name}: {entry['reason']}")
        elif not member_only:
            analyzed.update(dict.fromkeys(states, entry))
        if saved:
            entry["path"] = saved
        elif saved is not None:
            entry["retained"] = False
        elif parent is not None:
            basename = name.replace("\\", "/").rsplit("/", 1)[-1]
            basename = unpack_wrappers.safe_member_name(basename.lstrip("."), 100, "data.bin")
            entry.update(write_artifact(self.stage, f"layers/{layer_id:04d}-{basename}", data))
            self.remaining -= len(data)
            self.output_left -= len(data)
            self.files_left -= 1
        if prior is None or "path" not in prior and "path" in entry:
            self.seen[digest] = entry

        if "duplicate_of" in entry:
            return entry
        if member_only:
            # A framework bundle can contain hundreds of libraries. Preserve each
            # member as data without dispatching a separate analysis for every DLL.
            entry["status"] = "extracted"
            if runtime:
                entry["reason"] = "Native PyArmor runtime file kept as data."
            return entry
        if pending is not None:
            pending.append((entry, data, name, forced, start))
        else:
            self.open_child_layer(entry, data, name, forced, start)
        return entry

    def open_child_layer(self, entry, data, name, forced, start):
        try:
            self.open_layer(entry, data, name, forced, start)
        except Exception as exc:
            if entry["parent"] is None and entry["format"] == "pe":
                raise
            # Whatever one file inside does to Peelback, what was found around it stays in the report.
            entry.update(status="partial", reason=failure(exc))
            self.warnings.append(f"{name}: {entry['reason']}")

    def open_layer(self, entry, data, name, forced, start):
        """Analyze the PE of one layer, or decode its container and visit what is inside."""
        layer_id, depth, parent, kind = entry["id"], entry["depth"], entry["parent"], entry["format"]
        if kind == "pe":
            self.analyze_pe(entry, data, name, start)
            return
        if kind in SOURCE_FORMATS:
            self.analyze_source(entry, data, name, start)
            return

        limit = max(0, min(self.remaining, self.output_left, MAX_MEMBER))
        automatic = None
        if kind == "unknown":
            automatic = auto_hex(data, limit)
            if automatic is not None:
                entry["format"] = kind = "hex"
            else:
                automatic = auto_base64(data, limit)
                if automatic is not None:
                    entry["format"] = kind = "base64"
        if kind in FINAL_FORMATS:
            if kind == "unknown" and limit < MAX_MEMBER and (auto_hex(data, MAX_MEMBER) or auto_base64(data, MAX_MEMBER)):
                entry.update(status="partial", reason="Depth or decoded-byte limit reached")
                self.lose(layer_id)
            elif kind == "unknown" and str(entry.get("origin", "")).startswith(WRITTEN_TO) and plain_text(data):
                entry.update(status="extracted", reason="A text file that is not a program")
            elif kind == "unknown":
                entry.update(status="unsupported", reason="No supported format signature")
            return
        if depth >= self.opts.max_depth:
            self.limit_depth(entry)
            self.lose(layer_id)
            entry.update(status="partial", reason="Depth or decoded-byte limit reached")
            return

        deadline = self.clock.deadline + READING_GRACE
        if time.monotonic() > deadline:
            self.lose(layer_id)
            entry.update(status="extracted", reason=NOT_ANALYZED)
            return

        warnings_before = len(self.warnings)
        before = len(self.layers)
        try:
            if kind in ARCHIVE_FORMATS:
                lost, locks = [], set()
                outputs = archive_members(data, kind, limit, self.password, self.warnings,
                                          self.opts.libarchive, lost, locks, deadline=deadline)
                try:
                    self.archive_children(outputs, layer_id, depth + 1, kind, lost)
                finally:
                    if locks:  # A password may help, or Peelback cannot read this kind of encryption.
                        entry["locked"] = "password" if "password" in locks else "unsupported"
            else:
                if kind == "upx":
                    plain = upx_decode(data, self.opts.upx, limit)
                elif kind == "xor":
                    table = bytes(value ^ self.opts.decode_xor for value in range(256))
                    plain = data.translate(table)
                elif kind in STREAM_FORMATS or kind == "gzexe":
                    plain = decode_stream(data, kind, limit, self.opts.libarchive)
                elif automatic is not None:
                    plain = automatic
                else:
                    plain = decode_text(data, kind, limit)
                filename = "decoded.bin"
                if kind in ("upx", "gzexe"):
                    filename = program_name("unpacked", plain) if valid_pe(plain) else "unpacked.bin"
                if len(self.layers) >= MAX_LAYER_FILES or self.files_left <= 0 or len(plain) > min(self.remaining, self.output_left):
                    self.warnings.append(f"Layer-count or output limit reached inside {name}. Some contents were not saved.")
                    self.lose(layer_id)
                else:
                    # What UPX packed is the same program, so it begins the same way.
                    self.visit(plain, filename, layer_id, depth + 1,
                               start=(start or Start.first(data, name)).of(plain) if kind == "upx" else None)
        except DECODER_ERRORS as exc:
            if kind == "upx" and forced is None and valid_pe(data):
                # Protectors edit UPX headers so that UPX refuses the file. The stub still works under emulation.
                self.warnings.append(f"{name}: {exc}. Emulating its unpacking code instead.")
                entry["format"] = "pe"
                if parent is not None:
                    self.analyze_pe(entry, data, name, start)
                return
            if kind != "zlib" or isinstance(exc, LimitError):  # Other data can begin like a zlib stream.
                self.lose(layer_id)
            entry.update(status="partial" if len(self.layers) > before else "blocked", reason=str(exc))
        else:
            entry["status"] = "partial" if set(self.warnings[warnings_before:]) - QUIET_NOTES else "decoded"

    def final_result(self):
        """The innermost program on the main path: through every packer around it and out of every loader.

        final_note says when a limit left out something with at least as much evidence as what was chosen.
        """
        def original(item):
            return self.layers[item.get("duplicate_of", item["id"])]

        def runs(item):
            return "executable" in original(item) and original(item)["status"] != "invalid"

        def evidence(item):
            return RUN_RANK[item.get("run")], bool(item.get("launch_uncertain"))

        def unique(items):
            choices = {}
            for item in items:
                key = original(item)["id"]
                if key not in choices or evidence(item) > evidence(choices[key]):
                    choices[key] = item
            return sorted(choices.values(), key=lambda item: item["id"])

        def contains_program(item):
            """The digests of the outermost programs in it."""
            pending, checked, programs = [item], set(), set()
            while pending:
                child = pending.pop()
                key = original(child)["id"]
                if runs(child):
                    programs.add(original(child)["sha256"])
                elif key not in checked:
                    checked.add(key)
                    pending.extend(children.get(key, ()))
            return programs

        def outcome(way):
            """How well the last program of a way was analyzed."""
            last = original(way.programs[-1]) if way.programs else {"status": "blocked"}
            return last["status"] not in ("blocked", "partial") and not last.get("still_packed"), "result" in last

        def furthest(items, seen):
            """Of copies of one program, the one that leads to another that was seen to start, or to most programs.

            They can lie next to different files, and then lead to different programs. What all of them lead to tells
            nothing about which one is right.
            """
            found = [(item, way) for item in items if (way := walk(item, seen))]
            turned = len(found) < len(items) or any(way.loops or way.turned for _, way in found)
            found = [pair for pair in found if not pair[1].loops] or found
            if not found:
                return items[0], None, {}
            weights, leading, shared = [], [], set.intersection(*({item["sha256"] for item in way.programs} for _, way in found))
            for _, way in found:
                proofs = {}
                for program in way.programs:
                    # An unpacked program is what the file becomes. Nothing was seen to start another file.
                    proof = (RUN_RANK["released"], False) if program.get("origin") == REPACKED else evidence(program)
                    proofs[program["sha256"]] = max(proofs.get(program["sha256"], proof), proof)
                own = {digest: proof for digest, proof in proofs.items() if digest not in shared}
                strongest = max(own.values(), default=(0, False))
                leading.append({digest for digest, proof in own.items() if proof == strongest})
                weights.append((strongest, len(leading[-1]), len(proofs), max(proofs.values(), default=(0, False)), outcome(way)))
            best = weights.index(max(weights))
            unsure = any(weight[0] == weights[best][0] and not digests <= leading[best] for weight, digests in zip(weights, leading))
            following, way = found[best]
            return following, replace(way, turned=turned), {"uncertain": True} if unsure else {}

        def undecided(layer, programs):
            return (f"{layer['name'][:200]} holds {len(programs)} programs, and nothing in it says which one "
                    "is the main one. The layers list each of them.")

        def beside(item):
            return item.get("origin") in IN_WRAPPER or (
                item["format"] in ARCHIVE_FORMATS | STREAM_FORMATS and
                item.get("origin") in ("archive appended to the file", "data appended to the file"))

        def losses(layer):
            """What a limit left out of a layer, and out of the containers next to the one that was followed."""
            pending, checked = [layer], set()
            while pending:
                item = pending.pop()
                if item["id"] in checked:
                    continue
                checked.add(item["id"])
                inside = children.get(item["id"], ())
                yield from self.lost.get(item["id"], ())
                yield from ((child["sha256"], evidence(child)) for child in inside if child.get("reason") == LAYER_LIMIT and runs(child))
                pending.extend(original(child) for child in inside
                               if original(child)["format"] != "pe" and (item["format"] != "pe" or beside(child)))

        children = {}
        for item in self.layers:
            children.setdefault(item["parent"], []).append(item)

        ways, walks = {}, count()  # The ways by layer, because many archives can hold the same one.

        def walk(selected, seen=frozenset(), earlier=()):
            """The way from a layer to the innermost program, or None for a layer that is on the way already.

            earlier is what the packed form of the selected program was seen to start. It is the same program.
            """
            layer = original(selected)
            if layer["id"] in seen:
                return None
            key = layer["id"], selected.get("origin") == REPACKED, tuple(item["id"] for item in earlier)
            way = ways.get(key)
            if way is None:
                if next(walks) >= MAX_WALKS:
                    return None
                way = onward(selected, layer, seen | {layer["id"]}, earlier)
                if not way.turned:
                    ways[key] = way
            own = [selected] if runs(selected) and (selected["id"] == 0 or "path" in selected) else []
            return replace(way, programs=own + way.programs)

        def onward(selected, layer, seen, earlier):
            """The rest of the way. What leads back only counts where nothing else is left."""
            passed, loop = set(), None
            while True:
                following, way, uncertainty, several, started = choose(selected, layer, seen, earlier, passed)
                if following is not None and way is None:
                    way = walk(following, seen, started if following.get("origin") == REPACKED else ())
                if following is None or way is not None and not way.loops:
                    break
                passed.add(following["id"])
                loop = loop or way and (following, way, uncertainty)
            if following is None:
                following, way, uncertainty = loop or (None, Way(several=several, loops=bool(passed)), {})
            # Where nothing was chosen, a program that was seen on its way to run is missed, and any part of an archive.
            bar = evidence(following) if following else (RUN_RANK["released"], False)
            missed = [(digest, weight) for digest, weight in losses(layer)
                      if weight >= bar or not following and layer["format"] != "pe"]
            return replace(way, missed=missed + way.missed, path={layer["sha256"], *way.path}, turned=way.turned or bool(passed),
                           uncertainty=uncertainty if "uncertain_layer" in uncertainty else way.uncertainty or uncertainty)

        def choose(selected, layer, seen, earlier, passed):
            """What to follow from a layer, its way if that is known, the uncertainty, why nothing was chosen, and what was started."""
            way, uncertainty, several, started = None, {}, None, []
            held = [item for item in children.get(layer["id"], ()) if item["id"] not in passed]
            inside = [item for item in held if "path" in item or original(item)["id"] in children]
            if layer["format"] != "pe":
                inside = unique(inside)
                branches = [item for item in inside if contains_program(item)]
                if layer["format"] == "dotnet-bundle":
                    branches = [item for item in branches if "pe_report" in original(item) or
                                original(item).get("reason") == NOT_ANALYZED]
                    inside = branches
                programs = set().union(*map(contains_program, branches))
                following = inside[0] if len(inside) == 1 else None
                if following is None and len(programs) == 1:
                    following, way, uncertainty = furthest(branches, seen)
                if following is None and branches:
                    several = undecided(layer, programs)
            else:
                archives = unique(item for item in inside if beside(item) and contains_program(item))
                # Programs in another format, such as UPX, count too. Their contents come next.
                inside = [item for item in inside if runs(item) or item["format"] in ARCHIVE_FORMATS and
                          item.get("run") in ("started", "scheduled") and contains_program(item)]
                if selected.get("origin") == REPACKED:
                    # An unpacked program is a result by itself. Only leave it for what it was seen to start.
                    inside = [item for item in inside if item.get("run") == "started"]
                    inside += [item for item in earlier if item["id"] not in passed]
                started = [item for item in inside if item.get("run") == "started" and item.get("origin") != REPACKED]
                libraries = [item for item in inside if original(item).get("dll") or item.get("mapped_dll")]
                started_libraries = [item for item in libraries if item.get("run") == "started"]
                if started_libraries:
                    active = [item for item in inside if item not in libraries]
                    # A mapped DLL may belong to a host that released or scheduled a separate program.
                    if not any(item.get("run") == "started" for item in active):
                        standalones = ([item for item in active if item.get("run") in ("released", "scheduled")]
                                       if layer["status"] == "payload-extracted" else [])
                        explicit = [item for item in started_libraries if not item.get("mapped_dll")]
                        active = explicit or standalones or started_libraries
                    inside = active
                else:
                    inside = [item for item in inside if not item.get("mapped_dll")]
                following = next((item for item in inside if item.get("origin") == REPACKED), None)
                inside = unique(inside)
                observed = [item for item in inside if item.get("run") == "started"]
                if following is None and (observed or layer["status"] == "payload-extracted" and inside):
                    # Follow what the loader was seen to start. Anything else it carries can be a decoy.
                    following = max(inside, key=evidence)
                    rivals = [item for item in inside if evidence(item) == evidence(following)]
                    copies = [item for item in rivals if item["sha256"] == following["sha256"]]
                    if len(copies) > 1:  # Where they lead equally far, the one of this layer comes before the earlier one.
                        copies.sort(key=lambda item: item["parent"] != layer["id"])
                        following, way, uncertainty = furthest(copies, seen)
                    if len(copies) < len(rivals):
                        uncertainty = {"uncertain": True, "uncertain_layer": selected["id"]}
                        if following.get("run"):
                            uncertainty["uncertain_run"] = following["run"]
                if selected.get("origin") == REPACKED or layer.get("unpacked"):
                    archives = []
                programs = set().union(*map(contains_program, archives))
                if following is None and archives and (len(archives) == 1 or len(programs) == 1):
                    following, way, uncertainty = furthest(archives, seen)
                if following is None and not inside and selected.get("origin") != REPACKED:
                    # A loader that only writes an archive still carries the programs in it.
                    stored = unique(item for item in held if item["format"] in ARCHIVE_FORMATS
                                    and item.get("run") == "released" and item.get("origin", "").startswith(WRITTEN_TO)
                                    and contains_program(item))
                    following = stored[0] if len(stored) == 1 else None
                if following is None and archives:
                    several = undecided(layer, programs)
            return following, way, uncertainty, several, started

        self.final_note = None
        way = walk(self.layers[0])
        program, uncertainty = way.programs[-1] if way.programs else None, way.uncertainty
        found = program is not None and program["id"] != 0
        weights = [weight for digest, weight in way.missed if digest not in way.path]
        if weights:
            rank = max(weights)[0]
            what = next((f"A program that was {word} was left out because of a limit" for run, word in (
                ("started", "started"), ("scheduled", "set to start later"), ("released", "released"))
                if rank == RUN_RANK[run]), "Part of the contents was left out")
            self.final_note = f"{what}, so " + (
                "this may not be the final program." if found else "the final program may be missing.")
        elif way.several:
            self.final_note = way.several
        elif way.loops and found:
            self.final_note = "The programs inside lead back to each other, so another one of them may be the main program."
        if not found:
            return None
        limited = set()
        for item in reversed(self.layers):
            if item.get("depth_limit") or item["id"] in limited:
                limited.update((item["id"], item["parent"]))
        analysis = original(program)
        packed = analysis.get("still_packed") or analysis["status"] == "blocked"
        return {"layer": program["id"], "status": analysis["status"],
                **({"analysis_layer": analysis["id"]} if analysis is not program else {}),
                **({"dll": True} if analysis.get("dll") or program.get("mapped_dll") else {}),
                **uncertainty, **({"still_packed": True} if packed else {}),
                **({"depth_limit": True} if program["id"] in limited or analysis["id"] in limited else {}),
                **({"not_emulated": True} if analysis.get("not_emulated") else {}),
                **(analysis.get("result") or {key: program[key] for key in ("path", "size", "sha256")}),
                **({"reason": analysis["reason"]} if analysis.get("reason") else {})}

    def report(self):
        incomplete = {"unsupported", "partial", "invalid", "blocked"}
        main = self.layers[0]
        status = main["status"]
        waiting = sum(layer.get("reason") == NOT_ANALYZED for layer in self.layers)
        if waiting:
            self.warnings.append(f"Files saved without analysis because a time or output limit was reached: {waiting}")
            status = "partial" if status == "decoded" else status
        if status == "decoded" and any(
            layer["status"] in incomplete - {"unsupported"} for layer in self.layers[1:]
        ):
            status = "partial"
        result = {
            "format": main["format"], "input": {key: main[key] for key in ("name", "size", "sha256")},
            "status": status, **self.source, "layers": self.layers, "warnings": self.warnings,
        }
        if main["format"] in {"upx", "gzexe", "dotnet-bundle"}:
            files = [item for item in self.layers if item["parent"] == 0 and "path" in item]
            result["extraction"] = {"format": main["format"], "status": main["status"],
                                    "members": len(files), "bytes": sum(item["size"] for item in files)}
            if len(files) == 1:
                result["extraction"]["path"] = files[0]["path"]
            if main.get("reason"):
                result["extraction"]["reason"] = main["reason"]
        final = self.final_result()
        if final:
            result["final_result"] = final
        if self.final_note:
            result["final_result_note"] = self.final_note
        return result


def failure(exc):
    """What the report says about an error of Peelback itself."""
    traceback.print_exc()
    return f"Peelback failed on this file ({type(exc).__name__}: {str(exc)[:200]})"


def analyze(data, path, kind, forced, opts, stage, password, *, used=0, runtime_disk=None):
    """Unpack one input and everything inside it. A PE keeps its own report at the top of the output."""
    walker = LayerWalker(stage, opts, password)
    walker.output_left = max(0, walker.output_left - used)
    if runtime_file(path.name, data):
        walker.visit(data, path.name, forced=forced, member_only=True)
        return walker.report()
    if kind != "pe":
        start = Start.first(data, path.name, runtime_disk) if runtime_disk and kind in ("python", "python-bytecode") else None
        walker.visit(data, path.name, forced=forced, start=start)
        if walker.layers[0]["format"] != "pe":
            report = walker.report()
            if valid_pe(data):
                pe = PE.parse(data)
                report["contents"] = unpack_describe.contents(unpack_triage.section_entropies(data, pe), len(pe.appended(data)[1]))
            finish_worker_backends(walker, report, data, report.get("final_result"))
            return report
        walker.layers.clear()
        walker.seen.clear()
        walker.starts.clear()
    entry = {"id": 0, "parent": None, "depth": 0, "name": path.name, "format": "pe", "size": len(data),
             "sha256": sha256(data).hexdigest()}
    walker.layers.append(entry)
    walker.seen[entry["sha256"]] = entry
    walker.starts[entry["sha256"]] = {"pe": {None: entry}}
    unread = {"format": "pe", "input": {key: entry[key] for key in ("name", "size", "sha256")}, "warnings": walker.warnings}
    try:
        report = walker.visit_pe(entry, data, path, stage, nested=False)
        report["warnings"] += walker.warnings
        save_partial_sections(Output(stage, folder_size(stage) + walker.output_left,
                                    sum(1 for p in stage.rglob("*") if p.is_file()) + walker.files_left), data, report)
        final = walker.final_result()
        if len(walker.layers) > 1:
            report["layers"] = walker.layers
        if final:
            report["final_result"] = final
        if walker.final_note:
            report["final_result_note"] = walker.final_note
        finish_worker_backends(walker, report, data, final)
        return report
    except FormatError as exc:
        if valid_pe(data):
            raise
        return {**unread, "status": "invalid", "error": str(exc)}
    except Exception as exc:
        # What was found before the error is saved already.
        entry.setdefault("status", "partial")
        return {**unread, "status": "failed", "error": failure(exc),
                **({"layers": walker.layers} if len(walker.layers) > 1 else {})}


def worker_backend_choices(data, pe):
    """Select only managed code or file-backed entries associated with a protector."""
    if pe.cli_rva:
        if unpack_dotnet.inspect_dotnet(data, pe, deadline=0):  # Only whether it can be read counts, not the resources.
            yield "ilspy", "The final program contains .NET metadata"
        return
    if pe.machine != 0x8664:
        return
    entry = entry_section(pe)
    sections = {s.name.lower() for s in pe.sections if s.raw_size}
    vmp = any(name.startswith(".vmp") for name in sections) or b"VMProtectBegin" in data
    if vmp:
        yield "vmpunpack", "VMProtect markers detected"
    if {".vmp0", ".vmp1"} <= sections and not pe.missing_sections:
        yield "novmp", "VMProtect x64 sections detected"
    if not entry or not entry.flags & 0x20000000 or any(s.flags & 0x20000000 for s in pe.missing_sections):
        return
    offset = pe.file_offset(pe.entry_rva, 5)
    if offset is None:
        return
    protectors = (".vmp", ".themida", ".winlice")
    target = pe.entry_rva
    if offset + 5 <= len(data) and data[offset] in (0xE8, 0xE9):
        target += 5 + struct.unpack_from("<i", data, offset + 1)[0]
    if any(s.name.lower().startswith(protectors) and s.flags & 0x20000000 and
           0 <= target - s.rva < s.raw_size for s in pe.sections):
        yield "mergen", "The file-backed x64 entry is in or branches into a protector section"


def finish_worker_backends(walker, report, data, final):
    opts, stage = walker.opts, walker.stage
    if os.environ.get("PEELBACK_WORKER") != "1" or not opts.unpack_only:
        return
    program = data if report["format"] == "pe" else None
    selected = final or report.get("rebuilt_pe")
    if selected and selected.get("path") and selected.get("retained", True) and not selected.get("entry_unknown"):
        program = (stage / selected["path"]).read_bytes()
    chosen = []
    # vmpunpack unpacks the uploaded file, so it takes that one. The others read the recovered program.
    for image, unpacker in ((program, False), (data, True)):
        if image is None:
            continue
        try:
            pe = PE.parse(image)
        except FormatError:
            continue
        chosen += [(name, reason, image, pe) for name, reason in worker_backend_choices(image, pe)
                   if (name == "vmpunpack") == unpacker]
    for name, reason, image, pe in chosen:
        record = {"backend": name, "status": "skipped", "reason": reason}
        report.setdefault("backends", []).append(record)
        timeout = min(opts.backend_timeout, walker.clock.deadline - time.monotonic() - 2)
        if timeout < 1:
            record["reason"] = "The analysis time limit has been reached"
            continue
        room = opts.max_output * 1024 * 1024 - REPORT_ROOM - folder_size(stage)
        if room < 65536 or walker.files_left < len(REPORT_FILES) + 3:
            record["reason"] = "The output limit leaves no space for backend results"
            continue
        memory = unpack_backends.worker_memory()
        if memory < 192:
            record["reason"] = "The worker memory limit leaves no space for backend analysis"
            continue
        if name == "vmpunpack":
            problem = unpack_backends.vmp_setup_problem()
            if problem:
                record["reason"] = problem
                continue
        elif name == "ilspy":
            binary = unpack_dotnet.find_ilspy(None)
            if not binary:
                record["reason"] = "ilspycmd is left out of this image"
                continue
        else:
            try:
                unpack_backends.executable(None, name)
            except FormatError:
                record["reason"] = (
                    "NoVmp runs VM handlers as native x86-64 code, so only the amd64 image has it"
                    if name == "novmp" and os.uname().machine != "x86_64" else f"{name} is left out of this image")
                continue
        destination = stage / "backends" / name
        try:
            with tempfile.TemporaryDirectory(prefix=f"unpack-{name}-") as temporary:
                work = Path(temporary)
                source = work / ("input.dll" if pe.is_dll else "input.exe")
                source.write_bytes(image)
                record["input_sha256"] = sha256(image).hexdigest()
                exports = work / "exports"
                exports.mkdir()
                log = exports / "backend.log"
                try:
                    if name == "ilspy":
                        items = unpack_dotnet.decompile_worker(binary, source, exports, timeout, memory, room)
                    elif name == "vmpunpack":
                        items = unpack_backends.vmp_worker(source, work, exports, timeout, memory, room)
                    else:
                        va = pe.image_base + pe.entry_rva
                        if name == "mergen":
                            record["function_va"] = va
                        limits = argparse.Namespace(mergen=None, novmp=None, novmp_rva=None, novmp_section=None,
                                                    novmp_base=None, backend_timeout=timeout, backend_memory=memory)
                        items = unpack_backends.lift(name, limits, source, work, exports, va, worker=True,
                                                     room=room)
                except (FormatError, OSError, subprocess.SubprocessError):
                    # The log of a failed run is what says why.
                    if log.is_file() and 0 < log.stat().st_size <= room:
                        destination.mkdir(parents=True, exist_ok=True)
                        log.rename(destination / log.name)
                    raise
                if log.stat().st_size + sum(item["size"] for item in items) > room:
                    log.unlink()
                destination.parent.mkdir(exist_ok=True)
                exports.rename(destination)
            record.update(status="completed" if items else "no-results", artifacts=items)
            for item in items:
                item["path"] = f"backends/{name}/{item['name']}"
        except (FormatError, OSError, subprocess.SubprocessError) as exc:
            record.update(status="failed", error=str(exc))


def byte_key(value):
    try:
        key = int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Expected a byte such as 0x5a") from exc
    if not 0 <= key <= 255:
        raise argparse.ArgumentTypeError("XOR key must be between 0 and 255")
    return key


def address(value):
    try:
        number = int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Expected an address such as 0x140001000") from exc
    if not 0 < number <= 0xFFFFFFFFFFFFFFFF:
        raise argparse.ArgumentTypeError("Expected a nonzero 64-bit address")
    return number


def write_report(stage, report, *, score_layers=None, score_root=None):
    # The reports of what is inside come first, so this one can say what they hold.
    children = {}
    for record, key in unpack_integrity.child_reports(report):
        path = record[key]
        data = (stage / path).read_bytes()
        record[key + "_sha256"] = sha256(data).hexdigest()
        children[path] = record["name"], json.loads(data)
    unpack_integrity.assess_report(stage.resolve(), report)
    layers = report.get("layers", ()) if score_layers is None else score_layers
    child_paths = children if score_layers is None else {
        layer["pe_report"]: (layer["name"], json.loads((score_root / layer["pe_report"]).read_bytes()))
        for layer in score_layers[1:] if layer.get("pe_report")}
    script_children = ((layer, child_paths[layer["pe_report"]][1]) for layer in layers
                       if report.get("format") in SOURCE_FORMATS and layer.get("parent") == layers[0]["id"]
                       and layer.get("pe_report") in child_paths and layer.get("format") in SOURCE_FORMATS
                       and (layer.get("run") in ("started", "released") or layer.get("origin", "").startswith(
                           ("PowerShell command that the script starts", "JScript of the program", "command that the program runs",
                            "code that the program makes", "the same file, read as another language"))))
    report["score"] = unpack_score.score_report(report, child_paths.values(), score_layers, script_children=script_children)
    # The reports of programs further inside are written already. summary.md gives their warnings too.
    summary = unpack_triage.render_summary_markdown(report, lambda path: children[path][1])
    for name, text in zip(REPORT_FILES, (json.dumps(report, indent=2) + "\n", summary)):
        (stage / name).write_text(text, encoding="utf-8", errors="backslashreplace")


HOST_BLOCKED = ("Peelback opens untrusted files only inside its isolated worker. "
                "Start it with docker compose up -d and open http://localhost:8275/.")


def host_allowed():
    # The worker sets PEELBACK_WORKER after its isolation self-check. Tests and
    # development opt in with PEELBACK_UNSAFE_HOST_CLI and accept the risk.
    return os.environ.get("PEELBACK_WORKER") == "1" or os.environ.get("PEELBACK_UNSAFE_HOST_CLI") == "1"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"Peelback {unpack_session.VERSION}")
    parser.add_argument("--check-deps", action="store_true", help="check pinned Python integrations")
    parser.add_argument("--replay", type=Path, help="reuse settings from a prior session.json or output directory")
    parser.add_argument("input", nargs="?", type=Path, help="executable, archive, stream, encoded file, or directory")
    parser.add_argument("--verify", type=Path, metavar="REPORT_OR_DIRECTORY",
                        help="verify saved artifact sizes and SHA-256 hashes offline")
    parser.add_argument("-o", "--output", type=Path,
                        help="new directory for the extracted data and report")
    compare = parser.add_mutually_exclusive_group()
    compare.add_argument("--diff-bytes", nargs=2, type=Path, metavar=("OLD", "NEW"),
                         help="compare raw files at matching byte offsets")
    compare.add_argument("--diff", nargs=2, type=Path, metavar=("OLD", "NEW"),
                        help="compare two existing report.json files or unpacker output directories")
    parser.add_argument("--yara", type=Path, help="YARA rule file or directory of .yar/.yara rules")
    parser.add_argument("--recursive", action="store_true",
                        help="unpack what is found inside executables too: resources, appended data, hidden "
                             "executables, payloads seen in memory, and results that are still packed")
    parser.add_argument("--results-only", action="store_true",
                        help="save only what was found and the reports, without session.json, logs and disassembler scripts")
    parser.add_argument("--time-limit", type=int, default=240,
                        help="seconds after which nested files are saved without further analysis")
    parser.add_argument("--max-output", type=int, default=1024, metavar="MIB",
                        help="output size at which nested files are no longer followed")
    parser.add_argument("--dump", type=Path, help="existing analysis image for this PE")
    parser.add_argument("--dump-layout", choices=("file", "mapped"), default="file",
                        help="section data indexed by file offsets or RVAs")
    parser.add_argument("--xor-key", action="append", type=byte_key, default=[],
                        help="additional single-byte XOR key to check for embedded PE files")
    parser.add_argument("--decode-xor", type=byte_key, help="apply a known single-byte XOR key to the input")
    parser.add_argument("--format", choices=(*INPUT_FORMATS, *sorted(SOURCE_FORMATS)), default="auto",
                        help="override the outer format when signature detection is insufficient")
    parser.add_argument("--max-depth", type=int, default=6, help="maximum nested decoding depth")
    parser.add_argument("--upx", type=Path, help="path to the trusted UPX executable")
    parser.add_argument("--libarchive", type=Path, help="path to the libarchive DLL or shared library")
    parser.add_argument("--password-file", type=Path, help="file containing an archive's known password")
    parser.add_argument("--backend", action="append", choices=unpack_backends.BACKENDS, default=[],
                        help="override automatic PE backend selection; repeat to select more than one")
    parser.add_argument("--unpack-only", action="store_true",
                        help="allow offline PE recovery without launching external PE analysis tools")
    parser.add_argument("--no-backends", action="store_true", help="skip optional PE analysis backends")
    parser.add_argument("--backend-timeout", type=int, default=300, help="seconds per backend")
    parser.add_argument("--backend-memory", type=int, default=unpack_backends.DEFAULT_MEMORY_MB,
                        help="resident-memory limit per external backend in MiB (0 disables it)")
    parser.add_argument("--mergen", type=Path, help="path to Mergen's lifter executable")
    parser.add_argument("--lift-va", type=address, help="Mergen function VA (defaults to the PE entry VA)")
    parser.add_argument("--novmp", type=Path, help="path to the NoVmp executable")
    parser.add_argument("--novmp-rva", action="append", type=address, help="NoVmp VMEnter RVA; repeatable")
    parser.add_argument("--novmp-section", action="append", help="NoVmp section name; repeatable")
    parser.add_argument("--novmp-base", type=address, help="NoVmp image-base override")
    parser.add_argument("--vmpunpack", type=Path, help="configured vmpunpack checkout or Python entry point")
    parser.add_argument("--vmpunpack-oep", type=address, help="vmpunpack original entry point RVA override")
    parser.add_argument("--vmpunpack-output", type=Path, help="import vmpunpack's output from Windows")
    parser.add_argument("--sys32", type=Path, help="optional directory containing real Windows x64 System32 DLLs for Unicorn")
    parser.add_argument("--ilspy", type=Path, help="path to the ilspycmd executable for .NET decompilation")
    opts = parser.parse_args()
    if opts.check_deps:
        if len(sys.argv) != 2:
            parser.error("--check-deps takes no other arguments")
        result = unpack_session.dependency_status()
        print(json.dumps(result, indent=2))
        return int(any(not item["ok"] for item in result["packages"].values()))
    if not host_allowed():
        parser.exit(2, HOST_BLOCKED + "\n")
    if opts.verify is not None:
        if vars(opts) != {**vars(parser.parse_args([])), "verify": opts.verify}:
            parser.error("--verify takes only a saved report or output directory")
        try:
            result = unpack_integrity.verify(opts.verify)
        except (FormatError, OSError, RuntimeError) as exc:
            parser.error(str(exc))
        print(json.dumps(result, indent=2))
        if result["not_indexed"]:
            print("Warning: the folder also holds files that Peelback did not write", file=sys.stderr)
        return int(bool(result["errors"]))
    if opts.output is None:
        parser.error("the following arguments are required: -o/--output")
    if opts.diff or opts.diff_bytes:
        if opts.input is not None:
            parser.error("Comparison cannot be combined with a positional input path")
    elif opts.input is None:
        parser.error("the following arguments are required: input")
    try:
        replay = unpack_session.load(opts.replay, parser, opts) if opts.replay else None
    except (FormatError, OSError) as exc:
        parser.error(str(exc))
    if opts.dump_layout == "mapped" and not opts.dump:
        parser.error("--dump-layout mapped requires --dump")
    if not 1 <= opts.max_depth <= 16:
        parser.error("--max-depth must be between 1 and 16")
    if not 1 <= opts.time_limit <= 86400:
        parser.error("--time-limit must be between 1 and 86400 seconds")
    if not 1 <= opts.max_output <= 65536:
        parser.error("--max-output must be between 1 and 65536 MiB")
    if opts.decode_xor is not None and opts.format != "auto":
        parser.error("--decode-xor and --format are mutually exclusive")
    if len(opts.backend) != len(set(opts.backend)):
        parser.error("Select each backend at most once")
    backend_options = {
        "mergen": (opts.mergen, opts.lift_va),
        "novmp": (opts.novmp, opts.novmp_rva, opts.novmp_section, opts.novmp_base),
        "vmpunpack": (opts.vmpunpack, opts.vmpunpack_oep, opts.vmpunpack_output),
        "ilspy": (opts.ilspy,),
    }
    configured = [name for name, values in backend_options.items() if any(value is not None for value in values)]
    if opts.unpack_only and (opts.backend or configured or opts.no_backends):
        parser.error("--unpack-only cannot be combined with PE backend options")
    if opts.no_backends and (opts.backend or configured):
        parser.error("--no-backends cannot be combined with PE backend options")
    if opts.backend:
        for name in configured:
            if name not in opts.backend:
                parser.error(f"{name} options require --backend {name} when selecting backends manually")
    else:
        opts.backend = configured
    if not 1 <= opts.backend_timeout <= 1800:
        parser.error("--backend-timeout must be between 1 and 1800 seconds")
    if opts.backend_memory < 0:
        parser.error("--backend-memory must be 0 or a positive number of MiB")
    if opts.vmpunpack_output and (opts.vmpunpack or opts.vmpunpack_oep):
        parser.error("--vmpunpack-output cannot be combined with --vmpunpack or --vmpunpack-oep")
    if ("vmpunpack" in opts.backend or "unicorn" in opts.backend) and opts.dump:
        parser.error("--dump cannot be combined with --backend vmpunpack or --backend unicorn")
    if opts.novmp_rva and any(rva > 0xFFFFFFFF for rva in opts.novmp_rva):
        parser.error("--novmp-rva must fit in 32 bits")
    if opts.novmp_section and any(not re.fullmatch(r"[.A-Za-z0-9_$-]{1,8}", name) or name.startswith("-")
                                  for name in opts.novmp_section):
        parser.error("--novmp-section must be a PE section name or prefix of at most 8 characters")
    output = opts.output
    try:
        if output.exists() or output.is_symlink():
            raise FormatError("Output directory already exists")
        password = None
        if opts.password_file:
            with opts.password_file.open("rb") as stream:
                password = stream.read(4097)
            if len(password) > 4096 or b"\0" in password:
                raise FormatError("Archive password file must contain at most 4096 bytes without NUL")
            password = password.removesuffix(b"\n").removesuffix(b"\r")  # One line end. The rest belongs to the password.
            if not password:
                raise FormatError("Archive password file is empty")
            if opts.input and opts.input.samefile(opts.password_file):
                raise FormatError("The input cannot also be the archive password file")
        forced = ("xor" if opts.decode_xor is not None else
                  opts.format if opts.format != "auto" else None)
        settings = {"format": forced or "auto", "max_depth": opts.max_depth,
                    "recursive": opts.recursive, "backend_timeout": opts.backend_timeout,
                    "backend_memory": opts.backend_memory,
                    "backends": "unpack-only" if opts.unpack_only else "off" if opts.no_backends else opts.backend or "auto"}

        if opts.diff or opts.diff_bytes:
            if opts.diff_bytes:
                mode = "diff-bytes"
                diff_obj = unpack_diff.diff_bytes(*opts.diff_bytes)
                inputs = diff_obj["files"]
                markdown = unpack_diff.render_byte_diff(diff_obj)
                print(f"diff: identical={diff_obj['identical']}")
            else:
                mode = "diff"
                diff_obj = unpack_diff.diff_reports(*opts.diff)
                inputs = [diff_obj[key]["report_sha256"] for key in ("old", "new")]
                markdown = unpack_diff.render_diff_markdown(diff_obj)
                print(f"diff: identical_sha256={diff_obj['identical_sha256']}")
            output.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".unpack-", dir=output.parent) as temporary:
                stage = Path(temporary) / "result"
                stage.mkdir()
                (stage / "diff.json").write_text(json.dumps(diff_obj, indent=2) + "\n", encoding="utf-8")
                (stage / "diff.md").write_text(markdown, encoding="utf-8", errors="backslashreplace")
                unpack_session.publish(stage, opts, settings, mode, inputs, replay)
            print(output / "diff.json")
            print(output / "diff.md")
            return 0

        if opts.input.is_dir():
            if opts.dump or opts.backend:
                raise FormatError("--dump and --backend cannot be combined with batch directory mode")
            files = sorted(
                p for p in opts.input.rglob("*")
                if p.is_file() and not p.is_symlink() and ".git" not in p.parts
                and not (opts.password_file and p.samefile(opts.password_file))
            )
            if not files:
                raise FormatError("Input directory contains no regular files")
            batch_warnings = []
            if len(files) > MAX_BATCH_FILES:
                batch_warnings.append(f"Batch input limit reached ({MAX_BATCH_FILES} files)")
                files = files[:MAX_BATCH_FILES]
            runtime_disk = {}
            for candidate in files:
                path = Start.archive_path(candidate.relative_to(opts.input).as_posix())
                if not runtime_name(path):
                    continue
                try:
                    with candidate.open("rb") as stream:
                        signature = stream.read(4)
                        if os.fstat(stream.fileno()).st_size > MAX_INPUT:
                            continue
                except OSError:
                    continue  # The file gets its own report below.
                if runtime_file(path, signature):
                    runtime_disk[path.casefold()] = Start.archive_file(path, signature)
            if replay is not None:
                saved = replay.get("inputs")
                if not isinstance(saved, list) or any(not isinstance(item, dict) or not item.get("sha256") for item in saved):
                    raise FormatError("Cannot replay a batch without a saved SHA-256 for every input file")
                if any(p.stat().st_size > MAX_INPUT for p in files):
                    raise FormatError("Cannot replay a batch with an input over the size limit")
                expected = [{"name": p.relative_to(opts.input).as_posix(),
                             "sha256": unpack_integrity.file_digest(p)} for p in files]
                unpack_session.check_inputs(replay, "batch", expected)
            output.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".unpack-", dir=output.parent) as temporary:
                stage = Path(temporary) / "result"
                stage.mkdir()
                items = []
                inputs = []
                used = 0
                started = time.monotonic()
                for idx, item_path in enumerate(files):
                    rel_name = item_path.relative_to(opts.input).as_posix()
                    safe = unpack_wrappers.safe_member_name(item_path.name.lstrip("."), 80, "file")
                    sub_rel = f"items/{idx:04d}-{safe}"
                    sub_dir = stage / sub_rel
                    sub_dir.mkdir(parents=True)
                    identity = {"name": rel_name, "sha256": None}
                    inputs.append(identity)
                    try:
                        blob = read_input(item_path)
                        identity["sha256"] = sha256(blob).hexdigest()
                        item_kind = forced or identify(blob, opts, item_path.name, outer=True)
                        sub_rep = analyze(blob, item_path, item_kind, forced, opts, sub_dir, password, used=used, runtime_disk=runtime_disk)
                    except Exception as exc:  # One file of a folder must not cost the reports of the others.
                        sub_rep = {
                            "format": "error", "input": {"name": rel_name, "size": 0, "sha256": ""},
                            "status": "failed", "error": str(exc), "warnings": [],
                        }
                    write_report(sub_dir, sub_rep)
                    used += folder_size(sub_dir)
                    byovd_flags = [
                        d["known_byovd"]["family"] for d in sub_rep.get("drivers", ())
                        if d.get("known_byovd")
                    ]
                    items.append({
                        "name": rel_name, "format": sub_rep.get("format", "?"),
                        "status": sub_rep.get("status", "?"),
                        "sha256": (sub_rep.get("input") or {}).get("sha256", ""),
                        "byovd_flags": byovd_flags,
                        "report": f"{sub_rel}/report.json",
                    })
                    done = idx + 1
                    eta = (time.monotonic() - started) / done * (len(files) - done)
                    print(f"Processed {done}/{len(files)} · ETA {eta:.0f}s", file=sys.stderr, flush=True)
                report = {
                    "format": "batch",
                    "input": {"path": str(opts.input.resolve())},
                    "total_files": len(items),
                    "status": "partial" if batch_warnings or any(
                        i["status"] in {"failed", "partial", "invalid", "blocked"} for i in items
                    ) else "completed",
                    "items": items,
                    "warnings": batch_warnings,
                }
                write_report(stage, report)
                unpack_session.publish(stage, opts, settings, "batch", inputs, replay)
        else:
            data = read_input(opts.input)
            inputs = [{"name": opts.input.name, "sha256": sha256(data).hexdigest()}]
            unpack_session.check_inputs(replay, "single", inputs)
            kind = forced or identify(data, opts, opts.input.name, outer=True)
            if opts.dump and kind != "pe":
                raise FormatError("--dump applies to a Windows PE input")
            if opts.backend and kind != "pe":
                raise FormatError("--backend applies to a Windows PE input")
            output.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".unpack-", dir=output.parent) as temporary:
                stage = Path(temporary) / "result"
                stage.mkdir()
                report = analyze(data, opts.input, kind, forced, opts, stage, password)
                write_report(stage, report)
                unpack_session.publish(stage, opts, settings, "single", inputs, replay)
    except (FormatError, OSError, unpack_integrity.IntegrityError) as exc:
        parser.exit(2, f"{parser.prog}: {exc}\n")
    if report.get("extraction"):
        extracted = report["extraction"]
        print(f"{extracted['format']} {extracted['status']}: {extracted['members']} files, "
              f"{extracted['bytes']} bytes")
        if extracted.get("members"):
            print(output / extracted.get("path", "layers"))
        if extracted.get("reason"):
            print(extracted["reason"], file=sys.stderr)
    elif report.get("format") == "batch" and "items" in report:
        print(f"{report['status']}: {report['total_files']} files processed")
    elif report["status"] == "invalid":
        print(f"Damaged executable: {report['error']}", file=sys.stderr)
    elif report["status"] == "failed":
        print(report["error"], file=sys.stderr)
    elif report["format"] in SOURCE_FORMATS:
        inside = len(report["layers"]) - 1
        print(f"{report['status']}: {report['about']['kind']}, {len(report['actions'])} actions, "
              f"{inside} piece{'s' if inside != 1 else ''} of code or files inside")
        if report.get("code_result"):
            print(output / report["code_result"]["path"])
    elif report["format"] != "pe":
        print(f"{report['status']}: {len(report['layers'])} layers identified")
    else:
        print(f"{report['status']}: {len(report['recovered_sections'])} sections, "
              f"{len(report['embedded_pe'])} embedded PEs, {len(report['qml'])} QML resources, "
              f"{len(report['gzip_resources'])} GZip resources, {max(0, len(report.get('layers', ())) - 1)} nested files")
    for backend in report.get("backends", ()):
        message = backend.get("error") or backend.get("reason")
        detail = f" ({message})" if message else ""
        print(f"{backend['backend']}: {backend['status']}{detail}")
    if report.get("section_map"):
        print(output / report["section_map"]["path"])
    print(output / "report.json")
    print(output / "summary.md")
    if report.get("extraction", {}).get("status") in {"blocked", "partial"}:
        return 1
    if report["status"] in {"invalid", "blocked", "failed"} or any(backend["status"] == "failed" for backend in report.get("backends", ())):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
