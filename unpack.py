#!/usr/bin/env python3
"""Peelback unpacks layered files and recovers executable analysis data offline."""

import argparse
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import lzma
from pathlib import Path
import re
import struct
import sys
import tempfile
import time
import zlib

import unpack_backends
import unpack_diff
import unpack_integrity
import unpack_session
import unpack_dotnet
from unpack_formats import (
    ARCHIVE_FORMATS, DECODER_ERRORS, INPUT_FORMATS, MAX_MEMBER, STREAM_FORMATS,
    FormatError, archive_members, auto_base64, auto_hex, decode_stream, decode_text,
    detect_format, upx_decode,
)
import unpack_triage
import unpack_unicorn
import unpack_wrappers
import unpack_yara


MAX_INPUT = 512 * 1024 * 1024
MAX_BATCH_FILES = 128
MAX_LAYER_FILES = 256
MAX_NESTED_LIFTS = 4
MAX_REGION = 128 * 1024 * 1024
MAX_DICTIONARY = 32 * 1024 * 1024
MAX_QML = 1024 * 1024
MAX_CANDIDATES = 512
QLZ_HEADER = re.compile(rb"\x78[\x01\x5e\x9c\xda]")
QML_START = re.compile(rb"(?:\xef\xbb\xbf)?import (?:Qt|\.)")
GZIP_HEADER = re.compile(rb"\x1f\x8b\x08")
PACKER_PREFIXES = (
    ".themida", ".winlice", ".vmp", ".eac", "upx", ".upx",
    ".mpress", ".aspack", ".pec", ".petite", ".upack", ".enigma",
)
EMULATED_PACKER_PREFIXES = (".mpress", ".aspack", ".pec", ".petite", ".upack", ".enigma")


@dataclass(frozen=True)
class Section:
    name: str
    rva: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    flags: int

    @property
    def missing_file_data(self):
        uninitialized = self.flags & 0x80 and not self.flags & 0x60
        return bool(self.virtual_size and not self.raw_size and not uninitialized)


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
        # Some packed PEs place the NT header inside the DOS stub (as early as
        # 0x10). The signature and all subsequent headers are still validated.
        if nt < 16 or nt + 24 > len(headers) or headers[nt:nt + 4] != b"PE\0\0":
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
        alignment = struct.unpack_from("<I", headers, opt + 36)[0]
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
            if rva + vsize > image_size:
                raise FormatError("Section extends beyond the image")
            if raw_size and not mapped:
                if (raw_offset < headers_size and nt >= 64) or raw_offset + raw_size > available:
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
    return regions, recovered


def lzma_descriptor_recovery(data, pe):
    """Recover raw LZMA1-packed PE sections (both .NET and native VMProtect 3.x descriptor layouts)."""
    missing_list = [s for s in pe.sections if s.missing_file_data]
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


def pe_candidates(regions, xor_keys):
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
                view = memoryview(region.data)[pos:]
                dos = bytes(view[:64]).translate(table) if key else view
                nt = struct.unpack_from("<I", dos, 0x3C)[0]
                if not 64 <= nt <= 0x10000 or nt + 24 > len(view):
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
                if key:
                    blob = bytes(blob).translate(table)
                kind = "managed" if pe.cli_rva else (
                    "native-system" if pe.subsystem == 1 else (
                        "native-dll" if pe.characteristics & 0x2000 else "native-executable"
                    )
                )
                yield pe, blob, {
                    **region.location(pos), "size": pe.extent, "sha256": sha256(blob).hexdigest(),
                    "kind": kind, "machine": pe.machine,
                    "certificate_table_size": pe.certificate_size,
                    "transform": "single-byte-xor" if key else "plain",
                    "xor_key": key if key else None,
                }


def gzip_resources(data, pe):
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
        try:
            decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
            blob = decoder.decompress(data[offset + 4:offset + 4 + stored], MAX_REGION + 1)
        except zlib.error:
            continue
        if decoder.eof and not decoder.unused_data and len(blob) <= MAX_REGION:
            yield offset, stored, blob


def is_qml(data):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return False
    return text.startswith("import ") and "{" in text and text.rstrip().endswith("}")


def qml_candidates(regions):
    for region in regions:
        data = region.data
        for match in QML_START.finditer(data):
            start = match.start()
            if start < 4:
                continue
            size = struct.unpack_from(">I", data, start - 4)[0]
            if 0 < size <= MAX_QML and start + size <= len(data):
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


def mapped_file_view(data, pe):
    """Make a file-layout copy for tools that cannot read an RVA-indexed dump."""
    view = bytearray(data)
    nt = struct.unpack_from("<I", view, 0x3C)[0]
    opt = nt + 24
    optional_size = struct.unpack_from("<H", view, nt + 20)[0]
    table = opt + optional_size
    clear_mapped_certificate(view)
    for index, section in enumerate(pe.sections):
        size = section.virtual_size or section.raw_size
        struct.pack_into("<II", view, table + index * 40 + 16, size, section.rva if size else 0)
    return view


def clear_mapped_certificate(view):
    # The Authenticode directory uses file offsets from the original file.
    nt = struct.unpack_from("<I", view, 0x3C)[0]
    opt = nt + 24
    optional_size = struct.unpack_from("<H", view, nt + 20)[0]
    directory = 112 if struct.unpack_from("<H", view, opt)[0] == 0x20B else 96
    if optional_size >= directory + 40:
        struct.pack_into("<II", view, opt + directory + 32, 0, 0)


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
        clear_mapped_certificate(image)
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


def recover_pe(data, path, opts, stage, *, nested=False, allow_lift=True, rec_depth=0):
    original = PE.parse(data)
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
    has_zero_raw_exec = any(s.flags & 0x20000000 and s.missing_file_data for s in original.sections)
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
    protected_entry = protected_entry or pecompact_entry_marker or compact_upack_stub or enigma_entry_marker
    needs_vmp_recovery = vmprotect and (
        (entry is not None and entry.name.lower().startswith(".vmp")) or
        renamed_packed_entry or
        (not protected_entry and has_zero_raw_exec)
    )
    automatic = not opts.backend and not opts.no_backends
    auto_native = automatic and original.machine == 0x8664 and not original.cli_rva
    auto_x86 = automatic and original.machine == 0x14C and not original.cli_rva
    report["backend_mode"] = "auto" if automatic else "off" if opts.no_backends else "manual"

    backend_order = sorted(opts.backend, key=lambda name: (0 if name == "vmpunpack" else 1 if name == "unicorn" else 2))
    backend_records = {name: {"backend": name, "status": "pending"} for name in backend_order}
    import_dir = opts.vmpunpack_output
    if auto_native:
        import_dir, choice = automatic_vmp(path, digest, opts, needs_vmp_recovery, nested, warnings)
        if choice:
            backend_records["vmpunpack"] = {"backend": "vmpunpack", **choice}

    dump = dump_data = lifted_image = None
    vmp_record = backend_records.get("vmpunpack")
    if vmp_record is not None and vmp_record["status"] == "pending":
        vmp_record["input_sha256"] = digest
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
    vmp_recovered = lifted_image is not None

    # Fast static offline VMProtect raw LZMA1 section recovery before falling back to live emulation
    static_lzma = []
    if opts.dump is None and not vmp_recovered and has_zero_raw_exec:
        static_lzma = lzma_descriptor_recovery(data, original)
    static_lzma_complete = bool(static_lzma) and all(
        s.rva in {r.rva for r in static_lzma} for s in original.sections if s.missing_file_data
    )

    # These packers can retain raw bytes in the original code section. An entry
    # stub in a named packer section is enough to attempt bounded emulation;
    # Unicorn still requires an observed OEP or recovered payload to succeed.
    named_packer_stub = (entry is not None and first_executable is not None and
                         entry.rva > first_executable.rva and
                         entry.name.lower().startswith(EMULATED_PACKER_PREFIXES))
    # Automatic offline Unicorn x64/x86 recovery for packed native PEs
    if ((auto_native or auto_x86) and not nested and opts.dump is None and not vmp_recovered and
            not static_lzma_complete and protected_entry and
            (has_zero_raw_exec or named_packer_stub or pecompact_entry_marker or compact_upack_stub or
             enigma_entry_marker) and
            "unicorn" not in backend_records):
        u_prob = unpack_unicorn.unicorn_problem()
        if u_prob:
            backend_records["unicorn"] = {"backend": "unicorn", "status": "skipped", "reason": u_prob}
        else:
            backend_records["unicorn"] = {
                "backend": "unicorn", "status": "pending",
                "reason": ("Enigma Protector entry marker" if enigma_entry_marker else
                           "UPack compact header stub" if compact_upack_stub else
                           "PECompact entry stub marker" if pecompact_entry_marker else
                           "Named packer entry stub" if named_packer_stub and not has_zero_raw_exec
                           else "Packed native PE with missing executable section data"),
            }

    unicorn_recovered = False
    u_rebuilt = None
    uni_dumped_payloads = []
    uni_record = backend_records.get("unicorn")
    if uni_record is not None and uni_record["status"] == "pending":
        uni_record["input_sha256"] = digest
        try:
            uni_timeout = min(opts.backend_timeout, 45) if automatic else opts.backend_timeout
            uni_dir = stage / "backends" / "unicorn"
            u_mapped, u_rebuilt, u_oep, u_artifacts, u_extra = unpack_unicorn.run_unicorn_unpack(
                data, original, path.name, uni_dir, timeout=uni_timeout, sys32_dir=opts.sys32
            )
        except (FormatError, OSError) as exc:
            if automatic:
                uni_record.update(status="no-results", reason=str(exc))
            else:
                uni_record.update(status="failed", error=str(exc))
        else:
            uni_record.update(status="completed", oep_rva=u_oep, artifacts=u_artifacts)
            for k in ("arch", "veh_handlers", "veh_dispatches", "anti_checks", "threads_executed",
                      "rebuilt_iat_entries", "rebuilt_iat_dlls", "dumped_payloads"):
                if u_extra.get(k):
                    uni_record[k] = u_extra[k]
            uni_dumped_payloads = u_extra.get("dumped_payloads") or []
            dump = uni_dir / "rebuilt.exe"
            dump_data = u_mapped
            lifted_image = u_rebuilt
            unicorn_recovered = True

        network_log = stage / "backends" / "unicorn" / "network.json"
        if network_log.is_file():
            network_report = json.loads(network_log.read_text(encoding="utf-8"))
            report["network"] = {
                "path": "backends/unicorn/network.json",
                "sha256": unpack_integrity.file_digest(network_log),
                "size": network_log.stat().st_size,
                "mode": network_report["mode"],
                "scope": network_report["scope"],
                "event_count": network_report["event_count"],
                "dropped_events": network_report["dropped_events"],
                "captured_payload_bytes": network_report["captured_payload_bytes"],
            }

    if opts.dump:
        dump, dump_data = opts.dump, read_input(opts.dump)
    if dump_data is not None:
        emu_recovered = vmp_recovered or unicorn_recovered
        emu_origin = "vmpunpack" if vmp_recovered else "unicorn" if unicorn_recovered else "supplied"
        mapped = emu_recovered or opts.dump_layout == "mapped"
        pe = original if emu_recovered else PE.parse(dump_data, mapped=mapped)
        if pe.layout() != original.layout():
            raise FormatError("Analysis image does not match the source PE's section layout")
        regions, recovered = dump_regions(dump_data, pe, original, data, mapped)
        if emu_recovered:
            recovered = [(region, emu_origin, blob) for region, _, blob in recovered]
            image_record = {"sha256": sha256(dump_data).hexdigest(), "path": f"backends/{emu_origin}/unpacked.bin"}
        else:
            image_record = {"sha256": sha256(dump_data).hexdigest()}
        entry_val = (vmp_record["oep_rva"] if vmp_recovered else
                     uni_record["oep_rva"] if unicorn_recovered else pe.entry_rva)
        report["analysis_image"] = {
            "name": "unpacked.bin" if emu_recovered else dump.name,
            "layout": "mapped" if mapped else "file",
            "origin": emu_origin,
            "entry_rva": entry_val,
            **image_record,
        }
        if mapped:
            try:
                rebuilt_bytes = (u_rebuilt if unicorn_recovered and u_rebuilt is not None
                                 else unpack_triage.rebuild_pe_image(dump_data, pe, oep_rva=entry_val))
                report["rebuilt_pe"] = write_artifact(stage, "images/rebuilt.exe", rebuilt_bytes)
            except (FormatError, ValueError) as exc:
                warnings.append(f"Could not write rebuilt PE: {exc}")
        if lifted_image is None and (auto_native or any(name in backend_records for name in ("mergen", "novmp"))):
            lifted_image = mapped_file_view(dump_data, pe) if mapped else dump_data
    else:
        decoded = static_lzma if static_lzma else lzma_descriptor_recovery(data, original)
        regions = file_regions(data, original) + decoded
        recovered = [(r, "raw-lzma1", r.data) for r in decoded]
        if decoded:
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
                report["rebuilt_pe"] = write_artifact(stage, "images/rebuilt.exe", rebuilt_bytes)
                if lifted_image is None:
                    lifted_image = rebuilt_bytes
            except (FormatError, ValueError) as exc:
                warnings.append(f"Could not build LZMA rebuilt PE: {exc}")

    # Automatic .NET ilspycmd decompilation if available on PATH and assembly is not missing code sections
    if automatic and original.cli_rva and not has_zero_raw_exec and "ilspy" not in backend_records:
        ilspy_bin = unpack_dotnet.find_ilspy(None)
        if ilspy_bin:
            backend_records["ilspy"] = {
                "backend": "ilspy", "status": "pending",
                "reason": "Managed .NET assembly with ilspycmd installed",
            }

    if auto_native:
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
                        s.missing_file_data and s.flags & 0x20000020 and s.rva < entry.rva
                        for s in original.sections))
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

    for region, method, blob in recovered:
        filename = f"sections/rva-{region.rva:08x}.bin"
        report["recovered_sections"].append({
            "section": region.section, "rva": region.rva, "method": method,
            "source_offset": region.offset, **write_artifact(stage, filename, blob),
        })

    # Triage: section entropies, fingerprints, imports/exports/imphash/Rich/TLS, .rsrc, Authenticode, wrappers, .NET
    sec_stats = unpack_triage.section_entropies(data, original)
    report["section_entropies"] = sec_stats
    report["packer_candidates"] = unpack_triage.packer_evidence(data, original)
    report["fingerprints"] = unpack_triage.fingerprint_pe(data, original, regions, sec_stats)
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
    if merged_imports:
        caps = unpack_triage.tag_capabilities(merged_imports)
        if caps:
            report["capabilities"] = caps
    exports = unpack_triage.parse_pe_exports(imp_blob, imp_pe)
    if exports:
        report["exports"] = exports
    tls_cbs = unpack_triage.parse_tls_callbacks(data, original)
    if tls_cbs:
        report["tls_callbacks"] = tls_cbs
    rich_hdr = unpack_triage.parse_rich_header(data)
    if rich_hdr:
        report["rich_header"] = rich_hdr
    pe_res = unpack_triage.parse_pe_resources(data, original, stage=stage, warnings=warnings)
    if pe_res:
        report["resources"] = pe_res
    if original.certificate_size:
        auth = unpack_triage.inspect_authenticode(data, original)
        if auth:
            report["authenticode"] = auth
    wrappers = unpack_wrappers.inspect_pe_overlay(data, original, stage, warnings)
    if wrappers:
        report["wrappers"] = wrappers
    if original.cli_rva:
        dn_info = unpack_dotnet.inspect_dotnet(data, original, stage=stage, warnings=warnings)
        if dn_info:
            report["dotnet"] = dn_info

    keys = dict.fromkeys([0, 0xA7] + opts.xor_key)
    managed_images = [(original, data, None)]
    drivers = []
    recursive_candidates = []
    yara_targets = [(path.name, data)] + [(f"section:{r.section}", blob) for r, _, blob in recovered]
    if original.subsystem == 1:
        drivers.append({"origin": "input", **unpack_triage.inspect_driver_pe(data, original, digest)})
    for embedded, blob, item in pe_candidates(regions, keys):
        if len(report["embedded_pe"]) >= MAX_CANDIDATES:
            warnings.append("Embedded PE candidate limit reached")
            break
        if embedded.subsystem == 1:
            drv_path = f"drivers/rva-{item['rva']:08x}.sys"
            art = write_artifact(stage, drv_path, blob)
            item["extracted_path"] = art["path"]
            yara_targets.append((drv_path, blob))
            drivers.append({
                "origin": "embedded", "rva": item["rva"], "xor_key": item["xor_key"],
                "path": art["path"], **unpack_triage.inspect_driver_pe(blob, embedded, item["sha256"]),
            })
        recursive_candidates.append((f"embedded-{item['rva']:08x}.bin", "embedded-pe", bytes(blob), item["sha256"]))
        report["embedded_pe"].append(item)
        if embedded.cli_rva:
            managed_images.append((embedded, blob, item))
    if drivers:
        report["drivers"] = drivers

    resource_bytes = 0
    resource_limit = False
    for embedded, image, parent in managed_images:
        if resource_limit:
            break
        prefix = f"rva-{parent['rva']:08x}" if parent else "input"
        for offset, stored, blob in gzip_resources(image, embedded):
            if resource_bytes + len(blob) > MAX_REGION or len(report["gzip_resources"]) >= MAX_CANDIDATES:
                warnings.append("GZip resource output limit reached")
                resource_limit = True
                break
            name = f"resources/{prefix}-file-{offset:08x}.bin"
            report["gzip_resources"].append({
                "parent_rva": parent["rva"] if parent else None,
                "parent_file_offset": offset, "stored_size": stored,
                **write_artifact(stage, name, blob),
            })
            resource_bytes += len(blob)

    qml_seen = set()
    for region, pos, encoding, blob in qml_candidates(regions):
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
            **write_artifact(stage, f"qml/{name}", blob),
        })

    restored = {item["rva"] for item in report["recovered_sections"]}
    report["sections_without_file_data"] = [
        {"section": s.name, "rva": s.rva, "virtual_size": s.virtual_size}
        for s in original.sections if s.missing_file_data and s.rva not in restored
    ]
    report["packer_section_indicators"] = indicators
    report["iocs"] = unpack_triage.extract_iocs(regions, xor_keys=tuple(k for k in keys if k))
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
        if yara_res.get("status") == "skipped" and opts.yara:
            warnings.append(yara_res["reason"])

    if getattr(opts, "recursive", False) and rec_depth < 2:
        for rc in (pe_res.get("rcdata") or ()):
            if rc.get("format") == "pe" and rc.get("path"):
                rb = (stage / rc["path"]).read_bytes()
                recursive_candidates.append((Path(rc["path"]).name, "rcdata-pe", rb, rc["sha256"]))
        for dp in uni_dumped_payloads:
            if dp.get("kind") == "pe" and dp.get("path"):
                dp_file = stage / "backends" / "unicorn" / dp["path"]
                if dp_file.is_file():
                    db = dp_file.read_bytes()
                    recursive_candidates.append((dp_file.name, "unicorn-dumped", db, dp["sha256"]))
        seen_child = {digest}
        child_reports = []
        for c_name, c_origin, c_blob, c_sha in recursive_candidates:
            if len(child_reports) >= 16 or c_sha in seen_child:
                continue
            seen_child.add(c_sha)
            c_rel = f"children/{len(child_reports):02d}-{re.sub(r'[^A-Za-z0-9._-]', '_', c_name)[:48]}"
            c_dir = stage / c_rel
            c_dir.mkdir(parents=True, exist_ok=True)
            try:
                c_rep = recover_pe(c_blob, Path(c_name), opts, c_dir, nested=True, allow_lift=False, rec_depth=rec_depth + 1)
            except FormatError:
                continue
            write_report(c_dir, c_rep)
            child_reports.append({
                "name": c_name, "origin": c_origin, "sha256": c_sha, "size": len(c_blob),
                "status": c_rep.get("status", "?"),
                "capabilities": [c["tag"] for c in c_rep.get("capabilities") or ()],
                "exports_count": len(((c_rep.get("exports") or {}).get("exports")) or ()),
                "report": f"{c_rel}/report.json",
            })
        if child_reports:
            report["child_reports"] = child_reports

    report["annotations"] = unpack_triage.export_re_scripts(stage, report)
    unrecovered = automatic and (protected_entry or needs_vmp_recovery) and dump_data is None and not restored
    report["status"] = ("partial" if report["sections_without_file_data"] or unrecovered else
                        "sections-recovered" if restored else "inspected")
    return report


class LayerWalker:
    """Track each container, decoded stream, and executable in one manifest."""

    def __init__(self, stage, opts, password):
        self.stage = stage
        self.opts = opts
        self.password = password
        self.layers = []
        self.warnings = []
        self.seen = {}
        self.remaining = MAX_INPUT
        self.nested_lifts = 0

    def visit(self, data, name, parent=None, depth=0, forced=None, *, member_only=False):
        layer_id = len(self.layers)
        digest = sha256(data).hexdigest()
        kind = forced or detect_format(data)
        entry = {
            "id": layer_id, "parent": parent, "depth": depth, "name": name,
            "format": kind, "size": len(data), "sha256": digest, "status": "inspected",
        }
        self.layers.append(entry)
        if digest in self.seen:
            prior = self.seen[digest]
            entry.update(status="duplicate", duplicate_of=prior["id"])
            if "path" in prior:
                entry["path"] = prior["path"]
            return
        self.seen[digest] = entry
        if parent is not None:
            basename = name.replace("\\", "/").rsplit("/", 1)[-1]
            basename = re.sub(r"[^A-Za-z0-9._-]", "_", basename).strip(".")[:100] or "data.bin"
            entry.update(write_artifact(self.stage, f"layers/{layer_id:04d}-{basename}", data))
            self.remaining -= len(data)

        if member_only:
            # A framework bundle can contain hundreds of libraries. Preserve each
            # member as data without dispatching a separate analysis for every DLL.
            entry["status"] = "extracted"
            return

        if kind == "pe":
            folder = self.stage / f"pe/{layer_id:04d}"
            folder.mkdir(parents=True)
            try:
                report = recover_pe(data, Path(name), self.opts, folder, nested=True,
                                    allow_lift=self.nested_lifts < MAX_NESTED_LIFTS)
            except FormatError as exc:
                entry.update(status="invalid", reason=str(exc))
            else:
                report_path = f"pe/{layer_id:04d}/report.json"
                write_report(folder, report)
                attempted = [item for item in report.get("backends", ()) if item["status"] != "skipped"]
                self.nested_lifts += len(attempted)
                status = "partial" if any(item["status"] == "failed" for item in attempted) else report["status"]
                entry.update(status=status, pe_report=report_path)
            return

        limit = min(self.remaining, MAX_MEMBER)
        automatic = None
        if kind == "unknown":
            automatic = auto_hex(data, limit)
            if automatic is not None:
                entry["format"] = kind = "hex"
            else:
                automatic = auto_base64(data, limit)
                if automatic is not None:
                    entry["format"] = kind = "base64"
        if kind in {"elf", "mach-o", "wasm", "java-class", "png", "pdf", "unknown"}:
            if kind == "unknown":
                entry.update(status="unsupported", reason="No supported format signature")
            return
        if depth >= self.opts.max_depth or limit <= 0:
            entry.update(status="partial", reason="Depth or decoded-byte limit reached")
            return

        warnings_before = len(self.warnings)
        children = 0
        try:
            if kind in ARCHIVE_FORMATS:
                outputs = archive_members(data, kind, limit, self.password, self.warnings,
                                          self.opts.libarchive)
            else:
                if kind == "upx":
                    plain = upx_decode(data, self.opts.upx, limit)
                elif kind == "xor":
                    table = bytes(value ^ self.opts.decode_xor for value in range(256))
                    plain = data.translate(table)
                elif kind in STREAM_FORMATS or kind == "gzexe":
                    plain = decode_stream(data, kind, limit)
                elif automatic is not None:
                    plain = automatic
                else:
                    plain = decode_text(data, kind, limit)
                filename = "decoded.bin"
                if kind in ("upx", "gzexe"):
                    filename = "unpacked.exe" if plain.startswith(b"MZ") else "unpacked.bin"
                outputs = iter([(filename, plain)])
            try:
                for child_name, blob in outputs:
                    if len(self.layers) >= MAX_LAYER_FILES or len(blob) > self.remaining:
                        self.warnings.append("Layer-count or decoded-byte limit reached")
                        break
                    self.visit(blob, child_name, layer_id, depth + 1, member_only=kind == "dotnet-bundle")
                    children += 1
            finally:
                if kind in ARCHIVE_FORMATS:
                    outputs.close()
        except DECODER_ERRORS as exc:
            entry.update(status="partial" if children else "blocked", reason=str(exc))
        else:
            entry["status"] = "partial" if len(self.warnings) != warnings_before else "decoded"

    def report(self):
        incomplete = {"unsupported", "partial", "invalid", "blocked"}
        main = self.layers[0]
        status = main["status"]
        if status == "decoded" and any(
            layer["status"] in incomplete - {"unsupported"} for layer in self.layers[1:]
        ):
            status = "partial"
        result = {
            "format": main["format"], "input": {key: main[key] for key in ("name", "size", "sha256")},
            "status": status, "layers": self.layers, "warnings": self.warnings,
        }
        if main["format"] in {"upx", "gzexe", "dotnet-bundle"}:
            files = [item for item in self.layers if item["parent"] == 0 and "path" in item]
            result["extraction"] = {"format": main["format"], "status": main["status"],
                                    "members": len(files), "bytes": sum(item["size"] for item in files)}
            if len(files) == 1:
                result["extraction"]["path"] = files[0]["path"]
            if main.get("reason"):
                result["extraction"]["reason"] = main["reason"]
        return result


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


def write_report(stage, report):
    unpack_integrity.assess_report(stage.resolve(), report)
    (stage / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (stage / "summary.md").write_text(unpack_triage.render_summary_markdown(report), encoding="utf-8")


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
                        help="recursively triage carved embedded PEs, RT_RCDATA PEs, and Unicorn-dumped stage-2 payloads")
    parser.add_argument("--dump", type=Path, help="existing analysis image for this PE")
    parser.add_argument("--dump-layout", choices=("file", "mapped"), default="file",
                        help="section data indexed by file offsets or RVAs")
    parser.add_argument("--xor-key", action="append", type=byte_key, default=[],
                        help="additional single-byte XOR key to check for embedded PE files")
    parser.add_argument("--decode-xor", type=byte_key, help="apply a known single-byte XOR key to the input")
    parser.add_argument("--format", choices=INPUT_FORMATS, default="auto",
                        help="override the outer format when signature detection is insufficient")
    parser.add_argument("--max-depth", type=int, default=6, help="maximum nested decoding depth")
    parser.add_argument("--upx", type=Path, help="path to the trusted UPX executable")
    parser.add_argument("--libarchive", type=Path, help="path to the libarchive DLL or shared library")
    parser.add_argument("--password-file", type=Path, help="file containing an archive's known password")
    parser.add_argument("--backend", action="append", choices=unpack_backends.BACKENDS, default=[],
                        help="override automatic PE backend selection; repeat to select more than one")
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
    if opts.verify is not None:
        if opts.input or opts.output or opts.diff or opts.diff_bytes or opts.replay or opts.backend or opts.dump:
            parser.error("--verify takes only a saved report or output directory")
        try:
            result = unpack_integrity.verify(opts.verify)
        except (FormatError, OSError, RuntimeError) as exc:
            parser.error(str(exc))
        print(json.dumps(result, indent=2))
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
            password = password.rstrip(b"\r\n")
        forced = ("xor" if opts.decode_xor is not None else
                  opts.format if opts.format != "auto" else None)
        settings = {"format": forced or "auto", "max_depth": opts.max_depth,
                    "recursive": opts.recursive, "backend_timeout": opts.backend_timeout,
                    "backend_memory": opts.backend_memory,
                    "backends": "off" if opts.no_backends else opts.backend or "auto"}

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
                inputs = [unpack_integrity.file_digest(Path(diff_obj[key]["report"])) for key in ("old", "new")]
                markdown = unpack_diff.render_diff_markdown(diff_obj)
                print(f"diff: identical_sha256={diff_obj['identical_sha256']}")
            output.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".unpack-", dir=output.parent) as temporary:
                stage = Path(temporary) / "result"
                stage.mkdir()
                (stage / "diff.json").write_text(json.dumps(diff_obj, indent=2) + "\n", encoding="utf-8")
                (stage / "diff.md").write_text(markdown, encoding="utf-8")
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
            )
            if not files:
                raise FormatError("Input directory contains no regular files")
            batch_warnings = []
            if len(files) > MAX_BATCH_FILES:
                batch_warnings.append(f"Batch input limit reached ({MAX_BATCH_FILES} files)")
                files = files[:MAX_BATCH_FILES]
            if replay is not None:
                expected = [{"name": p.relative_to(opts.input).as_posix(),
                             "sha256": unpack_integrity.file_digest(p)} for p in files]
                unpack_session.check_inputs(replay, "batch", expected)
            output.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".unpack-", dir=output.parent) as temporary:
                stage = Path(temporary) / "result"
                stage.mkdir()
                items = []
                inputs = []
                started = time.monotonic()
                for idx, item_path in enumerate(files):
                    rel_name = item_path.relative_to(opts.input).as_posix()
                    safe = re.sub(r"[^A-Za-z0-9._-]", "_", item_path.name).strip(".")[:80] or "file"
                    sub_rel = f"items/{idx:04d}-{safe}"
                    sub_dir = stage / sub_rel
                    sub_dir.mkdir(parents=True)
                    identity = {"name": rel_name, "sha256": None}
                    inputs.append(identity)
                    try:
                        blob = read_input(item_path)
                        identity["sha256"] = sha256(blob).hexdigest()
                        item_kind = forced or detect_format(blob)
                        if item_kind == "pe":
                            sub_rep = recover_pe(blob, item_path, opts, sub_dir)
                        else:
                            w = LayerWalker(sub_dir, opts, password)
                            w.visit(blob, item_path.name, forced=forced)
                            sub_rep = w.report()
                    except (FormatError, OSError) as exc:
                        sub_rep = {
                            "format": "error", "input": {"name": rel_name, "size": 0, "sha256": ""},
                            "status": "failed", "error": str(exc), "warnings": [],
                        }
                    write_report(sub_dir, sub_rep)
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
            kind = forced or detect_format(data)
            if opts.dump and kind != "pe":
                raise FormatError("--dump applies to a Windows PE input")
            if opts.backend and kind != "pe":
                raise FormatError("--backend applies to a Windows PE input")
            output.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".unpack-", dir=output.parent) as temporary:
                stage = Path(temporary) / "result"
                stage.mkdir()
                if kind == "pe":
                    report = recover_pe(data, opts.input, opts, stage)
                else:
                    walker = LayerWalker(stage, opts, password)
                    walker.visit(data, opts.input.name, forced=forced)
                    report = walker.report()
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
    elif report.get("format") == "batch":
        print(f"{report['status']}: {report['total_files']} files processed")
    elif "layers" in report:
        print(f"{report['status']}: {len(report['layers'])} layers identified")
    else:
        print(f"{report['status']}: {len(report['recovered_sections'])} sections, "
              f"{len(report['embedded_pe'])} embedded PEs, {len(report['qml'])} QML resources, "
              f"{len(report['gzip_resources'])} GZip resources")
    for backend in report.get("backends", ()):
        message = backend.get("error") or backend.get("reason")
        detail = f" ({message})" if message else ""
        print(f"{backend['backend']}: {backend['status']}{detail}")
    print(output / "report.json")
    print(output / "summary.md")
    if report.get("extraction", {}).get("status") in {"blocked", "partial"}:
        return 1
    if any(backend["status"] == "failed" for backend in report.get("backends", ())):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
