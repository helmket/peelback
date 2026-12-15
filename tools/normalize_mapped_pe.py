"""Normalize the file layout of a captured, mapped PE for static analysis.

This preserves section contents, RVAs, image base, entry point, and exports.
It does not recover missing code or make a protected image executable.
"""

import argparse
import hashlib
import json
import struct
from pathlib import Path


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def align(value, unit):
    return (value + unit - 1) // unit * unit


def checksum(data, field):
    total = 0
    for offset in range(0, len(data), 4):
        word = int.from_bytes(data[offset:offset + 4].ljust(4, b"\0"), "little")
        if offset == field:
            word = 0
        total = (total & 0xffffffff) + word + (total >> 32)
    total = (total & 0xffff) + (total >> 16)
    total = (total & 0xffff) + (total >> 16)
    return (total + len(data)) & 0xffffffff


def normalize(data):
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError("missing DOS header")
    nt = u32(data, 0x3c)
    if nt + 24 > len(data) or data[nt:nt + 4] != b"PE\0\0":
        raise ValueError("missing PE header")
    count = u16(data, nt + 6)
    optional = nt + 24
    magic = u16(data, optional)
    if magic not in (0x10b, 0x20b):
        raise ValueError("unsupported optional header")
    section_table = optional + u16(data, nt + 20)
    header_end = section_table + count * 40
    if count == 0 or header_end > len(data):
        raise ValueError("invalid section table")
    file_align = 0x200
    header_size = align(header_end, file_align)
    if header_size > min(s for s in (u32(data, section_table + i * 40 + 20)
                                     for i in range(count)) if s):
        raise ValueError("section data overlaps headers")
    output = bytearray(data[:header_size])
    if len(output) < header_size:
        output.extend(bytes(header_size - len(output)))
    sections = []
    for i in range(count):
        entry = section_table + i * 40
        name = data[entry:entry + 8].rstrip(b"\0").decode("latin1")
        size, source = struct.unpack_from("<II", data, entry + 16)
        if source + size > len(data):
            raise ValueError(f"section {name} exceeds input")
        if size % file_align:
            raise ValueError(f"section {name} raw size is unaligned")
        destination = align(len(output), file_align)
        output.extend(bytes(destination - len(output)))
        output.extend(data[source:source + size])
        struct.pack_into("<I", output, entry + 20, destination)
        sections.append({"name": name, "rva": u32(data, entry + 12),
                         "source_offset": source, "file_offset": destination,
                         "size": size,
                         "sha256": hashlib.sha256(data[source:source + size]).hexdigest()})
    struct.pack_into("<I", output, optional + 36, file_align)
    struct.pack_into("<I", output, optional + 60, header_size)

    # The old directory sometimes still describes the packed input's tiny IAT.
    # Determine the span from the actual import descriptors in the capture.
    dd = optional + (112 if magic == 0x20b else 96)
    descriptor_rva, descriptor_size = struct.unpack_from("<II", output, dd + 8)

    def offset_for(rva, width):
        for section in sections:
            if section["rva"] <= rva and rva + width <= section["rva"] + section["size"]:
                return section["file_offset"] + rva - section["rva"]
        raise ValueError(f"RVA {rva:#x} is outside raw section data")

    thunks = []
    if descriptor_rva and descriptor_size:
        stride = 8 if magic == 0x20b else 4
        for i in range(min(256, descriptor_size // 20)):
            descriptor = offset_for(descriptor_rva + i * 20, 20)
            oft, _, _, name, first = struct.unpack_from("<IIIII", output, descriptor)
            if not any((oft, name, first)):
                break
            if not first:
                raise ValueError("import descriptor has no FirstThunk")
            for j in range(65536):
                thunk_off = offset_for(first + j * stride, stride)
                if int.from_bytes(output[thunk_off:thunk_off + stride], "little") == 0:
                    thunks.append((first, first + (j + 1) * stride))
                    break
            else:
                raise ValueError("unterminated import thunk array")
    if thunks:
        start = min(a for a, _ in thunks)
        end = max(b for _, b in thunks)
        struct.pack_into("<II", output, dd + 12 * 8, start, end - start)

    check_field = optional + 64
    struct.pack_into("<I", output, check_field, 0)
    struct.pack_into("<I", output, check_field, checksum(output, check_field))
    return bytes(output), {"sections": sections, "import_descriptor_count": len(thunks),
                           "iat_directory": list(struct.unpack_from("<II", output, dd + 12 * 8)),
                           "source_sha256": hashlib.sha256(data).hexdigest(),
                           "sha256": hashlib.sha256(output).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if args.capture.resolve() == args.output.resolve():
        parser.error("input and output must differ")
    normalized, report = normalize(args.capture.read_bytes())
    args.output.write_bytes(normalized)
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"output": str(args.output), "sha256": report["sha256"],
                      "imports": report["import_descriptor_count"]}))


if __name__ == "__main__":
    main()
