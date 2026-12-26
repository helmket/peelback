"""Bounded, data-only decoders for the unpacker."""

import base64
import binascii
import bisect
import bz2
import ctypes as c
from ctypes.util import find_library
import gzip
import io
import json
import lzma
import math
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
import time
import zipfile
import zlib


class FormatError(ValueError):
    """A format or data availability check failed."""


class LimitError(FormatError):
    """The data is fine, but does not fit in an output limit."""


MAX_MEMBER = 128 * 1024 * 1024
XZ_MEMORY_LIMIT = 128 * 1024 * 1024
LIBARCHIVE_FORMATS = {"zip": ("zip",), "7z": ("7zip",), "rar": ("rar", "rar5"), "cab": ("cab",),
                      "ar": ("ar",), "cpio": ("cpio",), "xar": ("xar",)}
SAMPLE_PASSWORDS = (b"infected", b"malware", b"virus", b"dangerous", b"password", b"1234", b"123456")  # Usual for shared samples.
CONTAINER_GUIDANCE = {
    "nsis": "NSIS installer. Use 7-Zip with NSIS support to extract the original installer.",
    "inno-setup": "Inno Setup installer. Use a compatible version of innoextract on the original installer.",
    "msi": "Windows Installer package. Use msiextract, with any external cabinets alongside the MSI.",
    "autoit": "Compiled AutoIt script. Use an AutoIt script extractor compatible with this format version.",
    "nuitka": "Nuitka onefile payload. Use a Nuitka onefile extractor compatible with this build.",
}
ARCHIVE_FAILED = -25
ARCHIVE_FORMATS = {"zip", "tar", "asar", "dotnet-bundle", *LIBARCHIVE_FORMATS, *CONTAINER_GUIDANCE}
MAX_SETTINGS = 64 * 1024
MAX_ZIP_RECORDS = 100_000
MAX_JOINED_ZIPS = 32
MAX_JOINED_DIRECTORIES = 8 * 1024 * 1024
JOINED_ZIPS = "This file holds more than one ZIP archive. Many tools show the files of only one of them."
DATA_BEHIND = "More data follows the end of the archive. It is listed as data-behind-the-archive.bin."
QUIET_NOTES = {JOINED_ZIPS, DATA_BEHIND}  # They say what is in a file. Nothing is missing.
STREAM_FORMATS = {"gzip", "bzip2", "xz", "lzma-alone", "zlib", "zstd"}
INPUT_FORMATS = ("auto", "pe", "upx", "gzexe", *sorted(ARCHIVE_FORMATS | STREAM_FORMATS), "base64", "hex")
DECODER_ERRORS = (
    FormatError, binascii.Error, EOFError, OSError, lzma.LZMAError, zlib.error,
    zipfile.BadZipFile, tarfile.TarError, subprocess.TimeoutExpired,
)
# What zipfile raises for damaged archives, including the seeks and names it does not check.
ZIP_ERRORS = (zipfile.BadZipFile, RuntimeError, ValueError, IndexError, struct.error, EOFError, zlib.error,
              lzma.LZMAError, OSError)
MACHO_MAGICS = {
    bytes.fromhex(x) for x in (
        "feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabe", "cafebabf",
        "bebafeca", "bfbafeca",
    )
}
BASE64_PATTERN = re.compile(rb"[A-Za-z0-9+/]+={0,2}")
TEXT_START = re.compile(rb"[A-Za-z0-9+/=\s]*")  # What the start of encoded text can look like.
WHITESPACE = b" \t\n\r\x0b\x0c"
MAX_NOTES = 32
MAX_NAME = 1024  # Characters. The name of one folder counts for every file in it, so a long one would fill the report.
HEX_PATTERN = re.compile(rb"[0-9A-Fa-f]+")
# Zeros and end records of ZIP archives, which hold no data of their own.
PADDING = re.compile(rb"(?:\0*PK\x05\x06.{18}){0,64}\0*", re.DOTALL)


def zip_end(data):
    """Find the end record, even when its signature also appears in the comment or in data that follows."""
    minimum = max(0, len(data) - 65564)
    last = end = data.rfind(b"PK\x05\x06", minimum)
    while end >= minimum:
        if end + 22 <= len(data):
            stop = end + 22 + int.from_bytes(data[end + 20:end + 22], "little")
            if 0 <= len(data) - stop <= 7 and not data[stop:].strip(b"\0"):
                return end
        end = data.rfind(b"PK\x05\x06", minimum, end)
    at, found = 0, -1
    for _ in range(MAX_ZIP_RECORDS):  # With data behind it, or a truncated comment. The data can hold the signature by chance.
        at = data.find(b"PK\x05\x06", at)
        if at < 0 or at + 22 > len(data):
            break
        size = int.from_bytes(data[at + 12:at + 16], "little")
        if found < 0 and not any(data[at + 4:at + 20]) or data.startswith(b"PK\x06\x07", max(0, at - 20)) or (
                size <= at and data.startswith(b"PK\x01\x02", at - size)):
            found = at
            at += 22 + int.from_bytes(data[at + 20:at + 22], "little")
        else:
            at += 4
    return found if found >= 0 else last


def zip_stop(data, end):
    """Where a ZIP is over. Its comment belongs to it as long as that is a text."""
    stop = end + 22 + int.from_bytes(data[end + 20:end + 22], "little")
    return end + 22 if b"\0" in data[end + 22:stop].strip(b"\0") else stop


def zip_stream(data, end):
    # zipfile otherwise takes a signature in the comment for the end record, and only looks for it near the end.
    stop = len(data)
    if 0 <= end <= stop - 22:
        stop = min(stop, end + 22 + int.from_bytes(data[end + 20:end + 22], "little"))
        if data.find(b"PK\x05\x06", end + 4, stop) >= 0:
            stop = end + 22
    return io.BytesIO(data[:stop])


def zip_start(data, followed=False):
    """Locate a ZIP that ends the data by its directory and referenced local headers, or the first of several.

    With followed, other data can come behind one that starts near the beginning.
    """
    end = zip_end(data)
    if end < 0 or end + 22 > len(data):
        return None
    stop = end + 22 + int.from_bytes(data[end+20:end+22], "little")
    if stop > len(data):
        return None
    last = len(data) - stop <= 7 and not data[stop:].strip(b"\0")
    if not last and not followed:
        return None
    # A ZIP in a PE resource belongs to the PE report. Only accept an overlay.
    minimum = 0
    if data.startswith(b"MZ") and len(data) >= 64:
        nt = int.from_bytes(data[60:64], "little")
        if data.startswith(b"PE\0\0", nt):
            if nt + 24 > len(data):
                return None
            count, optional = struct.unpack_from("<H12xH", data, nt + 6)
            table = nt + 24 + optional
            minimum = table + count * 40
            if minimum > end:
                return None
            for i in range(count):
                length, start = struct.unpack_from("<II", data, table + 40 * i + 16)
                if length:
                    minimum = max(minimum, start + length)
    try:
        with zipfile.ZipFile(zip_stream(data, end)) as archive:
            entries = archive.infolist()
    except ZIP_ERRORS:
        entries = []
    if any(entry.header_offset < minimum or not data.startswith(b"PK\x03\x04", entry.header_offset) for entry in entries):
        return None
    starts = [entry.header_offset for entry in entries]
    for base, _, _, others in joined_zips(data, end, entries, Notes("zip", None)):
        starts.extend(base + entry.header_offset for entry in others if base + entry.header_offset >= minimum)
    start = min(starts, default=None)
    return start if last or start is not None and start <= MAX_SETTINGS else None


def has_zip_directory(data):
    return zip_start(data) is not None


def find_archive(data):
    """Where the archive behind a program starts. Self-extractors can put their settings in front of it."""
    if detect_format(data) != "unknown":
        return 0
    place = data.find(b"7z\xbc\xaf\x27\x1c", 0, MAX_SETTINGS)
    if place >= 0 and len(data) >= place + 32 and zlib.crc32(data[place + 12:place + 32]) == int.from_bytes(data[place + 8:place + 12], "little"):
        return place
    place = data.find(b"Rar!\x1a\x07", 0, MAX_SETTINGS)
    if place >= 0:
        return place
    place = data.find(b"MSCF\0\0\0\0", 0, MAX_SETTINGS)
    if place >= 0 and data[place + 24:place + 26] == b"\3\1" and int.from_bytes(data[place + 8:place + 12], "little") <= len(data) - place:
        return place
    return zip_start(data, followed=True) or 0


def is_msi(data):
    if len(data) < 512 or not data.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        return False
    major, order, shift = struct.unpack_from("<HHH", data, 26)
    if order != 0xFFFE or (major, shift) not in ((3, 9), (4, 12)):
        return False
    directory = (struct.unpack_from("<I", data, 48)[0] + 1) << shift
    # The first directory entry is the root storage. Its class identifies the package.
    return (directory + 128 <= len(data) and data[directory + 66] == 5 and
            data[directory + 80:directory + 96] == bytes.fromhex("84100c0000000000c000000000000046"))


INNO_VERSION = re.compile(rb"Inno Setup Setup Data \(\d+\.\d+\.\d+[a-z]?\)")
AUTOIT_SIGNATURE = bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d")


def installer_format(data):
    if len(data) >= 28 and data.startswith(b"\xef\xbe\xad\xdeNullsoftInst", 4):
        header_size, stored_size = struct.unpack_from("<II", data, 20)
        if header_size and stored_size >= 28:
            return "nsis"
    if data.startswith(b"zlb\x1a") and INNO_VERSION.search(data):
        return "inno-setup"
    if data.startswith(AUTOIT_SIGNATURE) and data[16:24] in (b"AU3!EA05", b"AU3!EA06"):
        return "autoit"
    if data.startswith((b"KAX\x28\xb5\x2f\xfd", b"KAYKAY!")):
        return "nuitka"
    if is_msi(data):
        return "msi"
    return None


MEI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"


def pyinstaller_cookie(data):
    """Locate a CArchive cookie after its table of contents."""
    pos = len(data)
    for _ in range(64):
        pos = data.rfind(MEI_MAGIC, 0, pos)
        if pos == -1:
            break
        if pos + 24 > len(data):
            continue
        pkg_len, toc_off, toc_len, pyver = struct.unpack_from(">4I", data, pos + 8)
        cookie_len = pkg_len - toc_off - toc_len
        archive_start = pos - toc_off - toc_len
        if cookie_len in (24, 88) and archive_start >= 0 and toc_len >= 18 and pos + cookie_len <= len(data):
            return archive_start, toc_off, pos, cookie_len, pyver
    return None


# Microsoft.NET.HostModel.Bundle.Bundler apphost signature.
BUNDLE_SIGNATURE = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")


def bundle_offset(data):
    marker = data.find(BUNDLE_SIGNATURE)
    if marker < 8:
        return None
    offset = struct.unpack_from("<Q", data, marker - 8)[0]
    # Unpublished apphost templates have the signature but a zero offset.
    if marker + len(BUNDLE_SIGNATURE) <= offset <= len(data) - 13:
        return offset
    return None


def gzexe_offset(data):
    if not data.startswith(b"#!"):
        return None
    start = data.find(b"\n\x1f\x8b\x08", 0, 65536)
    if start < 0:
        return None
    header = data[:start]
    if b"# compressed by gzexe" in header or (
        b"gzip" in header and b"tail " in header and re.search(rb"(?m)^skip=\d+", header)
    ):
        return start + 1
    return None


LZMA_ALONE = re.compile(rb"\x5d\0\0.[\0-\x08](?:\xff{8}|.{4}\0{4})\0", re.S)  # As the usual tools write it.


def is_tar(data):
    if len(data) < 512 or data[257:262] != b"ustar" and (data[257:265] != bytes(8) or data[148:149] not in b" 01234567"):
        return False
    try:  # V7 TAR has no magic, and the first file name can look like another format. Require a valid checksum.
        tarfile.TarInfo.frombuf(data[:512], "utf-8", "surrogateescape")
    except tarfile.HeaderError:
        return False
    return True


def detect_format(data):
    if is_tar(data):
        return "tar"
    if gzexe_offset(data) is not None:
        return "gzexe"
    if data.startswith(b"MZ"):
        executable = "pe"
    elif data.startswith(b"\x7fELF"):
        executable = "elf"
    elif data[:4] in MACHO_MAGICS:
        # Java class files share the big-endian FAT_MAGIC. Check the fat architecture count.
        executable = "java-class" if (data[:4] == b"\xca\xfe\xba\xbe"
                                     and int.from_bytes(data[4:8], "big") > 32) else "mach-o"
    else:
        executable = None
    if executable:
        if executable != "java-class" and bundle_offset(data) is not None:
            return "dotnet-bundle"
        if executable != "java-class" and has_zip_directory(data):
            return "zip"
        prefix = data[:131072]
        # A literal "UPX!" in a PE resource alone is too weak to select an external decoder.
        pair = b"UPX0\0" in prefix and b"UPX1\0" in prefix
        marker = b"UPX!" in prefix and (executable != "pe" or b"UPX0\0" in prefix or b"UPX1\0" in prefix)
        if executable != "java-class" and (pair or marker):
            return "upx"
        return executable
    installer = installer_format(data)
    if installer:
        return installer
    for magic, name in (
        (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"PK\x07\x08", "zip"),
        (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"),
        (b"MSCF\0\0\0\0", "cab"), (b"!<arch>\n", "ar"), (b"xar!", "xar"),
        (b"070701", "cpio"), (b"070702", "cpio"), (b"070707", "cpio"),
        (b"\x1f\x8b\x08", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ\0", "xz"),
        (b"\x28\xb5\x2f\xfd", "zstd"), (b"\0asm", "wasm"),
        (b"\x89PNG\r\n\x1a\n", "png"), (b"%PDF-", "pdf"),
    ):
        if data.startswith(magic):
            return name
    if is_asar(data):
        return "asar"
    if data[257:262] == b"ustar":
        return "tar"  # Damaged, which the reader then says.
    if LZMA_ALONE.match(data):
        return "lzma-alone"
    if len(data) > 5 and data[0] == 0x78 and int.from_bytes(data[:2], "big") % 31 == 0:
        return "zlib"
    return "unknown"


def bounded_read(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise LimitError("Decoded data exceeds the per-member or remaining output limit")
    return data


def _decode_members(data, kind, limit):
    """Decode concatenated XZ or bzip2 streams under one cumulative output budget."""
    output = bytearray()
    pos = 0
    for _ in range(256):
        decoder = (bz2.BZ2Decompressor() if kind == "bzip2" else
                   lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=XZ_MEMORY_LIMIT))
        while not decoder.eof:
            block = b""
            if decoder.needs_input:
                block = data[pos:pos + 65536]
                if not block:
                    raise FormatError(f"Truncated {kind} stream")
                pos += len(block)
            output.extend(decoder.decompress(block, min(1024 * 1024, limit + 1 - len(output))))
            if len(output) > limit:
                raise LimitError("Decoded data exceeds the per-member or remaining output limit")
        pos -= len(decoder.unused_data)
        if kind == "xz":
            end = re.compile(b"\x00*").match(data, pos).end()
            if (end - pos) % 4:
                raise FormatError("Invalid XZ stream padding")
            pos = end
        if pos == len(data):
            return bytes(output)
        if not data.startswith(b"BZh" if kind == "bzip2" else b"\xfd7zXZ\0", pos):
            raise FormatError(f"Additional data follows the {kind} stream")
    raise FormatError("Compressed stream count exceeds 256")


def decode_stream(data, kind, limit, archive_library=None):
    if kind == "gzexe":
        start = gzexe_offset(data)
        if start is None:
            raise FormatError("Missing gzexe header or gzip member")
        data, kind = data[start:], "gzip"
    if kind == "gzip":
        if not data:
            raise FormatError("Missing gzip header")
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as archive:
            return bounded_read(archive, limit)
    if kind == "zstd":
        for _, plain in libarchive_members(data, kind, limit, None, Notes(kind, None), archive_library):
            return plain
        raise LimitError("Decoded data exceeds the per-member or remaining output limit")
    if kind in {"xz", "bzip2"}:
        return _decode_members(data, kind, limit)
    if kind == "lzma-alone":
        decoder = lzma.LZMADecompressor(
            format=lzma.FORMAT_ALONE,
            memlimit=XZ_MEMORY_LIMIT,
        )
    else:
        decoder = zlib.decompressobj()
    plain = decoder.decompress(data, limit + 1)
    if len(plain) > limit:
        raise LimitError("Decoded data exceeds the per-member or remaining output limit")
    if not decoder.eof:
        raise FormatError(f"Truncated {kind} stream")
    if decoder.unused_data:
        raise FormatError(f"Additional data follows the {kind} stream")
    return plain


def decode_text(data, kind, limit):
    text = data.translate(None, WHITESPACE)
    maximum = limit * 2 if kind == "hex" else ((limit + 2) // 3) * 4
    if len(text) > maximum:
        raise LimitError("Encoded input exceeds the remaining output limit")
    plain = binascii.unhexlify(text) if kind == "hex" else base64.b64decode(text, validate=True)
    if len(plain) > limit:
        raise LimitError("Decoded data exceeds the remaining output limit")
    return plain


def _may_be_encoded(data, limit):
    """Whether data can be text for at most limit bytes. Spaces and line breaks can double the length of hex digits."""
    return 16 <= len(data) <= limit * 4 and TEXT_START.fullmatch(data, 0, 4096) is not None


def auto_hex(data, limit):
    if not _may_be_encoded(data, limit):
        return None
    text = data.translate(None, WHITESPACE)
    if len(text) < 16 or len(text) % 2 or not HEX_PATTERN.fullmatch(text):
        return None
    try:
        plain = decode_text(text, "hex", limit)
    except (binascii.Error, FormatError):
        return None
    return plain if detect_format(plain) != "unknown" else None


def auto_base64(data, limit):
    if not _may_be_encoded(data, limit):
        return None
    text = data.translate(None, WHITESPACE)
    if len(text) % 4 or not BASE64_PATTERN.fullmatch(text):
        return None
    try:
        plain = decode_text(text, "base64", limit)
    except (binascii.Error, FormatError):
        return None
    return plain if detect_format(plain) != "unknown" else None


def dotnet_members(data, limit, notes=None):
    """Read the published .NET single-file manifest and stored or raw Deflate members."""
    header = bundle_offset(data)
    if header is None:
        raise FormatError("Missing .NET bundle manifest")
    cursor = header

    def read(fmt):
        nonlocal cursor
        size = struct.calcsize(fmt)
        if cursor + size > len(data):
            raise FormatError("Truncated .NET manifest")
        values = struct.unpack_from(fmt, data, cursor)
        cursor += size
        return values

    def string():
        nonlocal cursor
        length = 0
        for shift in (0, 7):
            byte, = read("<B")
            length |= (byte & 127) << shift
            if byte < 128:
                break
        else:
            raise FormatError("Oversized .NET manifest string")
        if not 0 < length <= 4096 or cursor + length > len(data):
            raise FormatError("Invalid .NET manifest string length")
        cursor += length
        try:
            return data[cursor - length:cursor].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FormatError("Invalid UTF-8 in .NET bundle") from exc

    major, minor, count = read("<III")
    if major not in (1, 2, 6) or minor != 0:
        raise FormatError(f"Unsupported .NET bundle version {major}.{minor}")
    if not 1 <= count <= 65536:
        raise FormatError("Invalid .NET bundle file count")
    string()  # extraction ID
    if major >= 2:
        read("<QQQQQ")  # locations of the two JSON files and bundle flags
    for _ in range(count):
        if notes is not None:
            notes.in_time()
        offset, size = read("<QQ")
        compressed = read("<Q")[0] if major >= 6 else 0
        read("<B")  # file type
        name = string()
        stored = compressed or size
        if offset + stored > header or size > limit:
            problem = "Invalid .NET member range" if offset + stored > header else ".NET member over output limit"
            if notes is None:
                raise FormatError(f"{problem}: {name}")
            notes.skip(f"Skipped {name}: {problem}")
            continue
        blob = memoryview(data)[offset:offset + stored]
        if compressed:
            decoder = zlib.decompressobj(-zlib.MAX_WBITS)
            try:
                blob = decoder.decompress(blob, size + 1)
            except zlib.error:
                blob = b""
            if len(blob) != size or not decoder.eof or decoder.unused_data:
                if notes is None:
                    raise FormatError(f"Invalid .NET compressed member: {name}")
                notes.skip(f"Skipped invalid .NET compressed member: {name}")
                continue
        yield name, bytes(blob)


def is_asar(data):
    """Detect the header of an Electron ASAR archive (size=4, header_size, header_str_size, '{')."""
    if len(data) < 20:
        return False
    first, header, text, length = struct.unpack_from("<4I", data)
    return (first == 4 and 12 <= header <= 16 * 1024 * 1024 and text == header - 4 and
            0 < length <= min(header - 8, len(data) - 16) and
            data[16:17] == b"{")


def short_name(name):
    """A name of usual length. The end stays, because it tells a file from the others in its folder."""
    return name if len(name) <= MAX_NAME else "..." + name[3 - MAX_NAME:]


def asar_files(data, *, external=None, late=lambda: False):
    """The files of an ASAR archive as (path, start, size).

    start is None for an entry that points outside of the archive. size can reach past the end of a truncated one.
    late is called for each entry and says whether to stop.
    """
    if not is_asar(data):
        raise FormatError("Not a valid ASAR archive")
    _, header, _, length = struct.unpack_from("<4I", data)
    base = 8 + header
    if base > len(data):
        raise FormatError("ASAR header exceeds file length")
    try:
        tree = json.loads(data[16:16 + length].decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise FormatError(f"Invalid ASAR JSON header: {exc}") from exc
    if not isinstance(tree, dict) or not isinstance(tree.get("files"), dict):
        raise FormatError("ASAR header is missing root 'files' object")
    waiting = [("", "", tree["files"], False)]
    reported_external = False
    while waiting:
        parent, name, folder, unpacked = waiting.pop()
        prefix = short_name(parent + name)  # Put together here, because a million folders can wait at once.
        for name, meta in folder.items():
            if late():
                return
            if not isinstance(meta, dict):
                if external is not None:
                    external(f"Skipped ASAR member with invalid metadata: {short_name(prefix + name)}")
                continue
            if isinstance(meta.get("files"), dict):
                waiting.append((prefix, name + "/", meta["files"], unpacked or bool(meta.get("unpacked"))))
                continue
            if "link" in meta:
                continue
            if unpacked or meta.get("unpacked"):
                if external is not None and not reported_external:
                    external("Some ASAR members are stored in the adjacent .asar.unpacked directory.")
                    reported_external = True
                continue
            try:
                start, size = base + int(meta["offset"]), int(meta["size"])
                inside = size >= 0 and base <= start and (start < len(data) or start == len(data) and not size)
            except (KeyError, OverflowError, TypeError, ValueError):
                inside, size = False, 0
            yield short_name(prefix + name), start if inside else None, size


class Notes:
    """The warnings about one archive, without repeats. A crafted one can ask for a warning for each of a million entries."""

    def __init__(self, label, warnings, deadline=math.inf):
        self.deadline = deadline
        self.label, self.warnings, self.seen, self.more = label, warnings, set(), 0
        self.lost = False  # Whether a member was not delivered.
        self.locks = set()  # Why encrypted contents stayed closed: "password" or "unsupported".

    def skip(self, text, lock=None):
        self.lost = True
        self.locks |= {lock} - {None}
        self.append(text)

    def in_time(self):
        """Called for each member before it is read. Damaged ones and those that are too large cost time, but no output."""
        if time.monotonic() > self.deadline:
            raise FormatError("Reading the archive took too long. Later members were not read.")

    def append(self, text):
        text = text[:400]
        if self.warnings is None or text in self.seen:
            return
        if len(self.seen) < MAX_NOTES:
            self.seen.add(text)
            self.warnings.append(text)
        else:
            self.more += 1

    def close(self):
        if self.more:
            self.warnings.append(f"{self.label}: {self.more} more warnings were left out.")
            self.more = 0


def archive_members(data, kind, limit, password, warnings, archive_library=None, lost=None, locks=None, beyond=True,
                    deadline=math.inf):
    """Yield the name and bytes of each member. lost gets an entry when some member could not be delivered, locks gets
    "password" when the right password would open more, and "unsupported" for encryption that no password opens here.

    beyond adds what other tools do not show: further ZIP archives in the file, and data behind the archive.
    """
    notes = Notes(kind, warnings, deadline)
    members = _archive_members(data, kind, limit, password, notes, archive_library, beyond)
    try:
        for name, contents in members:
            yield short_name(name), contents
    finally:
        members.close()
        notes.close()
        if notes.lost and lost is not None:
            lost.append(kind)
        if locks is not None:
            locks |= notes.locks


def passwords_to_try(password):
    """The given password, also in the character sets that Windows programs write into a ZIP, and then the usual ones.

    An archive inside another one often has a password of its own.
    """
    words = [password] if password else []
    for codec in ("cp437", "cp850", "cp1252") if password and not password.isascii() else ():
        try:
            words.append(password.decode().encode(codec))
        except UnicodeError:
            pass
    return tuple(dict.fromkeys((*words, *SAMPLE_PASSWORDS)))


def lock_of(message):
    """What the words of libarchive say about encryption. They never hold the name of a member."""
    if re.search("passphrase", message, re.I):
        return "password"
    return "unsupported" if re.search("encrypt|decrypt|crypto", message, re.I) else None


def data_behind(data, stop, limit, warnings, before=None):
    """What follows the end of an archive, up to the next one, as one more member.

    Zeros are padding, a signed cabinet ends in its signature, and further end records of a ZIP hold nothing.
    """
    warnings.in_time()
    rest = data[PADDING.match(data, stop).end():before]
    signature = rest.startswith(b"\x30\x82") and len(rest) - 12 < int.from_bytes(rest[2:4], "big") <= len(rest) - 4
    if len(rest) < 16 or signature:  # libarchive can stop inside the last few bytes of an end record.
        return
    if len(rest) > limit:
        warnings.skip("More data follows the end of the archive. It is over the output limit.")
        return
    warnings.append(DATA_BEHIND)
    yield "data-behind-the-archive.bin", rest


def _archive_members(data, kind, limit, password, warnings, archive_library, beyond):
    if kind in CONTAINER_GUIDANCE:
        raise FormatError(CONTAINER_GUIDANCE[kind])
    if kind == "dotnet-bundle":
        yield from dotnet_members(data, limit, warnings)
    elif kind == "tar":
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for member in archive:
                warnings.in_time()
                if not member.isfile():
                    continue
                if member.size > limit:
                    warnings.skip(f"Skipped TAR member over output limit: {member.name}")
                    continue
                with archive.extractfile(member) as stream:
                    yield member.name, bounded_read(stream, limit)
            # tarfile stops without a word where a header is missing or damaged. A whole archive ends in zeros.
            if data[archive.offset:archive.offset + 512] != bytes(512):
                warnings.skip("The TAR archive ends early or is damaged. Later members may be missing.")
            elif beyond:
                yield from data_behind(data, archive.offset, limit, warnings)
    elif kind == "zip":
        end = zip_end(data)
        members, damage, spans = [], None, []
        try:
            archive = zipfile.ZipFile(zip_stream(data, end))
        except ZIP_ERRORS as exc:
            damage = f"Damaged ZIP directory: {exc}"
        else:
            with archive:
                if end >= 0 and end + 22 + int.from_bytes(data[end + 20:end + 22], "little") > len(data):
                    warnings.append("The ZIP archive comment is truncated.")
                if 0 <= end <= len(data) - 22 and not data.startswith(b"PK\x06\x07", max(0, end - 20)):
                    disk, directory_disk, count, total = struct.unpack_from("<4H", data, end + 4)
                    if disk or directory_disk or count != total:  # Malware also sets these in a whole archive.
                        warnings.skip("This ZIP says it is one part of a split archive. Files in the other parts are missing.")
                members = archive.infolist()
                spans.append((min((member.header_offset for member in members), default=archive.start_dir), zip_stop(data, end)))
                yield from zip_members(data, archive, members, limit, password, warnings, archive_library)
            if not beyond:
                return
        starts = {member.header_offset for member in members}
        read = damage is None
        for number, (base, part, archive, members) in enumerate(joined_zips(data, end, members, warnings), int(read)):
            if number:
                warnings.append(JOINED_ZIPS)
            else:
                warnings.skip(f"{damage}. Peelback read an earlier directory in the file.")
            read = True
            places = {base + member.header_offset for member in members}
            spans.append((min(places), zip_stop(data, base + len(part) - 22)))
            starts |= places
            # In a folder of its own, because both archives can hold a different file of the same name.
            folder = f"earlier-zip-{number}/" if number else ""
            for name, blob in zip_members(part, archive, members, limit, password, warnings, archive_library):
                yield folder + name, blob
        if not read:
            raise FormatError(damage)
        if data.startswith(b"PK\x03\x04") and 0 not in starts:
            warnings.skip("No directory lists the first member of this ZIP file. The file may be cut off, and members may be missing.")
        elif beyond:
            spans = merged(spans)
            for (_, stop), before in zip(spans, (*(start for start, _ in spans[1:]), None)):
                # Between two archives inside a damaged one lie its other members, and the note is about those.
                if damage is None or before is None or not data.startswith(b"PK\x03\x04", stop):
                    yield from data_behind(data, stop, limit, warnings, before)
    elif kind == "asar":
        outside = 0
        for name, start, size in asar_files(data, external=warnings.skip, late=warnings.in_time):
            if start is None:
                outside += 1
                continue
            if size > limit:
                warnings.skip(f"Skipped ASAR member over output limit: {name}")
                continue
            blob = data[start:start + size]
            if len(blob) < size:
                warnings.skip(f"ASAR member is incomplete, only {len(blob)} of {size} bytes are in the archive: {name}")
                name += ".incomplete"
            yield name, blob
        if outside:
            warnings.skip(f"ASAR members that lie outside the archive were not extracted: {outside}")
    elif kind == "cab" and data.startswith(b"MSCF\0\0\0\0"):
        start = 0
        # WiX Burn bundles can store multiple independent cabinets consecutively.
        while data.startswith(b"MSCF\0\0\0\0", start):
            if start + 36 > len(data):
                raise FormatError("Truncated CAB header")
            size, = struct.unpack_from("<I", data, start + 8)
            if not 36 <= size <= len(data) - start:
                raise FormatError("Invalid CAB size")
            end = start + size
            yield from libarchive_members(data[start:end], kind, limit, password, warnings, archive_library)
            start = end
        if beyond:
            yield from data_behind(data, start, limit, warnings)
    else:
        stop = None
        if kind == "7z" and data.startswith(b"7z\xbc\xaf\x27\x1c"):
            # Some libarchive versions accept an unfinished start header as an empty archive.
            if len(data) < 32 or 32 + sum(struct.unpack_from("<QQ", data, 12)) > len(data):
                raise FormatError("Truncated 7-Zip archive")
            if zlib.crc32(data[12:32]) != struct.unpack_from("<I", data, 8)[0]:
                raise FormatError("Damaged 7-Zip start header")
            stop = 32 + sum(struct.unpack_from("<QQ", data, 12))
        used = yield from libarchive_members(data, kind, limit, password, warnings, archive_library)
        if beyond and kind != "xar":  # Its members can lie in any order.
            yield from data_behind(data, used if stop is None else stop, limit, warnings)


def find_libarchive(archive_library):
    if archive_library:
        return str(archive_library.resolve())
    found = find_library("archive")
    if found:
        return found
    for candidate in (
        Path("/opt/homebrew/opt/libarchive/lib/libarchive.dylib"),
        Path("/usr/local/opt/libarchive/lib/libarchive.dylib"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def merged(spans):
    """Ranges in order, those that touch joined into one."""
    result = []
    for start, stop in sorted(spans):
        if result and start <= result[-1][1]:
            result[-1][1] = max(result[-1][1], stop)
        else:
            result.append([start, stop])
    return result


def joined_zips(data, end, members, warnings):
    """Further ZIP archives in the same file, from the last one to the first: joined to the one that was read, or in its comment.

    One that is itself a member comes out with the other members. The old directory of an updated archive counts
    only for members that the new one leaves out.
    """
    def places(members, base=0):
        """Where the members of one archive start and end in the file. The local header can differ from the directory."""
        found = {}
        for member in members:
            start = base + member.header_offset
            if member.header_offset >= 0 and data.startswith(b"PK\x03\x04", start) and start + 30 <= len(data):
                found[start] = start + 30 + sum(struct.unpack_from("<HH", data, start + 26)) + member.compress_size
        return found

    known = places(members)
    spans, at, tried, room = merged(known.items()), len(data), 0, MAX_JOINED_DIRECTORIES
    for _ in range(MAX_ZIP_RECORDS):
        at = data.rfind(b"PK\x05\x06", 0, at)
        if at < 0:
            return
        place = bisect.bisect_right(spans, [at, len(data)]) - 1
        if place >= 0 and spans[place][0] <= at < spans[place][1]:
            at = spans[place][0] + 3  # Continue in front of this member.
            continue
        if at == end or at + 22 > len(data):
            continue
        size, offset = struct.unpack_from("<II", data, at + 12)
        stop = at
        if at >= 76 and data.startswith(b"PK\x06\x07", at - 20) and data.startswith(b"PK\x06\x06", at - 76):
            stop = at - 76  # The larger fields of ZIP64 lie between the directory and the end record.
            size, offset = struct.unpack_from("<QQ", data, stop + 40)
        base = stop - size - offset
        if base < 0 or not data.startswith(b"PK\x01\x02", stop - size):
            continue
        room -= size
        if tried == MAX_JOINED_ZIPS or room < 0:
            break
        tried += 1
        part = data[base:at + 22]
        try:
            archive = zipfile.ZipFile(io.BytesIO(part))
        except ZIP_ERRORS:
            continue
        with archive:
            inside = archive.infolist()
            new = {start: stop for start, stop in places(inside, base).items() if start not in known}
            if new:
                known.update(new)
                spans = merged(known.items())
                yield base, part, archive, [member for member in inside if base + member.header_offset in new]
    warnings.skip("This file has more ZIP end records than Peelback follows. Further archives in it may be missing.")


def zip_members(data, archive, members, limit, password, warnings, archive_library):
    for member in members:
        warnings.in_time()
        file_type = stat.S_IFMT(member.external_attr >> 16)
        name = member.orig_filename
        if name.endswith("/") or file_type not in (0, stat.S_IFREG) or (
                member.external_attr & 0x10 and not member.file_size):
            continue
        if not name or "\0" in name:
            warnings.append(f"ZIP member has an invalid name: {name!r}")
            name = name.replace("\0", "_") or "member"
        if member.file_size > limit:
            warnings.skip(f"Skipped ZIP member over output limit: {name}")
            continue
        if member.compress_type == 99:  # Python does not read AES encryption.
            if find_libarchive(archive_library) is None:
                warnings.skip(f"Skipped ZIP member {name[:200]}: AES encryption requires libarchive", "unsupported")
                continue
            try:
                for _, contents in libarchive_members(zip_of_one(data, member), "zip", limit, password, warnings,
                                                      archive_library, name):
                    yield name, contents
            except FormatError as exc:
                warnings.skip(f"Skipped ZIP member {name[:200]}: {exc}", lock_of(str(exc)))
            continue
        encrypted, lock = member.flag_bits & 1, None
        for guess in passwords_to_try(password) if encrypted else (None,):
            try:
                with archive.open(member, pwd=guess) as stream:
                    contents = bounded_read(stream, limit)
                break
            except NotImplementedError as exc:  # Another password changes nothing.
                problem, contents = exc, None
                lock = "unsupported" if member.flag_bits & 0x40 else None
                break
            except ZIP_ERRORS as exc:
                problem, contents = exc, None
                lock = "password" if encrypted else None
        if contents is None:
            if encrypted and isinstance(problem, (zipfile.BadZipFile, zlib.error)):
                problem = f"{problem}, probably because of a bad password"  # One in 256 passes the first check.
            warnings.skip(f"Skipped ZIP member {name[:200]}: {problem}", lock)
            continue
        yield name, contents


def zip_of_one(data, member):
    """An archive with only this member under a plain name. Two members of one archive can have the same name."""
    start = member.header_offset + 30
    if not 30 <= start <= len(data):
        raise FormatError("Its header is outside the archive")
    start += sum(struct.unpack_from("<HH", data, start - 4))
    packed = data[start:start + member.compress_size]
    if len(packed) < member.compress_size:
        raise FormatError("The archive ends inside it")
    extra, at = b"", 0
    while at + 4 <= len(member.extra):
        end = at + 4 + int.from_bytes(member.extra[at + 2:at + 4], "little")
        if member.extra[at:at + 2] == b"\x01\x99":
            extra = member.extra[at:end]
        at = end
    common = struct.pack("<HHHHHIIIHH", 51, member.flag_bits & 7, 99, 0, 33, member.CRC, member.compress_size, member.file_size, 6, len(extra))
    local = b"PK\x03\x04" + common + b"member" + extra + packed
    central = b"PK\x01\x02" + struct.pack("<H", 51) + common + bytes(14) + b"member" + extra
    return local + central + struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 1, 1, len(central), len(local), 0)


def libarchive_members(data, kind, limit, password, warnings, archive_library, label=None):
    """Yield the members, and return where the reading ended."""
    library = find_libarchive(archive_library)
    if library is None:
        raise FormatError(f"{kind} archive support requires libarchive. Pass its path with --libarchive.")
    try:
        lib = c.CDLL(library)
    except OSError as exc:
        raise FormatError(f"Could not load libarchive from {library}: {exc}") from exc

    def bind(name, result, *args):
        function = getattr(lib, name, None)
        if function is None:
            raise FormatError(f"Installed libarchive lacks {name}")
        function.restype = result
        function.argtypes = args
        return function

    pointer = c.c_void_p
    release = bind("archive_read_free", c.c_int, pointer)
    error = bind("archive_error_string", c.c_char_p, pointer)
    reader = bind("archive_read_new", pointer)()
    if not reader:
        raise FormatError("Could not create libarchive reader")

    def require_ok(status):
        if status != 0:
            message = (error(reader) or b"libarchive error").decode("utf-8", "replace")
            warnings.locks |= {lock_of(message)} - {None}
            raise FormatError(message)

    try:
        names = LIBARCHIVE_FORMATS.get(kind, ("raw",))
        if kind == "zstd":
            # Without its own decoder libarchive would start the zstd program.
            if bind("archive_read_support_filter_zstd", c.c_int, pointer)(reader) != 0:
                raise FormatError("Installed libarchive does not support zstd")
        installed = False
        for name in names:
            entry_point = f"archive_read_support_format_{name}"
            if hasattr(lib, entry_point):
                require_ok(bind(entry_point, c.c_int, pointer)(reader))
                installed = True
        if not installed:
            raise FormatError(f"Installed libarchive does not support {kind}")
        for word in passwords_to_try(password):
            require_ok(bind("archive_read_add_passphrase", c.c_int, pointer, c.c_char_p)(reader, word))
        require_ok(bind("archive_read_open_memory", c.c_int, pointer, c.c_char_p, c.c_size_t)(
            reader, data, len(data)
        ))
        next_entry = bind("archive_read_next_header", c.c_int, pointer, c.POINTER(pointer))
        entry_name = bind("archive_entry_pathname", c.c_char_p, pointer)
        # The other one depends on the locale, and gives nothing for a name that does not fit in it.
        utf8_name = hasattr(lib, "archive_entry_pathname_utf8") and bind("archive_entry_pathname_utf8", c.c_char_p, pointer)
        entry_type = bind("archive_entry_filetype", c.c_uint, pointer)
        entry_size = bind("archive_entry_size", c.c_int64, pointer)
        position = bind("archive_filter_bytes", c.c_int64, pointer, c.c_int)
        hardlink = bind("archive_entry_hardlink", c.c_char_p, pointer)
        read = bind("archive_read_data", c.c_ssize_t, pointer, pointer, c.c_size_t)
        skip = bind("archive_read_data_skip", c.c_int, pointer)
        buffer = c.create_string_buffer(64 * 1024)
        entry = pointer()
        while True:
            result = next_entry(reader, c.byref(entry))
            if result == 1:
                return position(reader, 0)
            require_ok(result)
            warnings.in_time()
            raw = utf8_name and utf8_name(entry) or entry_name(entry) or b"member"
            name = label or raw.decode("utf-8", "replace")
            size = entry_size(entry)
            # Newc CPIO can put the group's bytes on its last hardlink header.
            if entry_type(entry) != stat.S_IFREG or hardlink(entry) is not None and (kind != "cpio" or size <= 0):
                require_ok(skip(reader))
                continue
            if size > limit:
                warnings.skip(f"Skipped {kind} member over output limit: {name}")
                require_ok(skip(reader))
                continue
            contents = bytearray()
            while True:
                count = read(reader, buffer, min(len(buffer), limit + 1 - len(contents)))
                if count == 0:
                    break
                if count == ARCHIVE_FAILED:
                    break
                if count < 0:
                    require_ok(count)
                contents.extend(buffer[:count])
                if len(contents) > limit:
                    break
            if count == ARCHIVE_FAILED:  # Only this member cannot be read.
                problem = (error(reader) or b"unreadable").decode("utf-8", "replace")
                warnings.skip(f"Skipped {kind} member {name}: {problem}", lock_of(problem))
                continue
            if len(contents) > limit:
                warnings.skip(f"Skipped {kind} member over output limit: {name}")
                require_ok(skip(reader))
                continue
            # Some versions of libarchive add zeros to the members of a XAR archive.
            yield name, bytes(contents[:size] if kind == "xar" else contents)
    finally:
        release(reader)


def upx_decode(data, executable, limit):
    program = str(executable.resolve()) if executable else shutil.which("upx")
    if not program:
        raise FormatError("UPX backend unavailable. Add upx to PATH or pass --upx.")
    with tempfile.TemporaryDirectory(prefix="unpack-upx-") as temporary:
        source = Path(temporary) / "packed.bin"
        destination = Path(temporary) / "decoded.bin"
        source.write_bytes(data)
        # The backend reads the executable as data. The source is never invoked.
        command = [program, "-d", "-q", "-o", str(destination), str(source)]
        result = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            cwd=temporary, timeout=30, check=False,
        )
        if result.returncode != 0 or not destination.is_file():
            raise FormatError(f"UPX could not unpack this image (exit {result.returncode})")
        with destination.open("rb") as stream:
            return bounded_read(stream, limit)
