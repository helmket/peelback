"""Bounded, data-only decoders for the unpacker."""

import base64
import binascii
import bz2
import ctypes as c
from ctypes.util import find_library
import gzip
import io
import lzma
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
import zipfile
import zlib


class FormatError(ValueError):
    """A format or data availability check failed."""


MAX_MEMBER = 128 * 1024 * 1024
XZ_MEMORY_LIMIT = 128 * 1024 * 1024
LIBARCHIVE_FORMATS = {"7z": ("7zip",), "rar": ("rar", "rar5"), "cab": ("cab",),
                      "ar": ("ar",), "cpio": ("cpio",), "xar": ("xar",)}
ARCHIVE_FORMATS = {"zip", "tar", "asar", "dotnet-bundle", *LIBARCHIVE_FORMATS}
STREAM_FORMATS = {"gzip", "bzip2", "xz", "lzma-alone", "zlib", "zstd"}
INPUT_FORMATS = ("auto", "pe", "upx", "gzexe", *sorted(ARCHIVE_FORMATS | STREAM_FORMATS), "base64", "hex")
DECODER_ERRORS = (
    FormatError, binascii.Error, EOFError, OSError, lzma.LZMAError, zlib.error,
    zipfile.BadZipFile, tarfile.TarError, subprocess.TimeoutExpired,
)
MACHO_MAGICS = {
    bytes.fromhex(x) for x in (
        "feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabe", "cafebabf",
        "bebafeca", "bfbafeca",
    )
}
BASE64_PATTERN = re.compile(rb"[A-Za-z0-9+/]+={0,2}")
HEX_PATTERN = re.compile(rb"[0-9A-Fa-f]+")


def has_zip_directory(data):
    """Confirm an appended ZIP by its directory and a referenced local header."""
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if end < 0 or end + 22 + int.from_bytes(data[end+20:end+22], "little") != len(data):
        return False
    # A ZIP in a PE resource belongs to the PE report. Only accept an overlay.
    minimum = 1
    if data.startswith(b"MZ") and len(data) >= 64:
        nt = int.from_bytes(data[60:64], "little")
        if data.startswith(b"PE\0\0", nt):
            if nt + 24 > len(data):
                return False
            count, optional = struct.unpack_from("<H12xH", data, nt + 6)
            table = nt + 24 + optional
            minimum = table + count * 40
            if minimum > end:
                return False
            for i in range(count):
                length, start = struct.unpack_from("<II", data, table + 40 * i + 16)
                if length:
                    minimum = max(minimum, start + length)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            return bool(entries) and all(entry.header_offset >= minimum and
                                         data.startswith(b"PK\x03\x04", entry.header_offset)
                                         for entry in entries)
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        return False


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


def detect_format(data):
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
    if len(data) >= 20:
        p_size = int.from_bytes(data[0:4], "little")
        h_size = int.from_bytes(data[4:8], "little")
        str_size = int.from_bytes(data[8:12], "little")
        json_len = int.from_bytes(data[12:16], "little")
        if p_size == 4 and 12 <= h_size <= 16 * 1024 * 1024 and str_size == h_size - 4 and json_len > 0 and 16 + json_len <= len(data) and data[16:17] == b"{":
            return "asar"
    if len(data) >= 512 and data[257:262] == b"ustar":
        return "tar"
    if len(data) > 5 and data[0] == 0x78 and int.from_bytes(data[:2], "big") % 31 == 0:
        return "zlib"
    return "unknown"


def bounded_read(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise FormatError("Decoded data exceeds the per-member or remaining output limit")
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
                raise FormatError("Decoded data exceeds the per-member or remaining output limit")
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


def decode_stream(data, kind, limit):
    if kind == "gzexe":
        start = gzexe_offset(data)
        if start is None:
            raise FormatError("Missing gzexe header or gzip member")
        data, kind = data[start:], "gzip"
    if kind == "gzip":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as archive:
            return bounded_read(archive, limit)
    if kind == "zstd":
        try:
            from compression import zstd
        except ImportError as exc:
            raise FormatError("Zstandard requires Python 3.14 or newer") from exc
        with zstd.ZstdFile(io.BytesIO(data), "rb") as archive:
            return bounded_read(archive, limit)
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
        raise FormatError("Decoded data exceeds the per-member or remaining output limit")
    if not decoder.eof:
        raise FormatError(f"Truncated {kind} stream")
    if decoder.unused_data:
        raise FormatError(f"Additional data follows the {kind} stream")
    return plain


def decode_text(data, kind, limit):
    text = b"".join(data.split())
    maximum = limit * 2 if kind == "hex" else ((limit + 2) // 3) * 4
    if len(text) > maximum:
        raise FormatError("Encoded input exceeds the remaining output limit")
    plain = binascii.unhexlify(text) if kind == "hex" else base64.b64decode(text, validate=True)
    if len(plain) > limit:
        raise FormatError("Decoded data exceeds the remaining output limit")
    return plain


def auto_hex(data, limit):
    if not 16 <= len(data) <= min(limit * 2, 4 * 1024 * 1024):
        return None
    text = b"".join(data.split())
    if len(text) < 16 or len(text) % 2 or not HEX_PATTERN.fullmatch(text):
        return None
    try:
        plain = decode_text(text, "hex", limit)
    except (binascii.Error, FormatError):
        return None
    return plain if detect_format(plain) != "unknown" else None


def auto_base64(data, limit):
    if not 16 <= len(data) <= min(limit * 2, 4 * 1024 * 1024):
        return None
    text = b"".join(data.split())
    if len(text) % 4 or not BASE64_PATTERN.fullmatch(text):
        return None
    try:
        plain = decode_text(text, "base64", limit)
    except (binascii.Error, FormatError):
        return None
    return plain if detect_format(plain) != "unknown" else None


def dotnet_members(data, limit):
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
        offset, size = read("<QQ")
        compressed = read("<Q")[0] if major >= 6 else 0
        read("<B")  # file type
        name = string()
        stored = compressed or size
        if offset + stored > header or size > limit:
            raise FormatError(f"Invalid .NET member range or output limit: {name}")
        blob = memoryview(data)[offset:offset + stored]
        if compressed:
            decoder = zlib.decompressobj(-zlib.MAX_WBITS)
            blob = decoder.decompress(blob, size + 1)
            if len(blob) != size or not decoder.eof or decoder.unused_data:
                raise FormatError(f"Invalid .NET compressed member: {name}")
        yield name, bytes(blob)


def archive_members(data, kind, limit, password, warnings, archive_library=None):
    if kind == "dotnet-bundle":
        yield from dotnet_members(data, limit)
    elif kind == "tar":
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for member in archive:
                if not member.isfile():
                    continue
                if member.size > limit:
                    warnings.append(f"Skipped TAR member over output limit: {member.name}")
                    continue
                with archive.extractfile(member) as stream:
                    yield member.name, bounded_read(stream, limit)
    elif kind == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for member in archive.infolist():
                file_type = stat.S_IFMT(member.external_attr >> 16)
                if member.is_dir() or file_type not in (0, stat.S_IFREG):
                    continue
                if member.file_size > limit:
                    warnings.append(f"Skipped ZIP member over output limit: {member.filename}")
                    continue
                try:
                    with archive.open(member, pwd=password) as stream:
                        contents = bounded_read(stream, limit)
                except (RuntimeError, zipfile.BadZipFile, FormatError, EOFError,
                        zlib.error, lzma.LZMAError, OSError) as exc:
                    warnings.append(f"Skipped ZIP member {member.filename}: {exc}")
                    continue
                yield member.filename, contents
    elif kind == "asar":
        import json as _json
        _, h_size, _, json_len = (
            int.from_bytes(data[0:4], "little"),
            int.from_bytes(data[4:8], "little"),
            int.from_bytes(data[8:12], "little"),
            int.from_bytes(data[12:16], "little"),
        )
        base_off = 8 + h_size
        if base_off > len(data):
            raise FormatError("ASAR header exceeds file length")
        try:
            tree = _json.loads(data[16:16 + json_len].decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise FormatError(f"Invalid ASAR header: {exc}") from exc
        if not isinstance(tree, dict) or not isinstance(tree.get("files"), dict):
            raise FormatError("ASAR header is missing root 'files' object")
        stack = [("", tree["files"])]
        while stack:
            prefix, node = stack.pop()
            for name, meta in reversed(list(node.items())):
                if not isinstance(meta, dict):
                    continue
                rel = f"{prefix}/{name}" if prefix else name
                if "files" in meta and isinstance(meta["files"], dict):
                    stack.append((rel, meta["files"]))
                elif "offset" in meta and "size" in meta and not meta.get("unpacked"):
                    try:
                        off, size = int(meta["offset"]), int(meta["size"])
                    except (TypeError, ValueError):
                        continue
                    if off < 0 or size < 0 or base_off + off + size > len(data):
                        continue
                    if size > limit:
                        warnings.append(f"Skipped ASAR member over output limit: {rel}")
                        continue
                    yield rel, data[base_off + off:base_off + off + size]
    else:
        yield from libarchive_members(data, kind, limit, password, warnings, archive_library)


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


def libarchive_members(data, kind, limit, password, warnings, archive_library):
    library = find_libarchive(archive_library)
    if library is None:
        raise FormatError(f"{kind} archive support requires libarchive. Pass its path with --libarchive.")
    try:
        lib = c.CDLL(library)
    except OSError as exc:
        raise FormatError(f"Could not load libarchive from {library}: {exc}") from exc

    def bind(name, result, *args):
        function = getattr(lib, name)
        function.restype = result
        function.argtypes = args
        return function

    pointer = c.c_void_p
    reader = bind("archive_read_new", pointer)()
    if not reader:
        raise FormatError("Could not create libarchive reader")
    release = bind("archive_read_free", c.c_int, pointer)
    error = bind("archive_error_string", c.c_char_p, pointer)

    def require_ok(status):
        if status != 0:
            message = error(reader)
            raise FormatError(message.decode("utf-8", "replace") if message else "libarchive error")

    try:
        names = LIBARCHIVE_FORMATS[kind]
        installed = False
        for name in names:
            entry_point = f"archive_read_support_format_{name}"
            if hasattr(lib, entry_point):
                require_ok(bind(entry_point, c.c_int, pointer)(reader))
                installed = True
        if not installed:
            raise FormatError(f"Installed libarchive does not support {kind}")
        if password:
            require_ok(bind("archive_read_add_passphrase", c.c_int, pointer, c.c_char_p)(reader, password))
        require_ok(bind("archive_read_open_memory", c.c_int, pointer, c.c_char_p, c.c_size_t)(
            reader, data, len(data)
        ))
        next_entry = bind("archive_read_next_header", c.c_int, pointer, c.POINTER(pointer))
        entry_name = bind("archive_entry_pathname", c.c_char_p, pointer)
        entry_type = bind("archive_entry_filetype", c.c_uint, pointer)
        entry_size = bind("archive_entry_size", c.c_int64, pointer)
        hardlink = bind("archive_entry_hardlink", c.c_char_p, pointer)
        read = bind("archive_read_data", c.c_ssize_t, pointer, pointer, c.c_size_t)
        skip = bind("archive_read_data_skip", c.c_int, pointer)
        buffer = c.create_string_buffer(64 * 1024)
        entry = pointer()
        while True:
            result = next_entry(reader, c.byref(entry))
            if result == 1:
                return
            require_ok(result)
            name = (entry_name(entry) or b"member").decode("utf-8", "replace")
            if entry_type(entry) != stat.S_IFREG or hardlink(entry) is not None:
                require_ok(skip(reader))
                continue
            if entry_size(entry) > limit:
                warnings.append(f"Skipped {kind} member over output limit: {name}")
                require_ok(skip(reader))
                continue
            contents = bytearray()
            while True:
                count = read(reader, buffer, min(len(buffer), limit + 1 - len(contents)))
                if count == 0:
                    break
                if count < 0:
                    require_ok(count)
                contents.extend(buffer[:count])
                if len(contents) > limit:
                    raise FormatError(f"{kind} member exceeded output limit: {name}")
            yield name, bytes(contents)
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
