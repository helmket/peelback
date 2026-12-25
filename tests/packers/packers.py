"""Build small custom packers and loaders around a program, to test unpacking without any real sample."""

from functools import lru_cache
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
from uuid import UUID

from unpack import PE
from unpack_wincrypt import Rc4

HERE = Path(__file__).resolve().parent
PAGE = 0x1000
MACHINES = {32: "i686-w64-mingw32", 64: "x86_64-w64-mingw32"}
# Options of the in-place packer. The stub reads them too.
COMPRESS, HIDE_IMPORTS, REDIRECT, MOVE_DATA, CHECK_DEBUGGER, WIPE_CONFIG = 1, 2, 4, 8, 16, 32
SOURCES = ("FROM_DATA", "FROM_RESOURCE", "FROM_OVERLAY")
CODINGS = ("XORSHIFT", "CRYPTOAPI_RC4", "LZNT1", "BCRYPT_AES", "UUIDS",  # The loader with UUIDS looks for a sandbox first.
           "THREADS")
STARTS = ("IN_PROCESS", "HOLLOWED", "DROPPED", "INJECTED", "IN_THREAD", "NO_SIGNATURES", "NO_HEADERS")
HOSTS = ("PROGRAM", "TLS_CALLBACK", "LIBRARY", "EXPORT")
TRICKS = ("second view", "section in another process", "registered wait", "pool wait", "timer message", "fiber storage",
          "breakpoint", "service", "restarted", "copied", "batch file", "two files", "clean ntdll", "exceptions",
          "written then executable", "over a DLL", "thread of explorer", "mapped image", "replaced file", "system calls",
          "started twice", "named pipe", "native process", "pool work", "native injection",
          "sleeping thread", "registry value", "hijacked thread", "newer memory", "wait for both timers")


def compiler_missing():
    return next((f"{name}-g++ is not installed" for name in MACHINES.values() if not shutil.which(f"{name}-g++")), None)


def _compile(bits, *arguments, compiler="gcc"):
    subprocess.run([f"{MACHINES[bits]}-{compiler}", "-w", *map(str, arguments)], check=True)


def build_payload(bits, folder, library=False):
    """The program to pack. A 32-bit library gets the highest address that MinGW chooses for one."""
    path = folder / f"payload{bits}.{'dll' if library else 'exe'}"
    base = "-Wl,--image-base," + ("0x71480000" if bits == 32 else "0x180000000")
    _compile(bits, "-O1", "-s", *(["-shared", "-DLIBRARY", base] if library else []), HERE / "payload.c", "-o", path)
    return path.read_bytes()


def _hash(name):
    value = 5381
    for letter in name.encode():
        value = value * 33 & 0xFFFFFFFF ^ letter
    return value


def _keystream(data, key):
    out = bytearray(data)
    for index in range(len(out)):
        key = key * 1664525 + 1013904223 & 0xFFFFFFFF
        out[index] ^= key >> 24
    return bytes(out)


def _matches(data, position, seen, distance, longest):
    """Length of the match that an earlier position offers here, and that position."""
    start = seen.get(data[position:position + 3])
    length = 0
    if start is not None and position - start <= distance:
        while length < longest and position + length < len(data) and data[start + length] == data[position + length]:
            length += 1
    return length, start


def _compress(data):
    out, seen, position = bytearray(), {}, 0
    while position < len(data):
        control, group = 0, bytearray()
        for bit in range(8):
            if position >= len(data):
                break
            length, start = _matches(data, position, seen, 0xFFFF, 259)
            if length >= 4:
                control |= 1 << bit
                group += struct.pack("<HB", position - start, length - 4)
            else:
                length = 1
                group.append(data[position])
            for covered in range(position, position + length):
                seen[data[covered:covered + 3]] = covered
            position += length
        out.append(control)
        out += group
    return bytes(out)


def lznt1_compress(data):
    out = bytearray()
    for start in range(0, len(data), 4096):
        block, packed, seen, position = data[start:start + 4096], bytearray(), {}, 0
        while position < len(block):
            control, group = 0, bytearray()
            for bit in range(8):
                if position >= len(block):
                    break
                shift = 12
                while position and position - 1 >> 16 - shift:
                    shift -= 1
                length, match = _matches(block, position, seen, 1 << 16 - shift, (1 << shift) + 2)
                if length >= 3:
                    control |= 1 << bit
                    group += struct.pack("<H", position - match - 1 << shift | length - 3)
                else:
                    length = 1
                    group.append(block[position])
                for covered in range(position, position + length):
                    seen[block[covered:covered + 3]] = covered
                position += length
            packed.append(control)
            packed += group
        if len(packed) >= 4096 and len(block) == 4096:
            out += struct.pack("<H", 0x3FFF) + block
        else:
            out += struct.pack("<H", 0xB000 | len(packed) - 1) + packed
    return bytes(out)


@lru_cache
def _stub(bits, folder):
    """Compile the stub. Returns its code, the offset of its entry point and the offset of its configuration."""
    path = folder / f"stub{bits}.exe"
    names = {"HASH_KERNEL32": "kernel32.dll", "HASH_GETPROCADDRESS": "GetProcAddress", "HASH_LOADLIBRARYA": "LoadLibraryA",
             "HASH_VIRTUALALLOC": "VirtualAlloc", "HASH_VIRTUALPROTECT": "VirtualProtect"}
    _compile(bits, "-Os", "-ffreestanding", "-nostdlib", "-fno-asynchronous-unwind-tables", "-fno-ident",
             "-fno-jump-tables", "-fno-tree-loop-distribute-patterns",
             *(f"-D{key}={_hash(name)}u" for key, name in names.items()), HERE / "stub.c", "-o", path,
             "-Wl,-e," + ("start" if bits == 64 else "_start"), "-Wl,-N")
    data = path.read_bytes()
    pe = PE.parse(data)
    text = next(section for section in pe.sections if section.name.startswith(".text"))
    code = data[text.raw_offset:text.raw_offset + text.virtual_size]
    return code, pe.entry_rva - text.rva, code.index(b"CFGCFGCF")


def _hide_imports(memory, table, step):
    """Remove the import names from the image. Returns them in the form the stub reads."""
    def text(rva):
        return bytes(memory[rva:memory.index(b"\0", rva)])

    out = bytearray()
    while True:
        lookup, _, _, name, slots = struct.unpack_from("<5I", memory, table)
        if not name:
            return bytes(out) + b"\0"
        out += text(name) + b"\0" + struct.pack("<I", slots)
        memory[name:name + len(text(name))] = bytes(len(text(name)))
        for position in range(0, 1 << 20, step):
            value = int.from_bytes(memory[(lookup or slots) + position:(lookup or slots) + position + step], "little")
            if not value:
                break
            if value >> step * 8 - 1:
                out += b"\1" + struct.pack("<H", value & 0xFFFF)
            else:
                out += b"\2" + text(value + 2) + b"\0"
                memory[value:value + 2 + len(text(value + 2))] = bytes(2 + len(text(value + 2)))
            memory[slots + position:slots + position + step] = bytes(step)
            if lookup:
                memory[lookup + position:lookup + position + step] = bytes(step)
        out += b"\0"
        memory[table:table + 20] = bytes(20)
        table += 20


def pack(data, options, folder, key=0x1234567, name=b".stub"):
    """Encrypt the sections of a PE in place and add a section with a stub that restores them."""
    pe = PE.parse(data)
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    wide = pe.machine == 0x8664
    optional = nt + 24
    directories = optional + (112 if wide else 96)
    table = optional + struct.unpack_from("<H", data, nt + 20)[0]
    align = pe.file_alignment
    code, entry, config_at = _stub(64 if wide else 32, folder)
    stub_rva = max(s.rva + max(s.virtual_size, s.raw_size) for s in pe.sections) + PAGE - 1 & -PAGE

    headers = bytearray(data[:pe.headers_size])
    memory = bytearray(stub_rva)
    for section in pe.sections:
        memory[section.rva:section.rva + section.raw_size] = data[section.raw_offset:section.raw_offset + section.raw_size]
    imports = b""
    import_rva = struct.unpack_from("<I", data, directories + 8)[0]
    if options & HIDE_IMPORTS and import_rva:
        imports = _hide_imports(memory, import_rva, 8 if wide else 4)
        for index in (1, 12):
            headers[directories + 8 * index:directories + 8 * index + 8] = bytes(8)
    for index in (4, 5, 9, 10):  # Certificate, relocations, TLS and load configuration.
        headers[directories + 8 * index:directories + 8 * index + 8] = bytes(8)

    extra = bytearray(code + bytes(-len(code) % 16))
    records, stored = [], {}
    chosen = [s for s in pe.sections if s.raw_size and s.name.lower() not in (".rsrc", ".reloc", ".edata") and
              (options & HIDE_IMPORTS or s.flags & 0x20000000)]
    for index, section in enumerate(chosen):
        size = min(section.raw_size, section.virtual_size + PAGE - 1 & -PAGE or section.raw_size)
        blob = bytes(memory[section.rva:section.rva + size])
        blob = _keystream(_compress(blob) if options & COMPRESS else blob, key + index & 0xFFFFFFFF)
        source = section.rva
        if options & MOVE_DATA:
            source, stored[section.rva] = stub_rva + len(extra), b""
            extra += blob
        elif len(blob) > section.raw_size:
            raise ValueError(f"Compressed section {section.name} does not fit")
        else:
            stored[section.rva] = blob
        records.append(struct.pack("<5I", section.rva, size, source, len(blob), 0))
    imports_rva = 0
    if imports:
        imports_rva = stub_rva + len(extra)
        extra += struct.pack("<I", len(imports)) + _keystream(imports, key ^ 0x5A5A5A5A)
    config = struct.pack("<8I", options, key, pe.entry_rva, stub_rva + config_at, imports_rva, len(records), 0, 0)
    config += b"".join(records)
    extra[config_at:config_at + len(config)] = config

    while table + 40 * (len(pe.sections) + 1) > len(headers):
        headers += bytes(align)
    if len(headers) > pe.sections[0].rva:
        raise ValueError("No room for another section header")
    body = bytearray()
    for index, section in enumerate(pe.sections):
        blob = stored.get(section.rva, bytes(memory[section.rva:section.rva + section.raw_size]))
        blob += bytes(-len(blob) % align)
        struct.pack_into("<II", headers, table + 40 * index + 16, len(blob), len(headers) + len(body) if blob else 0)
        if section.rva in stored:
            struct.pack_into("<I", headers, table + 40 * index + 36, section.flags | 0x80000000)
        body += blob
    size = len(extra)
    extra += bytes(-size % align)
    struct.pack_into("<8sIIIIIIHHI", headers, table + 40 * len(pe.sections), name, size, stub_rva, len(extra),
                     len(headers) + len(body), 0, 0, 0, 0, 0xE0000020)
    struct.pack_into("<H", headers, nt + 6, len(pe.sections) + 1)
    characteristics = struct.unpack_from("<H", headers, nt + 22)[0]
    struct.pack_into("<H", headers, nt + 22, characteristics | 1)  # Relocations are gone.
    struct.pack_into("<I", headers, optional + 16, stub_rva + entry)
    struct.pack_into("<IIII", headers, optional + 56, stub_rva + size + PAGE - 1 & -PAGE, len(headers), 0,
                     struct.unpack_from("<H", headers, optional + 68)[0])
    return bytes(headers + body + extra)


def _encode(data, coding):
    if coding in ("XORSHIFT", "THREADS"):
        state, out = 0x1234567, bytearray(data)
        for index in range(len(out)):
            state ^= state << 13 & 0xFFFFFFFF
            state ^= state >> 17
            state ^= state << 5 & 0xFFFFFFFF
            out[index] ^= state & 0xFF
        return bytes(out)
    if coding == "CRYPTOAPI_RC4":
        return Rc4(hashlib.md5(b"hunter2").digest()).crypt(data)
    if coding == "LZNT1":
        return lznt1_compress(data)
    if coding == "UUIDS":
        data += bytes(-len(data) % 16)
        return b"".join(str(UUID(bytes_le=data[i:i + 16])).encode() + b"\0" for i in range(0, len(data), 16))
    padding = 16 - len(data) % 16
    return subprocess.run(["openssl", "enc", "-aes-128-cbc", "-nopad", "-K", b"0123456789abcde\0".hex(),
                           "-iv", b"abcdefghijklmno\0".hex()],
                          input=data + bytes([padding]) * padding, capture_output=True, check=True).stdout


def _write_payload(blob, folder):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "payload.h").write_text(f"static unsigned char payload[] = {{{','.join(map(str, blob))}}};\n")


def tricks(data, bits, folder):
    """Compile the loader that knows all the TRICKS. Returns one file for each of them."""
    _write_payload(_encode(data, "XORSHIFT"), folder)
    path = folder / "tricks.exe"
    _compile(bits, "-O1", "-s", "-static", "-I", folder, HERE / "tricks.cpp", "-o", path, "-ladvapi32", "-luser32", "-lntdll",
             compiler="g++")
    loader = path.read_bytes()
    marker = b"TRICK_IS_IT\0"
    assert loader.count(marker) == 1
    # Direct system calls only exist in the 64-bit loader.
    return {name: loader.replace(marker + bytes(4), marker + struct.pack("<I", number))
            for number, name in enumerate(TRICKS) if bits == 64 or name != "system calls"}


def wrap(data, bits, folder, source="FROM_DATA", coding="XORSHIFT", start="IN_PROCESS", host="PROGRAM"):
    """Compile a loader that carries a program, decodes it and starts it."""
    blob = _encode(data, coding)
    _write_payload(blob if source == "FROM_DATA" else b"\0", folder)
    objects = []
    if source == "FROM_RESOURCE":
        (folder / "payload.bin").write_bytes(blob)
        (folder / "loader.rc").write_text('DATA1 STUFF "payload.bin"\n')
        subprocess.run([f"{MACHINES[bits]}-windres", "loader.rc", "resource.o"], cwd=folder, check=True)
        objects.append(folder / "resource.o")
    library = host in ("LIBRARY", "EXPORT")
    path = folder / ("loader.dll" if library else "loader.exe")
    _compile(bits, "-O1", "-s", "-I", folder, f"-DSOURCE={source}", f"-DCODING={coding}", f"-DSTART={start}",
             f"-DHOST={HOSTS.index(host)}", *(["-shared"] if library else []),
             HERE / "loader.c", *objects, "-o", path, "-lbcrypt", "-ladvapi32", "-luser32",
             "-lrpcrt4")
    result = path.read_bytes()
    return result + blob + struct.pack("<I", len(blob)) if source == "FROM_OVERLAY" else result
