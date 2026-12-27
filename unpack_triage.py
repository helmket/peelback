"""Static triage, IOC extraction, BYOVD driver fingerprinting, PE rebuilding, and RE script export."""

from collections import Counter
import datetime
from hashlib import md5, sha256
import functools
from itertools import chain
import json
import math
import operator
import re
import shutil
import struct
import subprocess
import unicodedata
from xml.etree import ElementTree
import zlib

from unpack_formats import BUNDLE_SIGNATURE, detect_format, find_archive, installer_format, pyinstaller_cookie
from unpack_source import SOURCE_FORMATS


REPACKED = "unpacked executable, opened again"  # The origin of such a layer.
MAX_IOC_ITEMS = 128
MAX_SCAN_BYTES = 64 * 1024 * 1024
MAX_XOR_SCAN = 2 * 1024 * 1024  # In one region, for each key.

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]{4,160}")
URL_WIDE_RE = re.compile(rb"(?:h\x00t\x00t\x00p\x00(?:s\x00)?:\x00/\x00/\x00)(?:[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]\x00){4,160}")
IPV4_RE = re.compile(rb"(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![0-9.])")
DEVICE_RE = re.compile(rb"(?:\\\\[.?]\\|\\Device\\|\\DosDevices\\|\\\?\?\\)[A-Za-z0-9_.\\{}\-]{2,80}")
DEVICE_WIDE_RE = re.compile(
    rb"(?:\\\x00\\\x00[.?]\x00\\\x00|\\\x00D\x00e\x00v\x00i\x00c\x00e\x00\\\x00|"
    rb"\\\x00D\x00o\x00s\x00D\x00e\x00v\x00i\x00c\x00e\x00s\x00\\\x00|\\\x00\?\x00\?\x00\\\x00)"
    rb"(?:[A-Za-z0-9_.\\{}\-]\x00){2,80}"
)
REG_RE = re.compile(
    rb"(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU|SYSTEM\\CurrentControlSet|SOFTWARE\\Microsoft\\Windows)"
    rb"[\\A-Za-z0-9_.{}\- ]{4,120}"
)
REG_WIDE_RE = re.compile(
    rb"(?:S\x00Y\x00S\x00T\x00E\x00M\x00\\\x00C\x00u\x00r\x00r\x00e\x00n\x00t\x00C\x00o\x00n\x00t\x00r\x00o\x00l\x00S\x00e\x00t\x00|"
    rb"H\x00K\x00L\x00M\x00\\\x00|H\x00K\x00C\x00U\x00\\\x00)"
    rb"(?:[\\A-Za-z0-9_.{}\- ]\x00){4,120}"
)
PDB_RE = re.compile(rb"RSDS.{20}([^\x00]{4,200}\.pdb)\x00", re.DOTALL | re.IGNORECASE)

NOISY_URL_DOMAINS = (
    "schemas.microsoft.com", "www.w3.org", "schemas.xmlsoap.org", "purl.org",
    "ns.adobe.com", "www.aiim.org", "docs.microsoft.com", "learn.microsoft.com",
    "crl.microsoft.com", "ocsp.digicert.com", "crl3.digicert.com", "crl4.digicert.com",
    "cacerts.digicert.com", "www.digicert.com", "crl.globalsign.", "ocsp.globalsign.",
    "crl.verisign.com", "ocsp.verisign.com", "logo.verisign.com", "csc3-2010-",
    "crl.thawte.com", "ocsp.thawte.com", "ts-aia.ws.symantec.com", "ts-crl.ws.symantec.com",
    "ts-ocsp.ws.symantec.com", "www.microsoft.com/pki", "qt.io", "m3.material.io", "mozilla.org",
)

# Common top-level domains, used only to cut a host where the next string ran into it.
COMMON_TLDS = ("com", "net", "org", "gg", "io", "dev", "app", "xyz", "me", "co", "ru", "cn", "uk", "de",
               "fr", "jp", "br", "in", "us", "info", "biz", "cc", "tv", "to", "su", "top", "shop", "site",
               "online", "live", "cloud", "pro", "edu", "gov", "ws", "sh", "ai", "so", "lol", "pw")
# Dotted object identifiers (X.509, ECC curve and algorithm arcs) look like IPv4 addresses.
OID_PREFIXES = ("2.5.4.", "2.5.29.", "1.2.840.", "1.3.6.", "1.3.14.", "1.3.36.", "1.3.101.",
                "1.3.132.", "2.16.840.", "2.23.")


def clean_urls(text):
    """Split URLs that ran together and drop matches without a plausible host.

    Strings in Rust and Go binaries are not NUL-terminated, so one URL often runs into the next
    string. Compression dictionaries also hold bare fragments such as http://according.
    """
    out = []
    for piece in re.split(r"(?=https?://)", text):
        scheme, sep, rest = piece.partition("://")
        if not sep:
            continue
        cut = re.search(r"[/?#:]", rest)
        host, tail = (rest[:cut.start()], rest[cut.start():]) if cut else (rest, "")
        labels = host.split(".")
        if host.lower() == "localhost" or re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
            out.append(piece)
            continue
        if len(labels) < 2 or not all(re.fullmatch(r"[A-Za-z0-9-]+", label) for label in labels):
            continue
        tld = labels[-1]
        if not re.fullmatch(r"[a-z]{2,24}", tld):
            # A lowercase domain followed by another word: keep the domain, drop the run-on text.
            stem = next((t for t in sorted(COMMON_TLDS, key=len, reverse=True) if tld.startswith(t)), None)
            if not stem:
                continue
            labels[-1], tail = stem, ""
        if labels[0].lower() == "www" and len(labels) == 2:
            continue
        out.append(f"{scheme}://{'.'.join(labels)}{tail}")
    return out


# Defensive triage catalog of well-known vulnerable BYOVD drivers (LOLDrivers / CVEs).
KNOWN_BYOVD_SHA256 = {
    "31f4cfb4c71da44120752721103a16512444c13c2ac2d857a7e6f13cb679b427": {
        "family": "GIGABYTE gdrv.sys", "cve": "CVE-2018-19320",
        "notes": "Arbitrary physical memory / I/O / MSR primitives (LOLDrivers, CISA KEV)",
    },
    "0277e79b5b6d77cb0a4b4e6178a2f5123f3724119b39aea4c632010a7aba89ca": {
        "family": "Jungo WinDriver windrvr1440.sys", "cve": "CVE-2024-26314",
        "notes": "WHQL-signed Jungo WinDriver physical memory mapping (LOLDrivers)",
    },
    "9982ec95902abf9f6c9b63432d97079bdd98623a9fa8a2767e52fdf960b27864": {
        "family": "NVIDIA nTune nvoclock.sys", "cve": "BYOVD / LOLDrivers",
        "notes": "Arbitrary MmMapIoSpace physical memory R/W via \\\\.\\NVR0Internal",
    },
    "689897523f18c7d7873f3399a319322650c0153162a31c9060903a8f8282c58a": {
        "family": "Intel iqvw64e.sys (Nal)", "cve": "CVE-2015-2291",
        "notes": "Intel Network Adapter Diagnostic Driver arbitrary memory R/W via \\\\.\\Nal (LOLDrivers)",
    },
}

KNOWN_BYOVD_MARKERS = (
    ("gdrv", ("gdrv.sys", "gdrv64.sys", "\\device\\gio", "\\dosdevices\\gio"), "GIGABYTE gdrv.sys (CVE-2018-19320)"),
    ("iqvw64e", ("iqvw64e.sys", "\\device\\nal", "\\dosdevices\\nal"), "Intel iqvw64e.sys (CVE-2015-2291)"),
    ("windrvr", ("windrvr", "jungo connectivity"), "Jungo WinDriver (CVE-2024-26314)"),
    ("nvoclock", ("nvoclock.sys", "nvr0internal", "nvr0int64.pdb"), "NVIDIA nvoclock.sys (BYOVD)"),
    ("rtcore64", ("rtcore64.sys", "\\device\\rtcore64"), "Micro-Star RTCore64.sys (CVE-2019-16098)"),
    ("dbutil", ("dbutil_2_3.sys", "dbutildrv2.sys"), "Dell dbutil driver (CVE-2021-21551)"),
    ("asio", ("asio.sys", "asio2.sys", "asio3.sys", "\\device\\asusgio"), "ASUS AsIO driver (BYOVD)"),
    ("ene", ("ene.sys", "eneio64.sys", "glckio2.sys"), "ENE Tech I/O driver (BYOVD)"),
    ("procexp", ("procexp152.sys", "\\device\\procexp"), "Process Explorer driver (BYOVD)"),
    ("zemana", ("zam64.sys", "zamguard64.sys"), "Zemana AntiMalware driver (BYOVD)"),
)


def shannon_entropy(blob):
    if not blob:
        return 0.0
    total = len(blob)
    return round(-sum((c / total) * math.log2(c / total) for c in Counter(blob).values()), 3)


def section_entropies(data, pe):
    result = []
    for section in pe.sections:
        if section.raw_size and section.raw_offset + section.raw_size <= len(data):
            chunk = data[section.raw_offset:section.raw_offset + min(section.raw_size, 4 * 1024 * 1024)]
            entropy = shannon_entropy(chunk)
        else:
            entropy = 0.0
        result.append({
            "section": section.name,
            "rva": section.rva,
            "virtual_size": section.virtual_size,
            "raw_size": section.raw_size,
            "entropy": entropy,
            "executable": bool(section.flags & 0x20000000),
            "writable": bool(section.flags & 0x80000000),
        })
    return result


def packer_evidence(data, pe):
    """Record all candidate families. Heuristic labels never select an execution backend."""
    names = {s.name.lower() for s in pe.sections}
    signatures = (
        ("UPX", {"upx0", "upx1", "upx2", ".upx0", ".upx1"}, (b"UPX!",)),
        ("VMProtect", {n for n in names if n.startswith(".vmp")}, (b"VMProtectBegin", b"VMProtectEnd")),
        ("Themida / WinLicense", {n for n in names if n.startswith((".themida", ".winlice"))},
         (b"Oreans Technologies",)),
        ("MPRESS", {".mpress1", ".mpress2"}, ()),
        ("ASPack", {".aspack"}, ()),
        ("PECompact", {".pec1", ".pec2"}, (b"PECompact2",)),
        ("Petite", {".petite"}, ()),
        ("UPack", {".upack"}, ()),
        ("Enigma", {".enigma1", ".enigma2"}, ()),
    )
    has_layout = (hasattr(pe, "headers_size") and hasattr(pe, "entry_rva") and
                  all(hasattr(s, "raw_offset") and hasattr(s, "rva") and
                      hasattr(s, "virtual_size") and hasattr(s, "raw_size") for s in pe.sections))
    entry = (next((s for s in pe.sections if 0 <= pe.entry_rva - s.rva < max(s.virtual_size, s.raw_size)), None)
             if has_layout else None)
    vacant_code = has_layout and any(s.virtual_size and not s.raw_size and s.flags & 0x20000000 for s in pe.sections)
    offset = entry.raw_offset + pe.entry_rva - entry.rva if entry is not None else 0
    results = []
    for family, sections, markers in signatures:
        matches = sorted(names & sections)
        if matches or (vacant_code and family == "VMProtect") or (family == "PECompact" and entry is not None):
            area = data if matches or family == "VMProtect" else data[offset:offset + 128]
            strings = [s.decode("ascii") for s in markers if s in area]
            if matches or strings:
                results.append({"family": family, "sections": matches, "markers": strings,
                                "confidence": "corroborated" if matches and (strings or len(matches) > 1)
                                else "tentative"})
    if has_layout and not any(item["family"] == "UPack" for item in results) and pe.sections:
        section = pe.sections[0]
        if section.raw_offset < pe.headers_size and pe.entry_rva >= section.rva:
            mapped_raw = section.raw_offset - section.raw_offset % pe.file_alignment
            offset = mapped_raw + pe.entry_rva - section.rva
            stub = data[offset:offset + 7]
            if stub[:1] == b"\xbe" and stub[5:7] == b"\xad\x50":
                results.append({"family": "UPack", "sections": [],
                                "markers": ["compact header entry stub"], "confidence": "tentative"})
    if entry is not None and entry.raw_size and b"Enigma Protector" in data[
        entry.raw_offset:entry.raw_offset + min(entry.raw_size, 65536)
    ]:
        results.append({"family": "Enigma Protector", "sections": [entry.name] if entry.name else [],
                        "markers": ["Enigma Protector in entry section"], "confidence": "corroborated"})
    return results


PACKED_ENTROPY = 7.2
PACKED_SCORE = 4  # At or above this, a file that emulation could not restore is reported as still packed.
TRY_SCORE = 3


def _is_debug_section(blob):
    """Whether it is the compressed debug information that Go and GCC store: "ZLIB", the full size, a zlib stream."""
    if not blob.startswith(b"ZLIB\0\0"):
        return False
    try:
        start = zlib.decompressobj().decompress(blob[12:12 + 65536], 65536)
    except zlib.error:
        return False
    return len(start) >= 4096 and not start.startswith(b"MZ") and shannon_entropy(start) < PACKED_ENTROPY


def packing_signs(data, pe, import_count):
    """Score layout traits that packers leave behind, whatever their name. Returns (score, reasons)."""
    if pe.cli_rva or not pe.sections:
        return 0, []
    entry = next((s for s in pe.sections if 0 <= pe.entry_rva - s.rva < max(s.virtual_size, s.raw_size)), None)
    first = pe.sections[0]
    executable, writable = 0x20000000, 0x80000000

    def entropy(section):
        size = min(section.raw_size, 1024 * 1024)
        return shannon_entropy(data[section.raw_offset:section.raw_offset + size]) if size >= 2048 else 0.0

    found = []
    if entry is not None and entry is not first:
        if entry.flags & writable:
            found.append((2, "Entry point is outside the first section, in writable memory"))
        if entry is pe.sections[-1]:
            found.append((1, "Entry point is in the last section"))
    if entry is not None:
        if not entry.flags & executable:
            found.append((1, "Entry section is not marked executable"))
        if entry.flags & executable and entry.flags & writable:
            found.append((1, "Entry section is both writable and executable"))
        entry_entropy = entropy(entry)
        if entry_entropy >= PACKED_ENTROPY:
            found.append((3 if entry_entropy >= 7.7 else 2, f"Entry section has high entropy ({entry_entropy:g} bits per byte)"))
    if entry is not first and first.virtual_size and not first.raw_size:
        found.append((2, "First section has no data in the file"))
    elif entry is not first and entropy(first) >= PACKED_ENTROPY:
        found.append((2, "First section has high entropy"))
    elif first.raw_size and first.virtual_size > 4 * first.raw_size and first.flags & executable:
        found.append((1, "First section is much larger in memory than in the file"))
    if import_count <= 8 and len(data) > 8192:
        found.append((1, f"Only {import_count} imported functions"))
    hidden = next((s for s in pe.sections if s is not entry and s is not first and s.raw_size >= 0x8000
                   and s.name.lower() not in (".rsrc", ".reloc") and entropy(s) >= 7.6
                   and not _is_debug_section(data[s.raw_offset:s.raw_offset + s.raw_size])), None)
    if hidden is not None:
        found.append((3, f"Section {hidden.name.strip() or 'without a name'} has high entropy"))
    return sum(points for points, _ in found), [reason for _, reason in found]


INJECTION_STARTS = frozenset(("CreateRemoteThread", "CreateRemoteThreadEx", "SetThreadContext", "Wow64SetThreadContext",
                              "ResumeThread", "NtResumeThread", "QueueUserAPC", "NtUnmapViewOfSection",
                              "ZwUnmapViewOfSection", "RtlCreateUserThread", "NtCreateThreadEx"))
KNOWN_MEDIA = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"OggS", b"ID3", b"PK\x03\x04", b"\x1f\x8b", b"OTTO", b"wOF",
               b"\x00\x01\x00\x00\x00", b"BM", b"\x00\x00\x01\x00", b"DDS ", b"fLaC", b"\x1aE\xdf\xa3", b"\x28\xb5\x2f\xfd")
MEDIA_SIGNATURE = re.compile(rb"\x89PNG\r|\xff\xd8\xff[\xdb\xe0-\xee]|PK\x03\x04|OggS\0|wOF[2F]|OTTO|IDAT|\x1f\x8b\x08")
MAX_MANAGED_RESOURCES = 512
MIN_ENCODED = 4096
MIN_ENCODED_FILE = 1024  # For resources and appended data, which hold nothing else.
MAX_ENCODED_SCAN = 24 * 1024 * 1024
# x coordinates of the base point of P-256 and of 33 and 64 times that point, in the form that programs store.
P256_POINTS = bytes.fromhex("3c14a918d430e77901b6ed5ffc95ba75")
P256_POINT_33, P256_POINT_64 = bytes.fromhex("3445660f56141587"), bytes.fromhex("808b9605f3966ddb")


def _encoded_blob(blob, threshold):
    return (len(blob) >= MIN_ENCODED_FILE and not blob.startswith(KNOWN_MEDIA) and detect_format(blob) == "unknown" and
            shannon_entropy(blob[:65536]) >= threshold)


def _looks_encoded(sample):
    # 1 KiB of random bytes measures about 7.8 bits per byte, and code or text stays below 6.6.
    return len(set(sample)) >= 200 and shannon_entropy(sample) >= 7.4


def _is_number_table(sample):
    """Whether a sample that looks encrypted holds the tables of a program library: AES, checksums, powers of ten.

    Their values follow from each other: the XOR of some bits is the same in every entry. In encrypted data it is not.
    """
    entries = [int.from_bytes(sample[i:i + 32], "little") for i in range(0, len(sample) - 31, 32)]
    differing = functools.reduce(operator.or_, (entry ^ entries[0] for entry in entries))
    fixed = sum(byte != 0xFF for byte in differing.to_bytes(32, "little"))
    if fixed:
        return fixed <= 16  # Text under a repeating key has a fixed bit in every byte.
    basis, first = {}, int.from_bytes(sample[:4], "little")
    for i in range(4, len(sample) - 3, 4):
        value = int.from_bytes(sample[i:i + 4], "little") ^ first
        while value and value.bit_length() in basis:
            value ^= basis[value.bit_length()]
        if value:
            basis[value.bit_length()] = value
    return len(basis) < 32


def _without_curve_tables(blob):
    """Blank the points of the P-256 curve, which every program with TLS code carries. They look encrypted."""
    position = blob.find(P256_POINTS)
    while position >= 0:
        # OpenSSL stores 37 tables of 64 points, Go 43 tables of 32. The 33rd point tells them apart.
        size = {P256_POINT_33: 37 * 64 * 64, P256_POINT_64: 43 * 32 * 64}.get(blob[position + 2048:position + 2056], 0)
        if size:
            if isinstance(blob, bytes):
                blob = bytearray(blob)
            size = min(size, len(blob) - position)
            blob[position:position + size] = bytes(size)
        position = blob.find(P256_POINTS, position + 1)
    return blob


def has_encoded_run(blob):
    """Whether 8 KiB in a row look encrypted. Tables of identifiers do for a while, but not that long."""
    step, blob = 1024, _without_curve_tables(blob[:MAX_ENCODED_SCAN])
    # Any such stretch holds two neighbouring samples of the coarse scan.
    for coarse in range(0, len(blob) - step + 1, 4 * step):
        if _looks_encoded(blob[coarse:coarse + step]):
            run = 0
            for position in range(max(0, coarse - 4 * step), min(coarse + 9 * step, len(blob)) - step + 1, step):
                sample = blob[position:position + step]
                run = run + 1 if _looks_encoded(sample) and not _is_number_table(sample) else 0
                if run == 2 * MIN_ENCODED // step:
                    return True
    return False


def _detached_signature(blob):
    """Whether appended data is an Authenticode signature that the headers no longer mention."""
    start = blob.find(b"\x00\x02\x02\x00\x30\x82", 4, 4096) - 4
    if start < 0 or blob[:start].strip(b"\0"):
        return False
    size, = struct.unpack_from("<I", blob, start)
    return 10 <= size <= len(blob) - start and blob.count(0, start + size) == len(blob) - start - size


def is_codepage_table(blob):
    """Match a .NET code-page index against the headers of its tables."""
    if len(blob) < 44 or blob[32:40] != b"\x03\0\x02\0\0\0\0\0":
        return False
    count, = struct.unpack_from("<I", blob, 40)
    end = 44 + count * 40
    if not 1 <= count <= 512 or end > len(blob):
        return False
    previous = end - 1
    for name, codepage, width, offset in struct.iter_unpack("<32sHHI", blob[44:end]):
        if (not codepage or width not in (1, 2) or not previous < offset <= len(blob) - 32 or
                not re.fullmatch(rb"(?:[A-Za-z0-9_.-]\0)+\0*", name) or blob[offset:offset + 32] != name):
            return False
        previous = offset
    return True


def encoded_managed_resource(blob):
    """Whether a .NET resource looks encrypted. A .resources container is judged by the data inside it."""
    if blob[:4] == b"\xce\xca\xef\xbe" and len(blob) >= 32:
        # The hashes of the names come first and look random as well: 8 bytes per name with their positions.
        header = 12 + struct.unpack_from("<I", blob, 8)[0]
        names = struct.unpack_from("<I", blob, header + 4)[0] if header + 8 <= len(blob) else 0
        return not MEDIA_SIGNATURE.search(blob) and has_encoded_run(blob[header + 12 + 8 * names:])
    return not is_codepage_table(blob) and _encoded_blob(blob, 7.2)


def managed_resource_signs(data, pe, resources):
    """Like loader_signs for .NET. resources are the parsed ones, or None when the metadata is damaged."""
    if resources is not None:
        name = next((item["name"] for item in resources if item.get("encoded")), None)
        return [] if name is None else [f"Resource {name} has high entropy and its format was not recognized"]
    header = pe.file_offset(pe.cli_rva, 32)
    rva, size = struct.unpack_from("<II", data, header + 24) if header is not None else (0, 0)
    position = pe.file_offset(rva, 4) if rva else None
    end = min(position + size, len(data)) if position is not None else 0
    for _ in range(MAX_MANAGED_RESOURCES):
        if position is None or position + 4 > end:
            break
        length = struct.unpack_from("<I", data, position)[0]
        if encoded_managed_resource(data[position + 4:min(position + 4 + length, end)]):
            return ["An embedded .NET resource has high entropy and its format was not recognized"]
        position += 4 + length + (-(4 + length) % 8)
    return []


def _outside_archive(overlay):
    """The parts of appended data that no archive in it covers. Self-extractors put settings in front of theirs."""
    begin = find_archive(overlay)
    end = len(overlay)
    seven_zip = overlay.startswith(b"7z\xbc\xaf\x27\x1c", begin)
    if not begin and not seven_zip:
        return (overlay,)
    # Of the formats with something in front, a ZIP has to end the data and a RAR does not say where it ends.
    if seven_zip and len(overlay) >= begin + 32:
        end = begin + 32 + sum(struct.unpack_from("<QQ", overlay, begin + 12))
    return overlay[:begin], overlay[end:]


def loader_signs(data, pe, imports):
    """Reasons to believe a PE carries an encoded payload although its own code is not packed."""
    if pe.cli_rva:
        return []
    names = {name for functions in imports.values() for name in functions}
    found = []
    if "WriteProcessMemory" in names and names & INJECTION_STARTS:
        found.append("Imports the calls that start code in another process")
    for type_id, name, _, blob in resource_items(data, pe):
        if custom_resource(type_id) and _encoded_blob(blob, 6.8):
            found.append(f"Resource {name} has high entropy and its format was not recognized")
            break
    overlay = pe.appended(data)[1]
    # Check the ranges around a recognized archive for unrecognized data.
    cookie = pyinstaller_cookie(overlay)
    outside = (overlay[:cookie[0]], overlay[cookie[2] + cookie[3]:]) if cookie else _outside_archive(overlay)
    if any(_encoded_blob(part, 6.8) and not _detached_signature(part) for part in outside):
        found.append("High-entropy data in an unrecognized format is appended to the file")
    for section in pe.sections:
        if section.flags & 0x20000000 or section.raw_size < 2 * MIN_ENCODED or section.name.lower() in (".rsrc", ".reloc"):
            continue
        blob = data[section.raw_offset:section.raw_offset + section.raw_size]
        if blob.startswith(b"ZLIB\0\0\0"):
            continue  # Compressed debug information of Go
        if not MEDIA_SIGNATURE.search(blob) and has_encoded_run(blob):
            found.append(f"Section {section.name.strip() or 'without a name'} contains a long high-entropy range")
            break
    return found


def fingerprint_pe(data, pe, regions, section_stats):
    hints = []
    names_lower = {s.name.lower() for s in pe.sections}
    if pe.cli_rva:
        hints.append(".NET / CLR managed assembly")
    elif BUNDLE_SIGNATURE in data and "hostfxr.dll\0".encode("utf-16le") in data:
        hints.append(".NET apphost")
    if any(n.startswith(".eac") for n in names_lower):
        hints.append("Section names starting with .eac")
    if any(n in (".qtmimed",) for n in names_lower) or any(b"QtQuick" in r.data for r in regions[:8]):
        hints.append("Qt / QML")
    if any(b"/rustc/" in r.data or b"core::panicking" in r.data for r in regions[:8]):
        hints.append("Rust")
    if any(b"\xff Go buildinf:" in r.data for r in regions[:8]):
        hints.append("Go")
    if pyinstaller_cookie(data):
        hints.append("PyInstaller MEI archive")
    if any(s["entropy"] >= 7.5 and s["raw_size"] >= 4096 for s in section_stats):
        hints.append("High-entropy section (>= 7.5)")
    if any(s.flags & 0x20000000 for s in pe.missing_sections):
        hints.append("Executable section has no file bytes")
    overlay = pe.appended(data)[1]
    if overlay:
        hints.append(f"PE overlay ({len(overlay)} bytes)")
        installed = installer_format(overlay)
        if installed:
            hints.append(installed)
    return hints


def extract_version_strings(blob):
    """Best-effort UTF-16LE VS_VERSION_INFO key/value extractor without external PE libraries."""
    blob = bytes(blob)
    fields = {}
    keys = (
        "CompanyName", "FileDescription", "FileVersion", "InternalName",
        "LegalCopyright", "OriginalFilename", "ProductName", "ProductVersion",
    )
    for key in keys:
        needle = key.encode("utf-16le") + b"\x00\x00"
        pos = blob.find(needle)
        if pos == -1:
            continue
        val_start = pos + len(needle)
        # Skip 2-byte/4-byte alignment padding zeros
        while val_start < min(len(blob), pos + len(needle) + 6) and blob[val_start:val_start + 2] == b"\x00\x00":
            val_start += 2
        val_end = val_start
        while val_end + 1 < min(len(blob), val_start + 240):
            if blob[val_end:val_end + 2] == b"\x00\x00":
                break
            val_end += 2
        if val_end > val_start:
            text = blob[val_start:val_end].decode("utf-16le", "ignore").strip()
            if text and all(32 <= ord(ch) < 127 or ch in "©®™" for ch in text):
                fields[key] = text
    return fields


def _pe_data_directory(data, pe, index):
    if len(data) < 0x40:
        return 0, 0
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    opt = nt + 24
    opt_size = struct.unpack_from("<H", data, nt + 20)[0]
    magic = struct.unpack_from("<H", data, opt)[0]
    dd_off = 112 if magic == 0x20B else 96
    if opt_size < dd_off + (index + 1) * 8:
        return 0, 0
    num_dirs = struct.unpack_from("<I", data, opt + dd_off - 4)[0]
    if index >= num_dirs:
        return 0, 0
    return struct.unpack_from("<II", data, opt + dd_off + index * 8)


# The names that the imphash gives ordinal imports of these three DLLs, from ordlookup of pefile (MIT license).
# Each "number:" starts a run of consecutive ordinals.
ORDINAL_RUNS = {
    "oleaut32.dll": (
        "2:SysAllocString SysReAllocString SysAllocStringLen SysReAllocStringLen SysFreeString SysStringLen VariantInit "
        "VariantClear VariantCopy VariantCopyInd VariantChangeType VariantTimeToDosDateTime DosDateTimeToVariantTime "
        "SafeArrayCreate SafeArrayDestroy SafeArrayGetDim SafeArrayGetElemsize SafeArrayGetUBound SafeArrayGetLBound "
        "SafeArrayLock SafeArrayUnlock SafeArrayAccessData SafeArrayUnaccessData SafeArrayGetElement SafeArrayPutElement "
        "SafeArrayCopy DispGetParam DispGetIDsOfNames DispInvoke CreateDispTypeInfo CreateStdDispatch RegisterActiveObject "
        "RevokeActiveObject GetActiveObject SafeArrayAllocDescriptor SafeArrayAllocData SafeArrayDestroyDescriptor "
        "SafeArrayDestroyData SafeArrayRedim SafeArrayAllocDescriptorEx SafeArrayCreateEx SafeArrayCreateVectorEx "
        "SafeArraySetRecordInfo SafeArrayGetRecordInfo VarParseNumFromStr VarNumFromParseNum VarI2FromUI1 VarI2FromI4 "
        "VarI2FromR4 VarI2FromR8 VarI2FromCy VarI2FromDate VarI2FromStr VarI2FromDisp VarI2FromBool SafeArraySetIID "
        "VarI4FromUI1 VarI4FromI2 VarI4FromR4 VarI4FromR8 VarI4FromCy VarI4FromDate VarI4FromStr VarI4FromDisp VarI4FromBool "
        "SafeArrayGetIID VarR4FromUI1 VarR4FromI2 VarR4FromI4 VarR4FromR8 VarR4FromCy VarR4FromDate VarR4FromStr VarR4FromDisp "
        "VarR4FromBool SafeArrayGetVartype VarR8FromUI1 VarR8FromI2 VarR8FromI4 VarR8FromR4 VarR8FromCy VarR8FromDate "
        "VarR8FromStr VarR8FromDisp VarR8FromBool VarFormat VarDateFromUI1 VarDateFromI2 VarDateFromI4 VarDateFromR4 "
        "VarDateFromR8 VarDateFromCy VarDateFromStr VarDateFromDisp VarDateFromBool VarFormatDateTime VarCyFromUI1 VarCyFromI2 "
        "VarCyFromI4 VarCyFromR4 VarCyFromR8 VarCyFromDate VarCyFromStr VarCyFromDisp VarCyFromBool VarFormatNumber "
        "VarBstrFromUI1 VarBstrFromI2 VarBstrFromI4 VarBstrFromR4 VarBstrFromR8 VarBstrFromCy VarBstrFromDate VarBstrFromDisp "
        "VarBstrFromBool VarFormatPercent VarBoolFromUI1 VarBoolFromI2 VarBoolFromI4 VarBoolFromR4 VarBoolFromR8 "
        "VarBoolFromDate VarBoolFromCy VarBoolFromStr VarBoolFromDisp VarFormatCurrency VarWeekdayName VarMonthName "
        "VarUI1FromI2 VarUI1FromI4 VarUI1FromR4 VarUI1FromR8 VarUI1FromCy VarUI1FromDate VarUI1FromStr VarUI1FromDisp "
        "VarUI1FromBool VarFormatFromTokens VarTokenizeFormatString VarAdd VarAnd VarDiv BSTR_UserFree64 BSTR_UserMarshal64 "
        "DispCallFunc VariantChangeTypeEx SafeArrayPtrOfIndex SysStringByteLen SysAllocStringByteLen BSTR_UserSize64 VarEqv "
        "VarIdiv VarImp VarMod VarMul VarOr VarPow VarSub CreateTypeLib LoadTypeLib LoadRegTypeLib RegisterTypeLib "
        "QueryPathOfRegTypeLib LHashValOfNameSys LHashValOfNameSysA VarXor VarAbs VarFix OaBuildVersion ClearCustData VarInt "
        "VarNeg VarNot VarRound VarCmp VarDecAdd VarDecDiv VarDecMul CreateTypeLib2 VarDecSub VarDecAbs LoadTypeLibEx "
        "SystemTimeToVariantTime VariantTimeToSystemTime UnRegisterTypeLib VarDecFix VarDecInt VarDecNeg VarDecFromUI1 "
        "VarDecFromI2 VarDecFromI4 VarDecFromR4 VarDecFromR8 VarDecFromDate VarDecFromCy VarDecFromStr VarDecFromDisp "
        "VarDecFromBool GetErrorInfo SetErrorInfo CreateErrorInfo VarDecRound VarDecCmp VarI2FromI1 VarI2FromUI2 VarI2FromUI4 "
        "VarI2FromDec VarI4FromI1 VarI4FromUI2 VarI4FromUI4 VarI4FromDec VarR4FromI1 VarR4FromUI2 VarR4FromUI4 VarR4FromDec "
        "VarR8FromI1 VarR8FromUI2 VarR8FromUI4 VarR8FromDec VarDateFromI1 VarDateFromUI2 VarDateFromUI4 VarDateFromDec "
        "VarCyFromI1 VarCyFromUI2 VarCyFromUI4 VarCyFromDec VarBstrFromI1 VarBstrFromUI2 VarBstrFromUI4 VarBstrFromDec "
        "VarBoolFromI1 VarBoolFromUI2 VarBoolFromUI4 VarBoolFromDec VarUI1FromI1 VarUI1FromUI2 VarUI1FromUI4 VarUI1FromDec "
        "VarDecFromI1 VarDecFromUI2 VarDecFromUI4 VarI1FromUI1 VarI1FromI2 VarI1FromI4 VarI1FromR4 VarI1FromR8 VarI1FromDate "
        "VarI1FromCy VarI1FromStr VarI1FromDisp VarI1FromBool VarI1FromUI2 VarI1FromUI4 VarI1FromDec VarUI2FromUI1 VarUI2FromI2 "
        "VarUI2FromI4 VarUI2FromR4 VarUI2FromR8 VarUI2FromDate VarUI2FromCy VarUI2FromStr VarUI2FromDisp VarUI2FromBool "
        "VarUI2FromI1 VarUI2FromUI4 VarUI2FromDec VarUI4FromUI1 VarUI4FromI2 VarUI4FromI4 VarUI4FromR4 VarUI4FromR8 "
        "VarUI4FromDate VarUI4FromCy VarUI4FromStr VarUI4FromDisp VarUI4FromBool VarUI4FromI1 VarUI4FromUI2 VarUI4FromDec "
        "BSTR_UserSize BSTR_UserMarshal BSTR_UserUnmarshal BSTR_UserFree VARIANT_UserSize VARIANT_UserMarshal "
        "VARIANT_UserUnmarshal VARIANT_UserFree LPSAFEARRAY_UserSize LPSAFEARRAY_UserMarshal LPSAFEARRAY_UserUnmarshal "
        "LPSAFEARRAY_UserFree LPSAFEARRAY_Size LPSAFEARRAY_Marshal LPSAFEARRAY_Unmarshal VarDecCmpR8 VarCyAdd "
        "BSTR_UserUnmarshal64 DllCanUnloadNow DllGetClassObject VarCyMul VarCyMulI4 VarCySub VarCyAbs VarCyFix VarCyInt "
        "VarCyNeg VarCyRound VarCyCmp VarCyCmpR8 VarBstrCat VarBstrCmp VarR8Pow VarR4CmpR8 VarR8Round VarCat VarDateFromUdateEx "
        "DllRegisterServer DllUnregisterServer GetRecordInfoFromGuids GetRecordInfoFromTypeInfo LPSAFEARRAY_UserFree64 "
        "SetVarConversionLocaleSetting GetVarConversionLocaleSetting SetOaNoCache LPSAFEARRAY_UserMarshal64 VarCyMulI8 "
        "VarDateFromUdate VarUdateFromDate GetAltMonthNames VarI8FromUI1 VarI8FromI2 VarI8FromR4 VarI8FromR8 VarI8FromCy "
        "VarI8FromDate VarI8FromStr VarI8FromDisp VarI8FromBool VarI8FromI1 VarI8FromUI2 VarI8FromUI4 VarI8FromDec VarI2FromI8 "
        "VarI2FromUI8 VarI4FromI8 VarI4FromUI8 LPSAFEARRAY_UserSize64 LPSAFEARRAY_UserUnmarshal64 OACreateTypeLib2 "
        "SafeArrayAddRef SafeArrayReleaseData SafeArrayReleaseDescriptor SysAddRefString SysReleaseString VARIANT_UserFree64 "
        "VARIANT_UserMarshal64 VarR4FromI8 VarR4FromUI8 VarR8FromI8 VarR8FromUI8 VarDateFromI8 VarDateFromUI8 VarCyFromI8 "
        "VarCyFromUI8 VarBstrFromI8 VarBstrFromUI8 VarBoolFromI8 VarBoolFromUI8 VarUI1FromI8 VarUI1FromUI8 VarDecFromI8 "
        "VarDecFromUI8 VarI1FromI8 VarI1FromUI8 VarUI2FromI8 VarUI2FromUI8 VARIANT_UserSize64 VARIANT_UserUnmarshal64 "
        "401:OleLoadPictureEx OleLoadPictureFileEx 411:SafeArrayCreateVector SafeArrayCopyData VectorFromBstr BstrFromVector "
        "OleIconToCursor OleCreatePropertyFrameIndirect OleCreatePropertyFrame OleLoadPicture OleCreatePictureIndirect "
        "OleCreateFontIndirect OleTranslateColor OleLoadPictureFile OleSavePictureFile OleLoadPicturePath VarUI4FromI8 "
        "VarUI4FromUI8 VarI8FromUI8 VarUI8FromI8 VarUI8FromUI1 VarUI8FromI2 VarUI8FromR4 VarUI8FromR8 VarUI8FromCy "
        "VarUI8FromDate VarUI8FromStr VarUI8FromDisp VarUI8FromBool VarUI8FromI1 VarUI8FromUI2 VarUI8FromUI4 VarUI8FromDec "
        "RegisterTypeLibForUser UnRegisterTypeLibForUser OaEnablePerUserTLibRegistration HWND_UserFree HWND_UserMarshal "
        "HWND_UserSize HWND_UserUnmarshal HWND_UserFree64 HWND_UserMarshal64 HWND_UserSize64 HWND_UserUnmarshal64 500:OACleanup "
    ),
    "ws2_32.dll": (
        "1:accept bind closesocket connect getpeername getsockname getsockopt htonl htons ioctlsocket inet_addr inet_ntoa "
        "listen ntohl ntohs recv recvfrom select send sendto setsockopt shutdown socket WSApSetPostRoutine FreeAddrInfoEx "
        "FreeAddrInfoExW FreeAddrInfoW GetAddrInfoExA GetAddrInfoExCancel GetAddrInfoExOverlappedResult GetAddrInfoExW "
        "GetAddrInfoW GetHostNameW GetNameInfoW InetNtopW InetPtonW ProcessSocketNotifications SetAddrInfoExA SetAddrInfoExW "
        "WPUCompleteOverlappedRequest WPUGetProviderPathEx WSAAccept WSAAddressToStringA WSAAddressToStringW "
        "WSAAdvertiseProvider WSACloseEvent WSAConnect WSAConnectByList WSAConnectByNameA WSAConnectByNameW gethostbyaddr "
        "gethostbyname getprotobyname getprotobynumber getservbyname getservbyport gethostname WSACreateEvent "
        "WSADuplicateSocketA WSADuplicateSocketW WSAEnumNameSpaceProvidersA WSAEnumNameSpaceProvidersExA "
        "WSAEnumNameSpaceProvidersExW WSAEnumNameSpaceProvidersW WSAEnumNetworkEvents WSAEnumProtocolsA WSAEnumProtocolsW "
        "WSAEventSelect WSAGetOverlappedResult WSAGetQOSByName WSAGetServiceClassInfoA WSAGetServiceClassInfoW "
        "WSAGetServiceClassNameByClassIdA WSAGetServiceClassNameByClassIdW WSAHtonl WSAHtons WSAInstallServiceClassA "
        "WSAInstallServiceClassW WSAIoctl WSAJoinLeaf WSALookupServiceBeginA WSALookupServiceBeginW WSALookupServiceEnd "
        "WSALookupServiceNextA WSALookupServiceNextW WSANSPIoctl WSANtohl WSANtohs WSAPoll WSAProviderCompleteAsyncCall "
        "WSAProviderConfigChange WSARecv WSARecvDisconnect WSARecvFrom WSARemoveServiceClass WSAResetEvent WSASend "
        "WSASendDisconnect WSASendMsg WSASendTo WSAAsyncSelect WSAAsyncGetHostByAddr WSAAsyncGetHostByName "
        "WSAAsyncGetProtoByNumber WSAAsyncGetProtoByName WSAAsyncGetServByPort WSAAsyncGetServByName WSACancelAsyncRequest "
        "WSASetBlockingHook WSAUnhookBlockingHook WSAGetLastError WSASetLastError WSACancelBlockingCall WSAIsBlocking "
        "WSAStartup WSACleanup WSASetEvent WSASetServiceA WSASetServiceW WSASocketA WSASocketW WSAStringToAddressA "
        "WSAStringToAddressW WSAUnadvertiseProvider WSAWaitForMultipleEvents WSCDeinstallProvider WSCDeinstallProvider32 "
        "WSCDeinstallProviderEx WSCEnableNSProvider WSCEnableNSProvider32 WSCEnumNameSpaceProviders32 "
        "WSCEnumNameSpaceProvidersEx32 WSCEnumProtocols WSCEnumProtocols32 WSCEnumProtocolsEx WSCGetApplicationCategory "
        "WSCGetApplicationCategoryEx WSCGetProviderInfo WSCGetProviderInfo32 WSCGetProviderPath WSCGetProviderPath32 "
        "WSCInstallNameSpace WSCInstallNameSpace32 WSCInstallNameSpaceEx WSCInstallNameSpaceEx2 WSCInstallNameSpaceEx32 "
        "WSCInstallProvider WSCInstallProvider64_32 WSCInstallProviderAndChains64_32 WSCInstallProviderEx __WSAFDIsSet "
        "WSCSetApplicationCategory WSCSetApplicationCategoryEx WSCSetProviderInfo WSCSetProviderInfo32 WSCUnInstallNameSpace "
        "WSCUnInstallNameSpace32 WSCUnInstallNameSpaceEx2 WSCUpdateProvider WSCUpdateProvider32 WSCUpdateProviderEx "
        "WSCWriteNameSpaceOrder WSCWriteNameSpaceOrder32 WSCWriteProviderOrder WSCWriteProviderOrder32 WSCWriteProviderOrderEx "
        "WahCloseApcHelper WahCloseHandleHelper WahCloseNotificationHandleHelper WahCloseSocketHandle WahCloseThread "
        "WahCompleteRequest WahCreateHandleContextTable WahCreateNotificationHandle WahCreateSocketHandle "
        "WahDestroyHandleContextTable WahDisableNonIFSHandleSupport WahEnableNonIFSHandleSupport WahEnumerateHandleContexts "
        "WahInsertHandleContext WahNotifyAllProcesses WahOpenApcHelper WahOpenCurrentThread WahOpenHandleHelper "
        "WahOpenNotificationHandleHelper WahQueueUserApc WahReferenceContextByHandle WahRemoveHandleContext "
        "WahWaitForNotification WahWriteLSPEvent freeaddrinfo getaddrinfo getnameinfo inet_ntop inet_pton 500:WEP "
    ),
    "wsock32.dll": (
        "1:accept bind closesocket connect getpeername getsockname getsockopt htonl htons inet_addr inet_ntoa ioctlsocket "
        "listen ntohl ntohs recv recvfrom select send sendto setsockopt shutdown socket MigrateWinsockConfiguration "
        "51:gethostbyaddr gethostbyname getprotobyname getprotobynumber getservbyname getservbyport gethostname "
        "101:WSAAsyncSelect WSAAsyncGetHostByAddr WSAAsyncGetHostByName WSAAsyncGetProtoByNumber WSAAsyncGetProtoByName "
        "WSAAsyncGetServByPort WSAAsyncGetServByName WSACancelAsyncRequest WSASetBlockingHook WSAUnhookBlockingHook "
        "WSAGetLastError WSASetLastError WSACancelBlockingCall WSAIsBlocking WSAStartup WSACleanup 151:__WSAFDIsSet 500:WEP "
        "1000:WSApSetPostRoutine 1100:inet_network getnetbyname rcmd rexec rresvport sethostname dn_expand WSARecvEx s_perror "
        "GetAddressByNameA GetAddressByNameW EnumProtocolsA EnumProtocolsW GetTypeByNameA GetTypeByNameW GetNameByTypeA "
        "GetNameByTypeW SetServiceA SetServiceW GetServiceA GetServiceW 1130:NPLoadNameSpaces 1140:TransmitFile AcceptEx "
        "GetAcceptExSockaddrs "
    ),
}


def _expand(runs):
    names, number = {}, 0
    for word in runs.split():
        start, colon, name = word.partition(":")
        number = int(start) if colon else number + 1
        names[number] = name if colon else word
    return names


ORDINAL_NAMES = {dll: _expand(runs) for dll, runs in ORDINAL_RUNS.items()}
MAX_DESCRIPTORS = 1024
MAX_IMPORT_ENTRIES = 0x10000
IMPHASH_NAME = re.compile(r"[A-Za-z0-9._?@$()<>]+")  # pefile leaves other names out.


def function_name(dll, function):
    """An imported function as tools name it. Ordinals of a few DLLs have known names."""
    if not re.fullmatch(r"Ordinal#[0-9]+", function):
        return function
    number = int(function[8:])
    return ORDINAL_NAMES.get(dll.lower(), {}).get(number) or f"ord{number}"


class Imports(dict):
    """The functions of each DLL. entries keeps every import in file order, which the imphash is taken over."""

    def __init__(self):
        super().__init__()
        self.entries = []


def parse_pe_imports(data, pe):
    """Parse IMAGE_DIRECTORY_ENTRY_IMPORT for PE32 and PE32+ without external libraries."""
    imp_rva, imp_size = _pe_data_directory(data, pe, 1)
    if not imp_rva or imp_size < 20:
        return {}
    imp_off = pe.file_offset(imp_rva, 20)
    if imp_off is None:
        return {}
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    is_64 = struct.unpack_from("<H", data, nt + 24)[0] == 0x20B
    thunk_size = 8 if is_64 else 4
    thunk_fmt = "<Q" if is_64 else "<I"
    ord_flag = (1 << 63) if is_64 else (1 << 31)

    imports = Imports()
    pos = imp_off
    dll_count = 0
    left = MAX_IMPORT_ENTRIES  # Descriptors and thunks to read, whether or not they lead to a name.
    while pos + 20 <= len(data) and dll_count < MAX_DESCRIPTORS and left > 0:
        left -= 1
        orig_first, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", data, pos)
        pos += 20
        if not name_rva and not first_thunk:
            break
        name_off = pe.file_offset(name_rva, 1)
        if name_off is None:
            continue
        dll = data[name_off:name_off + 128].split(b"\x00", 1)[0].decode("ascii", "ignore")
        if not dll:
            continue
        dll_count += 1
        funcs = imports.setdefault(dll, [])
        t_rva = orig_first or first_thunk
        t_off = pe.file_offset(t_rva, thunk_size)
        seen = set(funcs)
        idx = 0
        while t_off is not None and t_off + thunk_size <= len(data) and idx < 0x2000 and left > 0:
            left -= 1
            val = struct.unpack_from(thunk_fmt, data, t_off)[0]
            if not val:
                break
            if val & ord_flag:
                fn = f"Ordinal#{val & 0xFFFF}" if not val & ~(ord_flag | 0xFFFF) else ""
            else:
                h_off = pe.file_offset(val, 3) if val < 0x80000000 else None
                if h_off is None:
                    fn = ""
                else:
                    fn = data[h_off + 2:h_off + 514].split(b"\x00", 1)[0].decode("ascii", "ignore")
            if fn:
                imports.entries.append((dll, fn))
            if fn and fn not in seen:
                seen.add(fn)
                funcs.append(fn)
            t_off += thunk_size
            idx += 1
    return imports


def parse_delay_imports(data, pe):
    """Parse IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT (index 13) for PE32 and PE32+."""
    d_rva, d_size = _pe_data_directory(data, pe, 13)
    if not d_rva or d_size < 32:
        return {}
    d_off = pe.file_offset(d_rva, 32)
    if d_off is None:
        return {}
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    is_64 = struct.unpack_from("<H", data, nt + 24)[0] == 0x20B
    thunk_size = 8 if is_64 else 4
    thunk_fmt = "<Q" if is_64 else "<I"
    ord_flag = (1 << 63) if is_64 else (1 << 31)

    imports = {}
    pos = d_off
    count = 0
    while pos + 32 <= len(data) and count < 128:
        attrs, name_v, _, _, name_tbl_v, _, _, _ = struct.unpack_from("<IIIIIIII", data, pos)
        pos += 32
        if not name_v and not name_tbl_v:
            break
        # attrs & 1 == 1 means RVAs; 0 means VAs (subtract image_base)
        name_rva = name_v if (attrs & 1) else (name_v - pe.image_base)
        tbl_rva = name_tbl_v if (attrs & 1) else (name_tbl_v - pe.image_base)
        if name_rva < 0 or tbl_rva < 0:
            continue
        name_off = pe.file_offset(name_rva, 1)
        if name_off is None:
            continue
        dll = data[name_off:name_off + 128].split(b"\x00", 1)[0].decode("ascii", "ignore")
        if not dll:
            continue
        count += 1
        funcs = imports.setdefault(dll, [])
        seen = set(funcs)
        t_off = pe.file_offset(tbl_rva, thunk_size)
        idx = 0
        while t_off is not None and t_off + thunk_size <= len(data) and idx < 512:
            val = struct.unpack_from(thunk_fmt, data, t_off)[0]
            if not val:
                break
            if val & ord_flag:
                fn = f"Ordinal#{val & 0xFFFF}" if not val & ~(ord_flag | 0xFFFF) else ""
            else:
                hint_rva = val if attrs & 1 else val - pe.image_base
                h_off = pe.file_offset(hint_rva, 3) if 0 <= hint_rva < 0x80000000 else None
                fn = data[h_off + 2:h_off + 514].split(b"\x00", 1)[0].decode("ascii", "ignore") if h_off is not None else ""
            if fn and fn not in seen:
                seen.add(fn)
                funcs.append(fn)
            t_off += thunk_size
            idx += 1
    return imports


MAX_EXPORTS = 1024


def parse_pe_exports(data, pe, max_exports=MAX_EXPORTS):
    """Parse IMAGE_DIRECTORY_ENTRY_EXPORT (index 0)."""
    exp_rva, exp_size = _pe_data_directory(data, pe, 0)
    if not exp_rva or exp_size < 40:
        return None
    exp_off = pe.file_offset(exp_rva, 40)
    if exp_off is None:
        return None
    _, _, _, _, name_rva, ord_base, n_funcs, n_names, fn_rva, nm_rva, ord_rva = struct.unpack_from(
        "<IIHHIIIIIII", data, exp_off
    )
    dll_name = ""
    if name_rva:
        no = pe.file_offset(name_rva, 1)
        if no is not None:
            dll_name = data[no:no + 128].split(b"\x00", 1)[0].decode("ascii", "ignore")

    fn_off = pe.file_offset(fn_rva, 4) if fn_rva and n_funcs else None
    nm_off = pe.file_offset(nm_rva, 4) if nm_rva and n_names else None
    ord_off = pe.file_offset(ord_rva, 2) if ord_rva and n_names else None
    exports = []
    if fn_off is not None and nm_off is not None and ord_off is not None:
        for i in range(min(n_names, max_exports)):
            if nm_off + (i + 1) * 4 > len(data) or ord_off + (i + 1) * 2 > len(data):
                break
            nr = struct.unpack_from("<I", data, nm_off + i * 4)[0]
            oi = struct.unpack_from("<H", data, ord_off + i * 2)[0]
            if oi >= n_funcs or fn_off + (oi + 1) * 4 > len(data):
                continue
            fr = struct.unpack_from("<I", data, fn_off + oi * 4)[0]
            s_off = pe.file_offset(nr, 1)
            nm = data[s_off:s_off + 160].split(b"\x00", 1)[0].decode("ascii", "ignore") if s_off is not None else ""
            if nm:
                exports.append({"name": nm, "ordinal": ord_base + oi, "rva": fr})
    if not dll_name and not exports:
        return None
    return {"dll_name": dll_name, "ordinal_base": ord_base, "total_functions": n_funcs, "exports": exports}


# Exports that COM and the system call for their own reasons. They rarely start anything.
QUIET_EXPORTS = {"DllCanUnloadNow", "DllGetClassObject", "DllMain", "DllUnregisterServer"}
MAX_EXPORT_RUNS = 6


def start_calls(data, pe, peb):
    """What Windows calls to start a file, as (label, RVA, arguments): the TLS callbacks, and then the program itself."""
    attach = pe.image_base, 1, 0  # DLL_PROCESS_ATTACH
    callbacks = [("TLS callback", rva, attach) for rva in parse_tls_callbacks(data, pe)[:8]]
    if not pe.is_dll:
        return callbacks, [("entry point", pe.entry_rva, (peb, 0, 0))]
    return callbacks, [("DllMain", pe.entry_rva, attach)] if pe.entry_rva else []


def exports_to_run(data, pe):
    """Up to MAX_EXPORT_RUNS exported functions of a DLL as (name, RVA), and how many it has.

    Those with a name come first. One that only has a number is named #number, as rundll32 takes it.
    """
    if not pe.is_dll:
        return [], 0
    items = [(item["name"], item["rva"]) for item in (parse_pe_exports(data, pe) or {}).get("exports", ())]
    directory, size = _pe_data_directory(data, pe, 0)
    header = pe.file_offset(directory, 40) if directory and size >= 40 else None
    if header is not None:
        base, count, _, table = struct.unpack_from("<4I", data, header + 16)
        offset = pe.file_offset(table, 4) if table and count else None
        named = {rva for _, rva in items}
        for index in range(min(count, MAX_EXPORTS, (len(data) - offset) // 4) if offset is not None else 0):
            rva = struct.unpack_from("<I", data, offset + 4 * index)[0]
            if rva and rva not in named:
                items.append((f"#{base + index}", rva))
    code = [s for s in pe.sections if s.flags & 0x20000000]
    functions = {rva: name for name, rva in items
                 if name not in QUIET_EXPORTS and not directory <= rva < directory + size  # A forwarder is no code.
                 and any(0 <= rva - s.rva < s.virtual_size for s in code)}
    return [(name, rva) for rva, name in functions.items()][:MAX_EXPORT_RUNS], len(functions)


def _pe32_plus(data):
    nt, = struct.unpack_from("<I", data, 0x3C)
    return struct.unpack_from("<H", data, nt + 24)[0] == 0x20B


def tls_directory(data, pe):
    """The addresses in the TLS directory: start and end of the template, index, callbacks, size of the zero fill."""
    rva, _ = _pe_data_directory(data, pe, 9)  # Windows ignores the size.
    is_64 = _pe32_plus(data)
    offset = pe.file_offset(rva, 40 if is_64 else 24) if rva else None
    return struct.unpack_from("<4QI" if is_64 else "<5I", data, offset) if offset is not None else (0,) * 5


def parse_tls_callbacks(data, pe):
    """Parse IMAGE_DIRECTORY_ENTRY_TLS (index 9) callback RVAs for PE32 and PE32+."""
    cb_va = tls_directory(data, pe)[3]
    if not cb_va or cb_va < pe.image_base:
        return []
    is_64 = _pe32_plus(data)
    ptr_sz = 8 if is_64 else 4
    ptr_fmt = "<Q" if is_64 else "<I"
    cb_off = pe.file_offset(cb_va - pe.image_base, ptr_sz)
    if cb_off is None:
        return []
    out = []
    for i in range(32):
        if cb_off + (i + 1) * ptr_sz > len(data):
            break
        va = struct.unpack_from(ptr_fmt, data, cb_off + i * ptr_sz)[0]
        if not va:
            break
        if va >= pe.image_base:
            out.append(va - pe.image_base)
    return out


def compute_imphash(imports):
    """Compute Mandiant/pefile-compatible MD5 imphash from parsed PE imports."""
    if not imports:
        return None
    tokens = []
    entries = getattr(imports, "entries", None) or ((dll, fn) for dll, funcs in imports.items() for fn in funcs)
    for dll, fn in entries:
        stem = dll.lower()
        for ext in (".dll", ".ocx", ".sys"):
            if stem.endswith(ext):
                stem = stem[:-len(ext)]
                break
        name = function_name(dll, fn)
        if IMPHASH_NAME.fullmatch(name):
            tokens.append(f"{stem}.{name.lower()}")
    if not tokens:
        return None
    return md5(",".join(tokens).encode("ascii", "ignore")).hexdigest()


# Product IDs of the Rich header, as listed by dishather/richprint. Others are shown as numbers.
RICH_PROD_NAMES = {0x01: "Import0", 0x04: "VS6-Linker", 0x0A: "VS6-C", 0x0B: "VS6-C++"}
for release, parts in (
        ("VS2003", {0x0F: "Masm", 0x5A: "Linker", 0x5C: "Export", 0x5D: "Implib", 0x5E: "Cvtres", 0x5F: "C", 0x60: "C++"}),
        ("VS2005", {0x6D: "C", 0x6E: "C++", 0x78: "Linker", 0x7A: "Export", 0x7B: "Implib", 0x7C: "Cvtres", 0x7D: "Masm"}),
        ("VS2008", {0x83: "C", 0x84: "C++", 0x91: "Linker", 0x92: "Export", 0x93: "Implib", 0x94: "Cvtres", 0x95: "Masm"}),
        ("VS2010", {0x9A: "Cvtres", 0x9B: "Export", 0x9C: "Implib", 0x9D: "Linker", 0x9E: "Masm", 0xAA: "C", 0xAB: "C++"}),
        ("VS2012", {0xC9: "Cvtres", 0xCA: "Export", 0xCB: "Implib", 0xCC: "Linker", 0xCD: "Masm", 0xCE: "C", 0xCF: "C++"}),
        ("VS2013", {0xDB: "Cvtres", 0xDC: "Export", 0xDD: "Implib", 0xDE: "Linker", 0xDF: "Masm", 0xE0: "C", 0xE1: "C++"})):
    RICH_PROD_NAMES.update({number: f"{release}-{part}" for number, part in parts.items()})
# Visual Studio 2015 and later share their product IDs. The build number tells them apart.
RICH_MSVC14 = {0xFF: "Cvtres", 0x100: "Export", 0x101: "Implib", 0x102: "Linker", 0x103: "Masm", 0x104: "C", 0x105: "C++",
               0x108: "C LTCG", 0x109: "C++ LTCG"}
MSVC14_BUILDS = ((25000, "VS2015"), (27500, "VS2017"), (30700, "VS2019"), (35500, "VS2022"))


def rich_tool(prod_id, build):
    if prod_id in RICH_MSVC14:
        release = next((name for limit, name in MSVC14_BUILDS if build < limit), "MSVC14")
        return f"{release}-{RICH_MSVC14[prod_id]}"
    return RICH_PROD_NAMES.get(prod_id, f"prod_{prod_id:#x}")


def parse_rich_header(data):
    """Decode MSVC PE Rich Header between DOS stub and PE signature."""
    if len(data) < 0x80 or data[:2] != b"MZ":
        return None
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    if nt <= 0x80 or nt > min(len(data), 0x1000):
        return None
    stub = data[0x40:nt]
    rich_pos = stub.rfind(b"Rich")
    if rich_pos < 16 or rich_pos + 8 > len(stub):
        return None
    xor_key = struct.unpack_from("<I", stub, rich_pos + 4)[0]
    key_b = struct.pack("<I", xor_key)
    dans_enc = bytes(a ^ b for a, b in zip(b"DanS", key_b))
    dans_pos = stub.find(dans_enc, 0, rich_pos)
    if dans_pos < 0 or (rich_pos - dans_pos) % 8 != 0:
        return None
    clear = bytes(stub[i] ^ key_b[(i - dans_pos) & 3] for i in range(dans_pos, rich_pos))
    entries = []
    for off in range(16, len(clear), 8):
        comp_id, count = struct.unpack_from("<II", clear, off)
        if not comp_id and not count:
            continue
        prod_id = (comp_id >> 16) & 0xFFFF
        build = comp_id & 0xFFFF
        entries.append({
            "prod_id": prod_id,
            "tool": rich_tool(prod_id, build),
            "build": build,
            "count": count,
        })
    if not entries:
        return None
    return {
        "xor_key": xor_key,
        "rich_hash": md5(clear).hexdigest(),
        "entries": entries[:32],
    }


CRYPTO_SIGNATURES = (
    ("AES-Sbox", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
    ("AES-InvSbox", bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")),
    ("ChaCha20/Salsa20", b"expand 32-byte k"),
    ("Salsa20-128", b"expand 16-byte k"),
    ("SHA-256-K", bytes.fromhex("982f8a4291443771cf fb c0 b5 a5 db b5 e9".replace(" ", ""))),
    ("SHA-256-IV", bytes.fromhex("67e6096a85ae67bb72f36e3c3af54fa5")),
    ("SHA-1-IV", bytes.fromhex("0123456789abcdeffedcba9876543210")),
    ("MD5-T", bytes.fromhex("78a46ad756b7c7e8db702024eeeec11d")),
    ("CRC32-IEEE", bytes.fromhex("00000000963007772c610eeeba510999")),
    ("CRC32C-Castagnoli", bytes.fromhex("0000000003836bf20606d7e40585bc16")),
    ("Blowfish-P", bytes.fromhex("886a3f24d308a3853198a2e03707344a")),
    ("Zstd-Frame", bytes.fromhex("28b52ffd")),
    ("LZ4-Frame", bytes.fromhex("04224d18")),
)


def scan_crypto_constants(regions, max_items=64):
    """FindCrypt-style pure-Python scan for cryptographic & compression tables."""
    found = []
    seen = set()
    scanned = 0
    for region in regions:
        if scanned >= 32 * 1024 * 1024 or len(found) >= max_items:
            break
        blob = region.data[:min(len(region.data), 32 * 1024 * 1024 - scanned)]
        scanned += len(blob)
        for name, sig in CRYPTO_SIGNATURES:
            if len(found) >= max_items:
                break
            pos = blob.find(sig)
            if pos >= 0:
                key = (name, region.section)
                if key not in seen:
                    seen.add(key)
                    found.append({
                        "algorithm": name,
                        "section": region.section,
                        "rva": region.rva + pos,
                    })
    return found


MAX_RESOURCE_BYTES = 32 * 1024 * 1024
# A tree can name the same directory again and again, so both what is read and what is copied have a limit.
MAX_RESOURCE_ENTRIES = 0x8000
MAX_RESOURCE_TOTAL = 4 * MAX_RESOURCE_BYTES


def resource_items(data, pe, left_out=None):
    """Yield (type, name, language, bytes) for every resource. Predefined types and names are integers.

    left_out collects what a limit kept from being read.
    """
    res_rva, res_size = _pe_data_directory(data, pe, 2)
    if not res_rva or res_size < 16:
        return
    res_base = pe.file_offset(res_rva, 16)
    if res_base is None:
        return
    seen = total = 0
    left_out = set() if left_out is None else left_out

    def read_dir(rel_off):
        nonlocal seen
        pos = res_base + rel_off
        if pos + 16 > len(data):
            return
        named, numbered = struct.unpack_from("<HH", data, pos + 12)
        for cur in range(pos + 16, min(pos + 16 + 8 * (named + numbered), len(data) - 7), 8):
            seen += 1
            if seen > MAX_RESOURCE_ENTRIES:
                left_out.add(f"Only {MAX_RESOURCE_ENTRIES} entries of the resource tree were read.")
                return
            label, target = struct.unpack_from("<II", data, cur)
            if label & 0x80000000:
                at = res_base + (label & 0x7FFFFFFF)
                size = struct.unpack_from("<H", data, at)[0] if at + 2 <= len(data) else 0
                label = data[at + 2:at + 2 + min(size, 64) * 2].decode("utf-16le", "ignore") or f"name_{label & 0x7FFFFFFF}"
            yield label, bool(target & 0x80000000), target & 0x7FFFFFFF

    for type_id, is_dir, types in read_dir(0):
        for name, named_dir, languages in read_dir(types) if is_dir else ():
            for language, deeper, entry in read_dir(languages) if named_dir else ():
                if deeper or res_base + entry + 16 > len(data):
                    continue
                rva, size = struct.unpack_from("<II", data, res_base + entry)
                offset = pe.file_offset(rva, size) if size else None
                if offset is None:
                    continue
                if size > MAX_RESOURCE_BYTES:
                    left_out.add(f"Resources over {MAX_RESOURCE_BYTES >> 20} MiB were not read.")
                elif total + size > MAX_RESOURCE_TOTAL:
                    left_out.add(f"Resources after the first {MAX_RESOURCE_TOTAL >> 20} MiB were not read.")
                else:
                    total += size
                    yield type_id, name, language, data[offset:offset + size]


def custom_resource(type_id):
    """Whether a program defines the format of this resource itself."""
    return isinstance(type_id, str) or type_id == 10 or type_id > 24


def parse_pe_resources(data, pe, stage=None, limit=MAX_RESOURCE_BYTES, save=None):
    """Read the manifest, and list the resources a program defines itself. Saves up to limit bytes into stage."""
    manifest_info = None
    rcdata_items = []
    rcdata_bytes = 0
    left_out = set()

    for type_id, item_id, language, blob in resource_items(data, pe, left_out):
        if type_id == 24 and manifest_info is None:
            execution = {}
            if len(blob) <= 1024 * 1024 and b"<!DOCTYPE" not in blob.replace(b"\0", b""):
                try:
                    root = ElementTree.fromstring(blob)
                    execution = next((tag.attrib for tag in root.iter()
                                      if str(tag.tag).rpartition("}")[2] == "requestedExecutionLevel"), {})
                except (ElementTree.ParseError, LookupError, ValueError):
                    pass
            manifest_info = {
                "uac_level": execution.get("level"),
                "ui_access": execution.get("uiAccess"),
                "size": len(blob),
            }
            if save is not None:
                manifest_info.update(save("resources/manifest.xml", blob))
            elif stage is not None:
                m_path = stage / "resources" / "manifest.xml"
                m_path.parent.mkdir(parents=True, exist_ok=True)
                m_path.write_bytes(blob)
                manifest_info["path"] = "resources/manifest.xml"
        elif custom_resource(type_id) and len(blob) >= 64:
            if len(rcdata_items) >= 32 or rcdata_bytes + len(blob) > min(limit, MAX_RESOURCE_BYTES):
                left_out.add("Some of the program's own resources were not saved: there are too many or too large ones.")
                continue
            safe_id = re.sub(r"[^A-Za-z0-9._-]", "_", str(item_id))[:48] or "blob"
            rec = {
                "id": str(item_id), "type": "RT_RCDATA" if type_id == 10 else str(type_id),
                "language": language,
                "size": len(blob),
                "sha256": sha256(blob).hexdigest(),
                "format": detect_format(blob),
            }
            rel = f"resources/rcdata-{len(rcdata_items):02d}-{safe_id}.bin"
            if save is not None:
                rec.update(save(rel, blob))
            elif stage is not None:
                p = stage / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(blob)
                rec["path"] = rel
            rcdata_items.append(rec)
            rcdata_bytes += len(blob)

    out = {}
    if manifest_info:
        out["manifest"] = manifest_info
    if rcdata_items:
        out["rcdata"] = rcdata_items
    if left_out:
        out["left_out"] = sorted(left_out)
    return out


def _extract_asn1_oid_strings(der, oid_bytes):
    """Tiny pure-Python fallback to pull UTF8String/PrintableString values following an ASN.1 OID."""
    vals = []
    pos = 0
    while True:
        idx = der.find(oid_bytes, pos)
        if idx < 0:
            break
        pos = idx + len(oid_bytes)
        if pos + 2 > len(der):
            break
        tag = der[pos]
        if tag in (0x0C, 0x13, 0x14, 0x16, 0x1E):  # UTF8, Printable, T61, IA5, BMP
            ln = der[pos + 1]
            start = pos + 2
            if ln & 0x80:
                nbytes = ln & 0x7F
                if nbytes == 0 or nbytes > 2 or start + nbytes > len(der):
                    continue
                ln = int.from_bytes(der[start:start + nbytes], "big")
                start += nbytes
            if start + ln <= len(der) and 1 <= ln <= 160:
                raw = der[start:start + ln]
                text = raw.decode("utf-16be" if tag == 0x1E else "utf-8", "ignore").strip()
                if text and text not in vals:
                    vals.append(text)
    return vals


def inspect_authenticode(blob, pe):
    """Extract Authenticode signer CN / issuer / validity from IMAGE_DIRECTORY_ENTRY_SECURITY."""
    blob = bytes(blob)
    cert_off, cert_size = _pe_data_directory(blob, pe, 4)
    if not cert_off or cert_size < 16 or cert_off + cert_size > len(blob):
        return None
    dw_len, w_rev, w_type = struct.unpack_from("<IHH", blob, cert_off)
    if dw_len < 16 or cert_off + dw_len > len(blob):
        dw_len = cert_size
    pkcs7 = blob[cert_off + 8:cert_off + dw_len]
    if not pkcs7 or pkcs7[0] != 0x30:
        return None

    info = {"revision": w_rev, "type": w_type, "size": dw_len, "certificates": []}
    openssl = shutil.which("openssl")
    if openssl:
        try:
            proc = subprocess.run(
                [openssl, "pkcs7", "-inform", "DER", "-print_certs", "-text", "-noout"],
                input=pkcs7, capture_output=True, timeout=5, check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                txt = proc.stdout.decode("utf-8", "replace")
                blocks = txt.split("Certificate:")[1:]
                for blk in blocks[:8]:
                    subj_m = re.search(r"Subject:\s*(.+)", blk)
                    iss_m = re.search(r"Issuer:\s*(.+)", blk)
                    nb_m = re.search(r"Not Before\s*:\s*(.+)", blk)
                    na_m = re.search(r"Not After\s*:\s*(.+)", blk)
                    subj = subj_m.group(1).strip() if subj_m else ""
                    iss = iss_m.group(1).strip() if iss_m else ""
                    cn_m = re.search(r"CN\s*=\s*([^,/\n]+)", subj)
                    info["certificates"].append({
                        "cn": cn_m.group(1).strip() if cn_m else subj[:80],
                        "subject": subj,
                        "issuer": iss,
                        "not_before": nb_m.group(1).strip() if nb_m else None,
                        "not_after": na_m.group(1).strip() if na_m else None,
                    })
        except (OSError, subprocess.SubprocessError):
            pass

    if not info["certificates"]:
        # Pure-Python ASN.1 OID fallback (2.5.4.3 CommonName, 2.5.4.10 Organization)
        cns = _extract_asn1_oid_strings(pkcs7, b"\x06\x03\x55\x04\x03")
        orgs = _extract_asn1_oid_strings(pkcs7, b"\x06\x03\x55\x04\x0a")
        for cn in cns[:8]:
            info["certificates"].append({"cn": cn, "subject": cn, "issuer": None, "not_before": None, "not_after": None})
        if orgs:
            info["organizations"] = orgs[:8]

    if info["certificates"]:
        # Prefer the leaf code-signing certificate over CA / timestamping authorities
        issuers = {c.get("issuer") for c in info["certificates"] if c.get("issuer")}
        ca_words = ("authority", "root", "ca", "timestamp", "time stamping", "verisign", "digicert", "symantec", "globalsign", "sectigo")
        leaf = next(
            (c for c in info["certificates"]
             if c.get("subject") not in issuers and not any(w in (c.get("cn") or "").lower() for w in ca_words)),
            None,
        ) or next(
            (c for c in info["certificates"] if c.get("subject") not in issuers),
            info["certificates"][0],
        )
        info["signer_cn"] = leaf["cn"]
    return info


def _is_printable_ascii(buf):
    return bool(buf) and all(0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D) for b in buf)


def _decode_chunk_ascii(raw8):
    stripped = raw8.rstrip(b"\x00")
    if not stripped or len(stripped) < 2:
        return None
    if not _is_printable_ascii(stripped):
        return None
    return stripped.decode("ascii")


def recover_stack_and_xorstr_strings(regions, max_items=256):
    """Static recovery of inline movabs-XOR (xorstr) strings and plain ASCII stack strings."""
    found = []
    seen = set()
    scanned = 0
    movabs_re = re.compile(rb"[\x48\x49][\xb8-\xbf](.{8})", re.DOTALL)
    stack_dword_re = re.compile(rb"\xc7(?:\x44\x24(.)|\x45(.))(.{4})", re.DOTALL)
    stack_byte_re = re.compile(rb"\xc6(?:\x44\x24(.)|\x45(.))(.)", re.DOTALL)

    for region in regions:
        if scanned >= 16 * 1024 * 1024 or len(found) >= max_items:
            break
        blob = region.data[:min(len(region.data), 16 * 1024 * 1024 - scanned)]
        scanned += len(blob)

        # Pass A: Inline movabs + 64-bit XOR (JM_XORSTR / bswap+xorps patterns)
        hits = [(m.start(), struct.unpack("<Q", m.group(1))[0]) for m in movabs_re.finditer(blob)]
        clusters = []
        cur = []
        for off, val in hits:
            if not cur or off - cur[-1][0] <= 64:
                cur.append((off, val))
            else:
                if len(cur) >= 2:
                    clusters.append(cur)
                cur = [(off, val)]
        if len(cur) >= 2:
            clusters.append(cur)

        for cluster in clusters:
            if len(found) >= max_items:
                break
            vals = [v for _, v in cluster]
            start_off = cluster[0][0]
            # Try adjacent pairs (ct, key) and split halves (ct[0..k-1], key[0..k-1])
            n = len(vals)
            best = None
            if n >= 2 and n % 2 == 0:
                half = n // 2
                for mode in ("interleaved", "split", "bswap-split"):
                    parts = []
                    ok = True
                    for i in range(half):
                        if mode == "interleaved":
                            ct, key = vals[2 * i], vals[2 * i + 1]
                            x = (ct ^ key).to_bytes(8, "little")
                        elif mode == "split":
                            ct, key = vals[i], vals[half + i]
                            x = (ct ^ key).to_bytes(8, "little")
                        else:
                            ct = int.from_bytes(vals[i].to_bytes(8, "little"), "big")
                            key = vals[half + i]
                            x = (ct ^ key).to_bytes(8, "little")
                        dec = _decode_chunk_ascii(x)
                        if dec is None:
                            ok = False
                            break
                        parts.append(dec)
                    if ok:
                        s = "".join(parts).strip()
                        if len(s) >= 5 and len(set(s)) >= 3 and any(c.isalnum() for c in s):
                            best = (mode, s)
                            break
            if best:
                method, s = best
                key_dedup = (region.section, s)
                if key_dedup not in seen:
                    seen.add(key_dedup)
                    found.append({
                        "section": region.section,
                        "rva": region.rva + start_off,
                        "method": f"xorstr-{method}",
                        "value": s[:200],
                    })

        # Pass B: Plain ASCII stack-string builders (mov dword/byte ptr [rsp/rbp+disp], imm)
        for regex, stride, tag in ((stack_dword_re, 4, "stack-dword"), (stack_byte_re, 1, "stack-byte")):
            writes = []
            for m in regex.finditer(blob):
                disp_b = m.group(1) if m.group(1) is not None else m.group(2)
                disp = struct.unpack("<b", disp_b)[0]
                imm = m.group(3)
                if _is_printable_ascii(imm.rstrip(b"\x00")):
                    writes.append((m.start(), disp, imm))
            i = 0
            while i < len(writes) and len(found) < max_items:
                run = [writes[i]]
                j = i + 1
                while j < len(writes) and writes[j][0] - run[-1][0] <= 16 and writes[j][1] == run[-1][1] + stride:
                    run.append(writes[j])
                    j += 1
                raw = b"".join(w[2] for w in run).rstrip(b"\x00")
                if len(raw) >= 5 and _is_printable_ascii(raw):
                    s = raw.decode("ascii").strip()
                    if len(s) >= 5 and len(set(s)) >= 3 and any(c.isalpha() for c in s) and (region.section, s) not in seen:
                        seen.add((region.section, s))
                        found.append({
                            "section": region.section,
                            "rva": region.rva + run[0][0],
                            "method": tag,
                            "value": s[:200],
                        })
                i = j
    return found


def inspect_driver_pe(blob, pe, digest):
    """Extract kernel driver metadata, Authenticode signer info, and check known BYOVD families."""
    blob = bytes(blob)
    nt = struct.unpack_from("<I", blob, 0x3C)[0]
    timestamp = struct.unpack_from("<I", blob, nt + 8)[0]
    try:
        compiled_utc = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        compiled_utc = None
    version_info = extract_version_strings(blob)
    auth = inspect_authenticode(blob, pe) if pe.certificate_size else None
    pdbs = sorted({
        m.group(1).decode("utf-8", "replace")
        for m in PDB_RE.finditer(blob)
        if all(32 <= b < 127 for b in m.group(1))
    })[:8]
    devices = sorted({
        m.group(0).decode("ascii", "ignore") for m in DEVICE_RE.finditer(blob)
    } | {
        m.group(0).decode("utf-16le", "ignore") for m in DEVICE_WIDE_RE.finditer(blob)
    })[:16]

    byovd_match = None
    if digest in KNOWN_BYOVD_SHA256:
        byovd_match = {"confidence": "exact-sha256", **KNOWN_BYOVD_SHA256[digest]}
    else:
        haystack = " ".join([
            *version_info.values(), *pdbs, *devices,
        ]).lower()
        for family_id, needles, label in KNOWN_BYOVD_MARKERS:
            if any(needle in haystack for needle in needles):
                byovd_match = {"confidence": "heuristic-metadata", "family": label, "id": family_id}
                break

    return {
        "sha256": digest,
        "size": len(blob),
        "timestamp": timestamp,
        "compiled_utc": compiled_utc,
        "signed": bool(pe.certificate_size),
        "certificate_size": pe.certificate_size,
        "authenticode": auth,
        "version_info": version_info,
        "pdbs": pdbs,
        "devices": devices,
        "known_byovd": byovd_match,
    }


def found_urls(blob, budget=None):
    """The addresses in a region that tell something. A crafted one can hold a million that do not."""
    for pattern, codec in ((URL_RE, "ascii"), (URL_WIDE_RE, "utf-16le")):
        seen = set()
        for match in pattern.finditer(blob):
            if budget is not None and not budget.spend():
                return
            raw = match.group()
            if raw in seen:
                continue
            seen.add(raw)
            for url in clean_urls(raw.decode(codec, "ignore").rstrip(".,;\"')]>")):
                if not any(noise in url.lower() for noise in NOISY_URL_DOMAINS):
                    yield url.rstrip(".,;\"')]>")


def extract_iocs(regions, xor_keys=(), budget=None):
    """Extract bounded URL, IPv4, device, registry, PDB, and optional XOR-decoded string IOCs.

    incomplete names the kinds of which the file can hold more.
    """
    found, cut = {kind: {} for kind in ("urls", "ipv4", "devices", "registry", "pdbs", "xor_iocs")}, set()

    def keep(kind, items, limit=MAX_IOC_ITEMS):
        for key, item in items:
            if key not in found[kind]:
                if len(found[kind]) >= limit:
                    cut.add(kind)
                    break
                found[kind][key] = item

    def texts(pattern, codec="ascii"):
        for match in pattern.finditer(blob):
            text = match.group().decode(codec, "ignore").strip()
            yield text, text

    def addresses():
        for match in IPV4_RE.finditer(blob):
            ip = match.group().decode("ascii")
            if int(ip.split(".", 1)[0]) in (0, 255) or ip.startswith(OID_PREFIXES):
                continue
            # Skip obvious 4-part software versions preceded by 'v' or 'version'
            before = blob[max(0, match.start() - 12):match.start()].lower()
            if b"ver" not in before and not before.endswith(b"v"):
                yield ip, ip

    def debug_files():
        for match in PDB_RE.finditer(blob):
            if all(32 <= byte < 127 for byte in match.group(1)):
                path = match.group(1).decode("ascii")
                yield path, path

    def hidden(key):
        decoded = blob[:MAX_XOR_SCAN].translate(bytes(byte ^ key for byte in range(256)))
        for pattern in (URL_RE, DEVICE_RE, REG_RE):
            for match in pattern.finditer(decoded):
                values = [match.group().decode("ascii", "ignore")]
                if pattern is URL_RE:
                    values = clean_urls(values[0])[:1]
                for value in values:
                    rva = region.rva + match.start()
                    yield (key, rva, value), {"xor_key": key, "section": region.section, "rva": rva, "value": value}

    scanned = 0
    for region in regions:
        blob = region.data[:MAX_SCAN_BYTES - scanned]
        scanned += len(blob)
        urls = found_urls(blob, budget)
        keep("urls", ((url, url) for url in (urls if budget is None else budget.timed(urls))))
        keep("ipv4", addresses())
        keep("devices", chain(texts(DEVICE_RE), texts(DEVICE_WIDE_RE, "utf-16le")))
        keep("registry", chain(texts(REG_RE), texts(REG_WIDE_RE, "utf-16le")))
        keep("pdbs", debug_files(), 32)
        for key in filter(None, xor_keys):
            keep("xor_iocs", hidden(key), 64)
            if len(blob) > MAX_XOR_SCAN:
                cut.add("xor_iocs")
        if len(blob) < len(region.data):
            cut |= found.keys()
            break
    if budget is not None and budget.exhausted:
        cut.add("urls")
    return {**{kind: list(items.values()) if kind == "xor_iocs" else sorted(items) for kind, items in found.items()},
            **({"incomplete": sorted(cut)} if cut else {})}


def clear_mapped_certificate(view):
    # The Authenticode directory uses file offsets from the original file.
    nt = struct.unpack_from("<I", view, 0x3C)[0]
    opt = nt + 24
    optional_size = struct.unpack_from("<H", view, nt + 20)[0]
    directory = 112 if struct.unpack_from("<H", view, opt)[0] == 0x20B else 96
    if optional_size >= directory + 40:
        struct.pack_into("<II", view, opt + directory + 32, 0, 0)


def rebuild_pe_image(mapped_bytes, pe, oep_rva=None):
    """Align a mapped PE memory dump so PointerToRawData == VirtualAddress for IDA/Ghidra."""
    buf = bytearray(mapped_bytes)
    if len(buf) < pe.headers_size or buf[:2] != b"MZ":
        raise ValueError("Mapped dump is missing a valid DOS header")
    nt = struct.unpack_from("<I", buf, 0x3C)[0]
    count = struct.unpack_from("<H", buf, nt + 6)[0]
    opt_size = struct.unpack_from("<H", buf, nt + 20)[0]
    opt = nt + 24
    sec_table = opt + opt_size

    if oep_rva is not None and 0 < oep_rva < len(buf):
        struct.pack_into("<I", buf, opt + 16, oep_rva)
    sec_align = struct.unpack_from("<I", buf, opt + 32)[0]
    if 0 < sec_align <= 0x10000:
        struct.pack_into("<I", buf, opt + 36, sec_align)
    struct.pack_into("<I", buf, opt + 64, 0)          # Clear CheckSum
    clear_mapped_certificate(buf)

    for idx in range(count):
        off = sec_table + idx * 40
        vsize, va, _, _ = struct.unpack_from("<IIII", buf, off + 8)
        if idx + 1 < count:
            next_va = struct.unpack_from("<I", buf, sec_table + (idx + 1) * 40 + 12)[0]
            raw_size = max(0, next_va - va)
        else:
            raw_size = max(0, len(buf) - va)
        struct.pack_into("<II", buf, off + 16, raw_size, va)
    return bytes(buf)


def export_re_scripts(stage, report, save=None):
    """Emit ready-to-run IDAPython and Ghidra Python scripts annotating recovered findings."""
    ann_dir = stage / "annotations"
    image = report.get("image") or {}
    base = image.get("image_base", 0x140000000)
    analysis = report.get("analysis_image") or {}
    unknown = ((report.get("rebuilt_pe") or {}).get("entry_unknown") or
               analysis.get("origin") == "unicorn" and not any(
                   item["backend"] == "unicorn" and item.get("oep_rva") is not None for item in report.get("backends", ())))
    oep_rva = analysis.get("entry_rva") if not unknown and analysis.get("origin") in ("unicorn", "vmpunpack") else None
    oep_va = base + oep_rva if oep_rva else 0

    comments = []
    if oep_va:
        comments.append((oep_va, f"Recovered Entry Point (OEP RVA {oep_rva:#x})"))
    elif rva := image.get("entry_rva"):
        comments.append((base + rva, f"Input Entry Point (RVA {rva:#x})"))
    for item in report.get("embedded_pe", ()):
        rva = item.get("rva")
        if rva is not None:
            xor_key = item.get("xor_key") or 0
            label = f"Embedded PE ({item.get('size')} B, sha256={item.get('sha256', '')[:12]}, xor={xor_key:#x})"
            comments.append((base + rva, label))
    for item in report.get("qml", ()):
        rva = item.get("rva")
        if rva is not None:
            comments.append((base + rva, f"Embedded QML ({item.get('encoding')}, {item.get('path')})"))
    for item in (report.get("iocs") or {}).get("xor_iocs", ()):
        rva = item.get("rva")
        if rva is not None:
            comments.append((base + rva, f"XOR {item['xor_key']:#x}: {item['value']}"))
    for item in report.get("recovered_strings", ())[:128]:
        rva = item.get("rva")
        if rva is not None:
            comments.append((base + rva, f"[{item.get('method', 'str')}] {item.get('value', '')}"))
    for item in report.get("crypto_constants", ())[:64]:
        rva = item.get("rva")
        if rva is not None:
            comments.append((base + rva, f"[FindCrypt] {item['algorithm']}"))
    for idx, rva in enumerate(report.get("tls_callbacks", ())[:16]):
        comments.append((base + rva, f"TLS Callback #{idx} (RVA {rva:#x})"))
    for exp in ((report.get("exports") or {}).get("exports") or ())[:128]:
        comments.append((base + exp["rva"], f"Export #{exp['ordinal']}: {exp['name']}"))

    ida_lines = [
        "# Auto-generated by Peelback for IDA Pro (File -> Script file...)",
        "import ida_bytes, ida_name, ida_auto",
        "",
        f"IMAGE_BASE = {base:#x}",
        f"OEP_VA = {oep_va:#x}",
        "if OEP_VA:",
        "    ida_name.set_name(OEP_VA, 'recovered_OEP', ida_name.SN_NOWARN)",
        "",
        f"COMMENTS = {json.dumps(comments, indent=2)}",
        "for va, text in COMMENTS:",
        "    ida_bytes.set_cmt(va, text, 0)",
        "ida_auto.auto_wait()",
        "print(f'[Peelback] Applied {len(COMMENTS)} annotations')",
        "",
    ]
    ghidra_lines = [
        "# Auto-generated by Peelback for Ghidra (Script Manager -> Run Python)",
        "from ghidra.program.model.listing import CodeUnit",
        "from ghidra.program.model.symbol import SourceType",
        "",
        f"OEP_VA = {oep_va:#x}",
        f"COMMENTS = {json.dumps(comments, indent=2)}",
        "addr_factory = currentProgram.getAddressFactory().getDefaultAddressSpace()",
        "listing = currentProgram.getListing()",
        "if OEP_VA:",
        "    createLabel(addr_factory.getAddress(OEP_VA), 'recovered_OEP', True)",
        "for va, text in COMMENTS:",
        "    addr = addr_factory.getAddress(va)",
        "    listing.setComment(addr, CodeUnit.EOL_COMMENT, text)",
        "print('[Peelback] Applied %d annotations' % len(COMMENTS))",
        "",
    ]
    out = []
    for fname, content in (("apply_ida.py", "\n".join(ida_lines)), ("apply_ghidra.py", "\n".join(ghidra_lines))):
        data = content.encode("utf-8")
        if save is not None:
            out.append(save(f"annotations/{fname}", data))
        else:
            ann_dir.mkdir(parents=True, exist_ok=True)
            (ann_dir / fname).write_bytes(data)
            out.append({"path": f"annotations/{fname}", "size": len(data), "sha256": sha256(data).hexdigest()})
    return out


def _clean(value, limit):
    """A value from the analyzed file as one line without control or direction characters."""
    text = str(value)
    text = "".join(" " if c in "\r\n\t\v\f\x85\u2028\u2029" else
                   "?" if unicodedata.category(c) in ("Cc", "Cf") else c for c in text[:limit + 1])
    return text[:limit] + "..." if len(text) > limit else text


def _text(value, limit=500):
    """A value from the file in running text, where it cannot start a code span, a link, a tag or a table cell."""
    return re.sub(r"([`\[\]<>|#])", r"\\\1", re.sub(r"\\(?=\W|$)", r"\\\\", _clean(value, limit)))


def _code(value, limit=200):
    """A value from the file as a code span that it cannot leave."""
    return f"`{_clean(value, limit).replace('`', chr(39)) or ' '}`"


def _cell(value):
    """A code span or text from the helpers above, as a table cell."""
    return value.replace("|", r"\|") if value.startswith("`") else value


def reservations(report):
    """What limits the result for one file, a sentence each. summary.md and the MCP summary give the same ones,
    and the review page says the same in its own words."""
    said = []
    layers = report.get("layers") or ()
    by_id = {layer.get("id"): layer for layer in layers}
    final = report.get("final_result") or {}
    own = by_id.get(final.get("layer")) or {}
    analyzed = by_id.get(final.get("analysis_layer", final.get("layer"))) or {}
    rebuilt = report.get("rebuilt_pe") or {}
    extraction = report.get("extraction") or {}
    quality = report.get("reconstruction_quality") or {}
    unicorn = next((item for item in report.get("backends") or () if item.get("backend") == "unicorn"), {})
    if report.get("status") == "invalid":
        said.append(f"The file starts like a Windows program, but Peelback cannot read it: {report.get('error') or 'unknown reason'}. "
                    "If it was downloaded, the download may be incomplete.")
    elif report.get("error") or "blocked" in (report.get("status"), extraction.get("status")):
        reason = report.get("error") or extraction.get("reason") or (layers[0].get("reason") if layers else None)
        said.append(f"Unpacking stopped: {reason or 'Peelback could not finish this file'}")
    locks = {layer.get("locked") for layer in layers}
    if "password" in locks:
        said.append("Peelback could not open some archive members without the correct password.")
    elif "unsupported" in locks:
        said.append("Peelback cannot read this type of password protection.")
    saved = final.get("retained") is not False
    if not saved:
        said.append("Peelback reached a program inside this file, but it did not fit in the output limit.")
    if final.get("not_emulated"):
        said.append("An emulation time limit was reached before the innermost program could run. It may still be packed.")
    elif final.get("appended_omitted") or final.get("status") == "partial" and analyzed.get("result"):
        said.append("Peelback reached the program inside this file but could not recover all of it.")
    elif (final.get("reason") or analyzed.get("reason")) == "The unpacked program did not fit in the output limit":
        said.append("Peelback analyzed the innermost program, but its rebuild did not fit in the output limit.")
    elif final.get("status") == "extracted":
        said.append("Peelback saved the innermost program but did not analyze it." if saved else
                    "Peelback did not analyze the innermost program.")
    elif final.get("status") == "partial":
        said.append("Peelback could not finish analyzing the innermost program. It may be packed.")
    if final.get("still_packed"):
        said.append("The innermost program shows signs of packing that Peelback could not remove.")
    elif report.get("still_packed"):
        said.append("The file shows signs of packing that Peelback could not remove.")
    if final.get("depth_limit") or report.get("depth_limit") or any(layer.get("depth_limit") for layer in layers):
        said.append("There are more programs inside than the nesting limit allows. Save them and unpack them on their own.")
    if final.get("entry_unknown") or not final and rebuilt.get("entry_unknown"):
        said.append("Peelback did not find where the original program starts, so the file still begins in the code of the packer.")
    if own.get("run") == "scheduled" and own.get("origin") != "unpacked executable, opened again":
        said.append("The innermost program is set to run later. Peelback did not see it run.")
    elif final and report.get("status") == "payload-extracted" and own.get("run") != "started" and not final.get("uncertain"):
        said.append("Peelback saved the innermost program but did not see the loader start it." if saved else
                    "Peelback did not see the loader start the innermost program.")
    if final.get("dll"):
        said.append("The innermost program is a DLL, so it runs inside another program and does not start by itself.")
    if report.get("rebuild_omitted"):
        said.append("The rebuilt program did not fit in the output limit.")
    if report.get("rebuild_incomplete"):
        said.append("The emulator did not finish rebuilding the program.")
    if omitted := final.get("appended_omitted") or rebuilt.get("appended_omitted"):
        said.append(f"The rebuilt file is missing {omitted} appended bytes because of the output limit.")
    if gaps := report.get("sections_without_file_data"):
        names = ", ".join(str(gap.get("section") or "unnamed") for gap in gaps[:16])
        said.append(f"Peelback could not recover the data of {len(gaps)} section(s): {names}")
    if (quality.get("imports") or {}).get("complete") is False:
        said.append("Some links to Windows libraries are missing.")
    said += (report.get("resources") or {}).get("left_out", ())
    if report.get("transport_limited"):
        said.append("The full results exceeded the output limit. This report lists the results that fit.")
    if any(layer.get("pe_report_omitted") for layer in layers):
        said.append("Reports on some programs inside did not fit, so what those are and did is not listed.")
    if any(item.get("emulator_stopped") for item in (report, *layers)) or unicorn.get("emulator_error") or (
            unicorn.get("status") == "failed" and unicorn.get("error")):
        said.append("The emulator stopped early with an error, so more may be hidden.")
    # Where nothing was recovered, how far the emulator got is all that speaks for the file.
    if not final and not rebuilt:
        code = unicorn.get("exit_code")
        ended = {"time": "The program was still running at the time limit, so its later steps are unknown.",
                 "settled": "Peelback stopped the program a few seconds after it released a payload or seemed to reach its "
                            "original code, so its later steps are unknown.",
                 "crash": "The program crashed in the emulator, so its later steps are unknown.",
                 "waiting": "The program ended up waiting for input or for another program.",
                 "exit": code and f"The program ended itself with exit code {hex(code) if code > 0xFFFF else code}, "
                                  "which often means an error."}.get(unicorn.get("ended"))
        if ended:
            said.append(ended)
        if run := unicorn.get("exports_run"):
            total = unicorn.get("exports_total")
            said.append(f"Peelback called {run} of the {total} functions this library exports." if total else
                        f"Peelback called {run} exported function{'s' if run != 1 else ''}.")
        if unicorn.get("status") == "skipped" and unicorn.get("reason"):
            said.append(f"Peelback skipped emulation. {unicorn['reason']}")
        elif unicorn.get("status") == "no-results" and not unicorn.get("arch"):
            said.append(f"Peelback could not run this file in its emulator: {unicorn.get('reason') or 'unknown reason'}")
    if not said and "partial" in (report.get("status"), extraction.get("status")):
        said.append("Not all of the contents could be recovered.")
    return said


def _saved(item):
    return _code(item.get("path"), 500) + (", not saved" if item.get("retained") is False else "")


def _describe_program(report, read_report):
    """What the program on offer is, did and can do. The outer file is no stand-in for one inside without a report."""
    final = report.get("final_result") or {}
    layer = next((layer for layer in report.get("layers") or ()
                  if layer["id"] == final.get("analysis_layer", final.get("layer"))), {})
    if layer.get("parent") is None:
        program = report
    else:
        program = read_report(layer["pe_report"]) if layer.get("pe_report") and read_report else {}
    lines = []
    if program is not report and report.get("about") and report["format"] in SOURCE_FORMATS:
        lines += ["", f"## What {_code(report['input']['name'])} is", "", " ".join(map(_text, report["about"]["text"]))]
    if program.get("about"):
        # Peelback names what it restores itself, and that name says nothing.
        name = layer["name"] if program is not report else report["input"]["name"]
        name = "the unpacked program" if re.fullmatch(r"(?:rebuilt|unpacked)\.\w+", name) else _code(name)
        lines += ["", f"## What {name} is", "",
                  " ".join(map(_text, program["about"]["text"]))]
    paths = dict.fromkeys(layer["pe_report"] for layer in report.get("layers") or () if layer.get("pe_report") and read_report)
    done = [item for item in (report, *map(read_report, paths)) if item.get("actions")]
    for read in (True, False):
        some = [item for item in done if (item.get("format") in SOURCE_FORMATS) is read]
        if not some:
            continue
        lines += ["", "## What the code does", "", "Files, the network and other programs were only stand-ins here, so nothing of this happened. \"May\" means that it "
                  "depends on something Peelback does not know, or that nothing in the code starts it."] if read else [
                  "", "## What it did in the emulator"]
        # An unpacked program that was opened again repeats itself.
        blocks = {}
        for item in some:
            rows = [f"- {action['what']}: {_code(action['detail'], 500)}" for action in item["actions"][:100]]
            if len(item["actions"]) > 100:
                rows.append(f"- {len(item['actions']) - 100} more are listed in its report.json.")
            blocks.setdefault(tuple(rows), {})[_code(item["input"]["name"])] = None
        for rows, names in blocks.items():
            lines += ["", f"{', '.join(names)}:", "", *rows]
    able = [area for area in program.get("capabilities") or () if area.get("abilities")]
    if able:
        named = "libraries and functions that the code names" if program["format"] in SOURCE_FORMATS else \
            "Windows functions that the program links to"
        lines += ["", "## What it can do", "", f"This comes from the {named}. It does not prove that the program does any of it.", ""]
        lines += [f"- **{area['area']}** ({area['count']} function{'s' * (area['count'] != 1)}): "
                  f"{', '.join(item['can'] for item in area['abilities'])}" for area in able]
    if program.get("contents"):
        parts = (program.get("rebuilt_pe") or {}).get("contents") or program["contents"]
        total = sum(part["size"] for part in parts)
        lines += ["", "## What the file is made of", "", "| Part | Size | Share |", "| --- | --- | --- |"]
        for part in parts:
            share = 100 * part["size"] / total
            lines.append(f"| {part['kind']} | {part['size']:,} bytes | {f'{share:.0f}%' if share >= 1 else 'under 1%'} |")
    return lines + [""] if lines else lines


def render_summary_markdown(report, read_report=None):
    """Build a concise, readable summary.md alongside report.json.

    read_report opens the report of a program further inside, whose warnings belong here too.
    """
    from unpack_score import LEVEL_WORDS

    inner_warnings = [f"{layer['name']}: {warning}" for layer in report.get("layers") or () if layer.get("pe_report")
                      for warning in read_report(layer["pe_report"])["warnings"]] if read_report else ()
    lines = ["# Peelback Triage Summary", ""]
    if score := report.get("score"):
        lines += [f"## How suspicious this looks: {score['value']} of 100, {LEVEL_WORDS[score['level']]}", "", score["text"], ""]
        for reason in score["reasons"]:
            detail = f" ({_code(reason['detail'])})" if reason["detail"] else ""
            unit = "point" if reason["points"] == 1 else "points"
            lines.append(f"- {reason['what']}{detail}. {reason['points']} {unit}.")
        if score["reasons"]:
            lines.append("")
        if score.get("limit"):
            lines += [score["limit"], ""]
    if report.get("format") == "batch" and "items" in report:  # A whole folder. A batch file has the same format name.
        lines.append(f"- **Batch root:** {_code(report['input']['path'], 500)} ({report['total_files']} files)")
        lines += [f"- **Note:** {_text(warning)}" for warning in report.get("warnings", ())]
        lines.append("")
        lines.append("| File | Format | Status | Drivers / BYOVD | Report |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in report.get("items", ()):
            byovd = ", ".join(item.get("byovd_flags", ())) or "none"
            cells = (_code(item["name"]), _code(item["format"]), _code(item["status"]), _text(byovd), _code(item["report"]))
            lines.append("| " + " | ".join(map(_cell, cells)) + " |")
        lines.append("")
        return "\n".join(lines)

    inp = report.get("input") or {}
    lines.append(f"- **Input:** {_code(inp.get('name', '?'))} ({inp.get('size', 0):,} bytes)")
    lines.append(f"- **SHA-256:** {_code(inp.get('sha256', '?'))}")
    lines.append(f"- **Format:** {_code(report.get('format', '?'))} | **Status:** {_code(report.get('status', '?'))}")
    if report.get("final_result_note"):
        lines.append(f"- **Final program:** {_text(report['final_result_note'])}")
    lines += [f"- **Note:** {_text(sentence)}" for sentence in reservations(report)]
    lines += _describe_program(report, read_report)
    quality = report.get("reconstruction_quality")
    if quality and "score" in quality:
        lines.extend(["", f"## Reconstruction evidence · {quality['score']} / {quality['maximum']}", ""])
        for name, passed in quality["criteria"].items():
            lines.append(f"- [{'x' if passed else ' '}] {name.replace('_', ' ').capitalize()}")
        lines.extend(["", "Unchecked items lack positive evidence. This score cannot establish that the file runs.", ""])
    if report.get("extraction"):
        info = report["extraction"]
        lines.append(f"- **Extraction** {info['status']} · {info['members']} files · {info['bytes']:,} bytes")
        if info.get("reason"):
            lines.append(f"- **Reason** {_text(info['reason'])}")
    for candidate in report.get("packer_candidates", ()):
        clues = ", ".join(map(_code, candidate["sections"] + candidate["markers"]))
        lines.append(f"- **Possible packer** {_text(candidate['family'])} ({candidate['confidence']}) · {clues}")
    if network := report.get("network"):
        log = "Request log not saved." if network.get("retained") is False else f"[Request log]({network['path']})"
        lines.append(f"- **Outbound API capture:** {network['event_count']} events, "
                     f"{network['captured_payload_bytes']} payload bytes, "
                     f"{network['dropped_events']} events dropped at the capture limit. {log}")

    layers = report.get("layers", ())
    by_id = {layer["id"]: layer for layer in layers}
    if "layers" in report:
        lines.append("")
        lines.append("## Layers")
        lines.append("")
        lines.append("| ID | Inside | Format | Status | Size | Name | Found in | Saved path |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for layer in layers:
            inside = "" if layer["parent"] is None else layer["parent"]
            run = {"started": layer.get("origin") != REPACKED and "started by the loader",
                   "scheduled": "set to run later"}.get(layer.get("run"))
            origin = ", ".join(filter(None, (layer.get("origin"), run,
                                            "may be started by the loader" if layer.get("launch_uncertain") else "")))
            flags = "".join(f", {word}" for key, word in (
                ("still_packed", "still packed"), ("depth_limit", "nesting limit"), ("not_emulated", "not run: time limit"),
                ("emulator_stopped", "emulator stopped early")) if layer.get(key))
            if layer.get("retained") is False:
                flags += ", not saved"
            lines.append(
                f"| {layer['id']} | {inside} | {_cell(_code(layer['format']))} | {_cell(_code(layer['status']))}{flags} "
                f"| {layer['size']:,} | {_cell(_code(layer['name']))} | {_text(origin)} | "
                f"{'' if layer.get('retained') is False else _text(layer.get('path', ''))} |"
            )
        reasons = dict.fromkeys((layer["name"], layer["reason"]) for layer in layers if layer.get("reason"))
        if reasons:
            lines.append("")
            lines += [f"- {_code(name)}: {_text(reason)}" for name, reason in list(reasons)[:64]]
    if final := report.get("final_result"):
        lines.append("")
        layer = by_id.get(final.get("layer"), {})
        label = "DLL" if final.get("dll") else "Innermost program"
        lines.append(f"- **{label}:** {_saved(final)}")
        if final.get("reason"):
            lines.append(f"- {_text(final['reason'])}.")
        if final.get("uncertain"):
            choice = by_id.get(final.get("uncertain_layer"))
            if choice is None:
                lines.append("- There was more than one program to choose from on the way to this one. Check the layers above.")
            else:
                who = "The loader" if choice["id"] == 0 else _code(choice["name"])
                rule = {
                    "started": "started more than one program. Peelback followed the one it started first.",
                    "scheduled": "set more than one program to run later, and nothing shows which one runs first.",
                }.get(final.get("uncertain_run"), "released more than one program, and nothing shows which one it runs.")
                lines.append(f"- {who} {rule} Check the layers above.")
        if layer.get("launch_uncertain"):
            lines.append("- The loader may start this file, but Peelback could not tell whether it does.")
    if report["format"] == "pe":
        hints = report.get("fingerprints") or []
        if hints:
            lines.append(f"- **Fingerprints:** {', '.join(map(_text, hints))}")
        if report.get("analysis_image"):
            ai = report["analysis_image"]
            lines.append(
                f"- **Analysis Image:** {_code(ai.get('name'))} ({_text(ai.get('origin'))}, layout={_text(ai.get('layout'))}, "
                f"entry RVA=`{ai.get('entry_rva', 0):#x}`{', not saved' if ai.get('retained') is False else ''})"
            )
        if report.get("rebuilt_pe"):
            lines.append(f"- **Rebuilt IDA/Ghidra PE:** {_saved(report['rebuilt_pe'])}" + (
                " (original entry point not found, starts in the packer's code)" if report["rebuilt_pe"].get("entry_unknown") else ""))
        if report.get("section_map"):
            lines.append(f'- **Section map** {_saved(report["section_map"])} contains available section bytes '
                         'at their relative addresses. Missing ranges contain zeros. This file cannot run.')
        if report.get("imphash"):
            lines.append(f"- **Imphash:** {_code(report['imphash'])}")
        rich = report.get("rich_header")
        if rich:
            tools = ", ".join(_text(f"{e['tool']}({e['build']})") for e in rich.get("entries", ())[:6])
            lines.append(f"- **Rich Header:** hash={_code(rich['rich_hash'])} | {tools}")
        if report.get("tls_callbacks"):
            lines.append("- **TLS Callbacks:** " + ", ".join(f"`{r:#x}`" for r in report["tls_callbacks"][:8]))
        auth = report.get("authenticode")
        if auth and auth.get("signer_cn"):
            certificate = next((item for item in auth.get("certificates", ()) if item.get("cn") == auth["signer_cn"]), {})
            validity = (f" ({certificate['not_before']} through {certificate['not_after']})"
                        if certificate.get("not_before") and certificate.get("not_after") else "")
            lines.append(f"- **Authenticode Signer:** {_code(auth['signer_cn'])}{_text(validity)}")
        res_info = report.get("resources") or {}
        if res_info.get("manifest"):
            m = res_info["manifest"]
            lines.append(f"- **UAC Manifest:** level={_code(m.get('uac_level'))}, uiAccess={_code(m.get('ui_access'))}")
        if res_info.get("rcdata"):
            rc_desc = ", ".join(f"{_code(r['id'])} ({_text(r['format'])}, {r['size']:,} B)" for r in res_info["rcdata"][:8])
            lines.append(f"- **Custom resource blobs ({len(res_info['rcdata'])}):** {rc_desc}")

        exp_info = report.get("exports")
        if exp_info and exp_info.get("exports"):
            lines.extend(["", f"## PE Exports ({_code(exp_info.get('dll_name') or 'module')}, {len(exp_info['exports'])} named)", ""])
            sample_exp = ", ".join(f"{_code(e['name'])} (`{e['rva']:#x}`)" for e in exp_info["exports"][:20])
            more = f" (+{len(exp_info['exports']) - 20} more)" if len(exp_info["exports"]) > 20 else ""
            lines.append(f"- {sample_exp}{more}")

        crypto = report.get("crypto_constants") or []
        if crypto:
            lines.extend(["", "## Crypto & Compression Constants (FindCrypt)", ""])
            for c in crypto:
                lines.append(f"- **{_code(c['algorithm'])}** at `{c['rva']:#x}` ({_code(c['section'])})")

        sec_stats = report.get("section_entropies") or []
        if sec_stats:
            lines.extend(["", "## PE Sections", "", "| Section | RVA | VirtualSize | RawSize | Entropy | Flags |",
                          "| --- | --- | --- | --- | --- | --- |"])
            for s in sec_stats:
                fl = ("X" if s["executable"] else "-") + ("W" if s["writable"] else "-")
                lines.append(
                    f"| {_cell(_code(s['section']))} | `{s['rva']:#x}` | `{s['virtual_size']:#x}` | `{s['raw_size']:#x}` "
                    f"| {s['entropy']:.2f} | `{fl}` |"
                )

        drivers = report.get("drivers") or []
        if drivers:
            lines.extend(["", "## Kernel Drivers & BYOVD Triage", ""])
            for drv in drivers:
                flag = drv.get("known_byovd")
                flag_txt = (f"**KNOWN BYOVD: {_text(flag['family'])} ({_text(flag.get('cve', flag['confidence']))})**" if flag
                            else "Custom / unknown driver")
                fname = (drv.get("version_info") or {}).get("OriginalFilename") or drv.get("path") or "embedded.sys"
                signer = (drv.get("authenticode") or {}).get("signer_cn")
                signer_txt = f", signer={_code(signer)}" if signer else ""
                lines.append(f"- **{_code(fname)}** (`{drv['size']:,} B`, signed={drv['signed']}{signer_txt}, "
                             f"compiled={_text(drv.get('compiled_utc'))}): {flag_txt}")
                if drv.get("devices"):
                    lines.append(f"  - Devices: {', '.join(map(_code, drv['devices'][:6]))}")
                if drv.get("pdbs"):
                    lines.append(f"  - PDB: {_code(drv['pdbs'][0])}")

        dotnet = report.get("dotnet")
        if dotnet:
            lines.extend(["", "## .NET Metadata", ""])
            lines.append(
                f"- **Runtime:** {_code(dotnet.get('runtime_version', '?'))} | **Types:** {dotnet.get('typedef_count', 0)} "
                f"| **Methods:** {dotnet.get('methoddef_count', 0)} | **P/Invokes:** {len(dotnet.get('pinvokes', ()))}"
            )
            if dotnet.get("assembly_refs"):
                lines.append(f"- **AssemblyRefs:** {', '.join(map(_code, dotnet['assembly_refs'][:15]))}")
            if dotnet.get("ready_to_run"):
                lines.append("- **Native code** ReadyToRun")
            if dotnet.get("pinvokes"):
                lines.append(f"- **P/Invokes:** {', '.join(map(_code, dotnet['pinvokes'][:15]))}")
            if dotnet.get("costura_extracted"):
                lines.append(f"- **Costura.Fody Extracted:** {len(dotnet['costura_extracted'])} assemblies")
            extracted = dotnet.get("inflated", []) + dotnet.get("embedded_images", [])
            if extracted:
                lines.append(f"- **PEs extracted from .NET resources** {len(extracted)}")

        wrappers = report.get("wrappers") or {}
        if wrappers:
            lines.extend(["", "## Bundlers & Overlays", ""])
            for key, info in wrappers.items():
                if key == "overlay":
                    lines.append(f"- **Overlay** {_code(info['detected_format'])}, {info['size']:,} bytes")
                else:
                    lines.append(f"- **{key}** {info.get('extracted_count', 0)} items extracted")
                    if info.get("pyz_status"):
                        lines.append(f"  - PYZ {_text(info['pyz_status'])}")

        iocs = report.get("iocs") or {}
        kinds = (("URLs", "urls"), ("IPv4", "ipv4"), ("Devices / Pipes", "devices"), ("Registry", "registry"), ("PDBs", "pdbs"),
                 ("XOR-decoded IOCs", "xor_iocs"))
        if any(iocs.get(key) for _, key in kinds) or iocs.get("incomplete"):
            lines.extend(["", "## Extracted IOCs", ""])
            for label, key in kinds[:-1]:
                vals = iocs.get(key) or []
                if vals:
                    sample = ", ".join(map(_code, vals[:12]))
                    more = f" (+{len(vals) - 12} more)" if len(vals) > 12 else ""
                    lines.append(f"- **{label} ({len(vals)}):** {sample}{more}")
            if iocs.get("xor_iocs"):
                lines.append(f"- **XOR-decoded IOCs:** {len(iocs['xor_iocs'])} hits (see `report.json`)")
            if cut := [label for label, key in kinds if key in iocs.get("incomplete", ())]:
                lines.append(f"- The file can hold more of these than the report lists: {', '.join(cut)}")

        rec_strings = report.get("recovered_strings") or []
        if rec_strings:
            lines.extend(["", "## Recovered Stack / Inline XOR Strings", ""])
            for item in rec_strings[:20]:
                lines.append(f"- `{item['rva']:#x}` ({_code(item['method'])}): {_code(item['value'])}")
            if len(rec_strings) > 20:
                lines.append(f"- *(+{len(rec_strings) - 20} more in `report.json`)*")

        yara_matches = report.get("yara_matches") or []
        if yara_matches:
            lines.extend(["", "## YARA Matches", ""])
            for m in yara_matches[:32]:
                tags = f" [{_text(', '.join(m['tags']))}]" if m.get("tags") else ""
                lines.append(f"- **{_code(m['rule'])}**{tags} on {_code(m['target'])}")

    backends = report.get("backends") or []
    if backends:
        lines.extend(["", "## PE Backends", ""])
        for b in backends:
            detail = b.get("error") or b.get("reason") or ""
            lines.append(f"- **{_code(b['backend'])}**: {_code(b['status'])}" + (f": {_text(detail)}" if detail else ""))
            if b["backend"] != "unicorn":
                lines += [f"  - {_code(item.get('path') or item['name'])} ({item['size']:,} bytes)"
                          for item in b.get("artifacts", ())]
            if b.get("veh_handlers"):
                disp = f" ({b['veh_dispatches']} dispatches)" if b.get("veh_dispatches") else ""
                lines.append("  - VEH handlers" + disp + ": " + ", ".join(f"`{h:#x}`" for h in b["veh_handlers"][:8]))
            if b.get("threads_executed"):
                lines.append(f"  - Worker threads executed: {b['threads_executed']}")
            if b.get("rebuilt_iat_entries"):
                lines.append(f"  - Reconstructed IAT: {b['rebuilt_iat_entries']} entries across {len(b.get('rebuilt_iat_dlls', ()))} DLL(s)")
            if b.get("dumped_payloads"):
                lines.append(f"  - Dumped Stage-2 Payloads: {len(b['dumped_payloads'])} file(s)")
            if b.get("model_errors"):
                lines.append("  - Emulator faults in " + ", ".join(map(_code, list(b["model_errors"])[:32])))

    warnings = [*(report.get("warnings") or ()), *inner_warnings]
    if warnings:
        lines.extend(["", "## Warnings", ""])
        lines += [f"- {_text(warning)}" for warning in warnings[:200]]
        if len(warnings) > 200:
            lines.append(f"- *(+{len(warnings) - 200} more in the reports)*")
    lines.append("")
    return "\n".join(lines)
