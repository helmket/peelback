"""Static triage, IOC extraction, BYOVD driver fingerprinting, PE rebuilding, and RE script export."""

import datetime
from hashlib import md5, sha256
import json
import math
from pathlib import Path
import re
import shutil
import struct
import subprocess

from unpack_formats import detect_format


MAX_IOC_ITEMS = 128
MAX_SCAN_BYTES = 64 * 1024 * 1024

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
PDB_RE = re.compile(rb"RSDS.{16}([^\x00]{4,200}\.pdb)", re.DOTALL)

NOISY_URL_DOMAINS = (
    "schemas.microsoft.com", "www.w3.org", "schemas.xmlsoap.org", "purl.org",
    "ns.adobe.com", "www.aiim.org", "docs.microsoft.com", "learn.microsoft.com",
    "crl.microsoft.com", "ocsp.digicert.com", "crl3.digicert.com", "crl4.digicert.com",
    "cacerts.digicert.com", "www.digicert.com", "crl.globalsign.", "ocsp.globalsign.",
    "crl.verisign.com", "ocsp.verisign.com", "logo.verisign.com", "csc3-2010-",
    "crl.thawte.com", "ocsp.thawte.com", "ts-aia.ws.symantec.com", "ts-crl.ws.symantec.com",
    "ts-ocsp.ws.symantec.com", "www.microsoft.com/pki", "qt.io", "m3.material.io", "mozilla.org",
)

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

CAPABILITY_RULES = (
    ("Process Injection", {
        "writeprocessmemory", "virtualallocex", "createremotethread", "createremotethreadex",
        "ntmapviewofsection", "zwmapviewofsection", "ntunmapviewofsection", "queueuserapc",
        "setthreadcontext", "ntwritevirtualmemory", "zwwritevirtualmemory", "ntcreatethreadex",
    }),
    ("Kernel / Driver Loading", {
        "createservicea", "createservicew", "startservicea", "startservicew",
        "openscmanagera", "openscmanagerw", "ntloaddriver", "zwloaddriver",
        "deviceiocontrol", "changeserviceconfiga", "changeserviceconfigw",
    }),
    ("Kernel Memory / Hardware I/O", {
        "mmmapiospace", "mmmapiospaceex", "mmcopyvirtualmemory", "mmcopymemory",
        "iocreatedevice", "iocreatesymboliclink", "obregistercallbacks",
        "pssetcreateprocessnotifyroutine", "halgetbusdatabyoffset",
    }),
    ("Anti-Debug / Anti-VM", {
        "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
        "zwqueryinformationprocess", "ntsetinformationthread", "zwsetinformationthread",
        "addvectoredexceptionhandler", "getsystemfirmwaretable", "outputdebugstringa",
        "outputdebugstringw", "ntquerysysteminformation", "zwquerysysteminformation",
    }),
    ("Screen / Input Capture", {
        "bitblt", "getdc", "getdesktopwindow", "getasynckeystate", "setwindowshookexa",
        "setwindowshookexw", "sendinput", "mouse_event", "keybd_event",
    }),
    ("DPAPI / Credential Access", {
        "cryptunprotectdata", "credenumeratea", "credenumeratew",
        "lsaretrieveprivatedata", "ncryptdecrypt",
    }),
    ("TPM / UEFI Firmware", {
        "tbsi_context_create", "getfirmwareenvironmentvariablew",
        "getfirmwareenvironmentvariableexw", "enumsystemfirmwaretables",
    }),
    ("Networking / HTTP", {
        "internetopena", "internetopenw", "internetconnecta", "internetconnectw",
        "httpopenrequesta", "httpopenrequestw", "winhttpopen", "winhttpconnect",
        "wsastartup", "connect", "send", "recv", "urldownloadtofilea", "urldownloadtofilew",
    }),
    ("Registry Persistence", {
        "regsetvalueexa", "regsetvalueexw", "regcreatekeyexa", "regcreatekeyexw", "ntsetvaluekey",
    }),
    ("Process Enumeration", {
        "createtoolhelp32snapshot", "process32firstw", "process32nextw",
        "enumprocesses", "openprocess",
    }),
)


def shannon_entropy(blob):
    if not blob:
        return 0.0
    counts = [0] * 256
    for value in blob:
        counts[value] += 1
    total = float(len(blob))
    return round(-sum((c / total) * math.log2(c / total) for c in counts if c), 3)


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
    results = []
    for family, sections, markers in signatures:
        matches = sorted(names & sections)
        strings = [s.decode("ascii") for s in markers if s in data]
        if matches or strings:
            results.append({"family": family, "sections": matches, "markers": strings,
                            "confidence": "corroborated" if matches and (strings or len(matches) > 1)
                            else "tentative"})
    has_layout = (hasattr(pe, "headers_size") and hasattr(pe, "entry_rva") and
                  all(hasattr(s, "raw_offset") and hasattr(s, "rva") and
                      hasattr(s, "virtual_size") and hasattr(s, "raw_size") for s in pe.sections))
    if has_layout and not any(item["family"] == "UPack" for item in results) and pe.sections:
        section = pe.sections[0]
        if section.raw_offset < pe.headers_size and pe.entry_rva >= section.rva:
            mapped_raw = section.raw_offset - section.raw_offset % pe.file_alignment
            offset = mapped_raw + pe.entry_rva - section.rva
            stub = data[offset:offset + 7]
            if stub[:1] == b"\xbe" and stub[5:7] == b"\xad\x50":
                results.append({"family": "UPack", "sections": [],
                                "markers": ["compact header entry stub"], "confidence": "tentative"})
    entry = (next((s for s in pe.sections if s.rva <= pe.entry_rva < s.rva + s.virtual_size), None)
             if has_layout else None)
    if entry is not None and entry.raw_size and b"Enigma Protector" in data[
        entry.raw_offset:entry.raw_offset + min(entry.raw_size, 65536)
    ]:
        results.append({"family": "Enigma Protector", "sections": [entry.name] if entry.name else [],
                        "markers": ["Enigma Protector in entry section"], "confidence": "corroborated"})
    return results


def fingerprint_pe(data, pe, regions, section_stats):
    hints = []
    names_lower = {s.name.lower() for s in pe.sections}
    if pe.cli_rva:
        hints.append(".NET / CLR managed assembly")
    if any(n.startswith(".vmp") for n in names_lower) or b"VMProtectBegin" in data or b"VMProtectEnd" in data:
        hints.append("VMProtect")
    if any(n.startswith((".themida", ".winlice")) for n in names_lower):
        hints.append("Themida / WinLicense")
    if any(n.startswith(".eac") for n in names_lower):
        hints.append("Renamed protector sections (.eac*)")
    if any(n in (".qtmimed",) for n in names_lower) or any(b"QtQuick" in r.data for r in regions[:8]):
        hints.append("Qt / QML")
    if any(b"rustc/" in r.data or b"core::panicking" in r.data or b"egui" in r.data for r in regions[:8]):
        hints.append("Rust")
    if any(b"Go buildinfo" in r.data or b"\xff Go buildinf:" in r.data for r in regions[:8]):
        hints.append("Go")
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data[max(0, len(data) - 4 * 1024 * 1024):]:
        hints.append("PyInstaller MEI archive")
    if any(s["entropy"] >= 7.5 and s["raw_size"] >= 4096 for s in section_stats):
        hints.append("High-entropy section (>= 7.5)")
    if any(s.flags & 0x20000000 and s.missing_file_data for s in pe.sections):
        hints.append("Zero-raw-size executable section (packed)")
    if pe.extent < len(data):
        hints.append(f"PE overlay ({len(data) - pe.extent} bytes)")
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

    imports = {}
    pos = imp_off
    dll_count = 0
    while pos + 20 <= len(data) and dll_count < 128:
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
        while t_off is not None and t_off + thunk_size <= len(data) and idx < 1024:
            val = struct.unpack_from(thunk_fmt, data, t_off)[0]
            if not val:
                break
            if val & ord_flag:
                fn = f"Ordinal#{val & 0xFFFF}"
            else:
                h_off = pe.file_offset(val & 0x7FFFFFFF, 3)
                if h_off is None:
                    fn = ""
                else:
                    fn = data[h_off + 2:h_off + 130].split(b"\x00", 1)[0].decode("ascii", "ignore")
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
                fn = f"Ordinal#{val & 0xFFFF}"
            else:
                hint_rva = (val & 0x7FFFFFFF) if (attrs & 1) else (val - pe.image_base)
                h_off = pe.file_offset(hint_rva, 3) if hint_rva >= 0 else None
                fn = data[h_off + 2:h_off + 130].split(b"\x00", 1)[0].decode("ascii", "ignore") if h_off is not None else ""
            if fn and fn not in seen:
                seen.add(fn)
                funcs.append(fn)
            t_off += thunk_size
            idx += 1
    return imports


def parse_pe_exports(data, pe, max_exports=1024):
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


def parse_tls_callbacks(data, pe):
    """Parse IMAGE_DIRECTORY_ENTRY_TLS (index 9) callback RVAs for PE32 and PE32+."""
    tls_rva, tls_size = _pe_data_directory(data, pe, 9)
    if not tls_rva or tls_size < 24:
        return []
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    is_64 = struct.unpack_from("<H", data, nt + 24)[0] == 0x20B
    tls_off = pe.file_offset(tls_rva, 40 if is_64 else 24)
    if tls_off is None:
        return []
    cb_va = struct.unpack_from("<Q", data, tls_off + 24)[0] if is_64 else struct.unpack_from("<I", data, tls_off + 12)[0]
    if not cb_va or cb_va < pe.image_base:
        return []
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
    for dll, funcs in imports.items():
        stem = dll.lower()
        for ext in (".dll", ".ocx", ".sys"):
            if stem.endswith(ext):
                stem = stem[:-len(ext)]
                break
        for fn in funcs:
            f_norm = fn.lower()
            if f_norm.startswith("ordinal#"):
                f_norm = "ord" + f_norm[8:]
            tokens.append(f"{stem}.{f_norm}")
    if not tokens:
        return None
    return md5(",".join(tokens).encode("ascii", "ignore")).hexdigest()


RICH_PROD_NAMES = {
    0x0001: "Import0", 0x0004: "Linker", 0x000A: "Masm", 0x005D: "Import",
    0x0083: "VS2010", 0x0093: "VS2012", 0x009D: "VS2013", 0x00E0: "VS2015",
    0x00FF: "VS2017", 0x0103: "VS2019-C", 0x0104: "VS2019-C++", 0x0105: "VS2019-Asm",
    0x0102: "Linker-14.x", 0x0101: "Cvtres-14.x", 0x0109: "VS2022-C++",
}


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
            "tool": RICH_PROD_NAMES.get(prod_id, f"prod_{prod_id:#x}"),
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


def tag_capabilities(imports):
    """Map imported Win32/NT/kernel APIs to high-signal behavioral capability tags."""
    if not imports:
        return []
    fn_map = {}
    for dll, funcs in imports.items():
        for fn in funcs:
            fn_map.setdefault(fn.lower(), f"{dll}!{fn}")
    found = []
    for label, api_set in CAPABILITY_RULES:
        hits = sorted(fn_map[api] for api in api_set if api in fn_map)
        if hits:
            found.append({"tag": label, "apis": hits[:12]})
    return found


def parse_pe_resources(data, pe, stage=None, warnings=None):
    """Walk the PE .rsrc directory to extract UAC manifests (RT_MANIFEST) and RT_RCDATA blobs."""
    res_rva, res_size = _pe_data_directory(data, pe, 2)
    if not res_rva or res_size < 16:
        return {}
    res_base = pe.file_offset(res_rva, 16)
    if res_base is None:
        return {}

    def read_dir(rel_off):
        pos = res_base + rel_off
        if pos < 0 or pos + 16 > len(data):
            return []
        _, _, _, _, n_named, n_id = struct.unpack_from("<IIHHHH", data, pos)
        total = min(n_named + n_id, 256)
        entries = []
        cur = pos + 16
        for _ in range(total):
            if cur + 8 > len(data):
                break
            name_or_id, off_data = struct.unpack_from("<II", data, cur)
            cur += 8
            is_dir = bool(off_data & 0x80000000)
            target = off_data & 0x7FFFFFFF
            if name_or_id & 0x80000000:
                s_off = res_base + (name_or_id & 0x7FFFFFFF)
                if 0 <= s_off and s_off + 2 <= len(data):
                    slen = struct.unpack_from("<H", data, s_off)[0]
                    raw_s = data[s_off + 2:s_off + 2 + min(slen, 64) * 2]
                    label = raw_s.decode("utf-16le", "ignore") or f"name_{name_or_id & 0x7FFFFFFF}"
                else:
                    label = f"name_{name_or_id & 0x7FFFFFFF}"
            else:
                label = name_or_id
            entries.append((label, is_dir, target))
        return entries

    def read_data_entry(rel_off):
        pos = res_base + rel_off
        if pos < 0 or pos + 16 > len(data):
            return None
        d_rva, d_size, _, _ = struct.unpack_from("<IIII", data, pos)
        if not d_size or d_size > 32 * 1024 * 1024:
            return None
        d_off = pe.file_offset(d_rva, d_size)
        if d_off is None:
            return None
        return data[d_off:d_off + d_size]

    manifest_info = None
    rcdata_items = []
    rcdata_bytes = 0

    for type_id, is_dir, type_off in read_dir(0):
        if not is_dir or type_id not in (10, 24):
            continue
        for item_id, is_dir2, item_off in read_dir(type_off):
            if not is_dir2:
                continue
            for lang_id, is_dir3, data_off in read_dir(item_off):
                if is_dir3:
                    continue
                blob = read_data_entry(data_off)
                if not blob:
                    continue
                if type_id == 24 and manifest_info is None:
                    text = blob.decode("utf-8-sig", "ignore")
                    if "\x00" in text[:64]:
                        text = blob.decode("utf-16le", "ignore")
                    lvl_m = re.search(r'level\s*=\s*["\']([^"\']+)["\']', text)
                    ui_m = re.search(r'uiAccess\s*=\s*["\']([^"\']+)["\']', text)
                    manifest_info = {
                        "uac_level": lvl_m.group(1) if lvl_m else None,
                        "ui_access": ui_m.group(1) if ui_m else None,
                        "size": len(blob),
                    }
                    if stage is not None:
                        m_path = stage / "resources" / "manifest.xml"
                        m_path.parent.mkdir(parents=True, exist_ok=True)
                        m_path.write_bytes(blob)
                        manifest_info["path"] = "resources/manifest.xml"
                elif type_id == 10 and len(blob) >= 64 and len(rcdata_items) < 32 and rcdata_bytes + len(blob) <= 32 * 1024 * 1024:
                    safe_id = re.sub(r"[^A-Za-z0-9._-]", "_", str(item_id))[:48] or "blob"
                    rec = {
                        "id": str(item_id),
                        "size": len(blob),
                        "sha256": sha256(blob).hexdigest(),
                        "format": detect_format(blob),
                    }
                    if stage is not None:
                        rel = f"resources/rcdata-{len(rcdata_items):02d}-{safe_id}.bin"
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


def extract_iocs(regions, xor_keys=()):
    """Extract bounded URL, IPv4, device, registry, PDB, and optional XOR-decoded string IOCs."""
    urls, ips, devices, reg_keys, pdbs = set(), set(), set(), set(), set()
    xor_hits = []
    scanned = 0

    for region in regions:
        if scanned >= MAX_SCAN_BYTES:
            break
        blob = region.data[:min(len(region.data), MAX_SCAN_BYTES - scanned)]
        scanned += len(blob)

        for m in URL_RE.finditer(blob):
            if len(urls) >= MAX_IOC_ITEMS:
                break
            u = m.group(0).decode("ascii", "ignore").rstrip(".,;\"')]>")
            low = u.lower()
            if not any(noise in low for noise in NOISY_URL_DOMAINS):
                urls.add(u)
        for m in URL_WIDE_RE.finditer(blob):
            if len(urls) >= MAX_IOC_ITEMS:
                break
            u = m.group(0).decode("utf-16le", "ignore").rstrip(".,;\"')]>")
            low = u.lower()
            if not any(noise in low for noise in NOISY_URL_DOMAINS):
                urls.add(u)

        for m in IPV4_RE.finditer(blob):
            if len(ips) >= MAX_IOC_ITEMS:
                break
            ip = m.group(0).decode("ascii")
            first = int(ip.split(".", 1)[0])
            if first not in (0, 255) and not ip.startswith(("0.", "255.", "2.5.4.", "2.5.29.", "1.2.840.", "1.3.6.")):
                # Skip obvious 4-part software versions preceded by 'v' or 'version'
                ctx = blob[max(0, m.start() - 12):m.start()].lower()
                if b"ver" in ctx or ctx.endswith(b"v"):
                    continue
                ips.add(ip)

        for m in DEVICE_RE.finditer(blob):
            if len(devices) >= MAX_IOC_ITEMS:
                break
            devices.add(m.group(0).decode("ascii", "ignore"))
        for m in DEVICE_WIDE_RE.finditer(blob):
            if len(devices) >= MAX_IOC_ITEMS:
                break
            devices.add(m.group(0).decode("utf-16le", "ignore"))

        for m in REG_RE.finditer(blob):
            if len(reg_keys) >= MAX_IOC_ITEMS:
                break
            reg_keys.add(m.group(0).decode("ascii", "ignore").strip())
        for m in REG_WIDE_RE.finditer(blob):
            if len(reg_keys) >= MAX_IOC_ITEMS:
                break
            reg_keys.add(m.group(0).decode("utf-16le", "ignore").strip())

        for m in PDB_RE.finditer(blob):
            if len(pdbs) >= 32:
                break
            raw_pdb = m.group(1)
            if all(32 <= b < 127 for b in raw_pdb):
                pdbs.add(raw_pdb.decode("ascii"))

        for key in xor_keys:
            if not key or len(xor_hits) >= 64:
                continue
            table = bytes(b ^ key for b in range(256))
            decoded = blob[:min(len(blob), 2 * 1024 * 1024)].translate(table)
            for pat in (URL_RE, DEVICE_RE, REG_RE):
                for m in pat.finditer(decoded):
                    if len(xor_hits) >= 64:
                        break
                    val = m.group(0).decode("ascii", "ignore")
                    xor_hits.append({
                        "xor_key": key,
                        "section": region.section,
                        "rva": region.rva + m.start(),
                        "value": val,
                    })

    return {
        "urls": sorted(urls),
        "ipv4": sorted(ips),
        "devices": sorted(devices),
        "registry": sorted(reg_keys),
        "pdbs": sorted(pdbs),
        "xor_iocs": xor_hits,
    }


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
    struct.pack_into("<I", buf, opt + 36, sec_align)  # FileAlignment = SectionAlignment
    struct.pack_into("<I", buf, opt + 64, 0)          # Clear CheckSum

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


def export_re_scripts(stage, report):
    """Emit ready-to-run IDAPython and Ghidra Python scripts annotating recovered findings."""
    ann_dir = stage / "annotations"
    ann_dir.mkdir(parents=True, exist_ok=True)
    image = report.get("image") or {}
    base = image.get("image_base", 0x140000000)
    analysis = report.get("analysis_image") or {}
    oep_rva = analysis.get("entry_rva") or image.get("entry_rva") or 0

    comments = []
    if oep_rva:
        comments.append((base + oep_rva, f"Recovered Entry Point (OEP RVA {oep_rva:#x})"))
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
        f"OEP_VA = {base + oep_rva:#x}",
        "if OEP_VA != IMAGE_BASE:",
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
        f"OEP_VA = {base + oep_rva:#x}",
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
        (ann_dir / fname).write_bytes(data)
        out.append({"path": f"annotations/{fname}", "size": len(data), "sha256": sha256(data).hexdigest()})
    return out


def render_summary_markdown(report):
    """Build a concise, readable summary.md alongside report.json."""
    lines = ["# Peelback Triage Summary", ""]
    if report.get("format") == "batch":
        lines.append(f"- **Batch root:** `{report['input']['path']}` ({report['total_files']} files)")
        lines.append("")
        lines.append("| File | Format | Status | Drivers / BYOVD | Report |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in report.get("items", ()):
            byovd = ", ".join(item.get("byovd_flags", ())) or "—"
            lines.append(f"| `{item['name']}` | `{item['format']}` | `{item['status']}` | {byovd} | `{item['report']}` |")
        lines.append("")
        return "\n".join(lines)

    inp = report.get("input") or {}
    lines.append(f"- **Input:** `{inp.get('name', '?')}` ({inp.get('size', 0):,} bytes)")
    lines.append(f"- **SHA-256:** `{inp.get('sha256', '?')}`")
    lines.append(f"- **Format:** `{report.get('format', '?')}` | **Status:** `{report.get('status', '?')}`")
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
            lines.append(f"- **Reason** {info['reason']}")
    for candidate in report.get("packer_candidates", ()):
        clues = ", ".join(candidate["sections"] + candidate["markers"])
        lines.append(f"- **Possible packer** {candidate['family']} ({candidate['confidence']}) · {clues}")
    if report.get("network"):
        network = report["network"]
        lines.append(f"- **Outbound API capture:** {network['event_count']} events, "
                     f"{network['captured_payload_bytes']} payload bytes, "
                     f"{network['dropped_events']} events dropped at the capture limit. "
                     f"[Request log]({network['path']})")

    if "layers" in report:
        lines.append("")
        lines.append("## Unpacked Layers")
        lines.append("")
        lines.append("| ID | Depth | Format | Status | Size | Name | Saved path |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for layer in report["layers"]:
            lines.append(
                f"| {layer['id']} | {layer['depth']} | `{layer['format']}` | `{layer['status']}` "
                f"| {layer['size']:,} | `{layer['name']}` | {layer.get('path', '')} |"
            )
    else:
        hints = report.get("fingerprints") or []
        if hints:
            lines.append(f"- **Fingerprints:** {', '.join(hints)}")
        if report.get("analysis_image"):
            ai = report["analysis_image"]
            lines.append(
                f"- **Analysis Image:** `{ai.get('name')}` ({ai.get('origin')}, layout={ai.get('layout')}, "
                f"entry RVA=`{ai.get('entry_rva', 0):#x}`)"
            )
        if report.get("rebuilt_pe"):
            lines.append(f"- **Rebuilt IDA/Ghidra PE:** `{report['rebuilt_pe']['path']}`")
        if report.get("imphash"):
            lines.append(f"- **Imphash:** `{report['imphash']}`")
        rich = report.get("rich_header")
        if rich:
            tools = ", ".join(f"{e['tool']}({e['build']})" for e in rich.get("entries", ())[:6])
            lines.append(f"- **Rich Header:** hash=`{rich['rich_hash']}` | {tools}")
        if report.get("tls_callbacks"):
            lines.append("- **TLS Callbacks:** " + ", ".join(f"`{r:#x}`" for r in report["tls_callbacks"][:8]))
        auth = report.get("authenticode")
        if auth and auth.get("signer_cn"):
            c0 = (auth.get("certificates") or [{}])[0]
            validity = f" ({c0.get('not_before')} -> {c0.get('not_after')})" if c0.get("not_after") else ""
            lines.append(f"- **Authenticode Signer:** `{auth['signer_cn']}`{validity}")
        res_info = report.get("resources") or {}
        if res_info.get("manifest"):
            m = res_info["manifest"]
            lines.append(f"- **UAC Manifest:** level=`{m.get('uac_level')}`, uiAccess=`{m.get('ui_access')}`")
        if res_info.get("rcdata"):
            rc_desc = ", ".join(f"`{r['id']}` ({r['format']}, {r['size']:,} B)" for r in res_info["rcdata"][:8])
            lines.append(f"- **RT_RCDATA Blobs ({len(res_info['rcdata'])}):** {rc_desc}")

        caps = report.get("capabilities") or []
        if caps:
            lines.extend(["", "## Behavioral Capabilities (Imports)", ""])
            for c in caps:
                lines.append(f"- **{c['tag']}:** {', '.join(f'`{a}`' for a in c['apis'][:8])}")

        exp_info = report.get("exports")
        if exp_info and exp_info.get("exports"):
            lines.extend(["", f"## PE Exports (`{exp_info.get('dll_name') or 'module'}`, {len(exp_info['exports'])} named)", ""])
            sample_exp = ", ".join(f"`{e['name']}` (`{e['rva']:#x}`)" for e in exp_info["exports"][:20])
            more = f" (+{len(exp_info['exports']) - 20} more)" if len(exp_info["exports"]) > 20 else ""
            lines.append(f"- {sample_exp}{more}")

        crypto = report.get("crypto_constants") or []
        if crypto:
            lines.extend(["", "## Crypto & Compression Constants (FindCrypt)", ""])
            for c in crypto:
                lines.append(f"- **`{c['algorithm']}`** at `{c['rva']:#x}` (`{c['section']}`)")

        sec_stats = report.get("section_entropies") or []
        if sec_stats:
            lines.extend(["", "## PE Sections", "", "| Section | RVA | VirtualSize | RawSize | Entropy | Flags |",
                          "| --- | --- | --- | --- | --- | --- |"])
            for s in sec_stats:
                fl = ("X" if s["executable"] else "-") + ("W" if s["writable"] else "-")
                lines.append(
                    f"| `{s['section']}` | `{s['rva']:#x}` | `{s['virtual_size']:#x}` | `{s['raw_size']:#x}` "
                    f"| {s['entropy']:.2f} | `{fl}` |"
                )

        drivers = report.get("drivers") or []
        if drivers:
            lines.extend(["", "## Kernel Drivers & BYOVD Triage", ""])
            for drv in drivers:
                flag = drv.get("known_byovd")
                flag_txt = f"**KNOWN BYOVD: {flag['family']} ({flag.get('cve', flag['confidence'])})**" if flag else "Custom / unknown driver"
                fname = (drv.get("version_info") or {}).get("OriginalFilename") or drv.get("path") or "embedded.sys"
                signer = (drv.get("authenticode") or {}).get("signer_cn")
                signer_txt = f", signer=`{signer}`" if signer else ""
                lines.append(f"- **`{fname}`** (`{drv['size']:,} B`, signed={drv['signed']}{signer_txt}, compiled={drv.get('compiled_utc')}) — {flag_txt}")
                if drv.get("devices"):
                    lines.append(f"  - Devices: {', '.join(f'`{d}`' for d in drv['devices'][:6])}")
                if drv.get("pdbs"):
                    lines.append(f"  - PDB: `{drv['pdbs'][0]}`")

        dotnet = report.get("dotnet")
        if dotnet:
            lines.extend(["", "## .NET Metadata", ""])
            lines.append(
                f"- **Runtime:** `{dotnet.get('runtime_version', '?')}` | **Types:** {dotnet.get('typedef_count', 0)} "
                f"| **Methods:** {dotnet.get('methoddef_count', 0)} | **P/Invokes:** {len(dotnet.get('pinvokes', ()))}"
            )
            if dotnet.get("assembly_refs"):
                lines.append(f"- **AssemblyRefs:** {', '.join(f'`{a}`' for a in dotnet['assembly_refs'][:15])}")
            if dotnet.get("pinvokes"):
                lines.append(f"- **P/Invokes:** {', '.join(f'`{p}`' for p in dotnet['pinvokes'][:15])}")
            if dotnet.get("costura_extracted"):
                lines.append(f"- **Costura.Fody Extracted:** {len(dotnet['costura_extracted'])} assemblies")

        wrappers = report.get("wrappers") or {}
        if wrappers:
            lines.extend(["", "## Bundlers & Overlays", ""])
            for key, info in wrappers.items():
                lines.append(f"- **{key}:** {info.get('extracted_count', 0)} items extracted")

        iocs = report.get("iocs") or {}
        if any(iocs.get(k) for k in ("urls", "ipv4", "devices", "registry", "pdbs", "xor_iocs")):
            lines.extend(["", "## Extracted IOCs", ""])
            for label, key in (("URLs", "urls"), ("IPv4", "ipv4"), ("Devices / Pipes", "devices"),
                               ("Registry", "registry"), ("PDBs", "pdbs")):
                vals = iocs.get(key) or []
                if vals:
                    sample = ", ".join(f"`{v}`" for v in vals[:12])
                    more = f" (+{len(vals) - 12} more)" if len(vals) > 12 else ""
                    lines.append(f"- **{label} ({len(vals)}):** {sample}{more}")
            if iocs.get("xor_iocs"):
                lines.append(f"- **XOR-decoded IOCs:** {len(iocs['xor_iocs'])} hits (see `report.json`)")

        rec_strings = report.get("recovered_strings") or []
        if rec_strings:
            lines.extend(["", "## Recovered Stack / Inline XOR Strings", ""])
            for item in rec_strings[:20]:
                lines.append(f"- `{item['rva']:#x}` (`{item['method']}`): `{item['value']}`")
            if len(rec_strings) > 20:
                lines.append(f"- *(+{len(rec_strings) - 20} more in `report.json`)*")

        yara_matches = report.get("yara_matches") or []
        if yara_matches:
            lines.extend(["", "## YARA Matches", ""])
            for m in yara_matches[:32]:
                tags = f" [{', '.join(m['tags'])}]" if m.get("tags") else ""
                lines.append(f"- **`{m['rule']}`**{tags} on `{m['target']}`")

        backends = report.get("backends") or []
        if backends:
            lines.extend(["", "## PE Backends", ""])
            for b in backends:
                detail = b.get("error") or b.get("reason") or ""
                lines.append(f"- **`{b['backend']}`**: `{b['status']}`" + (f" — {detail}" if detail else ""))
                if b.get("veh_handlers"):
                    disp = f" ({b['veh_dispatches']} dispatches)" if b.get("veh_dispatches") else ""
                    lines.append("  - VEH handlers" + disp + ": " + ", ".join(f"`{h:#x}`" for h in b["veh_handlers"][:8]))
                if b.get("threads_executed"):
                    lines.append(f"  - Worker threads executed: {b['threads_executed']}")
                if b.get("rebuilt_iat_entries"):
                    lines.append(f"  - Reconstructed IAT: {b['rebuilt_iat_entries']} entries across {len(b.get('rebuilt_iat_dlls', ()))} DLL(s)")
                if b.get("dumped_payloads"):
                    lines.append(f"  - Dumped Stage-2 Payloads: {len(b['dumped_payloads'])} file(s)")
                if b.get("anti_checks"):
                    lines.append("  - Anti-env checks bypassed: " + ", ".join(f"`{c}`" for c in b["anti_checks"][:12]))

        children = report.get("child_reports") or []
        if children:
            lines.extend(["", "## Recursive Child PE Reports", ""])
            for ch in children:
                caps_txt = ", ".join(ch.get("capabilities", ())[:4]) or "—"
                lines.append(f"- **`{ch['name']}`** (`{ch['origin']}`, `{ch['size']:,} B`, status=`{ch['status']}`, caps={caps_txt}) -> `{ch['report']}`")

    warnings = report.get("warnings") or []
    if warnings:
        lines.extend(["", "## Warnings", ""])
        for w in warnings:
            lines.append(f"- {w}")
    lines.append("")
    return "\n".join(lines)
