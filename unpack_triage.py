"""Static triage, IOC extraction, BYOVD driver fingerprinting, PE rebuilding, and RE script export."""

import datetime
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import struct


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
    "www.microsoft.com/pki", "qt.io", "m3.material.io", "mozilla.org",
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


def inspect_driver_pe(blob, pe, digest):
    """Extract kernel driver metadata and check known BYOVD families."""
    blob = bytes(blob)
    nt = struct.unpack_from("<I", blob, 0x3C)[0]
    timestamp = struct.unpack_from("<I", blob, nt + 8)[0]
    try:
        compiled_utc = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        compiled_utc = None
    version_info = extract_version_strings(blob)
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
            if first not in (0, 255) and not ip.startswith(("0.", "255.")):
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

    ida_lines = [
        "# Auto-generated by unpacker for IDA Pro (File -> Script file...)",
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
        "print(f'[unpacker] Applied {len(COMMENTS)} annotations')",
        "",
    ]
    ghidra_lines = [
        "# Auto-generated by unpacker for Ghidra (Script Manager -> Run Python)",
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
        "print('[unpacker] Applied %d annotations' % len(COMMENTS))",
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
    lines = ["# Unpacker Triage Summary", ""]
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

    if "layers" in report:
        lines.append("")
        lines.append("## Unpacked Layers")
        lines.append("")
        lines.append("| ID | Depth | Format | Status | Size | Name |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for layer in report["layers"]:
            lines.append(
                f"| {layer['id']} | {layer['depth']} | `{layer['format']}` | `{layer['status']}` "
                f"| {layer['size']:,} | `{layer['name']}` |"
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
                lines.append(f"- **`{fname}`** (`{drv['size']:,} B`, signed={drv['signed']}, compiled={drv.get('compiled_utc')}) — {flag_txt}")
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

        backends = report.get("backends") or []
        if backends:
            lines.extend(["", "## PE Backends", ""])
            for b in backends:
                detail = b.get("error") or b.get("reason") or ""
                lines.append(f"- **`{b['backend']}`**: `{b['status']}`" + (f" — {detail}" if detail else ""))

    warnings = report.get("warnings") or []
    if warnings:
        lines.extend(["", "## Warnings", ""])
        for w in warnings:
            lines.append(f"- {w}")
    lines.append("")
    return "\n".join(lines)
