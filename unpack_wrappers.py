"""Bounded extractors for PyInstaller MEI archives, Electron ASAR bundles, and PE overlays."""

from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import zlib

from unpack_formats import FormatError, detect_format


MEI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
MAX_WRAPPER_FILES = 512
MAX_WRAPPER_BYTES = 128 * 1024 * 1024


def _safe_relpath(raw_name):
    parts = [p for p in re.split(r"[\\/]+", raw_name) if p and p not in (".", "..")]
    safe = [re.sub(r"[^A-Za-z0-9._-]", "_", p)[:80] or "item" for p in parts]
    return Path(*safe) if safe else Path("item.bin")


def is_asar(data):
    """Detect Electron ASAR Pickle header (size=4, header_size, header_str_size, '{')."""
    if len(data) < 20:
        return False
    p_size, h_size, str_size, json_len = struct.unpack_from("<IIII", data, 0)
    if p_size != 4 or h_size < 12 or h_size > 16 * 1024 * 1024:
        return False
    if str_size != h_size - 4 or json_len == 0 or 16 + json_len > len(data):
        return False
    return data[16:17] == b"{"


def extract_asar(data, out_dir, warnings=None):
    """Extract an Electron ASAR archive into out_dir with strict bounds."""
    if not is_asar(data):
        raise FormatError("Not a valid ASAR archive")
    _, h_size, _, json_len = struct.unpack_from("<IIII", data, 0)
    base_off = 8 + h_size
    if base_off > len(data):
        raise FormatError("ASAR header exceeds file length")
    try:
        tree = json.loads(data[16:16 + json_len].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FormatError(f"Invalid ASAR JSON header: {exc}") from exc
    if not isinstance(tree, dict) or not isinstance(tree.get("files"), dict):
        raise FormatError("ASAR header is missing root 'files' object")

    out_dir.mkdir(parents=True, exist_ok=True)
    extracted = []
    total_bytes = 0

    def walk(node, prefix):
        nonlocal total_bytes
        for name, meta in node.items():
            if len(extracted) >= MAX_WRAPPER_FILES:
                if warnings is not None:
                    warnings.append("ASAR file extraction limit reached")
                return
            if not isinstance(meta, dict):
                continue
            rel = _safe_relpath(f"{prefix}/{name}" if prefix else name)
            if "files" in meta and isinstance(meta["files"], dict):
                walk(meta["files"], str(rel))
            elif "offset" in meta and "size" in meta and not meta.get("unpacked"):
                try:
                    off = int(meta["offset"])
                    size = int(meta["size"])
                except (TypeError, ValueError):
                    continue
                if off < 0 or size < 0 or base_off + off + size > len(data):
                    continue
                if total_bytes + size > MAX_WRAPPER_BYTES:
                    if warnings is not None:
                        warnings.append("ASAR output byte limit reached")
                    return
                blob = data[base_off + off:base_off + off + size]
                dest = out_dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(blob)
                total_bytes += size
                extracted.append({
                    "path": str(rel).replace("\\", "/"),
                    "size": size,
                    "sha256": sha256(blob).hexdigest(),
                })

    walk(tree["files"], "")
    return {"format": "asar", "extracted_count": len(extracted), "total_bytes": total_bytes, "items": extracted}


def extract_pyinstaller(data, out_dir, warnings=None):
    """Locate and extract a PyInstaller MEI CArchive from a PE or overlay."""
    pos = data.rfind(MEI_MAGIC)
    if pos == -1:
        return None
    tail = len(data) - pos
    # PyInstaller 2.1+ cookie is 88 bytes (8 magic + 4 pkg_len + 4 toc + 4 toc_len + 4 pyver + 64 pylibname)
    # PyInstaller 2.0 cookie is 24 bytes (8 magic + 4 pkg_len + 4 toc + 4 toc_len + 4 pyver)
    cookie_len = None
    pylib = ""
    if tail >= 88:
        pkg_len, toc_off, toc_len, pyver = struct.unpack_from(">iiii", data, pos + 8)
        if 0 < pkg_len <= len(data) and 0 <= toc_off < pkg_len and 0 < toc_len <= pkg_len - toc_off:
            cookie_len = 88
            pylib = data[pos + 24:pos + 88].split(b"\x00", 1)[0].decode("utf-8", "replace")
    if cookie_len is None and tail >= 24:
        pkg_len, toc_off, toc_len, pyver = struct.unpack_from(">iiii", data, pos + 8)
        if 0 < pkg_len <= len(data) and 0 <= toc_off < pkg_len and 0 < toc_len <= pkg_len - toc_off:
            cookie_len = 24
    if cookie_len is None:
        return None

    archive_start = pos + cookie_len - pkg_len
    if archive_start < 0:
        return None
    toc_start = archive_start + toc_off
    toc_end = toc_start + toc_len
    if toc_end > len(data):
        return None

    out_dir.mkdir(parents=True, exist_ok=True)
    extracted = []
    total_bytes = 0
    cur = toc_start
    while cur + 18 <= toc_end and len(extracted) < MAX_WRAPPER_FILES:
        entry_len, dpos, dlen, ulen, cflag, tcode = struct.unpack_from(">iIIIbb", data, cur)
        if entry_len < 18 or cur + entry_len > toc_end:
            break
        raw_name = data[cur + 18:cur + entry_len].split(b"\x00", 1)[0].decode("utf-8", "replace")
        cur += entry_len
        if dpos + dlen > pkg_len or archive_start + dpos + dlen > len(data):
            continue
        raw_blob = data[archive_start + dpos:archive_start + dpos + dlen]
        if cflag:
            try:
                dec = zlib.decompressobj()
                blob = dec.decompress(raw_blob, min(max(ulen, dlen) + 64, MAX_WRAPPER_BYTES) + 1)
            except zlib.error:
                if warnings is not None:
                    warnings.append(f"Skipped corrupt PyInstaller entry {raw_name}")
                continue
        else:
            blob = raw_blob
        if total_bytes + len(blob) > MAX_WRAPPER_BYTES:
            if warnings is not None:
                warnings.append("PyInstaller output byte limit reached")
            break
        rel = _safe_relpath(raw_name)
        dest = out_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(blob)
        total_bytes += len(blob)
        extracted.append({
            "name": raw_name,
            "type": chr(tcode) if 32 <= tcode < 127 else f"{tcode:#x}",
            "compressed": bool(cflag),
            "path": str(rel).replace("\\", "/"),
            "size": len(blob),
            "sha256": sha256(blob).hexdigest(),
        })

    return {
        "format": "pyinstaller",
        "python_version": pyver,
        "pylib": pylib,
        "archive_offset": archive_start,
        "archive_size": pkg_len,
        "extracted_count": len(extracted),
        "total_bytes": total_bytes,
        "items": extracted,
    }


def inspect_pe_overlay(data, pe, stage, warnings=None):
    """Carve PE overlay bytes and run PyInstaller / ASAR extractors when matched."""
    wrappers = {}
    if pe.extent < len(data):
        overlay = data[pe.extent:]
        ov_dir = stage / "overlay"
        ov_dir.mkdir(parents=True, exist_ok=True)
        (ov_dir / "overlay.bin").write_bytes(overlay)
        ov_fmt = "asar" if is_asar(overlay) else detect_format(overlay)
        wrappers["overlay"] = {
            "offset": pe.extent,
            "size": len(overlay),
            "sha256": sha256(overlay).hexdigest(),
            "detected_format": ov_fmt,
            "path": "overlay/overlay.bin",
            "extracted_count": 1,
        }
        if is_asar(overlay):
            try:
                wrappers["asar"] = extract_asar(overlay, stage / "wrappers" / "asar", warnings)
            except FormatError as exc:
                if warnings is not None:
                    warnings.append(f"ASAR extraction failed: {exc}")

    pyi = extract_pyinstaller(data, stage / "wrappers" / "pyinstaller", warnings)
    if pyi is not None:
        wrappers["pyinstaller"] = pyi
    return wrappers
