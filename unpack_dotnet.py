"""Bounded ECMA-335 .NET metadata parser, Costura.Fody resource extractor, and optional ilspycmd adapter."""

from hashlib import sha256
import math
from pathlib import Path
import shutil
import struct
import subprocess
import time
import zlib

from unpack_carve import pe_at
from unpack_backends import invoke, publish
from unpack_formats import FormatError, auto_base64
from unpack_triage import encoded_managed_resource, is_codepage_table
from unpack_wrappers import safe_member_name


MAX_RESOURCE_OUT = 64 * 1024 * 1024
MAX_RESOURCES = 128


def _read_cstr(blob, base, size, idx):
    start = base + idx
    if not 0 <= idx < size:
        return ""
    stop = min(base + size, start + 256)
    end = blob.find(b"\x00", start, stop)
    if end == -1:
        end = stop
    return blob[start:end].decode("utf-8", "replace")


def _read_index(blob, off, size):
    if off + size > len(blob):
        return 0
    return struct.unpack_from("<I" if size == 4 else "<H", blob, off)[0]


def _sanitize_name(name):
    return safe_member_name(name.replace("\\", "/").rsplit("/", 1)[-1].lstrip("."), 100, "resource.bin")


def inspect_dotnet(image, pe, stage=None, warnings=None, limit=MAX_RESOURCE_OUT, deadline=math.inf):
    """Parse CLI header, ECMA-335 metadata streams, P/Invokes, and extract Costura.Fody assemblies."""
    if not pe.cli_rva:
        return None
    cli_off = pe.file_offset(pe.cli_rva, 72)
    if cli_off is None:
        return None
    cb, maj, minv, md_rva, md_size, flags, ep_token, res_rva, res_size = struct.unpack_from(
        "<IHHIIIIII", image, cli_off
    )
    if cb < 72 or not md_rva or md_size < 16:
        return None
    md_off = pe.file_offset(md_rva, min(md_size, 64))
    if md_off is None or image[md_off:md_off + 4] != b"BSJB":
        return None

    ver_len = struct.unpack_from("<I", image, md_off + 12)[0]
    if ver_len > 256 or md_off + 20 + ver_len > len(image):
        return None
    runtime_version = image[md_off + 16:md_off + 16 + ver_len].rstrip(b"\x00").decode("ascii", "replace")
    pos = md_off + 16 + ((ver_len + 3) & ~3)
    if pos + 4 > len(image):
        return None
    _, stream_count = struct.unpack_from("<HH", image, pos)
    pos += 4

    streams = {}
    for _ in range(min(stream_count, 32)):
        if pos + 8 > len(image):
            break
        soff, ssz = struct.unpack_from("<II", image, pos)
        pos += 8
        end = image.find(b"\x00", pos, min(len(image), pos + 64))
        if end == -1:
            break
        sname = image[pos:end].decode("ascii", "replace")
        pos = (end + 4) & ~3
        if md_off + soff + ssz <= len(image):
            streams[sname] = (md_off + soff, ssz)

    result = {
        "cli_rva": pe.cli_rva,
        "runtime_version": runtime_version,
        ("native_entry_point_rva" if flags & 0x10 else "entry_point_token"): ep_token,
        "flags": flags,
        "streams": sorted(streams.keys()),
        "typedef_count": 0,
        "methoddef_count": 0,
        "assembly_refs": [],
        "pinvokes": [],
        "manifest_resources": [],
        "user_strings_sample": [],
        "costura_extracted": [],
        "inflated": [],
        "embedded_images": [],
    }
    native_rva, native_size = struct.unpack_from("<II", image, cli_off + 64)
    native_off = pe.file_offset(native_rva, 4) if native_rva and native_size >= 4 else None
    if native_off is not None and image[native_off:native_off + 4] == b"RTR\0":
        result["ready_to_run"] = True

    # Parse #US (User Strings) sample
    if "#US" in streams:
        us_off, us_sz = streams["#US"]
        us_blob = image[us_off:us_off + min(us_sz, 256 * 1024)]
        idx = 1
        while idx < len(us_blob) and len(result["user_strings_sample"]) < 40:
            b0 = us_blob[idx]
            if (b0 & 0x80) == 0:
                ln, idx = b0, idx + 1
            elif (b0 & 0xC0) == 0x80 and idx + 1 < len(us_blob):
                ln, idx = ((b0 & 0x3F) << 8) | us_blob[idx + 1], idx + 2
            elif (b0 & 0xE0) == 0xC0 and idx + 3 < len(us_blob):
                ln = ((b0 & 0x1F) << 24) | (us_blob[idx + 1] << 16) | (us_blob[idx + 2] << 8) | us_blob[idx + 3]
                idx += 4
            else:
                break
            if ln > 1 and idx + ln <= len(us_blob):
                text = us_blob[idx:idx + ln - 1].decode("utf-16le", "ignore").strip()
                if len(text) >= 3 and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in text):
                    result["user_strings_sample"].append(text[:160])
            idx += max(ln, 0)

    table_stream = streams.get("#~") or streams.get("#-")
    str_stream = streams.get("#Strings")
    if not table_stream or not str_stream:
        return result

    t_off, t_sz = table_stream
    if t_sz < 24:
        return result
    _, _, _, heap_sizes, _, valid_mask, _ = struct.unpack_from("<IBBBBQQ", image, t_off)
    str_sz = 4 if (heap_sizes & 1) else 2
    guid_sz = 4 if (heap_sizes & 2) else 2
    blob_sz = 4 if (heap_sizes & 4) else 2

    cur = t_off + 24
    rc = {}
    for tid in range(64):
        if (valid_mask >> tid) & 1:
            if cur + 4 > t_off + t_sz:
                return result
            rc[tid] = struct.unpack_from("<I", image, cur)[0]
            cur += 4
    if heap_sizes & 0x40:  # The uncompressed form can have 4 more bytes here.
        cur += 4

    def coded(bits, tids):
        return 4 if max((rc.get(t, 0) for t in tids), default=0) >= (1 << (16 - bits)) else 2

    def tbl(t):
        return 4 if rc.get(t, 0) >= 0x10000 else 2

    row_sizes = {
        0x00: 2 + str_sz + guid_sz * 3,
        0x01: coded(2, (0x00, 0x1A, 0x23, 0x01)) + str_sz * 2,
        0x02: 4 + str_sz * 2 + coded(2, (0x02, 0x01, 0x1B)) + tbl(0x04) + tbl(0x06),
        0x03: tbl(0x04),
        0x04: 2 + str_sz + blob_sz,
        0x05: tbl(0x06),
        0x06: 4 + 2 + 2 + str_sz + blob_sz + tbl(0x08),
        0x07: tbl(0x08),
        0x08: 2 + 2 + str_sz,
        0x09: tbl(0x02) + coded(2, (0x02, 0x01, 0x1B)),
        0x0A: coded(3, (0x02, 0x01, 0x1A, 0x06, 0x1B)) + str_sz + blob_sz,
        0x0B: 2 + coded(2, (0x04, 0x08, 0x17)) + blob_sz,
        0x0C: coded(5, (0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B)) + coded(3, (0x06, 0x0A)) + blob_sz,
        0x0D: coded(1, (0x04, 0x08)) + blob_sz,
        0x0E: 2 + coded(2, (0x02, 0x06, 0x20)) + blob_sz,
        0x0F: 2 + 4 + tbl(0x02),
        0x10: 4 + tbl(0x04),
        0x11: blob_sz,
        0x12: tbl(0x02) + tbl(0x14),
        0x13: tbl(0x14),
        0x14: 2 + str_sz + coded(2, (0x02, 0x01, 0x1B)),
        0x15: tbl(0x02) + tbl(0x17),
        0x16: tbl(0x17),
        0x17: 2 + str_sz + blob_sz,
        0x18: 2 + tbl(0x06) + coded(1, (0x14, 0x17)),
        0x19: tbl(0x02) + coded(1, (0x06, 0x0A)) * 2,
        0x1A: str_sz,
        0x1B: blob_sz,
        0x1C: 2 + coded(1, (0x04, 0x06)) + str_sz + tbl(0x1A),
        0x1D: 4 + tbl(0x04),
        0x1E: 4 + 4,
        0x1F: 4,
        0x20: 4 + 8 + 4 + blob_sz + str_sz * 2,
        0x21: 4,
        0x22: 12,
        0x23: 8 + 4 + blob_sz * 2 + str_sz * 2,
        0x24: 4 + tbl(0x23),
        0x25: 12 + tbl(0x23),
        0x26: 4 + str_sz + blob_sz,
        0x27: 8 + str_sz * 2 + coded(2, (0x26, 0x23, 0x27)),
        0x28: 4 + 4 + str_sz + coded(2, (0x26, 0x23, 0x27)),
    }

    toffs = {}
    for tid in sorted(rc):
        if tid not in row_sizes:
            break
        toffs[tid] = cur
        cur += rc[tid] * row_sizes[tid]
        if cur > t_off + t_sz:
            return result

    result["typedef_count"] = rc.get(0x02, 0)
    result["methoddef_count"] = rc.get(0x06, 0)

    # AssemblyRefs (0x23)
    if 0x23 in toffs:
        rsz = row_sizes[0x23]
        name_off = 8 + 4 + blob_sz
        for i in range(min(rc[0x23], 256)):
            nidx = _read_index(image, toffs[0x23] + i * rsz + name_off, str_sz)
            name = _read_cstr(image, *str_stream, nidx)
            if name:
                result["assembly_refs"].append(name)

    # ModuleRef (0x1A) + ImplMap (0x1C) -> P/Invoke native DLL imports
    mod_names = {}
    if 0x1A in toffs:
        for i in range(min(rc[0x1A], 256)):
            nidx = _read_index(image, toffs[0x1A] + i * str_sz, str_sz)
            mod_names[i + 1] = _read_cstr(image, *str_stream, nidx)
    if 0x1C in toffs:
        rsz = row_sizes[0x1C]
        mf_sz = coded(1, (0x04, 0x06))
        mod_idx_sz = tbl(0x1A)
        for i in range(min(rc[0x1C], 256)):
            base_row = toffs[0x1C] + i * rsz
            imp_nidx = _read_index(image, base_row + 2 + mf_sz, str_sz)
            scope = _read_index(image, base_row + 2 + mf_sz + str_sz, mod_idx_sz)
            dll = mod_names.get(scope, f"mod#{scope}")
            fn = _read_cstr(image, *str_stream, imp_nidx)
            if fn:
                result["pinvokes"].append(f"{dll}!{fn}")

    # ManifestResource (0x28) + Costura.Fody decompression
    def omitted(message, count=1):
        result["resources_omitted"] = result.get("resources_omitted", 0) + count
        if warnings is not None:
            warnings.append(message)

    res_base_off = pe.file_offset(res_rva, min(res_size, 4)) if res_rva and res_size else None
    extracted_bytes = 0
    if 0x28 in toffs:
        rsz = row_sizes[0x28]
        imp_sz = coded(2, (0x26, 0x23, 0x27))
        if rc[0x28] > MAX_RESOURCES:
            omitted(f"Only the first {MAX_RESOURCES} of {rc[0x28]} .NET resources were inspected.", rc[0x28] - MAX_RESOURCES)
        for i in range(count := min(rc[0x28], MAX_RESOURCES)):
            if time.monotonic() > deadline:
                omitted(f"Reading the .NET resources took too long. {count - i} were not inspected.", count - i)
                break
            row_off = toffs[0x28] + i * rsz
            r_offset, r_flags = struct.unpack_from("<II", image, row_off)
            nidx = _read_index(image, row_off + 8, str_sz)
            impl = _read_index(image, row_off + 8 + str_sz, imp_sz)
            rname = _read_cstr(image, *str_stream, nidx)
            entry = {"name": rname, "offset": r_offset, "flags": r_flags, "implementation": impl}
            result["manifest_resources"].append(entry)

            # Embedded resource (impl == 0) inside CLI Resources directory
            if impl == 0 and res_base_off is not None and r_offset + 4 <= res_size:
                item_pos = res_base_off + r_offset
                if item_pos + 4 <= len(image):
                    item_len = struct.unpack_from("<I", image, item_pos)[0]
                    if 0 < item_len <= min(MAX_RESOURCE_OUT, res_size - r_offset - 4, len(image) - item_pos - 4):
                        entry["size"] = item_len
                        low = rname.lower()
                        raw_res = image[item_pos + 4:item_pos + 4 + item_len]
                        if is_codepage_table(raw_res):
                            entry["format"] = "dotnet-codepage-table"
                            continue
                        if low.startswith("costura.") and (low.endswith(".compressed") or raw_res.startswith(b"MZ")):
                            entry["format"] = "costura"
                            if stage is None:
                                continue
                            packed = low.endswith(".compressed")
                            plain = _inflate(raw_res) if packed else raw_res
                            if plain is not None and extracted_bytes + len(plain) <= limit:
                                out_name = rname[len("costura."):-len(".compressed") if packed else None]
                                safe = f"{i:03d}-{_sanitize_name(out_name)}"
                                cdir = stage / "dotnet" / "costura"
                                cdir.mkdir(parents=True, exist_ok=True)
                                (cdir / safe).write_bytes(plain)
                                extracted_bytes += len(plain)
                                result["costura_extracted"].append({
                                    "resource": rname,
                                    "path": f"dotnet/costura/{safe}",
                                    "size": len(plain),
                                    "sha256": sha256(plain).hexdigest(),
                                })
                            else:
                                reason = "Deflate stream could not be decoded" if plain is None else "output limit reached"
                                omitted(f"Could not save Costura resource {rname}: {reason}")
                            continue
                        if low.startswith("costura."):
                            continue

                        if raw_res.startswith(b"MZ"):
                            plain, method = raw_res, "plain"
                        elif raw_res.endswith(b"ZM"):
                            plain, method = raw_res[::-1], "reversed bytes"
                        elif raw_res.lstrip(b" \r\n\t").startswith(b"TV"):
                            plain, method = auto_base64(raw_res, MAX_RESOURCE_OUT), "Base64"
                        else:
                            plain = _inflate(raw_res, prefix=b"MZ")
                            method = "gzip" if raw_res.startswith(b"\x1f\x8b") else "deflate"
                        if plain is None:
                            if encoded_managed_resource(raw_res) and _inflate(raw_res) is None:
                                entry["encoded"] = True
                            continue
                        if not plain.startswith(b"MZ") or pe_at(plain) is None:
                            continue
                        entry.update(format="pe", method=method)
                        if stage is None:
                            continue
                        if extracted_bytes + len(plain) > limit:
                            omitted(f".NET resource {rname} exceeds the remaining output limit.")
                            continue
                        bucket = "inflated" if method == "deflate" else "embedded_images"
                        rel = f"dotnet/{bucket}/{i:03d}-{_sanitize_name(rname)}"
                        (stage / rel).parent.mkdir(parents=True, exist_ok=True)
                        (stage / rel).write_bytes(plain)
                        extracted_bytes += len(plain)
                        result[bucket].append({"resource": rname, "path": rel, "size": len(plain),
                                               "method": method, "sha256": sha256(plain).hexdigest()})

    return result


def _inflate(blob, prefix=b""):
    """Decompress a resource like DeflateStream or GZipStream, or return None when it is something else."""
    for bits in (-zlib.MAX_WBITS, zlib.MAX_WBITS | 16):
        try:
            stream = zlib.decompressobj(bits)
            head = stream.decompress(blob, len(prefix)) if prefix else b""
            if head != prefix:
                continue
            rest = stream.unconsumed_tail if prefix else blob
            out = head + stream.decompress(rest, MAX_RESOURCE_OUT + 1 - len(head))
        except zlib.error:
            continue
        if stream.eof and not stream.unused_data and len(out) <= MAX_RESOURCE_OUT:
            return out
    return None


def find_ilspy(explicit=None):
    if explicit is not None:
        if explicit.is_file():
            return str(explicit.resolve())
        raise FormatError(f"ilspycmd executable not found at {explicit}")
    found = shutil.which("ilspycmd")
    return str(Path(found).resolve()) if found else None


def run_ilspy(binary, source, destination, timeout):
    out_dir = destination / "project"
    out_dir.mkdir(parents=True, exist_ok=True)
    log = destination / "backend.log"
    with log.open("wb") as stream:
        try:
            proc = subprocess.run(
                [binary, "-p", "-o", str(out_dir), str(source)],
                stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
                timeout=timeout, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise FormatError(f"ilspycmd timed out after {timeout} seconds") from exc
    if proc.returncode:
        raise FormatError(f"ilspycmd exited with status {proc.returncode}; see its log")
    files = sorted(p for p in out_dir.rglob("*") if p.is_file() and not p.is_symlink())
    return [
        {"name": str(p.relative_to(destination)), "size": p.stat().st_size, "sha256": sha256(p.read_bytes()).hexdigest()}
        for p in files[:512]
    ]


def decompile_worker(binary, source, destination, timeout, memory, room):
    work = source.parent
    name = "decompiled.cs"
    # W^X backs the JIT with a sparse file larger than the worker's file size limit.
    env = {"DOTNET_EnableWriteXorExecute": "0", "DOTNET_EnableDiagnostics": "0", "DOTNET_gcServer": "0",
           "DOTNET_GCHeapHardLimit": hex(memory * 1024 * 1024 // 2)}
    invoke([binary, "--disable-updatecheck", str(source)], work, destination / "backend.log",
           timeout, memory, stdout=work / name, file_limit=room, env=env)
    return publish(work, destination, (name,), room)
