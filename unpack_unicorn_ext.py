"""Helpers shared by the x86 and x64 emulators: guest strings, payload carving and import parsing."""

import ctypes
from functools import lru_cache
from hashlib import sha256
import re
import struct

from unpack_carve import changes_since_loading, find_pes, image_identity, is_dll, is_stand_in
from unpack_start import RUN_RANK


def _align_up(val, align=0x1000):
    return (val + align - 1) & ~(align - 1)


@lru_cache(maxsize=2)
def _pending_exception_offset(mode):
    """Locate QEMU's old_exception field in a saved CPU context by watching a division fault set it."""
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_HOOK_INTR
    probe = Uc(UC_ARCH_X86, mode)
    probe.mem_map(0x1000, 0x1000)
    probe.mem_write(0x1000, b"\xf7\xf3")
    probe.hook_add(UC_HOOK_INTR, lambda uc, number, user: uc.emu_stop())
    before = probe.context_save()
    try:
        probe.emu_start(0x1000, 0x1002)
    except UcError:
        return None
    after = probe.context_save()
    old, new = (ctypes.string_at(context._context, context.size) for context in (before, after))
    found = [i for i in range(0, len(old) - 3, 4) if old[i:i + 4] == b"\xff" * 4 and new[i:i + 4] == bytes(4)]
    return found[0] if len(found) == 1 else None


def clear_pending_exception(mu, mode):
    """Forget the last CPU exception once its handler is about to run.

    Unicorn keeps it marked as in flight, so a second division error would become a double fault
    and the exceptions after that would be lost.
    """
    offset = _pending_exception_offset(mode)
    if offset is not None:
        context = mu.context_save()
        ctypes.memset(ctypes.cast(context._context, ctypes.c_void_p).value + offset, 0xFF, 4)
        mu.context_restore(context)


def _read_text(mu, addr, unit, maxlen):
    """Read up to a terminator one page at a time. A string may end right before unmapped memory."""
    raw = bytearray()
    while addr and len(raw) < maxlen * unit:
        size = min(0x1000 - (addr & 0xFFF), maxlen * unit - len(raw))
        try:
            chunk = bytes(mu.mem_read(addr, size))
        except Exception:
            break
        start = len(raw) - len(raw) % unit
        raw += chunk
        for end in range(start, len(raw) - unit + 1, unit):
            if not any(raw[end:end + unit]):
                return bytes(raw[:end])
        addr += size
    return bytes(raw)


def _read_cstr(mu, addr, maxlen=256):
    return _read_text(mu, addr, 1, maxlen).decode("latin1", "replace")


def _read_wstr(mu, addr, maxlen=256):
    return _read_text(mu, addr, 2, maxlen).decode("utf-16le", "replace")


MAX_COPIES = 16
MAX_DUMPS = 16  # For executables, and once more for everything else.
MAX_REGION = 32 * 1024 * 1024
MAX_DUMP_BYTES = 128 * 1024 * 1024


def _damaged_pe(raw):
    """Offset of a PE whose signatures survive although its headers no longer parse, as some loaders leave it."""
    position = raw.find(b"MZ")
    while 0 <= position <= len(raw) - 0x40:
        nt = position + struct.unpack_from("<I", raw, position + 0x3C)[0]
        if 0x40 <= nt - position <= 0x1000 and raw[nt:nt + 4] == b"PE\0\0":
            return position
        position = raw.find(b"MZ", position + 2)
    return None


def carve_dynamic_payloads(mu, blocks, exec_hits, destination, captured=(), others=()):
    """Dump PE images and executed shellcode from memory the sample allocated.

    `blocks` are the allocations of the sample, with the last contents of those that it freed.
    `captured` lists (origin, address, bytes, whether it was started or scheduled) for payloads seen on their way out, with
    a file name instead of an address for files.
    `others` lists (label, address, size, bytes at load time) for the heap, the stack and the image itself.
    Returns the saved payloads and the number of payloads left out.
    """
    found, held, missed = {}, 0, 0

    def add(blob, va, kind, origin, started=False):
        nonlocal held, missed
        if is_stand_in(blob):
            return  # Peelback's own file, not something that the sample carried.
        digest = sha256(blob).hexdigest()
        item = found.get(digest)
        run = "started" if started is True else started or None
        if item is not None:
            item["copies"].append(origin)
            if RUN_RANK[run] > RUN_RANK[item["run"]]:
                # The copy that runs tells where the program is and what it gets.
                item["copies"][-1] = item["origin"]
                item.update(va=va, kind=kind, origin=origin, run=run)
            return
        found[digest] = {"blob": blob, "va": va, "kind": kind, "origin": origin, "run": run, "copies": []}
        held += len(blob)
        # A sample can release any number of files. What it started matters most, and then what came first.
        while held > MAX_DUMP_BYTES:
            last = min(reversed(found), key=lambda key: RUN_RANK[found[key]["run"]])
            held -= len(found.pop(last)["blob"])
            missed += 1

    for origin, va, blob, started in captured:
        add(blob, va, "pe" if blob[:2] == b"MZ" else "file" if isinstance(va, str) else "shellcode", origin, started)
    rebuilt = {item["va"]: digest for digest, item in found.items()
               if item["kind"] == "pe" and item["origin"].startswith("program started from memory")}
    for block in blocks:
        base, size, raw = block.base, block.size, block.contents
        if raw is None:
            try:
                raw = bytes(mu.mem_read(base, min(size, MAX_REGION)))
            except Exception:
                continue
        known = False
        hit = next((va for va in exec_hits if base <= va < base + size), None)
        for offset, blob, layout in find_pes(raw, address=base):
            known = True
            original = found.get(rebuilt.get(base + offset)) if layout == "loaded image" else None
            identity = image_identity(blob) if original is not None else None
            if (identity is not None and identity == image_identity(original["blob"]) and
                    changes_since_loading(original["blob"], blob, ignore_bss=True) is not None):
                original["copies"].append("loaded image in memory")
                continue
            add(blob, base + offset, "pe", layout + " in memory",
                 hit is not None and base + offset <= hit < base + offset + len(blob))
        trimmed = raw.rstrip(b"\0")
        damaged = None if known else _damaged_pe(raw)
        if damaged is not None:
            known = True
            add(raw[damaged:max(len(trimmed), damaged + 0x200)], base + damaged, "pe", "damaged PE headers in memory")
        if not known and hit is not None and len(trimmed) >= 8:
            add(trimmed, hit, "shellcode", "executed memory")
    for label, base, size, initial in others:
        try:
            raw = bytes(mu.mem_read(base, min(size, 4 * MAX_REGION)))
        except Exception:
            continue
        # Offset 0 of the image is the sample itself. What was already in the file is found there.
        for offset, blob, layout in find_pes(raw, start=1 if initial else 0, address=base):
            if initial[offset:offset + len(blob)] != blob:
                add(blob, base + offset, "pe", f"{layout} {label}")

    dumped, count = [], {True: 0, False: 0}
    for digest, item in sorted(found.items(), key=lambda pair: -RUN_RANK[pair[1]["run"]]):
        blob, va, kind = item["blob"], item["va"], item["kind"]
        if count[kind == "pe"] >= MAX_DUMPS:
            missed += 1
            continue
        count[kind == "pe"] += 1
        (destination / "dumped").mkdir(parents=True, exist_ok=True)
        if isinstance(va, str):
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", va).strip(".")[-64:] or "file"
            name = f"dumped/file-{len(dumped):02d}-{safe}"
        else:
            stem = "payload" if kind == "pe" else "shellcode"
            name = f"dumped/{stem}-{len(dumped):02d}-{va:x}.{'bin' if kind != 'pe' else 'dll' if is_dll(blob) else 'exe'}"
        (destination / name).write_bytes(blob)
        dumped.append({"path": name, "va": va if isinstance(va, int) else None, "size": len(blob), "sha256": digest,
                       "kind": kind, "origin": item["origin"], **({item["run"]: True} if item["run"] else {}),
                       **({"copies": item["copies"][:MAX_COPIES]} if item["copies"] else {})})
    return dumped, missed


def _parse_import_dlls_32(data, pe):
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    opt = nt + 24
    imp_rva, imp_size = struct.unpack_from("<II", data, opt + 96 + 8)
    if not imp_rva or imp_size < 20:
        return {}
    imp_off = pe.file_offset(imp_rva, 20)
    if imp_off is None:
        return {}
    imports = {}
    pos = imp_off
    while pos + 20 <= len(data):
        orig_first, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", data, pos)
        pos += 20
        if not name_rva and not first_thunk:
            break
        name_off = pe.file_offset(name_rva, 1)
        if name_off is None:
            continue
        dll = data[name_off:name_off + 128].split(b"\x00", 1)[0].decode("ascii", "replace")
        if not dll:
            continue
        entry = imports.setdefault(dll.lower(), {"name": dll, "funcs": [], "iat_rvas": []})
        t_off = pe.file_offset(orig_first or first_thunk, 4)
        idx = 0
        while t_off is not None and t_off + 4 <= len(data) and idx < 2048:
            val = struct.unpack_from("<I", data, t_off)[0]
            if not val:
                break
            iat_rva = first_thunk + idx * 4
            if val & 0x80000000:
                fn = f"__ord_{val & 0xFFFF}"
            else:
                h_off = pe.file_offset(val & 0x7FFFFFFF, 3)
                fn = data[h_off + 2:h_off + 130].split(b"\x00", 1)[0].decode("ascii", "replace") if h_off is not None else f"__imp_{idx}"
            entry["funcs"].append(fn)
            entry["iat_rvas"].append((iat_rva, fn))
            t_off += 4
            idx += 1
    return imports
