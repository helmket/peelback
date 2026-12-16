"""Unicorn extensions: Scylla-style IAT reconstruction, dynamic stage-2 payload carving, and 32-bit PE32 emulation."""

from hashlib import sha256
import struct
import time
import unpack_network

from unpack_formats import FormatError
from unpack_triage import rebuild_pe_image


def _align_up(val, align=0x1000):
    return (val + align - 1) & ~(align - 1)


def _read_cstr(mu, addr, maxlen=256):
    if not addr:
        return ""
    try:
        raw = bytes(mu.mem_read(addr, maxlen))
    except Exception:
        return ""
    return raw.split(b"\x00", 1)[0].decode("latin1", "replace")


def _read_wstr(mu, addr, maxlen=256):
    if not addr:
        return ""
    try:
        raw = bytes(mu.mem_read(addr, maxlen * 2))
    except Exception:
        return ""
    for i in range(0, len(raw) - 1, 2):
        if raw[i] == 0 and raw[i + 1] == 0:
            return raw[:i].decode("utf-16le", "replace")
    return raw.decode("utf-16le", "replace")


def reconstruct_iat_pe(rebuilt_bytes, va_to_api, is_64=True):
    """Scylla-style IAT builder: scan unpacked image for resolved API pointers and append .iatfix."""
    if not va_to_api or len(rebuilt_bytes) < 0x200 or rebuilt_bytes[:2] != b"MZ":
        return rebuilt_bytes, {"entries": 0, "dlls": []}

    buf = bytearray(rebuilt_bytes)
    nt = struct.unpack_from("<I", buf, 0x3C)[0]
    sec_count = struct.unpack_from("<H", buf, nt + 6)[0]
    opt_size = struct.unpack_from("<H", buf, nt + 20)[0]
    opt = nt + 24
    sec_table = opt + opt_size
    headers_size = struct.unpack_from("<I", buf, opt + 60)[0]
    dd_off = 112 if is_64 else 96
    ptr_sz = 8 if is_64 else 4
    ptr_fmt = "<Q" if is_64 else "<I"

    # Must have room for one more 40-byte section header inside headers_size
    if sec_table + (sec_count + 1) * 40 > headers_size:
        return rebuilt_bytes, {"entries": 0, "dlls": []}

    # Scan section data (skipping PE headers) for contiguous runs of resolved API pointers
    start_scan = min((struct.unpack_from("<I", buf, sec_table + i * 40 + 12)[0] for i in range(sec_count)), default=0x1000)
    start_scan = max(0x1000, start_scan)
    runs = []  # list of (first_thunk_rva, dll_name, [fn_names])
    off = start_scan
    limit = len(buf) - ptr_sz
    while off <= limit:
        val = struct.unpack_from(ptr_fmt, buf, off)[0]
        hit = va_to_api.get(val)
        if hit:
            dll, fn = hit
            run_rva = off
            funcs = [fn]
            off += ptr_sz
            while off <= limit:
                v2 = struct.unpack_from(ptr_fmt, buf, off)[0]
                h2 = va_to_api.get(v2)
                if not h2 or h2[0].lower() != dll.lower():
                    break
                funcs.append(h2[1])
                off += ptr_sz
            runs.append((run_rva, dll, funcs))
            if len(runs) >= 64:
                break
        else:
            off += ptr_sz

    if not runs:
        return rebuilt_bytes, {"entries": 0, "dlls": []}

    # Build .iatfix section: descriptors + OFT thunks + DLL strings + IMAGE_IMPORT_BY_NAME entries
    new_sec_rva = _align_up(len(buf), 0x1000)
    if len(buf) < new_sec_rva:
        buf.extend(b"\x00" * (new_sec_rva - len(buf)))

    desc_size = (len(runs) + 1) * 20
    sec_data = bytearray(desc_size)
    dll_name_rvas = {}
    total_entries = 0

    for idx, (first_thunk_rva, dll, funcs) in enumerate(runs):
        dll_low = dll.lower()
        if dll_low not in dll_name_rvas:
            dll_name_rvas[dll_low] = new_sec_rva + len(sec_data)
            sec_data.extend(dll.encode("ascii", "replace") + b"\x00")
            if len(sec_data) & 1:
                sec_data.append(0)

        # Build Hint/Name entries for each function
        hint_rvas = []
        for fn in funcs:
            if fn.startswith("__ord_"):
                ord_num = int(fn[6:]) & 0xFFFF
                hint_rvas.append(((1 << 63) if is_64 else (1 << 31)) | ord_num)
            else:
                if len(sec_data) & 1:
                    sec_data.append(0)
                hint_rvas.append(new_sec_rva + len(sec_data))
                sec_data.extend(b"\x00\x00" + fn.encode("ascii", "replace") + b"\x00")

        # Align OFT array
        while len(sec_data) % ptr_sz:
            sec_data.append(0)
        oft_rva = new_sec_rva + len(sec_data)
        for v in hint_rvas:
            sec_data.extend(struct.pack(ptr_fmt, v))
        sec_data.extend(b"\x00" * ptr_sz)

        struct.pack_into("<IIIII", sec_data, idx * 20, oft_rva, 0, 0, dll_name_rvas[dll_low], first_thunk_rva)
        total_entries += len(funcs)

    sec_aligned = _align_up(len(sec_data), 0x1000)
    sec_data.extend(b"\x00" * (sec_aligned - len(sec_data)))

    # Append .iatfix section & update PE headers
    new_hdr_off = sec_table + sec_count * 40
    struct.pack_into(
        "<8sIIIIIIHHI", buf, new_hdr_off,
        b".iatfix\0", len(sec_data), new_sec_rva, sec_aligned, new_sec_rva,
        0, 0, 0, 0, 0xC0000040,
    )
    struct.pack_into("<H", buf, nt + 6, sec_count + 1)
    struct.pack_into("<I", buf, opt + 56, new_sec_rva + sec_aligned)
    struct.pack_into("<II", buf, opt + dd_off + 8, new_sec_rva, desc_size)
    buf.extend(sec_data)

    return bytes(buf), {
        "entries": total_entries,
        "dlls": sorted({dll for _, dll, _ in runs}),
    }


def _looks_like_pe(blob):
    if len(blob) < 0x100 or blob[:2] != b"MZ":
        return False
    nt = struct.unpack_from("<I", blob, 0x3C)[0]
    if not 0x40 <= nt <= min(0x1000, len(blob) - 24):
        return False
    return blob[nt:nt + 4] == b"PE\0\0"


def carve_dynamic_payloads(mu, allocs, exec_hits, destination):
    """Dump any PE images or executed shellcode written into dynamic VirtualAlloc buffers."""
    dumped = []
    seen_sha = set()
    dump_dir = destination / "dumped"

    for base, size in allocs:
        if len(dumped) >= 16:
            break
        try:
            raw = bytes(mu.mem_read(base, min(size, 8 * 1024 * 1024)))
        except Exception:
            continue
        if not any(raw):
            continue

        # Check for an embedded or mapped PE image starting inside this dynamic allocation
        mz_pos = raw.find(b"MZ")
        found_pe = False
        while mz_pos >= 0 and mz_pos + 0x100 <= len(raw):
            sub = raw[mz_pos:]
            if _looks_like_pe(sub):
                trimmed = sub.rstrip(b"\x00")
                if len(trimmed) < 0x200:
                    trimmed = sub[:min(len(sub), 0x1000)]
                else:
                    trimmed = sub[:_align_up(len(trimmed), 0x200)]
                dig = sha256(trimmed).hexdigest()
                if dig not in seen_sha:
                    seen_sha.add(dig)
                    dump_dir.mkdir(parents=True, exist_ok=True)
                    fname = f"dumped/payload-{len(dumped):02d}-{base + mz_pos:x}.exe"
                    (destination / fname).write_bytes(trimmed)
                    dumped.append({
                        "path": fname, "va": base + mz_pos, "size": len(trimmed),
                        "sha256": dig, "kind": "pe",
                    })
                    found_pe = True
                break
            mz_pos = raw.find(b"MZ", mz_pos + 2)

        # If execution jumped into this dynamic allocation and it wasn't a PE, dump as shellcode!
        hit_va = next((va for va in exec_hits if base <= va < base + size), None)
        if not found_pe and hit_va is not None:
            trimmed = raw.rstrip(b"\x00")
            if len(trimmed) >= 8:
                dig = sha256(trimmed).hexdigest()
                if dig not in seen_sha:
                    seen_sha.add(dig)
                    dump_dir.mkdir(parents=True, exist_ok=True)
                    fname = f"dumped/shellcode-{len(dumped):02d}-{hit_va:x}.bin"
                    (destination / fname).write_bytes(trimmed)
                    dumped.append({
                        "path": fname, "va": hit_va, "size": len(trimmed),
                        "sha256": dig, "kind": "shellcode",
                    })
    return dumped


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


# 32-bit stdcall argument counts (bytes to pop = nargs * 4)
STDCALL_NARGS = {
    "VirtualAlloc": 4, "VirtualFree": 3, "VirtualProtect": 4, "VirtualQuery": 3,
    "LoadLibraryA": 1, "LoadLibraryW": 1, "GetModuleHandleA": 1, "GetModuleHandleW": 1,
    "GetProcAddress": 2, "IsDebuggerPresent": 0, "CheckRemoteDebuggerPresent": 2,
    "HeapAlloc": 3, "HeapFree": 3, "GetProcessHeap": 0, "ExitProcess": 1,
    "GlobalAlloc": 2, "GlobalFree": 1, "GlobalLock": 1, "GlobalUnlock": 1,
    "LocalAlloc": 2, "LocalFree": 1,
    "GetTickCount": 0, "Sleep": 1, "CloseHandle": 1, "GetLastError": 0, "SetLastError": 1,
    "CreateFileA": 7, "CreateFileW": 7, "ReadFile": 5, "GetCurrentProcessId": 0,
    "GetCurrentThreadId": 0, "GetCurrentProcess": 0, "GetCurrentThread": 0,
    "AddVectoredExceptionHandler": 2, "OutputDebugStringA": 1, "OutputDebugStringW": 1,
    "GetSystemMetrics": 1, "FindWindowA": 2, "FindWindowW": 2,
    "MessageBoxA": 4, "MessageBoxW": 4,
}
STDCALL_NARGS.update(unpack_network.NARGS)


def run_unicorn_x86(data, pe, filename, destination, timeout=60):
    """32-bit x86 (PE32) hardened offline Unicorn sandbox with OEP, dynamic dump, and IAT rebuild."""
    from unicorn import (Uc, UcError, UC_ERR_EXCEPTION, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_INSN,
                         UC_HOOK_MEM_INVALID, UC_PROT_ALL, UC_PROT_READ,
                         UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.x86_const import (
        UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
        UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_EIP, UC_X86_REG_ESI, UC_X86_REG_EDI,
        UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS, UC_X86_REG_FS,
        UC_X86_REG_GDTR, UC_X86_REG_EFLAGS, UC_X86_INS_CPUID,
    )

    mu = Uc(UC_ARCH_X86, UC_MODE_32)
    image_base = pe.image_base & 0xFFFFFFFF
    image_size = _align_up(pe.image_size)
    if image_size > 128 * 1024 * 1024:
        raise FormatError("PE32 virtual image exceeds Unicorn emulation limit")

    teb_addr = 0x7EFDD000
    peb_addr = 0x7EFDE000
    ldr_addr = 0x7EFDF000
    kuser_addr = 0x7FFE0000
    stack_base = 0x00180000
    stack_size = 0x00080000
    heap_base = 0x10000000
    heap_cursor = [heap_base + 0x10000]
    vm_cursor = [0x20000000]
    dll_cursor = [0x74000000]
    trap_base = 0x76000000
    trap_size = 0x00100000
    ret_sentinel = trap_base + trap_size - 0x10
    seh_sentinel = ret_sentinel - 0x20
    petite_stub = bool(pe.sections and pe.sections[-1].name.lower() == ".petite")
    page_protections = {}

    mu.mem_map(image_base, image_size, UC_PROT_ALL)
    mu.mem_write(image_base, data[:min(len(data), image_size, pe.headers_size)])
    for sec in pe.sections:
        if sec.raw_size and sec.raw_offset + sec.raw_size <= len(data):
            end = min(sec.raw_size, image_size - sec.rva)
            if end > 0:
                raw_start = (sec.raw_offset - sec.raw_offset % pe.file_alignment
                             if sec.raw_offset < pe.headers_size else sec.raw_offset)
                mu.mem_write(image_base + sec.rva, data[raw_start:raw_start + end])

    mu.mem_map(stack_base, stack_size, UC_PROT_ALL)
    mu.mem_map(teb_addr, 0x10000, UC_PROT_ALL)
    mu.mem_map(kuser_addr, 0x2000, UC_PROT_ALL)
    mu.mem_map(heap_base, 0x02000000, UC_PROT_ALL)
    mu.mem_map(trap_base, trap_size, UC_PROT_ALL)
    mu.mem_write(seh_sentinel, b"\x90" * 0x30)

    # Clean 32-bit HEAP (Flags=2 at +0x40, ForceFlags=0 at +0x44)
    mu.mem_write(heap_base + 0x40, struct.pack("<II", 2, 0))
    # Clean 32-bit KUSER_SHARED_DATA
    mu.mem_write(kuser_addr + 0x260, struct.pack("<I", 19045))
    mu.mem_write(kuser_addr + 0x2D4, b"\x00")
    # Clean 32-bit TEB & PEB
    mu.mem_write(teb_addr + 0x00, struct.pack("<I", 0xFFFFFFFF))  # SEH end-of-chain
    mu.mem_write(teb_addr + 0x04, struct.pack("<I", stack_base + stack_size))
    mu.mem_write(teb_addr + 0x08, struct.pack("<I", stack_base))
    mu.mem_write(teb_addr + 0x18, struct.pack("<I", teb_addr))
    mu.mem_write(teb_addr + 0x20, struct.pack("<I", 4660))
    mu.mem_write(teb_addr + 0x24, struct.pack("<I", 4664))
    mu.mem_write(teb_addr + 0x30, struct.pack("<I", peb_addr))
    mu.mem_write(peb_addr + 0x02, b"\x00")                         # BeingDebugged = 0
    mu.mem_write(peb_addr + 0x08, struct.pack("<I", image_base))
    mu.mem_write(peb_addr + 0x0C, struct.pack("<I", ldr_addr))
    mu.mem_write(peb_addr + 0x18, struct.pack("<I", heap_base))
    mu.mem_write(peb_addr + 0x64, struct.pack("<I", 8))            # NumberOfProcessors
    mu.mem_write(peb_addr + 0x68, struct.pack("<I", 0))            # NtGlobalFlag = 0

    trap_to_api = {}
    dll_mods = {}
    dynamic_allocs = []
    dyn_exec_hits = []
    anti_checks = []
    log = []
    api_calls = [0]
    network = unpack_network.NetworkCapture(mu, 32)
    stopped = [False]
    pending_fault = [None]
    seh_active = [False]
    petite_handler_start = [None]
    tick_ms = [1482000]

    def build_dll_32(dll_name, extra_funcs=()):
        base = dll_cursor[0]
        dll_cursor[0] += 0x00100000
        mu.mem_map(base, 0x10000, UC_PROT_ALL)
        mu.mem_write(base, b"MZ" + b"\x00" * 62)
        mod = {"base": base, "name": dll_name, "exports": {}, "next_va": base + 0x1000}
        dll_mods[dll_name.lower()] = mod
        if petite_stub:
            # Petite resolves ordinal imports by reading the loaded DLL's PE
            # export directory itself, rather than calling GetProcAddress.
            # Expose deterministic ordinal traps in the synthetic DLL.
            hdr = bytearray(0xB00)
            hdr[:2] = b"MZ"
            struct.pack_into("<I", hdr, 0x3C, 0x80)
            hdr[0x80:0x84] = b"PE\0\0"
            struct.pack_into("<HHIIIHH", hdr, 0x84, 0x14C, 0, 0, 0, 0, 0xE0, 0x2102)
            opt = 0x98
            struct.pack_into("<H", hdr, opt, 0x10B)
            struct.pack_into("<I", hdr, opt + 28, base)
            struct.pack_into("<II", hdr, opt + 56, 0x10000, 0x1000)
            struct.pack_into("<I", hdr, opt + 92, 16)
            struct.pack_into("<II", hdr, opt + 96, 0x200, 0x900)
            struct.pack_into("<IIHHIIIIIII", hdr, 0x200,
                             0, 0, 0, 0, 0x250, 1, 512, 0, 0x300, 0, 0)
            hdr[0x250:0x250 + len(dll_name) + 1] = dll_name.encode("ascii") + b"\0"
            for ordinal in range(1, 513):
                struct.pack_into("<I", hdr, 0x300 + (ordinal - 1) * 4,
                                 0x4000 + (ordinal - 1) * 16)
                trap_to_api[base + 0x4000 + (ordinal - 1) * 16] = (dll_name, f"__ord_{ordinal}")
            mu.mem_write(base, bytes(hdr))
            mu.mem_write(base + 0x4000, (b"\xc3" + b"\x90" * 15) * 512)
        for fn in extra_funcs:
            resolve_32(mod, fn)
        return mod

    def resolve_32(mod, fn):
        if fn in mod["exports"]:
            return mod["exports"][fn]
        va = mod["next_va"]
        mod["next_va"] += 16
        mod["exports"][fn] = va
        trap_to_api[va] = (mod["name"], fn)
        mu.mem_write(va, b"\xc3" + b"\x90" * 15)
        return va

    for dn in ("ntdll.dll", "kernel32.dll", "user32.dll", "advapi32.dll"):
        build_dll_32(dn)

    for dll_low, info in _parse_import_dlls_32(data, pe).items():
        if dll_low not in dll_mods:
            build_dll_32(info["name"], info["funcs"])
        mod = dll_mods[dll_low]
        for iat_rva, fn in info["iat_rvas"]:
            va = resolve_32(mod, fn)
            if iat_rva + 4 <= image_size:
                mu.mem_write(image_base + iat_rva, struct.pack("<I", va))

    if petite_stub:
        # Petite uses a deliberate write fault on the restored read-only header
        # as its final control transfer. A fully writable image hides that SEH
        # path and makes the stub report a false corruption error.
        mu.mem_protect(image_base, 0x1000, UC_PROT_READ)
        page_protections[image_base] = (0x02, UC_PROT_READ)

    first_exec = next((s for s in pe.sections if s.flags & 0x20000000), pe.sections[0])
    target_start = image_base + first_exec.rva
    target_end = target_start + max(first_exec.virtual_size, first_exec.raw_size)
    oep_va = [None]
    mpress_defer = first_exec.name.lower().startswith(".mpress")
    mpress_loader_entry = [None]

    def hook_dyn_exec(uc, addr, sz, ud):
        if addr not in dyn_exec_hits and len(dyn_exec_hits) < 16:
            dyn_exec_hits.append(addr)
            log.append(f"Dynamic exec @ {addr:#x}")

    def hook_api_32(uc, addr, sz, ud):
        if addr == seh_sentinel:
            uc.emu_stop()
            return
        if addr == ret_sentinel:
            stopped[0] = True
            uc.emu_stop()
            return
        hit = trap_to_api.get(addr)
        if not hit:
            return
        dll, fn = hit
        api_calls[0] += 1
        esp = uc.reg_read(UC_X86_REG_ESP)
        ret_addr = struct.unpack("<I", bytes(uc.mem_read(esp, 4)))[0]
        count = max(5, unpack_network.NARGS.get(fn, 0))
        args = [struct.unpack("<I", bytes(uc.mem_read(esp + 4 + i * 4, 4)))[0] for i in range(count)]
        nargs = STDCALL_NARGS.get(fn, 0)
        eax = 0

        network_result = network.handle(dll, fn, args, ret_addr)
        if network_result is not None:
            eax = network_result
        elif fn == "VirtualAlloc":
            sz_a = _align_up(max(args[1], 0x1000))
            base = vm_cursor[0]
            vm_cursor[0] += _align_up(sz_a, 0x10000)
            uc.mem_map(base, sz_a, UC_PROT_ALL)
            dynamic_allocs.append((base, sz_a))
            uc.hook_add(UC_HOOK_CODE, hook_dyn_exec, begin=base, end=base + sz_a - 1)
            eax = base
        elif fn == "VirtualProtect":
            if len(log) < 200:
                log.append(f"VirtualProtect32 addr={args[0]:#x} size={args[1]:#x} protect={args[2]:#x} old={args[3]:#x}")
            old_protect = 0x40
            if petite_stub and args[0] and args[1]:
                flags = args[2] & 0xFF
                perm = (UC_PROT_READ if flags & 0x02 or flags & 0x04 or flags & 0x20 or flags & 0x40 else 0)
                perm |= UC_PROT_WRITE if flags & 0x04 or flags & 0x40 else 0
                perm |= UC_PROT_EXEC if flags & 0x10 or flags & 0x20 or flags & 0x40 else 0
                start = args[0] & ~0xFFF
                end = _align_up(args[0] + args[1])
                old_protect = page_protections.get(start, (0x40, UC_PROT_ALL))[0]
                if perm and image_base <= start < end <= image_base + image_size:
                    for page in range(start, end, 0x1000):
                        uc.mem_protect(page, 0x1000, perm)
                        page_protections[page] = (flags, perm)
            if args[3] >= 0x10000:
                uc.mem_write(args[3], struct.pack("<I", old_protect))
            eax = 1
        elif fn in ("HeapAlloc", "GlobalAlloc", "LocalAlloc"):
            if len(log) < 200:
                log.append(f"{fn}32 args={args[:3]}")
            sz_h = max(args[2] if fn == "HeapAlloc" else args[1], 0x10)
            allocated = _align_up(sz_h, 0x10)
            if heap_cursor[0] + allocated <= heap_base + 0x02000000:
                eax = heap_cursor[0]
                heap_cursor[0] += allocated
        elif fn in ("GlobalLock",):
            eax = args[0]
        elif fn in ("GlobalFree", "LocalFree", "GlobalUnlock"):
            eax = 0
        elif fn in ("MessageBoxA", "MessageBoxW"):
            read_text = _read_wstr if fn.endswith("W") else _read_cstr
            log.append(f"{fn}: {read_text(uc, args[1])[:160]!r} ({read_text(uc, args[2])[:80]!r})")
            eax = 1
        elif fn == "GetProcessHeap":
            eax = heap_base
        elif fn in ("LoadLibraryA", "LoadLibraryW", "GetModuleHandleA", "GetModuleHandleW"):
            if not args[0]:
                eax = image_base
            else:
                nm = _read_wstr(uc, args[0]) if fn.endswith("W") else _read_cstr(uc, args[0])
                bn = nm.replace("/", "\\").rsplit("\\", 1)[-1].lower()
                if bn and not bn.endswith((".dll", ".exe")):
                    bn += ".dll"
                if bn and bn not in dll_mods:
                    build_dll_32(bn)
                eax = dll_mods[bn]["base"] if bn in dll_mods else image_base
        elif fn == "GetProcAddress":
            mod = next((m for m in dll_mods.values() if m["base"] == args[0]), None)
            if mod:
                nm = f"__ord_{args[1] & 0xFFFF}" if args[1] < 0x10000 else _read_cstr(uc, args[1])
                eax = resolve_32(mod, nm)
        elif fn == "IsDebuggerPresent":
            if "IsDebuggerPresent" not in anti_checks:
                anti_checks.append("IsDebuggerPresent")
            eax = 0
        elif fn == "CheckRemoteDebuggerPresent":
            if args[1] >= 0x10000:
                uc.mem_write(args[1], struct.pack("<I", 0))
            eax = 1
        elif fn == "GetTickCount":
            tick_ms[0] += 1
            eax = tick_ms[0]
        elif fn == "ExitProcess":
            stopped[0] = True
            uc.emu_stop()
            return
        else:
            eax = 1

        if len(log) < 200:
            log.append(f"API32 #{api_calls[0]}: {dll}!{fn} -> {eax:#x}")
        uc.reg_write(UC_X86_REG_EAX, eax)
        uc.reg_write(UC_X86_REG_ESP, esp + 4 + nargs * 4)
        uc.reg_write(UC_X86_REG_EIP, ret_addr)

    def hook_oep_32(uc, addr, sz, ud):
        if seh_active[0]:
            if not petite_stub or petite_handler_start[0] is None or addr >= petite_handler_start[0]:
                return
        if bytes(uc.mem_read(addr, 1)) == b"\xC3":
            return
        if mpress_defer:
            if mpress_loader_entry[0] is None:
                mpress_loader_entry[0] = addr
                log.append(f"MPRESS loader transfer at {addr:#x}")
                return
            if abs(addr - mpress_loader_entry[0]) < 0x1000:
                return
            # MPRESS commonly enters an import-fixing helper in the restored
            # section before transferring to the application. Avoid treating
            # that first helper as the OEP.
            oep_va[0] = addr
            log.append(f"OEP32 reached after MPRESS loader at {addr:#x}")
            stopped[0] = True
            uc.emu_stop()
            return
        oep_va[0] = addr
        log.append(f"OEP32 reached at {addr:#x}")
        stopped[0] = True
        uc.emu_stop()

    def hook_rewritten_entry_32(uc, addr, sz, ud):
        if bytes(uc.mem_read(ep_va, len(packed_entry_bytes))) == packed_entry_bytes:
            return
        oep_va[0] = addr
        log.append(f"OEP32 reached at rewritten entry {addr:#x}")
        stopped[0] = True
        uc.emu_stop()

    def hook_cpuid_32(uc, ud):
        eax = uc.reg_read(UC_X86_REG_EAX) & 0xFFFFFFFF
        if eax == 0:
            regs = (0x16, 0x756E6547, 0x6C65746E, 0x49656E69)
        elif eax == 1:
            if "CPUID:leaf1" not in anti_checks:
                anti_checks.append("CPUID:leaf1")
            regs = (0x000906EC, 0x00100800, 0x7FFAFBBF & ~(1 << 31), 0xBFEBFBFF)
        else:
            if 0x40000000 <= eax <= 0x400000FF and f"CPUID:{eax:#x}" not in anti_checks:
                anti_checks.append(f"CPUID:{eax:#x}")
            regs = (0, 0, 0, 0)
        uc.reg_write(UC_X86_REG_EAX, regs[0])
        uc.reg_write(UC_X86_REG_EBX, regs[1])
        uc.reg_write(UC_X86_REG_ECX, regs[2])
        uc.reg_write(UC_X86_REG_EDX, regs[3])
        return 1

    def hook_invalid_32(uc, access, addr, size, value, ud):
        eip = uc.reg_read(UC_X86_REG_EIP)
        pending_fault[0] = (access, addr, eip)
        log.append(f"Invalid memory access {access} at {addr:#x}, size {size}, EIP {eip:#x}")
        try:
            regs = (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
                    UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_ESP, UC_X86_REG_EBP)
            log.append("Fault32 registers: " + " ".join(f"{uc.reg_read(reg):#x}" for reg in regs)
                       + f" code={bytes(uc.mem_read(eip, 16)).hex()}")
        except Exception:
            pass
        return False

    ep_va = image_base + pe.entry_rva
    packed_entry_bytes = bytes(mu.mem_read(ep_va, 16))
    upack_candidate = None
    if (pe.sections[0].raw_offset < pe.headers_size and
            packed_entry_bytes[:1] == b"\xbe" and packed_entry_bytes[5:7] == b"\xad\x50"):
        table_va = struct.unpack_from("<I", packed_entry_bytes, 1)[0]
        if image_base <= table_va < image_base + image_size - 4:
            candidate = struct.unpack("<I", bytes(mu.mem_read(table_va, 4)))[0]
            if (target_start <= candidate < min(target_end, image_base + image_size - 32)
                    and candidate != ep_va):
                upack_candidate = (candidate, bytes(mu.mem_read(candidate, 32)))
    mu.hook_add(UC_HOOK_CODE, hook_api_32, begin=trap_base, end=trap_base + trap_size - 1)
    mu.hook_add(UC_HOOK_CODE, hook_api_32, begin=0x74000000, end=0x75FFFFFF)
    entry_offset = pe.file_offset(pe.entry_rva)
    pecompact_stub = (entry_offset is not None and
                      b"PECompact2" in data[entry_offset:entry_offset + 128])
    if ep_va < target_start or ep_va >= target_end:
        mu.hook_add(UC_HOOK_CODE, hook_oep_32, begin=target_start, end=max(target_start, target_end - 1))
    elif pecompact_stub:
        mu.hook_add(UC_HOOK_CODE, hook_rewritten_entry_32, begin=ep_va, end=ep_va)
    mu.hook_add(UC_HOOK_INSN, hook_cpuid_32, None, 1, 0, UC_X86_INS_CPUID)
    mu.hook_add(UC_HOOK_MEM_INVALID, hook_invalid_32)

    def _gdt_entry(base_a, limit_a, access, flags):
        e = (limit_a & 0xFFFF) | ((base_a & 0xFFFFFF) << 16)
        e |= ((access & 0xFF) << 40) | (((limit_a >> 16) & 0xF) << 48)
        e |= ((flags & 0xF) << 52) | (((base_a >> 24) & 0xFF) << 56)
        return struct.pack("<Q", e)

    gdt_addr = teb_addr + 0x4000
    gdt = bytearray(0x100)
    # 0x18 (index 3): flat 32-bit code
    gdt[0x18:0x20] = _gdt_entry(0, 0xFFFFF, 0x9A, 0xC)
    # 0x20 (index 4): flat 32-bit data
    gdt[0x20:0x28] = _gdt_entry(0, 0xFFFFF, 0x92, 0xC)
    # 0x38 (index 7): FS -> 32-bit TEB at teb_addr
    gdt[0x38:0x40] = _gdt_entry(teb_addr, 0xFFF, 0x92, 0x4)
    mu.mem_write(gdt_addr, bytes(gdt))
    mu.reg_write(UC_X86_REG_GDTR, (0, gdt_addr, 0x47, 0))
    mu.reg_write(UC_X86_REG_CS, 0x18)
    mu.reg_write(UC_X86_REG_DS, 0x20)
    mu.reg_write(UC_X86_REG_ES, 0x20)
    mu.reg_write(UC_X86_REG_SS, 0x20)
    mu.reg_write(UC_X86_REG_FS, 0x38)

    t0 = time.monotonic()
    deadline = t0 + max(5, timeout)
    esp = stack_base + stack_size - 0x2000
    mu.mem_write(esp, struct.pack("<I", ret_sentinel))
    mu.reg_write(UC_X86_REG_ESP, esp)
    mu.reg_write(UC_X86_REG_EBP, esp + 0x100)
    mu.reg_write(UC_X86_REG_EBX, peb_addr)

    def dispatch_seh_32(access, fault_addr, fault_eip):
        try:
            original_instruction = bytes(mu.mem_read(fault_eip, 12))
            frame = struct.unpack("<I", bytes(mu.mem_read(teb_addr, 4)))[0]
            if not stack_base <= frame < stack_base + stack_size - 8:
                return None
            handler = struct.unpack("<I", bytes(mu.mem_read(frame + 4, 4)))[0]
            if not image_base <= handler < image_base + image_size:
                return None
            if petite_stub:
                # Windows installs an exception-dispatch registration in FS:0
                # while invoking an x86 SEH handler. Petite walks that link
                # to the registration it installed and reuses its stack area.
                guard = frame - 0x200
                mu.mem_write(guard, struct.pack("<II", frame, seh_sentinel))
                mu.mem_write(teb_addr, struct.pack("<I", guard))
                mu.reg_write(UC_X86_REG_ESP, guard - 0x40)
                mu.reg_write(UC_X86_REG_EFLAGS, mu.reg_read(UC_X86_REG_EFLAGS) & ~0x100)
                mu.reg_write(UC_X86_REG_EIP, handler)
                seh_active[0] = True
                if petite_handler_start[0] is None:
                    petite_handler_start[0] = handler
                log.append(f"SEH32 Petite {fault_eip:#x} -> {handler:#x} code={access:#x}")
                return handler
            # Windows CONTEXT_i386: control, integer and segment registers.
            regs = (
                (0x9C, UC_X86_REG_EDI), (0xA0, UC_X86_REG_ESI),
                (0xA4, UC_X86_REG_EBX), (0xA8, UC_X86_REG_EDX),
                (0xAC, UC_X86_REG_ECX), (0xB0, UC_X86_REG_EAX),
                (0xB4, UC_X86_REG_EBP), (0xB8, UC_X86_REG_EIP),
                (0xC0, UC_X86_REG_EFLAGS), (0xC4, UC_X86_REG_ESP),
            )
            context = bytearray(0x2CC)
            struct.pack_into("<I", context, 0, 0x10007)
            for offset, reg in regs:
                struct.pack_into("<I", context, offset, mu.reg_read(reg) & 0xFFFFFFFF)
            call_base = (mu.reg_read(UC_X86_REG_ESP) - 0x1000) & ~0xF
            if call_base < stack_base + 0x2000:
                return None
            record_va = call_base + 0x100
            context_va = call_base + 0x200
            call_sp = call_base + 0x40
            record = bytearray(0x50)
            kind = 1 if access in (20, 22) else 8 if access in (21, 23) else 0
            struct.pack_into("<IIIII", record, 0, 0xC0000005, 0, 0, fault_eip, 2)
            struct.pack_into("<II", record, 0x14, kind, fault_addr)
            mu.mem_write(record_va, bytes(record))
            mu.mem_write(context_va, bytes(context))
            mu.mem_write(call_sp, struct.pack("<IIIII", seh_sentinel, record_va, frame, context_va, 0))
            mu.reg_write(UC_X86_REG_ESP, call_sp)
            mu.reg_write(UC_X86_REG_EIP, handler)
            seh_active[0] = True
            try:
                mu.emu_start(handler, seh_sentinel, timeout=2_000_000)
            finally:
                seh_active[0] = False
            disposition = mu.reg_read(UC_X86_REG_EAX) & 0xFFFFFFFF
            new_eip = struct.unpack("<I", bytes(mu.mem_read(context_va + 0xB8, 4)))[0]
            log.append(f"SEH32 handler {handler:#x} returned {disposition:#x}, context EIP {new_eip:#x}, "
                       f"code {bytes(mu.mem_read(fault_eip, 12)).hex()}")
            if mu.reg_read(UC_X86_REG_EIP) != seh_sentinel or disposition != 0:
                return None
            changed = bytes(mu.mem_read(context_va, len(context)))
            resume = struct.unpack_from("<I", changed, 0xB8)[0]
            if resume == fault_eip and bytes(mu.mem_read(fault_eip, 12)) == original_instruction:
                return None
            for offset, reg in regs:
                mu.reg_write(reg, struct.unpack_from("<I", changed, offset)[0])
            log.append(f"SEH32: {fault_eip:#x} -> {resume:#x}")
            return resume
        except Exception as exc:
            log.append(f"SEH32 dispatch failed: {exc}")
            return None

    cur = ep_va
    while time.monotonic() < deadline and not stopped[0]:
        rem_us = max(250_000, int((deadline - time.monotonic()) * 1_000_000))
        try:
            mu.emu_start(cur, 0, timeout=min(rem_us, 15_000_000))
        except Exception as exc:
            if pending_fault[0] is not None:
                fault = pending_fault[0]
                pending_fault[0] = None
                resumed = dispatch_seh_32(*fault)
                if resumed is not None:
                    cur = resumed
                    continue
            if petite_stub and isinstance(exc, UcError) and exc.errno == UC_ERR_EXCEPTION:
                fault_eip = mu.reg_read(UC_X86_REG_EIP)
                resumed = dispatch_seh_32(0x80000004, 0, fault_eip)
                if resumed is not None:
                    cur = resumed
                    continue
            log.append(f"Emulation32 exception at {mu.reg_read(UC_X86_REG_EIP):#x}: {exc}")
            break
        if pending_fault[0] is not None:
            fault = pending_fault[0]
            pending_fault[0] = None
            resumed = dispatch_seh_32(*fault)
            if resumed is not None:
                cur = resumed
                continue
            log.append(f"SEH32 dispatch failed at {fault[2]:#x}")
            break
        cur = mu.reg_read(UC_X86_REG_EIP)
        if cur == ret_sentinel:
            break

    mapped = bytes(mu.mem_read(image_base, image_size))
    if oep_va[0] is None and upack_candidate is not None:
        candidate, initial_code = upack_candidate
        current_code = mapped[candidate - image_base:candidate - image_base + 32]
        if (sum(a != b for a, b in zip(current_code, initial_code)) >= 8 and
                any(current_code)):
            oep_va[0] = candidate
            log.append(f"UPack header OEP candidate restored at {candidate:#x}")
    destination.mkdir(parents=True, exist_ok=True)
    network_artifact = network.write(destination)
    dumped = carve_dynamic_payloads(mu, dynamic_allocs, dyn_exec_hits, destination)
    (destination / "backend.log").write_bytes(("\n".join(log) + "\n").encode("utf-8"))

    if oep_va[0] is None and not dumped:
        raise FormatError("Unicorn x86 emulation did not reach an OEP or dump a stage-2 payload")

    oep_rva = (oep_va[0] - image_base) if oep_va[0] is not None else pe.entry_rva
    rebuilt = rebuild_pe_image(mapped, pe, oep_rva=oep_rva)
    rebuilt, iat_info = reconstruct_iat_pe(rebuilt, trap_to_api, is_64=False)
    meta = (
        f"arch=x86\nbase={image_base:#x}\nsize_of_image={image_size:#x}\n"
        f"entry_rva={pe.entry_rva:#x}\noep_rva={oep_rva:#x}\n"
        f"elapsed_sec={time.monotonic() - t0:.2f}\napi_calls={api_calls[0]}\n"
        f"rebuilt_iat_entries={iat_info['entries']}\ndumped_payloads={len(dumped)}\n"
    ).encode("ascii")

    artifacts = [network_artifact]
    for name, blob in (("unpacked.bin", mapped), ("rebuilt.exe", rebuilt), ("unpacked.meta", meta)):
        (destination / name).write_bytes(blob)
        artifacts.append({"name": name, "size": len(blob), "sha256": sha256(blob).hexdigest()})

    extra = {
        "arch": "x86",
        "anti_checks": anti_checks,
        "rebuilt_iat_entries": iat_info["entries"],
        "rebuilt_iat_dlls": iat_info["dlls"],
        "dumped_payloads": dumped,
    }
    return mapped, rebuilt, oep_rva, artifacts, extra
