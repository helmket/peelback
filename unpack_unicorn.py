"""Portable offline x86-64 Unicorn sandbox backend for generic PE section recovery."""

from hashlib import sha256
import struct
import time

from unpack_formats import FormatError
from unpack_triage import rebuild_pe_image


MAX_EMU_IMAGE = 256 * 1024 * 1024

NTDLL_EXPORTS = sorted({
    "NtAllocateVirtualMemory", "NtClose", "NtCreateDebugObject", "NtCreateFile",
    "NtDelayExecution", "NtFlushInstructionCache", "NtFreeVirtualMemory",
    "NtMapViewOfSection", "NtOpenFile", "NtOpenSection", "NtProtectVirtualMemory",
    "NtQueryInformationProcess", "NtQueryInformationThread", "NtQueryObject",
    "NtQuerySystemInformation", "NtQueryVirtualMemory", "NtRaiseHardError",
    "NtReadVirtualMemory", "NtResumeProcess", "NtSetInformationProcess",
    "NtSetInformationThread", "NtSuspendProcess", "NtTerminateProcess",
    "NtUnmapViewOfSection", "NtWriteFile", "NtWriteVirtualMemory",
    "RtlAddVectoredExceptionHandler", "RtlAllocateHeap", "RtlCaptureContext",
    "RtlCreateHeap", "RtlDeleteCriticalSection", "RtlEnterCriticalSection",
    "RtlFreeHeap", "RtlGetLastWin32Error", "RtlGetVersion", "RtlInitUnicodeString",
    "RtlInitializeCriticalSection", "RtlLeaveCriticalSection", "RtlLookupFunctionEntry",
    "RtlNtStatusToDosError", "RtlRaiseException", "RtlRemoveVectoredExceptionHandler",
    "RtlUnwindEx", "RtlVirtualUnwind",
    "ZwAllocateVirtualMemory", "ZwClose", "ZwCreateDebugObject", "ZwCreateFile",
    "ZwDelayExecution", "ZwFlushInstructionCache", "ZwFreeVirtualMemory",
    "ZwMapViewOfSection", "ZwOpenFile", "ZwOpenSection", "ZwProtectVirtualMemory",
    "ZwQueryInformationProcess", "ZwQueryInformationThread", "ZwQueryObject",
    "ZwQuerySystemInformation", "ZwQueryVirtualMemory", "ZwRaiseHardError",
    "ZwReadVirtualMemory", "ZwResumeProcess", "ZwSetInformationProcess",
    "ZwSetInformationThread", "ZwSuspendProcess", "ZwTerminateProcess",
    "ZwUnmapViewOfSection", "ZwWriteFile", "ZwWriteVirtualMemory",
})

KERNEL32_EXPORTS = sorted({
    "AddVectoredExceptionHandler", "CloseHandle", "CreateFileA", "CreateFileW",
    "CreateMutexA", "CreateMutexW", "CreateThread", "DeleteCriticalSection",
    "DecodePointer", "EncodePointer", "EnterCriticalSection", "ExitProcess",
    "FlsAlloc", "FlsFree", "FlsGetValue", "FlsSetValue", "FreeLibrary",
    "GetCommandLineA", "GetCommandLineW", "GetCurrentProcess", "GetCurrentProcessId",
    "GetCurrentThread", "GetCurrentThreadId", "GetEnvironmentStringsW",
    "GetFirmwareEnvironmentVariableExW", "GetFirmwareEnvironmentVariableW",
    "GetLastError", "GetModuleFileNameA", "GetModuleFileNameW",
    "GetModuleHandleA", "GetModuleHandleExA", "GetModuleHandleExW", "GetModuleHandleW",
    "GetProcAddress", "GetProcessHeap", "GetStartupInfoW", "GetStdHandle",
    "GetSystemInfo", "GetSystemTimeAsFileTime", "GetTickCount", "GetTickCount64",
    "GetVersion", "GetVersionExA", "GetVersionExW", "GlobalAlloc", "GlobalFree",
    "HeapAlloc", "HeapCreate", "HeapDestroy", "HeapFree", "HeapReAlloc",
    "HeapSetInformation", "HeapSize", "InitializeCriticalSection",
    "InitializeCriticalSectionAndSpinCount", "InitializeCriticalSectionEx",
    "InitializeSListHead", "IsDebuggerPresent", "IsProcessorFeaturePresent",
    "LeaveCriticalSection", "LoadLibraryA", "LoadLibraryExA", "LoadLibraryExW",
    "LoadLibraryW", "LocalAlloc", "LocalFree", "MultiByteToWideChar",
    "OutputDebugStringA", "OutputDebugStringW", "QueryPerformanceCounter",
    "QueryPerformanceFrequency", "RaiseException", "ReadFile", "RtlCaptureContext",
    "RtlLookupFunctionEntry", "RtlUnwindEx", "RtlVirtualUnwind", "SetLastError",
    "SetUnhandledExceptionFilter", "Sleep", "TlsAlloc", "TlsFree", "TlsGetValue",
    "TlsSetValue", "UnhandledExceptionFilter", "VirtualAlloc", "VirtualAllocEx",
    "VirtualFree", "VirtualProtect", "VirtualProtectEx", "VirtualQuery",
    "WideCharToMultiByte", "WriteFile",
})

BASE_DLL_EXPORTS = {
    "ntdll.dll": NTDLL_EXPORTS,
    "kernel32.dll": KERNEL32_EXPORTS,
    "kernelbase.dll": KERNEL32_EXPORTS,
}


def unicorn_problem():
    try:
        import unicorn  # noqa: F401
        return None
    except ImportError:
        return "Python unicorn package is not installed. Run 'pip install unicorn' to enable offline x64 emulation."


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


def _parse_tls_callbacks(data, pe):
    """Extract x64 TLS callback VAs directly from the PE headers."""
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    opt = nt + 24
    opt_size = struct.unpack_from("<H", data, nt + 20)[0]
    if opt_size < 112 + 80:
        return []
    tls_rva, tls_size = struct.unpack_from("<II", data, opt + 112 + 9 * 8)
    if not tls_rva or tls_size < 32:
        return []
    tls_off = pe.file_offset(tls_rva, 40)
    if tls_off is None:
        return []
    cb_va = struct.unpack_from("<Q", data, tls_off + 24)[0]
    if not cb_va or cb_va < pe.image_base:
        return []
    cb_off = pe.file_offset(cb_va - pe.image_base, 8)
    if cb_off is None:
        return []
    callbacks = []
    for idx in range(16):
        if cb_off + (idx + 1) * 8 > len(data):
            break
        va = struct.unpack_from("<Q", data, cb_off + idx * 8)[0]
        if not va:
            break
        callbacks.append(va)
    return callbacks


def _parse_import_dlls(data, pe):
    """Extract imported DLL names and API names from the PE import directory."""
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    opt = nt + 24
    imp_rva, imp_size = struct.unpack_from("<II", data, opt + 112 + 8)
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
        entry_list = imports.setdefault(dll.lower(), {"name": dll, "funcs": [], "iat_rvas": []})
        thunk_rva = orig_first or first_thunk
        t_off = pe.file_offset(thunk_rva, 8)
        idx = 0
        while t_off is not None and t_off + 8 <= len(data) and idx < 2048:
            val = struct.unpack_from("<Q", data, t_off)[0]
            if not val:
                break
            iat_rva = first_thunk + idx * 8
            if val & (1 << 63):
                fn_name = f"__ord_{val & 0xFFFF}"
            else:
                hint_off = pe.file_offset(val & 0xFFFFFFFF, 3)
                if hint_off is not None:
                    fn_name = data[hint_off + 2:hint_off + 130].split(b"\x00", 1)[0].decode("ascii", "replace")
                else:
                    fn_name = f"__imp_{idx}"
            entry_list["funcs"].append(fn_name)
            entry_list["iat_rvas"].append((iat_rva, fn_name))
            t_off += 8
            idx += 1
    return imports


class _Sandbox:
    def __init__(self, mu, data, pe, filename):
        from unicorn import UC_PROT_ALL
        self.mu = mu
        self.pe = pe
        self.image_base = pe.image_base
        self.image_size = _align_up(pe.image_size)
        if self.image_size > MAX_EMU_IMAGE:
            raise FormatError("PE virtual image exceeds Unicorn emulation memory limit")

        self.kuser_addr = 0x7FFE0000
        self.teb_addr = 0x7FF00000
        self.peb_addr = 0x7FF02000
        self.ldr_addr = 0x7FF03000
        self.ldr_cursor = 0x7FF04000
        self.tls_array = 0x7FF08000
        self.proc_params = 0x7FF09000
        self.stack_base = 0x00100000
        self.stack_size = 0x00100000
        self.heap_cursor = 0x20000000
        self.vm_cursor = 0x30000000
        self.dll_cursor = 0x7FF800000000
        self.trap_base = 0x7FF900000000
        self.trap_size = 0x00200000
        self.return_sentinel = self.trap_base + self.trap_size - 0x10

        self.trap_to_api = {}
        self.dll_modules = {}
        self.ldr_entries = []
        self.ldr_head = self.ldr_addr + 0x10
        self.section_handles = {}
        self.next_handle = 0x100
        self.tls_slots = {}
        self.next_tls = 1
        self.last_error = 0
        self.api_calls = 0
        self.stopped = False
        self.ssn_to_name = {}
        self.log = []

        # Map core synthetic regions
        mu.mem_map(self.image_base, self.image_size, UC_PROT_ALL)
        mu.mem_write(self.image_base, data[:pe.headers_size])
        for sec in pe.sections:
            if sec.raw_size and sec.raw_offset + sec.raw_size <= len(data):
                end = min(sec.raw_size, self.image_size - sec.rva)
                if end > 0:
                    mu.mem_write(self.image_base + sec.rva, data[sec.raw_offset:sec.raw_offset + end])

        mu.mem_map(self.stack_base, self.stack_size, UC_PROT_ALL)
        mu.mem_map(self.kuser_addr, 0x2000, UC_PROT_ALL)
        mu.mem_map(self.teb_addr, 0x20000, UC_PROT_ALL)
        mu.mem_map(self.heap_cursor, 0x04000000, UC_PROT_ALL)
        self.heap_cursor += 0x10000
        mu.mem_map(self.trap_base, self.trap_size, UC_PROT_ALL)
        mu.mem_write(self.return_sentinel, b"\x90" * 16)

        # KUSER_SHARED_DATA minimal fields
        struct.pack_into("<I", (kbuf := bytearray(0x400)), 0x26C, 10)  # NtMajorVersion = 10
        struct.pack_into("<I", kbuf, 0x270, 0)
        struct.pack_into("<I", kbuf, 0x260, 19045)
        mu.mem_write(self.kuser_addr, bytes(kbuf))

        # TEB / PEB / LDR / ProcessParameters
        mu.mem_write(self.teb_addr + 0x08, struct.pack("<Q", self.stack_base + self.stack_size))
        mu.mem_write(self.teb_addr + 0x10, struct.pack("<Q", self.stack_base))
        mu.mem_write(self.teb_addr + 0x30, struct.pack("<Q", self.teb_addr))
        mu.mem_write(self.teb_addr + 0x40, struct.pack("<I", 0x1234))  # PID
        mu.mem_write(self.teb_addr + 0x48, struct.pack("<I", 0x1238))  # TID
        mu.mem_write(self.teb_addr + 0x58, struct.pack("<Q", self.tls_array))
        mu.mem_write(self.teb_addr + 0x60, struct.pack("<Q", self.peb_addr))
        mu.mem_write(self.peb_addr + 0x10, struct.pack("<Q", self.image_base))
        mu.mem_write(self.peb_addr + 0x18, struct.pack("<Q", self.ldr_addr))
        mu.mem_write(self.peb_addr + 0x20, struct.pack("<Q", self.proc_params))
        mu.mem_write(self.peb_addr + 0x30, struct.pack("<Q", self.heap_cursor))
        mu.mem_write(self.peb_addr + 0xA4, struct.pack("<I", 10))
        mu.mem_write(self.peb_addr + 0xAC, struct.pack("<H", 19045))

        img_path = f"C:\\Analysis\\{filename}".encode("utf-16le") + b"\x00\x00"
        path_addr = self.proc_params + 0x200
        mu.mem_write(path_addr, img_path)
        mu.mem_write(self.proc_params + 0x60, struct.pack("<HH4sQ", len(img_path) - 2, len(img_path), b"\x00" * 4, path_addr))
        mu.mem_write(self.proc_params + 0x70, struct.pack("<HH4sQ", len(img_path) - 2, len(img_path), b"\x00" * 4, path_addr))

        for off in (0x10, 0x20, 0x30):
            mu.mem_write(self.ldr_addr + off, struct.pack("<QQ", self.ldr_addr + off, self.ldr_addr + off))
        self._add_ldr_entry(self.image_base, self.image_size, self.image_base + pe.entry_rva, f"C:\\Analysis\\{filename}", filename)

        # Build core synthetic DLLs + all imported DLLs and populate IAT
        self._build_dll("ntdll.dll", NTDLL_EXPORTS, is_ntdll=True)
        self._build_dll("kernel32.dll", KERNEL32_EXPORTS)
        self._build_dll("kernelbase.dll", KERNEL32_EXPORTS)

        imports = _parse_import_dlls(data, pe)
        for dll_low, info in imports.items():
            if dll_low not in self.dll_modules:
                extra = list(BASE_DLL_EXPORTS.get(dll_low, ())) + info["funcs"]
                self._build_dll(info["name"], extra)
            mod = self.dll_modules[dll_low]
            for iat_rva, fn_name in info["iat_rvas"]:
                addr = self._resolve_export(mod, fn_name)
                if iat_rva + 8 <= self.image_size:
                    mu.mem_write(self.image_base + iat_rva, struct.pack("<Q", addr))

    def _add_ldr_entry(self, base, size, ep, full_name, base_name):
        ent = self.ldr_cursor
        self.ldr_cursor += 0x200
        fn_b = full_name.encode("utf-16le") + b"\x00\x00"
        bn_b = base_name.encode("utf-16le") + b"\x00\x00"
        fn_a, bn_a = ent + 0x100, ent + 0x180
        self.mu.mem_write(fn_a, fn_b)
        self.mu.mem_write(bn_a, bn_b)
        self.mu.mem_write(ent + 0x30, struct.pack("<Q", base))
        self.mu.mem_write(ent + 0x38, struct.pack("<Q", ep))
        self.mu.mem_write(ent + 0x40, struct.pack("<I", size))
        self.mu.mem_write(ent + 0x48, struct.pack("<HH4sQ", len(fn_b) - 2, len(fn_b), b"\x00" * 4, fn_a))
        self.mu.mem_write(ent + 0x58, struct.pack("<HH4sQ", len(bn_b) - 2, len(bn_b), b"\x00" * 4, bn_a))
        for list_off in (0x10, 0x20, 0x30):
            head = self.ldr_addr + list_off
            node = ent + (list_off - 0x10)
            prev_blink = struct.unpack("<Q", bytes(self.mu.mem_read(head + 8, 8)))[0]
            self.mu.mem_write(node, struct.pack("<QQ", head, prev_blink))
            self.mu.mem_write(prev_blink, struct.pack("<Q", node))
            self.mu.mem_write(head + 8, struct.pack("<Q", node))
        self.ldr_entries.append(ent)

    def _build_dll(self, dll_name, export_names, is_ntdll=False):
        from unicorn import UC_PROT_ALL
        base = self.dll_cursor
        self.dll_cursor += 0x01000000
        names = sorted(set(export_names))
        # Pad up to 512 ordinals so ordinal-based imports never fail
        for k in range(1, 513):
            if len(names) >= 512:
                break
            pad = f"__ord_pad_{k:03d}"
            if pad not in names:
                names.append(pad)
        names.sort()

        text_rva = 0x1000
        text_size = _align_up((len(names) + 64) * 16)
        edata_rva = text_rva + text_size

        # Build valid PE64 export directory
        n = len(names)
        fn_table_off = 40
        nm_table_off = fn_table_off + n * 4
        ord_table_off = nm_table_off + n * 4
        str_cur = ord_table_off + n * 2
        dll_str_off = str_cur
        str_blob = bytearray(dll_name.encode("ascii", "replace") + b"\x00")
        name_rvas = []
        for nm in names:
            name_rvas.append(edata_rva + dll_str_off + len(str_blob))
            str_blob.extend(nm.encode("ascii", "replace") + b"\x00")

        edata = bytearray(dll_str_off + len(str_blob))
        struct.pack_into(
            "<IIHHIIIIIII", edata, 0,
            0, 0, 0, 0, edata_rva + dll_str_off, 1, n, n,
            edata_rva + fn_table_off, edata_rva + nm_table_off, edata_rva + ord_table_off,
        )
        exports_map = {}
        zw_idx = 0
        text_buf = bytearray(text_size)
        for idx, nm in enumerate(names):
            stub_rva = text_rva + idx * 16
            stub_va = base + stub_rva
            struct.pack_into("<I", edata, fn_table_off + idx * 4, stub_rva)
            struct.pack_into("<I", edata, nm_table_off + idx * 4, name_rvas[idx])
            struct.pack_into("<H", edata, ord_table_off + idx * 2, idx)
            exports_map[nm] = stub_va
            self.trap_to_api[stub_va] = (dll_name, nm)
            if is_ntdll and nm.startswith("Zw"):
                self.ssn_to_name[zw_idx] = nm
                stub = b"\x4c\x8b\xd1\xb8" + struct.pack("<I", zw_idx) + b"\x0f\x05\xc3\x90\x90\x90\x90\x90"
                zw_idx += 1
            else:
                stub = b"\xc3" + b"\x90" * 15
            text_buf[idx * 16:idx * 16 + 16] = stub
        edata[dll_str_off:] = str_blob

        edata_size = _align_up(len(edata))
        image_size = edata_rva + edata_size

        hdr = bytearray(0x1000)
        hdr[:2] = b"MZ"
        struct.pack_into("<I", hdr, 0x3C, 0x80)
        hdr[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", hdr, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x2022)
        opt = 0x98
        struct.pack_into("<H", hdr, opt, 0x20B)
        struct.pack_into("<II", hdr, opt + 16, text_rva, text_rva)
        struct.pack_into("<QII", hdr, opt + 24, base, 0x1000, 0x200)
        struct.pack_into("<II", hdr, opt + 56, image_size, 0x400)
        struct.pack_into("<I", hdr, opt + 108, 16)
        struct.pack_into("<II", hdr, opt + 112, edata_rva, len(edata))
        struct.pack_into("<8sIIIIIIHHI", hdr, opt + 0xF0, b".text\0\0\0", text_size, text_rva, text_size, text_rva, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", hdr, opt + 0x118, b".edata\0\0", len(edata), edata_rva, edata_size, edata_rva, 0, 0, 0, 0, 0x40000040)

        self.mu.mem_map(base, image_size, UC_PROT_ALL)
        self.mu.mem_write(base, bytes(hdr))
        self.mu.mem_write(base + text_rva, bytes(text_buf))
        self.mu.mem_write(base + edata_rva, bytes(edata))

        mod = {"base": base, "size": image_size, "name": dll_name, "exports": exports_map, "next_dyn": base + text_rva + n * 16}
        self.dll_modules[dll_name.lower()] = mod
        self._add_ldr_entry(base, image_size, base + text_rva, f"C:\\Windows\\System32\\{dll_name}", dll_name)
        return mod

    def _resolve_export(self, mod, name):
        if name in mod["exports"]:
            return mod["exports"][name]
        va = mod["next_dyn"]
        mod["next_dyn"] += 16
        mod["exports"][name] = va
        self.trap_to_api[va] = (mod["name"], name)
        return va

    def vm_alloc(self, req_base, size):
        from unicorn import UC_PROT_ALL
        sz = _align_up(max(size, 0x1000))
        if req_base and (req_base & 0xFFF) == 0:
            try:
                self.mu.mem_map(req_base, sz, UC_PROT_ALL)
                return req_base
            except Exception:
                pass
        base = self.vm_cursor
        self.vm_cursor += _align_up(sz, 0x10000)
        self.mu.mem_map(base, sz, UC_PROT_ALL)
        return base

    def handle_api(self, dll, fn):
        from unicorn.x86_const import (
            UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9,
            UC_X86_REG_RSP, UC_X86_REG_RIP,
        )
        mu = self.mu
        self.api_calls += 1
        rcx = mu.reg_read(UC_X86_REG_RCX)
        rdx = mu.reg_read(UC_X86_REG_RDX)
        r8 = mu.reg_read(UC_X86_REG_R8)
        r9 = mu.reg_read(UC_X86_REG_R9)
        rsp = mu.reg_read(UC_X86_REG_RSP)
        ret_addr = struct.unpack("<Q", bytes(mu.mem_read(rsp, 8)))[0]
        rax = 0

        if fn in ("HeapAlloc", "RtlAllocateHeap"):
            sz = max(r8, 0x10)
            rax = self.heap_cursor
            self.heap_cursor += _align_up(sz, 0x10)
            if rdx & 8:
                mu.mem_write(rax, b"\x00" * min(sz, 0x100000))
        elif fn in ("HeapFree", "RtlFreeHeap", "HeapSetInformation", "VirtualFree", "VirtualProtect", "VirtualProtectEx", "CloseHandle", "ZwClose", "NtClose", "NtUnmapViewOfSection", "ZwUnmapViewOfSection"):
            if fn in ("VirtualProtect", "VirtualProtectEx") and r9 > 0x10000:
                try:
                    mu.mem_write(r9, struct.pack("<I", 0x40))
                except Exception:
                    pass
            rax = 0 if fn.startswith(("Nt", "Zw")) else 1
        elif fn == "GetProcessHeap":
            rax = 0x20000000
        elif fn == "VirtualAlloc":
            rax = self.vm_alloc(rcx, rdx)
        elif fn in ("VirtualQuery",):
            if rdx > 0x10000 and r8 >= 48:
                mbi = struct.pack("<QQIQIIIQ", rcx & ~0xFFF, self.image_base, 0x40, 0x10000, 0x1000, 0x40, 0x1000000, 0)
                mu.mem_write(rdx, mbi[:48])
                rax = 48
        elif fn in ("GetModuleHandleA", "GetModuleHandleW", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"):
            if not rcx:
                rax = self.image_base
            else:
                name = _read_wstr(mu, rcx) if fn.endswith("W") else _read_cstr(mu, rcx)
                base_nm = name.replace("/", "\\").rsplit("\\", 1)[-1].lower()
                if base_nm and not base_nm.endswith(".dll") and not base_nm.endswith(".exe"):
                    base_nm += ".dll"
                if base_nm not in self.dll_modules and base_nm:
                    self._build_dll(base_nm, BASE_DLL_EXPORTS.get(base_nm, ()))
                rax = self.dll_modules[base_nm]["base"] if base_nm in self.dll_modules else self.image_base
        elif fn == "GetProcAddress":
            mod = next((m for m in self.dll_modules.values() if m["base"] == rcx), None)
            if mod:
                nm = f"__ord_{rdx & 0xFFFF}" if rdx < 0x10000 else _read_cstr(mu, rdx)
                rax = self._resolve_export(mod, nm)
        elif fn in ("NtOpenSection", "ZwOpenSection"):
            h = self.next_handle
            self.next_handle += 4
            dll_key = "ntdll.dll"
            if r8 > 0x10000:
                oname_ptr = struct.unpack("<Q", bytes(mu.mem_read(r8 + 0x10, 8)))[0]
                if oname_ptr > 0x10000:
                    ln, _, _, buf = struct.unpack("<HH4sQ", bytes(mu.mem_read(oname_ptr, 16)))
                    s = bytes(mu.mem_read(buf, min(ln, 256))).decode("utf-16le", "replace")
                    dll_key = s.rsplit("\\", 1)[-1].lower() or "ntdll.dll"
            self.section_handles[h] = dll_key
            if rcx > 0x10000:
                mu.mem_write(rcx, struct.pack("<Q", h))
            rax = 0
        elif fn in ("NtMapViewOfSection", "ZwMapViewOfSection"):
            dll_key = self.section_handles.get(rcx, "ntdll.dll")
            if dll_key not in self.dll_modules:
                self._build_dll(dll_key, BASE_DLL_EXPORTS.get(dll_key, ()))
            mod = self.dll_modules[dll_key]
            view = self.vm_alloc(0, mod["size"])
            mu.mem_write(view, bytes(mu.mem_read(mod["base"], mod["size"])))
            if r8 > 0x10000:
                mu.mem_write(r8, struct.pack("<Q", view))
            arg7 = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x38, 8)))[0]
            if arg7 > 0x10000:
                mu.mem_write(arg7, struct.pack("<Q", mod["size"]))
            rax = 0
        elif fn in ("TlsAlloc", "FlsAlloc"):
            rax = self.next_tls
            self.next_tls += 1
        elif fn in ("TlsSetValue", "FlsSetValue"):
            self.tls_slots[rcx] = rdx
            rax = 1
        elif fn in ("TlsGetValue", "FlsGetValue"):
            rax = self.tls_slots.get(rcx, 0)
        elif fn == "GetLastError":
            rax = self.last_error
        elif fn == "SetLastError":
            self.last_error = rcx & 0xFFFFFFFF
        elif fn in ("GetCurrentProcess",):
            rax = 0xFFFFFFFFFFFFFFFF
        elif fn in ("GetCurrentProcessId",):
            rax = 0x1234
        elif fn in ("GetCurrentThreadId",):
            rax = 0x1238
        elif fn in ("GetTickCount", "GetTickCount64"):
            rax = 100000 + self.api_calls * 17
        elif fn == "QueryPerformanceCounter":
            if rcx > 0x10000:
                mu.mem_write(rcx, struct.pack("<Q", 1000000 + self.api_calls * 100))
            rax = 1
        elif fn == "QueryPerformanceFrequency":
            if rcx > 0x10000:
                mu.mem_write(rcx, struct.pack("<Q", 10000000))
            rax = 1
        elif fn == "IsDebuggerPresent":
            rax = 0
        elif fn == "GetSystemInfo":
            if rcx > 0x10000:
                si = bytearray(48)
                struct.pack_into("<HHIQQQIII", si, 0, 9, 0, 0x1000, 0x10000, 0x7FFFFFFEFFFF, 0xFF, 8, 8664, 0x10000)
                mu.mem_write(rcx, bytes(si))
        elif fn in ("ExitProcess", "NtTerminateProcess", "ZwTerminateProcess", "NtRaiseHardError", "ZwRaiseHardError"):
            self.log.append(f"STOP via {dll}!{fn} (rcx={rcx:#x})")
            self.stopped = True
            mu.emu_stop()
            return
        elif fn in ("EncodePointer", "DecodePointer"):
            rax = rcx
        else:
            rax = 0 if fn.startswith(("Nt", "Zw")) else 1

        if len(self.log) < 200:
            self.log.append(f"API #{self.api_calls}: {dll}!{fn} -> {rax:#x}")
        mu.reg_write(UC_X86_REG_RAX, rax)
        mu.reg_write(UC_X86_REG_RSP, rsp + 8)
        mu.reg_write(UC_X86_REG_RIP, ret_addr)

    def handle_syscall(self):
        from unicorn.x86_const import (
            UC_X86_REG_RAX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9,
            UC_X86_REG_R10, UC_X86_REG_RSP,
        )
        mu = self.mu
        eax = mu.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
        a1 = mu.reg_read(UC_X86_REG_R10)
        a2 = mu.reg_read(UC_X86_REG_RDX)
        a3 = mu.reg_read(UC_X86_REG_R8)
        a4 = mu.reg_read(UC_X86_REG_R9)
        rsp = mu.reg_read(UC_X86_REG_RSP)
        name = self.ssn_to_name.get(eax, f"ssn_{eax:#x}")
        ret = 0

        if name in ("NtQueryInformationProcess", "ZwQueryInformationProcess"):
            cls = a2 & 0xFFFFFFFF
            ret_len_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
            if cls == 0x7:
                if ret_len_ptr >= 0x10000 and ret_len_ptr != a3:
                    mu.mem_write(ret_len_ptr, struct.pack("<I", 8))
                if a3 >= 0x10000 and a4 >= 8:
                    mu.mem_write(a3, b"\x00" * 8)
            elif cls == 0x1E:
                if ret_len_ptr and ret_len_ptr < 0x10000:
                    ret = 0xC0000005
                elif a4 != 8:
                    ret = 0xC0000004
                elif (a3 & 3) != 0:
                    ret = 0x80000002
                else:
                    if a3 >= 0x10000:
                        mu.mem_write(a3, b"\x00" * 8)
                    if ret_len_ptr >= 0x10000:
                        mu.mem_write(ret_len_ptr, struct.pack("<I", 8))
                    ret = 0xC0000353
            elif cls == 0x1F and a3 >= 0x10000 and a4 >= 4:
                mu.mem_write(a3, struct.pack("<I", 1))
        elif name in ("NtOpenFile", "ZwOpenFile", "NtCreateFile", "ZwCreateFile"):
            ret = 0xC0000034
        elif name in ("NtCreateDebugObject", "ZwCreateDebugObject"):
            if a1 >= 0x10000:
                mu.mem_write(a1, struct.pack("<Q", 0x555))
        elif name in ("NtQueryObject", "ZwQueryObject"):
            ret_len_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
            if (a2 & 0xFFFFFFFF) == 2:
                if a4 < 0x100:
                    if ret_len_ptr >= 0x10000:
                        mu.mem_write(ret_len_ptr, struct.pack("<I", 0x100))
                    ret = 0xC0000004
                else:
                    out = bytearray(0x100)
                    struct.pack_into("<II", out, 0x10, 1, 1)
                    mu.mem_write(a3, bytes(out))
                    if ret_len_ptr >= 0x10000:
                        mu.mem_write(ret_len_ptr, struct.pack("<I", 0x100))
        elif name in ("NtQueryInformationThread", "ZwQueryInformationThread"):
            if (a2 & 0xFFFFFFFF) == 0x11 and a3 >= 0x10000:
                mu.mem_write(a3, b"\x01")
        elif name in ("NtQuerySystemInformation", "ZwQuerySystemInformation"):
            if (a1 & 0xFFFFFFFF) == 0x23 and a2 >= 0x10000 and a3 >= 2:
                mu.mem_write(a2, b"\x00\x01")
        elif name in ("NtAllocateVirtualMemory", "ZwAllocateVirtualMemory"):
            cur_base = struct.unpack("<Q", bytes(mu.mem_read(a2, 8)))[0] if a2 >= 0x10000 else 0
            sz = struct.unpack("<Q", bytes(mu.mem_read(a4, 8)))[0] if a4 >= 0x10000 else 0x10000
            alloc = self.vm_alloc(cur_base, max(sz, 0x1000))
            if a2 >= 0x10000:
                mu.mem_write(a2, struct.pack("<Q", alloc))
            if a4 >= 0x10000:
                mu.mem_write(a4, struct.pack("<Q", _align_up(max(sz, 0x1000))))
        elif name in ("NtProtectVirtualMemory", "ZwProtectVirtualMemory"):
            oldp = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
            if oldp >= 0x10000:
                try:
                    mu.mem_write(oldp, struct.pack("<I", 0x40))
                except Exception:
                    pass
        mu.reg_write(UC_X86_REG_RAX, ret)


def run_unicorn_unpack(data, pe, filename, destination, timeout=60):
    """Run bounded x86-64 offline emulation to recover missing sections and OEP."""
    prob = unicorn_problem()
    if prob:
        raise FormatError(prob)
    if pe.machine != 0x8664:
        raise FormatError("Unicorn backend expects an x64 PE")

    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_INSN
    from unicorn.x86_const import (
        UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
        UC_X86_REG_R8, UC_X86_REG_RBP, UC_X86_REG_RSP, UC_X86_REG_RIP,
        UC_X86_REG_GS_BASE, UC_X86_INS_CPUID, UC_X86_INS_SYSCALL,
    )

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    env = _Sandbox(mu, data, pe, filename)

    first_exec = next((s for s in pe.sections if s.flags & 0x20000000), pe.sections[0])
    target_start = pe.image_base + first_exec.rva
    target_end = target_start + max(first_exec.virtual_size, first_exec.raw_size)
    watch_oep = [False]
    oep_va = [None]

    def hook_api(uc, addr, sz, ud):
        if addr == env.return_sentinel:
            env.stopped = True
            uc.emu_stop()
            return
        if addr in env.trap_to_api:
            env.handle_api(*env.trap_to_api[addr])

    def hook_oep(uc, addr, sz, ud):
        if not watch_oep[0]:
            return
        if bytes(uc.mem_read(addr, 1)) == b"\xC3":
            return  # ignore single-byte ret gadgets
        oep_va[0] = addr
        env.log.append(f"OEP reached at {addr:#x}")
        env.stopped = True
        uc.emu_stop()

    def hook_cpuid(uc, ud):
        eax = uc.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
        if eax == 0:
            uc.reg_write(UC_X86_REG_RAX, 0x16)
            uc.reg_write(UC_X86_REG_RBX, 0x756E6547)
            uc.reg_write(UC_X86_REG_RDX, 0x49656E69)
            uc.reg_write(UC_X86_REG_RCX, 0x6C65746E)
        elif eax == 1:
            uc.reg_write(UC_X86_REG_RAX, 0x000906EA)
            uc.reg_write(UC_X86_REG_RBX, 0x00100800)
            uc.reg_write(UC_X86_REG_RCX, 0x7FFAFBBF & ~(1 << 31))
            uc.reg_write(UC_X86_REG_RDX, 0xBFEBFBFF)
        else:
            for r in (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX):
                uc.reg_write(r, 0)
        return 1

    mu.hook_add(UC_HOOK_CODE, hook_api, begin=env.trap_base, end=env.trap_base + env.trap_size - 1)
    mu.hook_add(UC_HOOK_CODE, hook_api, begin=0x7FF800000000, end=0x7FF8FFFF0000 - 1)
    mu.hook_add(UC_HOOK_CODE, hook_oep, begin=target_start, end=max(target_start, target_end - 1))
    mu.hook_add(UC_HOOK_INSN, hook_cpuid, None, 1, 0, UC_X86_INS_CPUID)
    mu.hook_add(UC_HOOK_INSN, lambda uc, ud: env.handle_syscall(), None, 1, 0, UC_X86_INS_SYSCALL)

    t0 = time.monotonic()
    deadline = t0 + max(5, timeout)

    def run_from(start_va, rcx=0, rdx=0, r8=0, catch_oep=False):
        watch_oep[0] = catch_oep
        env.stopped = False
        rsp = env.stack_base + env.stack_size - 0x4000
        mu.mem_write(rsp, struct.pack("<Q", env.return_sentinel))
        mu.reg_write(UC_X86_REG_RSP, rsp)
        mu.reg_write(UC_X86_REG_RBP, rsp + 0x100)
        mu.reg_write(UC_X86_REG_GS_BASE, env.teb_addr)
        mu.reg_write(UC_X86_REG_RCX, rcx)
        mu.reg_write(UC_X86_REG_RDX, rdx)
        mu.reg_write(UC_X86_REG_R8, r8)
        cur = start_va
        while time.monotonic() < deadline and not env.stopped:
            rem_us = max(250_000, int((deadline - time.monotonic()) * 1_000_000))
            try:
                mu.emu_start(cur, 0, timeout=min(rem_us, 15_000_000))
            except Exception as exc:
                env.log.append(f"Emulation exception at {mu.reg_read(UC_X86_REG_RIP):#x}: {exc}")
                break
            cur = mu.reg_read(UC_X86_REG_RIP)
            if cur == env.return_sentinel:
                break

    tls_cbs = _parse_tls_callbacks(data, pe)
    if tls_cbs and tls_cbs[0] >= target_end:
        env.log.append(f"Phase 1: running TLS[0] @ {tls_cbs[0]:#x}")
        run_from(tls_cbs[0], rcx=pe.image_base, rdx=1, r8=0, catch_oep=False)

    if time.monotonic() < deadline:
        ep_va = pe.image_base + pe.entry_rva
        env.log.append(f"Phase 2: running EP @ {ep_va:#x}")
        run_from(ep_va, catch_oep=(ep_va < target_start or ep_va >= target_end))

    mapped = bytes(mu.mem_read(pe.image_base, env.image_size))
    recovered_any = any(
        any(mapped[s.rva:s.rva + min(s.virtual_size, 0x10000)])
        for s in pe.sections if s.missing_file_data
    )

    destination.mkdir(parents=True, exist_ok=True)
    log_bytes = ("\n".join(env.log) + "\n").encode("utf-8")
    (destination / "backend.log").write_bytes(log_bytes)

    if not recovered_any and oep_va[0] is None:
        raise FormatError("Unicorn emulation did not unpack missing sections or reach OEP within the budget")

    oep_rva = (oep_va[0] - pe.image_base) if oep_va[0] is not None else pe.entry_rva
    rebuilt = rebuild_pe_image(mapped, pe, oep_rva=oep_rva)
    meta = (
        f"base={pe.image_base:#x}\n"
        f"size_of_image={env.image_size:#x}\n"
        f"entry_rva={pe.entry_rva:#x}\n"
        f"oep_rva={oep_rva:#x}\n"
        f"elapsed_sec={time.monotonic() - t0:.2f}\n"
        f"api_calls={env.api_calls}\n"
    ).encode("ascii")

    artifacts = []
    for name, blob in (("unpacked.bin", mapped), ("rebuilt.exe", rebuilt), ("unpacked.meta", meta)):
        (destination / name).write_bytes(blob)
        artifacts.append({"name": name, "size": len(blob), "sha256": sha256(blob).hexdigest()})

    return mapped, rebuilt, oep_rva, artifacts
