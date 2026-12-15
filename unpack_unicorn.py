"""Portable offline x86-64 Unicorn sandbox backend with realistic Windows 10/11 environment emulation."""

from hashlib import sha256
import struct
import time

from unpack_formats import FormatError
from unpack_triage import rebuild_pe_image


MAX_EMU_IMAGE = 256 * 1024 * 1024

NTDLL_EXPORTS = sorted({
    "LdrGetDllHandle", "LdrGetProcedureAddress", "LdrLoadDll",
    "NtAllocateVirtualMemory", "NtClose", "NtCreateDebugObject", "NtCreateFile",
    "NtCreateSection", "NtDelayExecution", "NtFlushInstructionCache",
    "NtFreeVirtualMemory", "NtGetContextThread", "NtMapViewOfSection",
    "NtOpenFile", "NtOpenKey", "NtOpenProcess", "NtOpenSection",
    "NtProtectVirtualMemory", "NtQueryInformationProcess",
    "NtQueryInformationThread", "NtQueryKey", "NtQueryObject",
    "NtQueryPerformanceCounter", "NtQuerySystemInformation", "NtQueryValueKey",
    "NtQueryVirtualMemory", "NtRaiseHardError", "NtReadVirtualMemory",
    "NtResumeProcess", "NtResumeThread", "NtSetContextThread",
    "NtSetInformationProcess", "NtSetInformationThread", "NtSuspendProcess",
    "NtSuspendThread", "NtTerminateProcess", "NtUnmapViewOfSection",
    "NtWriteFile", "NtWriteVirtualMemory",
    "RtlAddVectoredExceptionHandler", "RtlAllocateHeap", "RtlCaptureContext",
    "RtlCreateHeap", "RtlDeleteCriticalSection", "RtlEnterCriticalSection",
    "RtlFreeHeap", "RtlGetLastWin32Error", "RtlGetVersion",
    "RtlInitAnsiString", "RtlInitUnicodeString", "RtlInitializeCriticalSection",
    "RtlLeaveCriticalSection", "RtlLookupFunctionEntry", "RtlNtStatusToDosError",
    "RtlRaiseException", "RtlRemoveVectoredExceptionHandler",
    "RtlSetLastWin32Error", "RtlUnwindEx", "RtlVirtualUnwind",
    "ZwAllocateVirtualMemory", "ZwClose", "ZwCreateDebugObject", "ZwCreateFile",
    "ZwCreateSection", "ZwDelayExecution", "ZwFlushInstructionCache",
    "ZwFreeVirtualMemory", "ZwGetContextThread", "ZwMapViewOfSection",
    "ZwOpenFile", "ZwOpenKey", "ZwOpenProcess", "ZwOpenSection",
    "ZwProtectVirtualMemory", "ZwQueryInformationProcess",
    "ZwQueryInformationThread", "ZwQueryKey", "ZwQueryObject",
    "ZwQueryPerformanceCounter", "ZwQuerySystemInformation", "ZwQueryValueKey",
    "ZwQueryVirtualMemory", "ZwRaiseHardError", "ZwReadVirtualMemory",
    "ZwResumeProcess", "ZwResumeThread", "ZwSetContextThread",
    "ZwSetInformationProcess", "ZwSetInformationThread", "ZwSuspendProcess",
    "ZwSuspendThread", "ZwTerminateProcess", "ZwUnmapViewOfSection",
    "ZwWriteFile", "ZwWriteVirtualMemory",
})

KERNEL32_EXPORTS = sorted({
    "AddVectoredExceptionHandler", "CheckRemoteDebuggerPresent", "CloseHandle",
    "CreateFileA", "CreateFileW", "CreateMutexA", "CreateMutexW",
    "CreateThread", "CreateToolhelp32Snapshot", "DebugActiveProcess",
    "DecodePointer", "DeleteCriticalSection", "EncodePointer",
    "EnterCriticalSection", "EnumSystemFirmwareTables", "ExitProcess",
    "FlsAlloc", "FlsFree", "FlsGetValue", "FlsSetValue", "FreeLibrary",
    "GetCommandLineA", "GetCommandLineW", "GetComputerNameA", "GetComputerNameW",
    "GetCurrentProcess", "GetCurrentProcessId", "GetCurrentThread",
    "GetCurrentThreadId", "GetDiskFreeSpaceExA", "GetDiskFreeSpaceExW",
    "GetEnvironmentStringsW", "GetEnvironmentVariableA",
    "GetEnvironmentVariableW", "GetFileAttributesA", "GetFileAttributesW",
    "GetFirmwareEnvironmentVariableExW", "GetFirmwareEnvironmentVariableW",
    "GetLastError", "GetLocalTime", "GetLogicalDriveStringsW",
    "GetModuleFileNameA", "GetModuleFileNameW", "GetModuleHandleA",
    "GetModuleHandleExA", "GetModuleHandleExW", "GetModuleHandleW",
    "GetNativeSystemInfo", "GetProcAddress", "GetProcessHeap",
    "GetStartupInfoA", "GetStartupInfoW", "GetStdHandle",
    "GetSystemDirectoryA", "GetSystemDirectoryW", "GetSystemFirmwareTable",
    "GetSystemInfo", "GetSystemTimeAsFileTime", "GetTempPath2W", "GetTempPathA",
    "GetTempPathW", "GetThreadContext", "GetTickCount", "GetTickCount64",
    "GetVersion", "GetVersionExA", "GetVersionExW", "GetVolumeInformationA",
    "GetVolumeInformationW", "GetWindowsDirectoryA", "GetWindowsDirectoryW",
    "GlobalAlloc", "GlobalFree", "GlobalMemoryStatusEx", "HeapAlloc",
    "HeapCreate", "HeapDestroy", "HeapFree", "HeapReAlloc", "HeapSetInformation",
    "HeapSize", "InitializeCriticalSection",
    "InitializeCriticalSectionAndSpinCount", "InitializeCriticalSectionEx",
    "InitializeSListHead", "IsDebuggerPresent", "IsProcessorFeaturePresent",
    "IsWow64Process", "LeaveCriticalSection", "LoadLibraryA", "LoadLibraryExA",
    "LoadLibraryExW", "LoadLibraryW", "LocalAlloc", "LocalFree",
    "MultiByteToWideChar", "OpenProcess", "OutputDebugStringA",
    "OutputDebugStringW", "Process32FirstW", "Process32NextW",
    "QueryPerformanceCounter", "QueryPerformanceFrequency", "RaiseException",
    "ReadFile", "RemoveVectoredExceptionHandler", "RtlCaptureContext",
    "RtlLookupFunctionEntry", "RtlUnwindEx", "RtlVirtualUnwind",
    "SetLastError", "SetThreadContext", "SetUnhandledExceptionFilter", "Sleep",
    "SleepEx", "TlsAlloc", "TlsFree", "TlsGetValue", "TlsSetValue",
    "UnhandledExceptionFilter", "VirtualAlloc", "VirtualAllocEx", "VirtualFree",
    "VirtualProtect", "VirtualProtectEx", "VirtualQuery", "VirtualQueryEx",
    "WideCharToMultiByte", "WriteFile",
})

USER32_EXPORTS = sorted({
    "EnumWindows", "FindWindowA", "FindWindowExA", "FindWindowExW",
    "FindWindowW", "GetAsyncKeyState", "GetDesktopWindow", "GetForegroundWindow",
    "GetSystemMetrics", "GetWindowTextA", "GetWindowTextW",
    "GetWindowThreadProcessId", "IsWindowVisible", "MessageBoxA", "MessageBoxW",
})

ADVAPI32_EXPORTS = sorted({
    "AdjustTokenPrivileges", "CloseServiceHandle", "GetUserNameA", "GetUserNameW",
    "LookupPrivilegeValueW", "OpenProcessToken", "OpenSCManagerW",
    "RegCloseKey", "RegOpenKeyExA", "RegOpenKeyExW", "RegQueryValueExA",
    "RegQueryValueExW", "RegSetValueExA", "RegSetValueExW",
})

WS2_EXPORTS = sorted({
    "WSACleanup", "WSAGetLastError", "WSAStartup", "__WSAFDIsSet", "closesocket",
    "connect", "getaddrinfo", "gethostbyname", "htons", "inet_addr", "recv",
    "select", "send", "socket",
})

BASE_DLL_EXPORTS = {
    "ntdll.dll": NTDLL_EXPORTS,
    "kernel32.dll": KERNEL32_EXPORTS,
    "kernelbase.dll": KERNEL32_EXPORTS,
    "user32.dll": USER32_EXPORTS,
    "advapi32.dll": ADVAPI32_EXPORTS,
    "ws2_32.dll": WS2_EXPORTS,
}

ANTI_ENV_DEVICE_MARKERS = (
    "titanhide", "sice", "ntice", "syser", "sharpod", "vbox", "vmware",
    "hgfs", "vmci", "qemu", "xen", "prl_", "parallels", "sandboxie", "sbiedll",
)

# Realistic clean SMBIOS blob (Asus / Intel desktop, zero VM strings)
CLEAN_SMBIOS = (
    b"\x00\x18\x00\x00\x01\x02\x00\xe8\x03\x0f\x90\xde\xcb\x7f\x00\x00\x00\x00\x03\x0d\x0f\x0f\xff\xff"
    b"American Megatrends Inc.\x002801\x0007/14/2023\x00\x00"
    b"\x01\x1b\x01\x00\x01\x02\x03\x04\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x01\x06\x05\x06"
    b"ASUS\x00System Product Name\x00System Version\x00SYS-94827163\x00SKU-1001\x00Desktop\x00\x00"
    b"\x02\x0f\x02\x00\x01\x02\x03\x04\x05\x09\x06\x03\x00\x0a\x00"
    b"ASUSTeK COMPUTER INC.\x00PRIME Z390-A\x00Rev 1.xx\x00MB-1904827361\x00Default\x00\x00"
    b"\x7f\x04\x03\x00\x00\x00"
)

# Realistic Intel Core i7-9700K brand string for CPUID leaves 0x80000002..0x80000004
CPU_BRAND = b"Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz".ljust(48, b"\x00")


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


def _build_process_list_blob(target_name, dest_base=0):
    """Build a realistic SYSTEM_PROCESS_INFORMATION buffer with benign Windows processes."""
    procs = [
        (4, 0, "System"),
        (412, 4, "smss.exe"),
        (580, 412, "csrss.exe"),
        (652, 580, "wininit.exe"),
        (748, 652, "services.exe"),
        (764, 652, "lsass.exe"),
        (912, 748, "svchost.exe"),
        (2576, 2500, "explorer.exe"),
        (4660, 2576, target_name),
    ]
    out = bytearray()
    for idx, (pid, ppid, name) in enumerate(procs):
        cur_off = len(out)
        name_b = name.encode("utf-16le") + b"\x00\x00"
        entry_len = _align_up(0x100 + len(name_b), 8)
        ent = bytearray(entry_len)
        next_off = 0 if idx + 1 == len(procs) else entry_len
        struct.pack_into("<I", ent, 0x00, next_off)
        struct.pack_into("<I", ent, 0x04, 4)  # NumberOfThreads
        struct.pack_into("<HH4sQ", ent, 0x38, len(name_b) - 2, len(name_b), b"\x00" * 4,
                         (dest_base + cur_off + 0x100) if dest_base else 0)
        struct.pack_into("<Q", ent, 0x50, pid)
        struct.pack_into("<Q", ent, 0x58, ppid)
        ent[0x100:0x100 + len(name_b)] = name_b
        out.extend(ent)
    return bytes(out)


class _Sandbox:
    def __init__(self, mu, data, pe, filename):
        from unicorn import UC_PROT_ALL
        self.mu = mu
        self.pe = pe
        self.filename = filename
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
        self.heap_base = 0x20000000
        self.heap_cursor = self.heap_base + 0x10000
        self.vm_cursor = 0x30000000
        self.dll_cursor = 0x7FF800000000
        self.trap_base = 0x7FF900000000
        self.trap_size = 0x00200000
        self.return_sentinel = self.trap_base + self.trap_size - 0x10

        self.trap_to_api = {}
        self.dll_modules = {}
        self.ldr_entries = []
        self.section_handles = {}
        self.debug_handles = set()
        self.next_handle = 0x100
        self.tls_slots = {}
        self.next_tls = 1
        self.last_error = 0
        self.api_calls = 0
        self.tick_ms = 1482000
        self.qpc_ticks = 9841200000
        self.thread_hidden = False
        self.veh_handlers = []
        self.anti_checks = []
        self.stopped = False
        self.ssn_to_name = {}
        self.log = []

        # Map PE image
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
        mu.mem_map(self.heap_base, 0x04000000, UC_PROT_ALL)
        mu.mem_map(self.trap_base, self.trap_size, UC_PROT_ALL)
        mu.mem_write(self.return_sentinel, b"\x90" * 16)

        # Clean HEAP header at heap_base: Flags = HEAP_GROWABLE (0x2), ForceFlags = 0 (clean non-debugged heap!)
        heap_hdr = bytearray(0x100)
        struct.pack_into("<I", heap_hdr, 0x70, 0x00000002)  # Flags = HEAP_GROWABLE
        struct.pack_into("<I", heap_hdr, 0x74, 0x00000000)  # ForceFlags = 0
        mu.mem_write(self.heap_base, bytes(heap_hdr))

        # Realistic KUSER_SHARED_DATA (Win10 22H2 19045, KdDebuggerEnabled=0, live TickCountQuad)
        kbuf = bytearray(0x400)
        struct.pack_into("<I", kbuf, 0x004, 0x0FA00000)  # TickCountMultiplier
        struct.pack_into("<I", kbuf, 0x260, 19045)       # NtBuildNumber
        struct.pack_into("<I", kbuf, 0x264, 1)           # NtProductType = WinNt
        struct.pack_into("<I", kbuf, 0x26C, 10)          # NtMajorVersion
        struct.pack_into("<I", kbuf, 0x270, 0)           # NtMinorVersion
        kbuf[0x2D4] = 0                                  # KdDebuggerEnabled = 0
        struct.pack_into("<I", kbuf, 0x3C0, 8)           # ActiveProcessorCount = 8
        mu.mem_write(self.kuser_addr, bytes(kbuf))
        self._sync_kuser_time()

        # TEB & PEB (clean BeingDebugged=0, NtGlobalFlag=0, NumberOfProcessors=8, SessionId=1)
        mu.mem_write(self.teb_addr + 0x08, struct.pack("<Q", self.stack_base + self.stack_size))
        mu.mem_write(self.teb_addr + 0x10, struct.pack("<Q", self.stack_base))
        mu.mem_write(self.teb_addr + 0x30, struct.pack("<Q", self.teb_addr))
        mu.mem_write(self.teb_addr + 0x40, struct.pack("<Q", 4660))  # PID
        mu.mem_write(self.teb_addr + 0x48, struct.pack("<Q", 4664))  # TID
        mu.mem_write(self.teb_addr + 0x58, struct.pack("<Q", self.tls_array))
        mu.mem_write(self.teb_addr + 0x60, struct.pack("<Q", self.peb_addr))

        mu.mem_write(self.peb_addr + 0x02, b"\x00")                       # BeingDebugged = 0
        mu.mem_write(self.peb_addr + 0x10, struct.pack("<Q", self.image_base))
        mu.mem_write(self.peb_addr + 0x18, struct.pack("<Q", self.ldr_addr))
        mu.mem_write(self.peb_addr + 0x20, struct.pack("<Q", self.proc_params))
        mu.mem_write(self.peb_addr + 0x30, struct.pack("<Q", self.heap_base))
        mu.mem_write(self.peb_addr + 0xB8, struct.pack("<I", 8))          # NumberOfProcessors
        mu.mem_write(self.peb_addr + 0xBC, struct.pack("<I", 0))          # NtGlobalFlag = 0
        mu.mem_write(self.peb_addr + 0x118, struct.pack("<I", 10))        # OSMajorVersion
        mu.mem_write(self.peb_addr + 0x11C, struct.pack("<I", 0))         # OSMinorVersion
        mu.mem_write(self.peb_addr + 0x120, struct.pack("<H", 19045))     # OSBuildNumber
        mu.mem_write(self.peb_addr + 0x124, struct.pack("<I", 2))         # OSPlatformId
        mu.mem_write(self.peb_addr + 0x2C0, struct.pack("<I", 1))         # SessionId = 1

        img_path = f"C:\\Users\\User\\Desktop\\{filename}".encode("utf-16le") + b"\x00\x00"
        path_addr = self.proc_params + 0x200
        mu.mem_write(path_addr, img_path)
        mu.mem_write(self.proc_params + 0x60, struct.pack("<HH4sQ", len(img_path) - 2, len(img_path), b"\x00" * 4, path_addr))
        mu.mem_write(self.proc_params + 0x70, struct.pack("<HH4sQ", len(img_path) - 2, len(img_path), b"\x00" * 4, path_addr))

        for off in (0x10, 0x20, 0x30):
            mu.mem_write(self.ldr_addr + off, struct.pack("<QQ", self.ldr_addr + off, self.ldr_addr + off))
        # Main EXE is in InLoadOrder & InMemoryOrder only (NOT InInitializationOrder — real Windows behavior!)
        self._add_ldr_entry(self.image_base, self.image_size, self.image_base + pe.entry_rva,
                            f"C:\\Users\\User\\Desktop\\{filename}", filename, in_init_order=False)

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

    def _sync_kuser_time(self):
        # Advance KUSER_SHARED_DATA InterruptTime, SystemTime, and TickCountQuad monotonically
        self.tick_ms += 1
        self.qpc_ticks += 10000
        interrupt_100ns = self.tick_ms * 10000
        sys_100ns = 133780000000000000 + interrupt_100ns
        self.mu.mem_write(self.kuser_addr + 0x008, struct.pack("<III", interrupt_100ns & 0xFFFFFFFF, interrupt_100ns >> 32, interrupt_100ns >> 32))
        self.mu.mem_write(self.kuser_addr + 0x014, struct.pack("<III", sys_100ns & 0xFFFFFFFF, sys_100ns >> 32, sys_100ns >> 32))
        self.mu.mem_write(self.kuser_addr + 0x320, struct.pack("<Q", self.tick_ms))

    def _add_ldr_entry(self, base, size, ep, full_name, base_name, in_init_order=True):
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
        lists = (0x10, 0x20, 0x30) if in_init_order else (0x10, 0x20)
        for list_off in lists:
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

        n = len(names)
        fn_table_off = 40
        nm_table_off = fn_table_off + n * 4
        ord_table_off = nm_table_off + n * 4
        dll_str_off = ord_table_off + n * 2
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
        syscall_ssns = {}
        next_ssn = 0
        text_buf = bytearray(text_size)
        for idx, nm in enumerate(names):
            stub_rva = text_rva + idx * 16
            stub_va = base + stub_rva
            struct.pack_into("<I", edata, fn_table_off + idx * 4, stub_rva)
            struct.pack_into("<I", edata, nm_table_off + idx * 4, name_rvas[idx])
            struct.pack_into("<H", edata, ord_table_off + idx * 2, idx)
            exports_map[nm] = stub_va
            if is_ntdll and (nm.startswith("Nt") or nm.startswith("Zw")):
                base_sys = nm[2:]
                if base_sys not in syscall_ssns:
                    syscall_ssns[base_sys] = next_ssn
                    self.ssn_to_name[next_ssn] = "Nt" + base_sys
                    next_ssn += 1
                ssn = syscall_ssns[base_sys]
                # Authentic Windows x64 ntdll syscall stub: mov r10, rcx; mov eax, ssn; syscall; ret
                stub = b"\x4c\x8b\xd1\xb8" + struct.pack("<I", ssn) + b"\x0f\x05\xc3\x90\x90\x90\x90\x90"
            else:
                self.trap_to_api[stub_va] = (dll_name, nm)
                stub = b"\xc3" + b"\x90" * 15
            text_buf[idx * 16:idx * 16 + 16] = stub
        edata[dll_str_off:] = str_blob

        edata_size = _align_up(len(edata))
        image_size = edata_rva + edata_size

        hdr = bytearray(0x1000)
        hdr[:2] = b"MZ"
        struct.pack_into("<I", hdr, 0x3C, 0x80)
        hdr[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", hdr, 0x84, 0x8664, 2, 0x65123456, 0, 0, 0xF0, 0x2022)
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

    def _note_check(self, label):
        if label not in self.anti_checks and len(self.anti_checks) < 64:
            self.anti_checks.append(label)

    def handle_api(self, dll, fn):
        from unicorn.x86_const import (
            UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9,
            UC_X86_REG_RSP, UC_X86_REG_RIP,
        )
        mu = self.mu
        self.api_calls += 1
        self._sync_kuser_time()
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
            if fn in ("VirtualProtect", "VirtualProtectEx") and r9 >= 0x10000:
                try:
                    mu.mem_write(r9, struct.pack("<I", 0x40))
                except Exception:
                    pass
            if fn in ("CloseHandle", "ZwClose", "NtClose"):
                self.debug_handles.discard(rcx)
            rax = 0 if fn.startswith(("Nt", "Zw")) else 1
        elif fn == "GetProcessHeap":
            rax = self.heap_base
        elif fn == "VirtualAlloc":
            rax = self.vm_alloc(rcx, rdx)
        elif fn in ("VirtualQuery", "VirtualQueryEx"):
            out_ptr = rdx if fn == "VirtualQuery" else r8
            out_len = r8 if fn == "VirtualQuery" else r9
            addr = rcx if fn == "VirtualQuery" else rdx
            if out_ptr >= 0x10000 and out_len >= 48:
                mbi = struct.pack("<QQIQIIIQ", addr & ~0xFFF, self.image_base, 0x40, 0x10000, 0x1000, 0x40, 0x1000000, 0)
                mu.mem_write(out_ptr, mbi[:48])
                rax = 48
        elif fn in ("GetModuleHandleA", "GetModuleHandleW", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"):
            if not rcx:
                rax = self.image_base
            else:
                name = _read_wstr(mu, rcx) if fn.endswith("W") else _read_cstr(mu, rcx)
                low = name.lower()
                if any(m in low for m in ANTI_ENV_DEVICE_MARKERS):
                    self._note_check(f"{fn}({name})")
                    self.last_error = 126
                    rax = 0
                else:
                    base_nm = name.replace("/", "\\").rsplit("\\", 1)[-1].lower()
                    if base_nm and not base_nm.endswith((".dll", ".exe")):
                        base_nm += ".dll"
                    if base_nm not in self.dll_modules and base_nm:
                        self._build_dll(base_nm, BASE_DLL_EXPORTS.get(base_nm, ()))
                    rax = self.dll_modules[base_nm]["base"] if base_nm in self.dll_modules else self.image_base
        elif fn == "GetProcAddress":
            mod = next((m for m in self.dll_modules.values() if m["base"] == rcx), None)
            if mod:
                nm = f"__ord_{rdx & 0xFFFF}" if rdx < 0x10000 else _read_cstr(mu, rdx)
                rax = self._resolve_export(mod, nm)
        elif fn in ("AddVectoredExceptionHandler", "RtlAddVectoredExceptionHandler"):
            self.veh_handlers.append(rdx)
            self.log.append(f"VEH registered: handler={rdx:#x} (first={rcx})")
            rax = 0x77700000 + len(self.veh_handlers) * 0x10
        elif fn in ("NtOpenSection", "ZwOpenSection"):
            h = self.next_handle
            self.next_handle += 4
            dll_key = "ntdll.dll"
            if r8 >= 0x10000:
                oname_ptr = struct.unpack("<Q", bytes(mu.mem_read(r8 + 0x10, 8)))[0]
                if oname_ptr >= 0x10000:
                    ln, _, _, buf = struct.unpack("<HH4sQ", bytes(mu.mem_read(oname_ptr, 16)))
                    s = bytes(mu.mem_read(buf, min(ln, 256))).decode("utf-16le", "replace")
                    dll_key = s.rsplit("\\", 1)[-1].lower() or "ntdll.dll"
            self.section_handles[h] = dll_key
            if rcx >= 0x10000:
                mu.mem_write(rcx, struct.pack("<Q", h))
            rax = 0
        elif fn in ("NtMapViewOfSection", "ZwMapViewOfSection"):
            dll_key = self.section_handles.get(rcx, "ntdll.dll")
            if dll_key not in self.dll_modules:
                self._build_dll(dll_key, BASE_DLL_EXPORTS.get(dll_key, ()))
            mod = self.dll_modules[dll_key]
            view = self.vm_alloc(0, mod["size"])
            mu.mem_write(view, bytes(mu.mem_read(mod["base"], mod["size"])))
            if r8 >= 0x10000:
                mu.mem_write(r8, struct.pack("<Q", view))
            arg7 = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x38, 8)))[0]
            if arg7 >= 0x10000:
                mu.mem_write(arg7, struct.pack("<Q", mod["size"]))
            rax = 0
        elif fn in ("CreateFileA", "CreateFileW"):
            path = _read_wstr(mu, rcx) if fn.endswith("W") else _read_cstr(mu, rcx)
            if any(m in path.lower() for m in ANTI_ENV_DEVICE_MARKERS):
                self._note_check(f"{fn}({path})")
            self.last_error = 2  # ERROR_FILE_NOT_FOUND
            rax = 0xFFFFFFFFFFFFFFFF  # INVALID_HANDLE_VALUE
        elif fn == "GetSystemFirmwareTable":
            self._note_check("GetSystemFirmwareTable")
            if r8 >= 0x10000 and r9 >= len(CLEAN_SMBIOS):
                mu.mem_write(r8, CLEAN_SMBIOS)
            rax = len(CLEAN_SMBIOS)
        elif fn == "IsDebuggerPresent":
            self._note_check("IsDebuggerPresent")
            rax = 0
        elif fn == "CheckRemoteDebuggerPresent":
            self._note_check("CheckRemoteDebuggerPresent")
            if rdx >= 0x10000:
                mu.mem_write(rdx, struct.pack("<I", 0))
            rax = 1
        elif fn in ("GetThreadContext", "NtGetContextThread", "ZwGetContextThread"):
            self._note_check(fn)
            if rdx >= 0x10000:
                # Zero out DR0..DR7 (offsets 0x48..0x78 in x64 CONTEXT) so hardware breakpoint checks pass cleanly
                mu.mem_write(rdx + 0x48, b"\x00" * 0x38)
            rax = 0 if fn.startswith(("Nt", "Zw")) else 1
        elif fn in ("OutputDebugStringA", "OutputDebugStringW"):
            self.last_error = 0
            rax = 0
        elif fn in ("FindWindowA", "FindWindowW", "FindWindowExA", "FindWindowExW"):
            self._note_check(fn)
            rax = 0
        elif fn == "EnumWindows":
            self._note_check("EnumWindows")
            rax = 1
        elif fn in ("Sleep", "SleepEx"):
            self.tick_ms += min(rcx & 0xFFFFFFFF, 60000)
            self._sync_kuser_time()
            rax = 0
        elif fn in ("GetTickCount", "GetTickCount64"):
            rax = self.tick_ms
        elif fn == "QueryPerformanceCounter":
            if rcx >= 0x10000:
                mu.mem_write(rcx, struct.pack("<Q", self.qpc_ticks))
            rax = 1
        elif fn == "QueryPerformanceFrequency":
            if rcx >= 0x10000:
                mu.mem_write(rcx, struct.pack("<Q", 10000000))
            rax = 1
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
        elif fn == "GetCurrentProcess":
            rax = 0xFFFFFFFFFFFFFFFF
        elif fn == "GetCurrentThread":
            rax = 0xFFFFFFFFFFFFFFFE
        elif fn == "GetCurrentProcessId":
            rax = 4660
        elif fn == "GetCurrentThreadId":
            rax = 4664
        elif fn in ("GetSystemInfo", "GetNativeSystemInfo"):
            if rcx >= 0x10000:
                si = bytearray(48)
                struct.pack_into("<HHIQQQIII", si, 0, 9, 0, 0x1000, 0x10000, 0x7FFFFFFEFFFF, 0xFF, 8, 8664, 0x10000)
                mu.mem_write(rcx, bytes(si))
        elif fn == "GlobalMemoryStatusEx":
            if rcx >= 0x10000:
                # 32 GB realistic desktop RAM (beats low-RAM VM checks!)
                mem = bytearray(64)
                struct.pack_into("<IIQQQQQQQ", mem, 0, 64, 28, 32 * (1 << 30), 22 * (1 << 30),
                                 36 * (1 << 30), 26 * (1 << 30), 1 << 47, (1 << 47) - (1 << 30), 0)
                mu.mem_write(rcx, bytes(mem))
            rax = 1
        elif fn == "GetSystemMetrics":
            # Realistic 1920x1080 single desktop monitor (0=CXSCREEN, 1=CYSCREEN, 78=CXVIRTUAL, 79=CYVIRTUAL, 80=CMONITORS)
            metrics = {0: 1920, 1: 1080, 78: 1920, 79: 1080, 80: 1}
            rax = metrics.get(rcx & 0xFFFFFFFF, 0)
        elif fn in ("GetComputerNameA", "GetComputerNameW"):
            host = "DESKTOP-7K4M9Q2"
            if rcx >= 0x10000:
                raw = (host.encode("utf-16le") + b"\x00\x00") if fn.endswith("W") else (host.encode("ascii") + b"\x00")
                mu.mem_write(rcx, raw)
            if rdx >= 0x10000:
                mu.mem_write(rdx, struct.pack("<I", len(host)))
            rax = 1
        elif fn in ("GetUserNameA", "GetUserNameW"):
            user = "Alex"
            if rcx >= 0x10000:
                raw = (user.encode("utf-16le") + b"\x00\x00") if fn.endswith("W") else (user.encode("ascii") + b"\x00")
                mu.mem_write(rcx, raw)
            if rdx >= 0x10000:
                mu.mem_write(rdx, struct.pack("<I", len(user) + 1))
            rax = 1
        elif fn in ("GetVolumeInformationA", "GetVolumeInformationW"):
            if r9 >= 0x10000:
                mu.mem_write(r9, struct.pack("<I", 0x8E4A21C9))
            rax = 1
        elif fn in ("GetDiskFreeSpaceExA", "GetDiskFreeSpaceExW"):
            # Realistic 1 TB NVMe SSD (620 GB free)
            if rdx >= 0x10000:
                mu.mem_write(rdx, struct.pack("<Q", 620 * (1 << 30)))
            if r8 >= 0x10000:
                mu.mem_write(r8, struct.pack("<Q", 1000 * (1 << 30)))
            if r9 >= 0x10000:
                mu.mem_write(r9, struct.pack("<Q", 620 * (1 << 30)))
            rax = 1
        elif fn in ("RegOpenKeyExA", "RegOpenKeyExW"):
            subkey = _read_wstr(mu, rdx) if fn.endswith("W") else _read_cstr(mu, rdx)
            if any(m in subkey.lower() for m in ANTI_ENV_DEVICE_MARKERS + ("hyper-v", "virtualbox", "virtio")):
                self._note_check(f"{fn}({subkey})")
                rax = 2  # ERROR_FILE_NOT_FOUND
            else:
                arg5 = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
                if arg5 >= 0x10000:
                    h = self.next_handle
                    self.next_handle += 4
                    mu.mem_write(arg5, struct.pack("<Q", h))
                rax = 0
        elif fn in ("ExitProcess", "NtTerminateProcess", "ZwTerminateProcess", "NtRaiseHardError", "ZwRaiseHardError"):
            self.log.append(f"STOP via {dll}!{fn} (rcx={rcx:#x})")
            self.stopped = True
            mu.emu_stop()
            return
        elif fn in ("EncodePointer", "DecodePointer"):
            rax = rcx
        else:
            rax = 0 if fn.startswith(("Nt", "Zw")) else 1

        if len(self.log) < 250:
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
        self._sync_kuser_time()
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
            if cls == 0x0:  # ProcessBasicInformation
                if a3 >= 0x10000 and a4 >= 48:
                    pbi = struct.pack("<QQQQQQ", 0, self.peb_addr, 0, 0, 4660, 2576)
                    mu.mem_write(a3, pbi[:a4])
                if ret_len_ptr >= 0x10000:
                    mu.mem_write(ret_len_ptr, struct.pack("<I", 48))
            elif cls == 0x7:  # ProcessDebugPort
                self._note_check("Syscall:ProcessDebugPort")
                if ret_len_ptr >= 0x10000 and ret_len_ptr != a3:
                    mu.mem_write(ret_len_ptr, struct.pack("<I", 8))
                if a3 >= 0x10000 and a4 >= 8:
                    mu.mem_write(a3, b"\x00" * 8)
            elif cls == 0x1E:  # ProcessDebugObjectHandle (exact Windows ProbeForWrite semantics)
                self._note_check("Syscall:ProcessDebugObjectHandle")
                if ret_len_ptr and ret_len_ptr < 0x10000:
                    ret = 0xC0000005  # STATUS_ACCESS_VIOLATION
                elif a4 != 8:
                    ret = 0xC0000004  # STATUS_INFO_LENGTH_MISMATCH
                elif (a3 & 3) != 0:
                    ret = 0x80000002  # STATUS_DATATYPE_MISALIGNMENT
                else:
                    if a3 >= 0x10000:
                        mu.mem_write(a3, b"\x00" * 8)
                    if ret_len_ptr >= 0x10000:
                        mu.mem_write(ret_len_ptr, struct.pack("<I", 8))
                    ret = 0xC0000353  # STATUS_PORT_NOT_SET
            elif cls == 0x1F:  # ProcessDebugFlags
                self._note_check("Syscall:ProcessDebugFlags")
                if a3 >= 0x10000 and a4 >= 4:
                    mu.mem_write(a3, struct.pack("<I", 1))
                if ret_len_ptr >= 0x10000:
                    mu.mem_write(ret_len_ptr, struct.pack("<I", 4))
            elif cls == 0x1B:  # ProcessImageFileName
                nt_path = f"\\Device\\HarddiskVolume3\\Users\\User\\Desktop\\{self.filename}".encode("utf-16le") + b"\x00\x00"
                need = 16 + len(nt_path)
                if ret_len_ptr >= 0x10000:
                    mu.mem_write(ret_len_ptr, struct.pack("<I", need))
                if a4 < need:
                    ret = 0xC0000004
                elif a3 >= 0x10000:
                    mu.mem_write(a3, struct.pack("<HH4sQ", len(nt_path) - 2, len(nt_path), b"\x00" * 4, a3 + 16) + nt_path)
        elif name in ("NtOpenFile", "ZwOpenFile", "NtCreateFile", "ZwCreateFile"):
            self._note_check(f"Syscall:{name}")
            ret = 0xC0000034  # STATUS_OBJECT_NAME_NOT_FOUND
        elif name in ("NtCreateDebugObject", "ZwCreateDebugObject"):
            self._note_check("Syscall:CreateDebugObject")
            h = self.next_handle
            self.next_handle += 4
            self.debug_handles.add(h)
            if a1 >= 0x10000:
                mu.mem_write(a1, struct.pack("<Q", h))
        elif name in ("NtQueryObject", "ZwQueryObject"):
            self._note_check("Syscall:QueryObject")
            ret_len_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
            if (a2 & 0xFFFFFFFF) == 2:  # ObjectTypeInformation
                if a4 < 0x100:
                    if ret_len_ptr >= 0x10000:
                        mu.mem_write(ret_len_ptr, struct.pack("<I", 0x100))
                    ret = 0xC0000004
                elif a3 >= 0x10000:
                    out = bytearray(0x100)
                    tname = "DebugObject".encode("utf-16le") + b"\x00\x00"
                    struct.pack_into("<HH4sQ", out, 0x00, len(tname) - 2, len(tname), b"\x00" * 4, a3 + 0x80)
                    count = max(1, len(self.debug_handles))
                    struct.pack_into("<II", out, 0x10, count, count)
                    out[0x80:0x80 + len(tname)] = tname
                    mu.mem_write(a3, bytes(out))
                    if ret_len_ptr >= 0x10000:
                        mu.mem_write(ret_len_ptr, struct.pack("<I", 0x100))
        elif name in ("NtClose", "ZwClose"):
            self.debug_handles.discard(a1)
        elif name in ("NtSetInformationThread", "ZwSetInformationThread"):
            if (a2 & 0xFFFFFFFF) == 0x11:  # ThreadHideFromDebugger
                self._note_check("Syscall:ThreadHideFromDebugger")
                if a3 != 0 or a4 != 0:
                    ret = 0xC0000004  # exact Windows validation: must pass NULL, 0!
                else:
                    self.thread_hidden = True
        elif name in ("NtQueryInformationThread", "ZwQueryInformationThread"):
            if (a2 & 0xFFFFFFFF) == 0x11 and a3 >= 0x10000:
                mu.mem_write(a3, b"\x01" if self.thread_hidden else b"\x00")
                ret_len_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
                if ret_len_ptr >= 0x10000:
                    mu.mem_write(ret_len_ptr, struct.pack("<I", 1))
        elif name in ("NtQuerySystemInformation", "ZwQuerySystemInformation"):
            cls = a1 & 0xFFFFFFFF
            if cls == 0x23:  # SystemKernelDebuggerInformation
                self._note_check("Syscall:KernelDebuggerInfo")
                if a2 >= 0x10000 and a3 >= 2:
                    mu.mem_write(a2, b"\x00\x01")
            elif cls == 0x05:  # SystemProcessInformation
                self._note_check("Syscall:SystemProcessInfo")
                blob = _build_process_list_blob(self.filename, dest_base=a2 if a2 >= 0x10000 else 0)
                if a4 >= 0x10000:
                    mu.mem_write(a4, struct.pack("<I", len(blob)))
                if a3 < len(blob):
                    ret = 0xC0000004
                elif a2 >= 0x10000:
                    mu.mem_write(a2, blob)
        elif name in ("NtOpenSection", "ZwOpenSection"):
            h = self.next_handle
            self.next_handle += 4
            dll_key = "ntdll.dll"
            if a3 >= 0x10000:
                oname_ptr = struct.unpack("<Q", bytes(mu.mem_read(a3 + 0x10, 8)))[0]
                if oname_ptr >= 0x10000:
                    ln, _, _, buf = struct.unpack("<HH4sQ", bytes(mu.mem_read(oname_ptr, 16)))
                    s = bytes(mu.mem_read(buf, min(ln, 256))).decode("utf-16le", "replace")
                    dll_key = s.rsplit("\\", 1)[-1].lower() or "ntdll.dll"
            self.section_handles[h] = dll_key
            if a1 >= 0x10000:
                mu.mem_write(a1, struct.pack("<Q", h))
        elif name in ("NtMapViewOfSection", "ZwMapViewOfSection"):
            dll_key = self.section_handles.get(a1, "ntdll.dll")
            if dll_key not in self.dll_modules:
                self._build_dll(dll_key, BASE_DLL_EXPORTS.get(dll_key, ()))
            mod = self.dll_modules[dll_key]
            view = self.vm_alloc(0, mod["size"])
            mu.mem_write(view, bytes(mu.mem_read(mod["base"], mod["size"])))
            if a3 >= 0x10000:
                mu.mem_write(a3, struct.pack("<Q", view))
            arg7 = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x38, 8)))[0]
            if arg7 >= 0x10000:
                mu.mem_write(arg7, struct.pack("<Q", mod["size"]))
        elif name in ("NtTerminateProcess", "ZwTerminateProcess", "NtRaiseHardError", "ZwRaiseHardError"):
            self.log.append(f"STOP via Syscall:{name} (a1={a1:#x})")
            self.stopped = True
            mu.emu_stop()
            return
        elif name in ("NtGetContextThread", "ZwGetContextThread"):
            self._note_check("Syscall:GetContextThread")
            if a2 >= 0x10000:
                mu.mem_write(a2 + 0x48, b"\x00" * 0x38)
        elif name in ("NtQueryPerformanceCounter", "ZwQueryPerformanceCounter"):
            if a1 >= 0x10000:
                mu.mem_write(a1, struct.pack("<Q", self.qpc_ticks))
            if a2 >= 0x10000:
                mu.mem_write(a2, struct.pack("<Q", 10000000))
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
        elif name in ("NtDelayExecution", "ZwDelayExecution"):
            self.tick_ms += 10
            self._sync_kuser_time()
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
            return
        oep_va[0] = addr
        env.log.append(f"OEP reached at {addr:#x}")
        env.stopped = True
        uc.emu_stop()

    def hook_cpuid(uc, ud):
        eax = uc.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
        if eax == 0:
            uc.reg_write(UC_X86_REG_RAX, 0x16)
            uc.reg_write(UC_X86_REG_RBX, 0x756E6547)  # Genu
            uc.reg_write(UC_X86_REG_RDX, 0x49656E69)  # ineI
            uc.reg_write(UC_X86_REG_RCX, 0x6C65746E)  # ntel
        elif eax == 1:
            env._note_check("CPUID:leaf1")
            uc.reg_write(UC_X86_REG_RAX, 0x000906EA)
            uc.reg_write(UC_X86_REG_RBX, 0x00100800)
            uc.reg_write(UC_X86_REG_RCX, 0x7FFAFBBF & ~(1 << 31))  # Clear hypervisor-present bit 31
            uc.reg_write(UC_X86_REG_RDX, 0xBFEBFBFF)
        elif eax == 0x80000000:
            uc.reg_write(UC_X86_REG_RAX, 0x80000008)
            uc.reg_write(UC_X86_REG_RBX, 0)
            uc.reg_write(UC_X86_REG_RCX, 0)
            uc.reg_write(UC_X86_REG_RDX, 0)
        elif eax in (0x80000002, 0x80000003, 0x80000004):
            off = (eax - 0x80000002) * 16
            r_a, r_b, r_c, r_d = struct.unpack_from("<IIII", CPU_BRAND, off)
            uc.reg_write(UC_X86_REG_RAX, r_a)
            uc.reg_write(UC_X86_REG_RBX, r_b)
            uc.reg_write(UC_X86_REG_RCX, r_c)
            uc.reg_write(UC_X86_REG_RDX, r_d)
        else:
            if 0x40000000 <= eax <= 0x400000FF:
                env._note_check(f"CPUID:{eax:#x}")
            # Hypervisor leaves 0x40000000+ and others return zero (bare-metal desktop profile)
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
    if env.veh_handlers:
        env.log.append("VEH handlers registered: " + ", ".join(hex(h) for h in env.veh_handlers))
    if env.anti_checks:
        env.log.append("Anti-env checks satisfied: " + ", ".join(env.anti_checks))
    (destination / "backend.log").write_bytes(("\n".join(env.log) + "\n").encode("utf-8"))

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
        f"veh_handlers={','.join(hex(h) for h in env.veh_handlers)}\n"
        f"anti_checks={','.join(env.anti_checks)}\n"
    ).encode("ascii")

    artifacts = []
    for name, blob in (("unpacked.bin", mapped), ("rebuilt.exe", rebuilt), ("unpacked.meta", meta)):
        (destination / name).write_bytes(blob)
        artifacts.append({"name": name, "size": len(blob), "sha256": sha256(blob).hexdigest()})

    extra = {"veh_handlers": env.veh_handlers, "anti_checks": env.anti_checks}
    return mapped, rebuilt, oep_rva, artifacts, extra
