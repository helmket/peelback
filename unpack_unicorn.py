"""Portable offline x86-64 Unicorn sandbox with hardened Windows 10 22H2 emulation."""

from functools import lru_cache
from pathlib import Path
import ntpath
import struct
import time

from unpack_carve import STAND_IN_STAMP
from unpack_formats import FormatError
from unpack_guest import TURN_INSTRUCTIONS
from unpack_oep import LARGE_DLLS, LARGE_IMAGE, dll_export_calls, recover_run
from unpack_loader64 import Loader64
from unpack_triage import start_calls
import unpack_unicorn_ext
from unpack_unicorn_ext import BackendLog, _read_cstr
from unpack_desktop import MAX_CLOCK_SCAN, REGISTRY, VM_NAMES
import unpack_network
import unpack_x64seh
import unpack_win32ui
import unpack_win32io
from unpack_waits import APC_RAN, BREAKPOINT_CODE, BREAKPOINT_EXPORTS, CLOCK_QUERIES
import unpack_x86
from unpack_win32io import SYSTEM_DIR


MAX_EMU_IMAGE = 256 * 1024 * 1024
MAX_SEH_EVENTS = 20000
SEH_DEBUG = False
MAX_WORKER_THREADS = 24
MAX_COMMAND_LINE = 1500
MAX_ENVIRONMENT = 6000  # Characters. The block ends before the next structure in the PEB pages.
MAX_CREATED_THREADS = 200
MAX_TURNS = 20_000  # How often waiting programs may hand the processor around.

# Authentic Windows 10 22H2 (Build 19045) x64 syscall numbers (SSNs).
WIN10_19045_SSNS = {
    "AccessCheck": 0x0000,
    "AcceptConnectPort": 0x0002,
    "WaitForSingleObject": 0x0004,
    "ReadFile": 0x0006,
    "DeviceIoControlFile": 0x0007,
    "WriteFile": 0x0008,
    "ReleaseSemaphore": 0x000A,
    "SetInformationThread": 0x000D,
    "SetEvent": 0x000E,
    "Close": 0x000F,
    "QueryObject": 0x0010,
    "QueryInformationFile": 0x0011,
    "OpenKey": 0x0012,
    "EnumerateValueKey": 0x0013,
    "QueryValueKey": 0x0017,
    "AllocateVirtualMemory": 0x0018,
    "QueryInformationProcess": 0x0019,
    "SetInformationProcess": 0x001C,
    "CreateKey": 0x001D,
    "FreeVirtualMemory": 0x001E,
    "ReleaseMutant": 0x0020,
    "QueryInformationToken": 0x0021,
    "QueryVirtualMemory": 0x0023,
    "OpenThreadToken": 0x0024,
    "QueryInformationThread": 0x0025,
    "OpenProcess": 0x0026,
    "SetInformationFile": 0x0027,
    "MapViewOfSection": 0x0028,
    "UnmapViewOfSection": 0x002A,
    "TerminateProcess": 0x002C,
    "OpenThreadTokenEx": 0x002F,
    "OpenProcessTokenEx": 0x0030,
    "QueryPerformanceCounter": 0x0031,
    "EnumerateKey": 0x0032,
    "OpenFile": 0x0033,
    "DelayExecution": 0x0034,
    "QueryDirectoryFile": 0x0035,
    "QuerySystemInformation": 0x0036,
    "OpenSection": 0x0037,
    "QueryTimer": 0x0038,
    "FsControlFile": 0x0039,
    "WriteVirtualMemory": 0x003A,
    "CloseObjectAuditAlarm": 0x003B,
    "DuplicateObject": 0x003C,
    "QueryAttributesFile": 0x003D,
    "ReadVirtualMemory": 0x003F,
    "OpenEvent": 0x0040,
    "AdjustPrivilegesToken": 0x0041,
    "DuplicateToken": 0x0042,
    "Continue": 0x0043,
    "QueueApcThread": 0x0045,
    "YieldExecution": 0x0046,
    "CreateEvent": 0x0048,
    "QueryVolumeInformationFile": 0x0049,
    "CreateSection": 0x004A,
    "FlushBuffersFile": 0x004B,
    "CreateProcessEx": 0x004D,
    "CreateThread": 0x004E,
    "ProtectVirtualMemory": 0x0050,
    "QuerySection": 0x0051,
    "ResumeThread": 0x0052,
    "TerminateThread": 0x0053,
    "CreateFile": 0x0055,
    "QuerySystemTime": 0x005A,
    "WaitForMultipleObjects": 0x005B,
    "SetInformationObject": 0x005C,
    "PowerInformation": 0x005F,
    "SetValueKey": 0x0060,
    "AlertThread": 0x006F,
    "AllocateLocallyUniqueId": 0x0073,
    "CreateDebugObject": 0x00AC,
    "CreateMutant": 0x00B3,
    "CreateProcess": 0x00B9,
    "CreateSemaphore": 0x00BF,
    "CreateThreadEx": 0x00C2,
    "CreateTimer": 0x00C3,
    "CreateToken": 0x00C4,
    "DebugActiveProcess": 0x00C9,
    "DebugContinue": 0x00CA,
    "DeleteFile": 0x00CC,
    "DeleteKey": 0x00CD,
    "DeleteValueKey": 0x00D0,
    "FlushInstructionCache": 0x00E4,
    "FlushVirtualMemory": 0x00EB,
    "GetContextThread": 0x00F2,
    "GetCurrentProcessorNumber": 0x00F3,
    "GetNextProcess": 0x00F7,
    "GetNextThread": 0x00F8,
    "GetTickCount": 0x00FC,
    "LoadDriver": 0x010B,
    "LockVirtualMemory": 0x010E,
    "QueryKey": 0x010F,
    "OpenMutant": 0x0128,
    "OpenProcessToken": 0x012D,
    "OpenSymbolicLinkObject": 0x0132,
    "OpenThread": 0x0133,
    "PulseEvent": 0x0139,
    "QueryDebugFilterState": 0x013D,
    "QueryDirectoryFileEx": 0x0140,
    "QueryDirectoryObject": 0x0141,
    "QueryEaFile": 0x0143,
    "QueryEvent": 0x0144,
    "QueryInformationJobObject": 0x0149,
    "QueryInstallUILanguage": 0x014D,
    "QueryFullAttributesFile": 0x0151,
    "QueryLicenseValue": 0x0152,
    "QueryMutant": 0x0154,
    "QuerySecurityObject": 0x0159,
    "QuerySymbolicLinkObject": 0x015C,
    "QuerySystemEnvironmentValue": 0x015D,
    "QuerySystemEnvironmentValueEx": 0x015E,
    "RaiseException": 0x016A,
    "RaiseHardError": 0x016B,
    "RemoveProcessDebug": 0x0172,
    "ResetEvent": 0x0178,
    "ResumeProcess": 0x0179,
    "SetContextThread": 0x018B,
    "SetDebugFilterState": 0x018D,
    "SetInformationToken": 0x01A2,
    "SetSystemInformation": 0x01B0,
    "ShutdownSystem": 0x01B8,
    "SuspendProcess": 0x01BA,
    "SuspendThread": 0x01BB,
    "SystemDebugControl": 0x01BD,
    "TestAlert": 0x01C0,
    "UnloadDriver": 0x01C7,
    "UnlockVirtualMemory": 0x01C9,
    "WaitForDebugEvent": 0x01CC,
}

NTDLL_EXPORTS = sorted(
    {f"Nt{name}" for name in WIN10_19045_SSNS}
    | {f"Zw{name}" for name in WIN10_19045_SSNS}
    | {
        "LdrGetDllHandle", "LdrGetProcedureAddress", "LdrLoadDll",
        "RtlAddVectoredExceptionHandler", "RtlAllocateHeap", "RtlCaptureContext",
        "RtlCreateHeap", "RtlDeleteCriticalSection", "RtlEnterCriticalSection",
        "RtlFreeHeap", "RtlGetLastWin32Error", "RtlGetVersion",
        "RtlInitAnsiString", "RtlInitUnicodeString", "RtlInitializeCriticalSection",
        "RtlLeaveCriticalSection", "RtlLookupFunctionEntry", "RtlNtStatusToDosError",
        "RtlRaiseException", "RtlRemoveVectoredExceptionHandler",
        "RtlSetLastWin32Error", "RtlSizeHeap", "RtlUnwindEx", "RtlVirtualUnwind",
        "atoi", "memcmp", "memcpy", "memmove", "memset", "strcat", "strchr",
        "strcmp", "strcpy", "strlen", "strncmp", "strncpy", "wcscat", "wcscmp",
        "wcscpy", "wcslen", "wcsncmp", "wcsncpy",
    }
)

KERNEL32_EXPORTS = sorted(set(unpack_win32io.NARGS) | {
    "AddVectoredExceptionHandler", "CheckRemoteDebuggerPresent", "CloseHandle",
    "CreateFileA", "CreateFileW", "CreateMutexA", "CreateMutexW",
    "CreateThread", "CreateToolhelp32Snapshot", "DebugActiveProcess",
    "DecodePointer", "DeleteCriticalSection", "EncodePointer",
    "EnterCriticalSection", "EnumSystemFirmwareTables", "ExitProcess", "ExitThread",
    "FlsAlloc", "FlsFree", "FlsGetValue", "FlsSetValue", "FreeLibrary",
    "GetCommandLineA", "GetCommandLineW", "GetComputerNameA", "GetComputerNameW",
    "GetCurrentProcess", "GetCurrentProcessId", "GetCurrentThread",
    "GetCurrentThreadId", "GetDiskFreeSpaceExA", "GetDiskFreeSpaceExW",
    "GetEnvironmentStringsW", "GetEnvironmentVariableA",
    "GetEnvironmentVariableW", "GetExitCodeThread",
    "GetFileAttributesA", "GetFileAttributesW", "GetFileSize", "GetFileSizeEx",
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
    "MultiByteToWideChar", "Module32FirstW", "Module32NextW", "OpenProcess", "OutputDebugStringA",
    "OutputDebugStringW", "Process32FirstW", "Process32NextW",
    "QueryPerformanceCounter", "QueryPerformanceFrequency", "RaiseException",
    "ReadFile", "RemoveVectoredExceptionHandler", "ResumeThread",
    "RtlCaptureContext", "RtlLookupFunctionEntry", "RtlUnwindEx", "RtlVirtualUnwind",
    "SetFilePointer", "SetFilePointerEx", "SetLastError", "SetThreadContext",
    "SetUnhandledExceptionFilter", "Sleep", "SleepEx", "SuspendThread",
    "TlsAlloc", "TlsFree", "TlsGetValue", "TlsSetValue",
    "UnhandledExceptionFilter", "VirtualAlloc", "VirtualAllocEx", "VirtualFree",
    "VirtualProtect", "VirtualProtectEx", "VirtualQuery", "VirtualQueryEx",
    "WaitForMultipleObjects", "WaitForSingleObject", "WideCharToMultiByte", "WriteFile",
})

USER32_EXPORTS = sorted({
    "EnumWindows", "FindWindowA", "FindWindowExA", "FindWindowExW",
    "FindWindowW", "GetAsyncKeyState", "GetClassNameA", "GetClassNameW",
    "GetDesktopWindow", "GetForegroundWindow",
    "GetSystemMetrics", "GetWindowTextA", "GetWindowTextW",
    "GetWindowThreadProcessId", "IsWindowVisible", "MessageBoxA", "MessageBoxW",
})

BENIGN_WINDOWS = (
    (0x00010010, "Shell_TrayWnd", ""),
    (0x00010020, "Progman", "Program Manager"),
    (0x00010030, "ApplicationFrameWindow", "Settings"),
)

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
for _dll, _exports in unpack_network.DLL_EXPORTS.items():
    BASE_DLL_EXPORTS[_dll] = sorted(set(BASE_DLL_EXPORTS.get(_dll, ())) | set(_exports))


@lru_cache(maxsize=None)
def dll_exports(dll):
    """Names a system DLL exports, for code that walks export tables by hash. System calls keep their exact list."""
    known = unpack_x86.api_table().get("KERNELBASE.dll" if dll == "kernelbase.dll" else dll, ())
    return sorted(set(BASE_DLL_EXPORTS.get(dll, ())) | {name for name in known if not name.startswith(("Nt", "Zw"))})

SYSTEM_METRICS = {
    0: 1920, 1: 1080, 2: 17, 3: 17, 4: 23, 5: 1, 6: 1, 7: 3, 8: 3, 9: 17, 10: 17, 11: 32, 12: 32,
    13: 32, 14: 32, 15: 20, 16: 1920, 17: 1017, 19: 1, 20: 17, 21: 17, 28: 136, 29: 39, 30: 36,
    31: 22, 32: 4, 33: 4, 34: 136, 35: 39, 36: 4, 37: 4, 38: 75, 39: 75, 40: 0, 41: 1, 43: 3,
    45: 2, 46: 2, 47: 160, 48: 28, 49: 16, 50: 16, 51: 23, 52: 22, 53: 22, 54: 19, 55: 19,
    56: 8, 57: 160, 58: 28, 59: 1940, 60: 1100, 61: 1936, 62: 1056, 63: 3, 75: 1, 76: 0, 77: 0,
    78: 1920, 79: 1080, 80: 1, 81: 1, 83: 1, 84: 1, 92: 4,
}
DEVICE_CAPS = {
    0: 0x4000, 2: 0, 4: 508, 6: 286, 8: 1920, 10: 1080, 12: 32, 14: 1, 16: -1 & 0xFFFFFFFF,
    18: -1 & 0xFFFFFFFF, 20: -1 & 0xFFFFFFFF, 22: 0, 24: -1 & 0xFFFFFFFF, 26: 0, 28: 0, 30: 0,
    32: 0, 34: 0, 36: 0, 38: 0x7E99, 40: 36, 42: 36, 44: 51, 88: 96, 90: 96, 104: 0, 106: 0,
    108: 24, 110: 0, 112: 0, 114: 0, 116: 60, 117: 1080, 118: 1920, 119: 1, 120: 0,
}

UI_PASSTHROUGH = frozenset((
    "FindWindowA", "FindWindowW", "FindWindowExA", "FindWindowExW", "EnumWindows",
    "EnumDisplayMonitors", "MonitorFromPoint", "MonitorFromWindow", "MonitorFromRect",
    "GetMonitorInfoA", "GetMonitorInfoW", "GetSystemMetrics", "GetWindowThreadProcessId",
))
UI_OWN_WINDOW_ONLY = frozenset(("GetClassNameA", "GetClassNameW", "GetWindowTextA", "GetWindowTextW"))

CLEAN_SMBIOS = (
    b"\x00\x18\x00\x00\x01\x02\x00\xe8\x03\x0f\x90\xde\xcb\x7f\x00\x00\x00\x00\x03\x0d\x0f\x0f\xff\xff"
    b"American Megatrends Inc.\x002801\x0007/14/2023\x00\x00"
    b"\x01\x1b\x01\x00\x01\x02\x03\x04\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x01\x06\x05\x06"
    b"ASUS\x00System Product Name\x00System Version\x00SYS-94827163\x00SKU-1001\x00Desktop\x00\x00"
    b"\x02\x0f\x02\x00\x01\x02\x03\x04\x05\x09\x06\x03\x00\x0a\x00"
    b"ASUSTeK COMPUTER INC.\x00PRIME Z390-A\x00Rev 1.xx\x00MB-1904827361\x00Default\x00\x00"
    b"\x7f\x04\x03\x00\x00\x00"
)

CPU_BRAND = b"Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz".ljust(48, b"\x00")

def unicorn_problem():
    try:
        import unicorn  # noqa: F401
        return None
    except ImportError:
        return "Python unicorn package is not installed. Run 'pip install unicorn' to enable offline x64 emulation."


def _align_up(val, align=0x1000):
    return (val + align - 1) & ~(align - 1)


def _win_prot_to_uc(win_prot):
    """Translate the Windows page access, including one-shot guard faults."""
    from unicorn import UC_PROT_EXEC, UC_PROT_NONE, UC_PROT_READ, UC_PROT_WRITE
    kind = win_prot & 0xFF
    if win_prot & 0x100 or kind in (0, 1):
        return UC_PROT_NONE
    rights = UC_PROT_READ
    if kind in (0x04, 0x08, 0x40, 0x80):
        rights |= UC_PROT_WRITE
    if kind in (0x10, 0x20, 0x40, 0x80):
        rights |= UC_PROT_EXEC
    return rights


def _sec_flags_to_win_prot(flags):
    x = bool(flags & 0x20000000)
    w = bool(flags & 0x80000000)
    r = bool(flags & 0x40000000)
    if x and w:
        return 0x40
    if x:
        return 0x20
    if w:
        return 0x04
    return 0x02 if r else 0x01


# GetSysColor defaults for the Windows 10 light theme, as 0x00BBGGRR.
SYS_COLORS = {
    0: 0xC8C8C8, 1: 0x000000, 2: 0xD1B499, 3: 0xDBCDBF, 4: 0xF0F0F0, 5: 0xFFFFFF, 6: 0x646464,
    7: 0x000000, 8: 0x000000, 9: 0x000000, 10: 0xB4B4B4, 11: 0xFCF7F4, 12: 0xABABAB,
    13: 0xD77800, 14: 0xFFFFFF, 15: 0xF0F0F0, 16: 0xA0A0A0, 17: 0x6D6D6D, 18: 0x000000,
    19: 0x000000, 20: 0xFFFFFF, 21: 0x696969, 22: 0xE3E3E3, 23: 0x000000, 24: 0xE1FFFF,
    26: 0xCC6600, 27: 0xEAD1B9, 28: 0xF2E4D7, 29: 0xD77800, 30: 0xF0F0F0,
}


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


class _Sandbox(Loader64):
    def __init__(self, mu, data, pe, start, sys32_dir=None):
        from unicorn import UC_PROT_ALL
        self.mu = mu
        self.network = unpack_network.NetworkCapture(mu, 64)
        self.data = data
        self.pe = pe
        self.start, self.filename = start, start.name
        self.environment, _ = start.windows_state(self.ENVIRONMENT, REGISTRY)
        self.sys32_dir = Path(sys32_dir) if sys32_dir else None
        self.image_base = pe.image_base
        self.image_size = _align_up(pe.image_size)
        if self.image_size > MAX_EMU_IMAGE:
            raise FormatError("PE virtual image exceeds Unicorn emulation memory limit")

        self.base, self.size, self.end = self.image_base, self.image_size, self.image_base + self.image_size
        self.kuser_addr = 0x7FFE0000
        self.teb_addr = 0x0000007F00000000
        self.peb_addr = 0x0000007F00002000
        self.ldr_addr = 0x0000007F00003000
        self.ldr_cursor = 0x0000007F00004000
        self.thread_teb_cursor = 0x0000007F00100000
        self.proc_params = 0x0000007F00009000
        self.env_block_addr = 0x0000007F0000B000
        self.heaps_array_addr = 0x0000007F0000E000
        self.apiset_addr = 0x0000007F0000F000
        nt = struct.unpack_from("<I", data, 0x3C)[0]
        stack_reserve = struct.unpack_from("<Q", data, nt + 24 + 72)[0]
        self.stack_size = _align_up(max(0x00100000, min(stack_reserve, 0x04000000)))
        self.stack_base = self._free_range(self.stack_size, 0x00100000)
        self.thread_stack_cursor = 0x0000007E00000000
        self.heap_base = 0x20000000
        self.heap_cursor = self.heap_base + 0x10000
        self._init_basics()
        self._init_resources()
        self.vm_cursor = 0x30000000
        self.dll_cursor = 0x7FF800000000
        self.trap_base = 0x7FF900000000
        self.trap_size = 0x00200000
        self.return_sentinel = self.trap_base + self.trap_size - 0x10
        self.veh_return_sentinel = self.trap_base + self.trap_size - 0x20
        self.thread_return_sentinel = self.trap_base + self.trap_size - 0x30
        self.seh_return_sentinel = self.trap_base + self.trap_size - 0x50

        self.trap_to_api = {}
        self.all_exports_va = {}
        self.dll_modules = {}
        self.win32 = unpack_win32io.Win32IO(mu, 8, start, self.image_base, self.dll_modules)
        self.win32.expand = self._expand
        self.ldr_entries = []
        self.mem_regions = []
        self._init_memory()
        self.dyn_exec_hits = []
        self.on_dynamic_alloc = None
        self.guard_pages = {}
        self.file_handles = self.win32.files
        self.threads = {}
        self.next_handle = 0x100
        self.next_tid = 4668
        self.api_calls = 0
        self.tick = 1482000
        self.win32.clock = lambda: self.tick
        self.win32.console = pe.subsystem == 3
        self.veh_handlers = []  # list of (handle_id, handler_va)
        self.veh_dispatches = 0
        self.top_filter = 0
        self.pending_exception = None
        self.cpu_exception = False
        self.pending_thread_wait = None
        self.current_thread = None
        self.process_exited = False
        self.pending_seh = None
        self.seh_events = 0
        self.func_tables = None
        self.anti_checks = []
        self.unimplemented = {}
        self.model_errors = {}
        self.stopped = False
        self.ssn_to_name = {}
        self.next_extra_ssn = 0x1D0
        self.log = BackendLog()

        # Map PE image & track regions per section
        mu.mem_map(self.image_base, self.image_size, UC_PROT_ALL)
        mu.mem_write(self.image_base, data[:pe.headers_size])
        nt_exe_path = "\\Device\\HarddiskVolume3" + start.program[2:]
        self._track_region(self.image_base, _align_up(pe.headers_size), self.image_base, 0x02, 0x1000000, nt_exe_path)
        for sec in pe.sections:
            sec_sz = _align_up(max(sec.virtual_size, sec.raw_size, 0x1000))
            self._track_region(self.image_base + sec.rva, sec_sz, self.image_base,
                               _sec_flags_to_win_prot(sec.flags), 0x1000000, nt_exe_path)
            if sec.raw_size and sec.raw_offset + sec.raw_size <= len(data):
                end = min(sec.raw_size, self.image_size - sec.rva)
                if end > 0:
                    mu.mem_write(self.image_base + sec.rva, data[sec.raw_offset:sec.raw_offset + end])

        mu.mem_map(self.stack_base, self.stack_size, UC_PROT_ALL)
        self._track_region(self.stack_base, self.stack_size, self.stack_base, 0x04, 0x20000)
        mu.mem_map(self.kuser_addr, 0x2000, UC_PROT_ALL)
        self._track_region(self.kuser_addr, 0x2000, self.kuser_addr, 0x02, 0x20000)
        mu.mem_map(self.teb_addr, 0x20000, UC_PROT_ALL)
        self._track_region(self.teb_addr, 0x20000, self.teb_addr, 0x04, 0x20000)
        mu.mem_map(self.heap_base, 0x04000000, UC_PROT_ALL)
        self._track_region(self.heap_base, 0x04000000, self.heap_base, 0x04, 0x20000)
        mu.mem_map(self.trap_base, self.trap_size, UC_PROT_ALL)
        mu.mem_write(self.trap_base + self.trap_size - 0x50, b"\x90" * 0x50)
        self.func_tables = unpack_x64seh.FunctionTables(mu, self.image_base, self.image_size)
        self.ui = unpack_win32ui.Win32UI(self)
        self.callback_links = {}

        # Clean HEAP header at heap_base: Flags = HEAP_GROWABLE (0x2), ForceFlags = 0
        heap_hdr = bytearray(0x100)
        struct.pack_into("<I", heap_hdr, 0x70, 0x00000002)
        struct.pack_into("<I", heap_hdr, 0x74, 0x00000000)
        mu.mem_write(self.heap_base, bytes(heap_hdr))
        mu.mem_write(self.heaps_array_addr, struct.pack("<Q", self.heap_base))
        # Valid Windows 10 v6 API_SET_NAMESPACE header at PEB->ApiSetMap (+0x68)
        mu.mem_write(self.apiset_addr, struct.pack("<IIIIIII", 6, 0x1C, 0, 0, 0x1C, 0x1C, 31))

        # Realistic KUSER_SHARED_DATA (Win10 22H2 19045, KdDebuggerEnabled=0, live TickCountQuad)
        kbuf = bytearray(0x400)
        struct.pack_into("<I", kbuf, 0x004, 0x0FA00000)
        struct.pack_into("<I", kbuf, 0x260, 19045)
        struct.pack_into("<I", kbuf, 0x264, 1)
        struct.pack_into("<I", kbuf, 0x26C, 10)
        struct.pack_into("<I", kbuf, 0x270, 0)
        kbuf[0x2D4] = 0
        struct.pack_into("<I", kbuf, 0x3C0, 8)
        mu.mem_write(self.kuser_addr, bytes(kbuf))
        self._show_time()

        # TEB & PEB
        self._init_waits()
        self._write_teb(self.teb_addr, unpack_win32io.THREAD_ID, self.stack_base, self.stack_base + self.stack_size)
        self.main_thread = {"tid": unpack_win32io.THREAD_ID, "teb": self.teb_addr, "suspended": False, "done": False,
                            "running": True, "apcs": []}

        mu.mem_write(self.peb_addr + 0x02, b"\x00")
        mu.mem_write(self.peb_addr + 0x10, struct.pack("<Q", self.image_base))
        mu.mem_write(self.peb_addr + 0x18, struct.pack("<Q", self.ldr_addr))
        mu.mem_write(self.peb_addr + 0x20, struct.pack("<Q", self.proc_params))
        mu.mem_write(self.peb_addr + 0x30, struct.pack("<Q", self.heap_base))
        mu.mem_write(self.peb_addr + 0x68, struct.pack("<Q", self.apiset_addr))
        mu.mem_write(self.peb_addr + 0xB8, struct.pack("<I", 8))
        mu.mem_write(self.peb_addr + 0xBC, struct.pack("<I", 0))
        mu.mem_write(self.peb_addr + 0xE8, struct.pack("<I", 1))
        mu.mem_write(self.peb_addr + 0xF0, struct.pack("<Q", self.heaps_array_addr))
        mu.mem_write(self.peb_addr + 0x118, struct.pack("<I", 10))
        mu.mem_write(self.peb_addr + 0x11C, struct.pack("<I", 0))
        mu.mem_write(self.peb_addr + 0x120, struct.pack("<H", 19045))
        mu.mem_write(self.peb_addr + 0x124, struct.pack("<I", 2))
        mu.mem_write(self.peb_addr + 0x2C0, struct.pack("<I", 1))

        # Populate RTL_USER_PROCESS_PARAMETERS (ImagePathName, CommandLine, Environment block)
        img_path = start.program[:500].encode("utf-16le") + b"\x00\x00"
        path_addr = self.proc_params + 0x400
        self.command_line_w = self.proc_params + 0x800
        self.command_line_a = self.proc_params + 0x1800
        mu.mem_write(path_addr, img_path)
        command = start.command[:MAX_COMMAND_LINE]
        command_w = command.encode("utf-16le") + b"\x00\x00"
        mu.mem_write(self.command_line_w, command_w)
        mu.mem_write(self.command_line_a, command.encode("ascii", "replace") + b"\x00")
        mu.mem_write(self.proc_params + 0x60, struct.pack("<HH4sQ", len(img_path) - 2, len(img_path), b"\x00" * 4, path_addr))
        mu.mem_write(self.proc_params + 0x70, struct.pack("<HH4sQ", len(command_w) - 2, len(command_w), b"\x00" * 4, self.command_line_w))
        mu.mem_write(self.proc_params + 0x80, struct.pack("<Q", self.env_block_addr))
        self._environment_changed()

        for off in (0x10, 0x20, 0x30):
            mu.mem_write(self.ldr_addr + off, struct.pack("<QQ", self.ldr_addr + off, self.ldr_addr + off))
        self._add_ldr_entry(self.image_base, self.image_size, self.image_base + pe.entry_rva,
                            start.program, self.filename, in_init_order=False)

        self._load_or_build_dll("ntdll.dll", dll_exports("ntdll.dll"), is_ntdll=True)
        self._load_or_build_dll("kernel32.dll", dll_exports("kernel32.dll"))
        self._load_or_build_dll("kernelbase.dll", dll_exports("kernelbase.dll"))

        imports = self.imports = _parse_import_dlls(data, pe)
        for dll_low, info in imports.items():
            if dll_low not in self.dll_modules:
                extra = dll_exports(dll_low) + info["funcs"]
                self._load_or_build_dll(info["name"], extra)
            mod = self.dll_modules[dll_low]
            for iat_rva, fn_name in info["iat_rvas"]:
                addr = self._resolve_export(mod, fn_name)
                if iat_rva + 8 <= self.image_size:
                    mu.mem_write(self.image_base + iat_rva, struct.pack("<Q", addr))
        self._init_loader()

    def _environment_changed(self):
        block = "".join(f"{name}={value}\0" for name, value in self.environment.items())[:MAX_ENVIRONMENT]
        raw = block.encode("utf-16le") + bytes(2)
        self.mu.mem_write(self.env_block_addr, raw + bytes(2))
        self.mu.mem_write(self.proc_params + 0x3F0, struct.pack("<Q", len(raw)))

    def _track_region(self, base, size, alloc_base, protect, mem_type, name=None, first=None):
        self.mem_regions.append({
            "base": base,
            "size": size,
            "alloc_base": alloc_base,
            "protect": protect,
            "alloc_protect": first or protect,
            "type": mem_type,
            "name": name,
        })

    def _find_region(self, addr):
        for reg in reversed(self.mem_regions):
            if reg["base"] <= addr < reg["base"] + reg["size"]:
                return reg
        return None

    def _protect(self, addr, size, new_prot):
        page_start = addr & ~0xFFF
        page_end = _align_up(addr + max(size, 1))
        self._watch_module(addr)
        reg = self._find_region(page_start)
        old_prot = reg["protect"] if reg else 0x40
        uc_prot = _win_prot_to_uc(new_prot)
        guarded = [page for page in self.guard_pages if page_start <= page < page_end]
        for start, last, rights in self.mu.mem_regions():
            first, end = max(start, page_start), min(last + 1, page_end)
            if first < end and rights != uc_prot:
                self.mu.mem_protect(first, end - first, uc_prot)
        if new_prot & 0x100:  # PAGE_GUARD
            self.guard_pages.update(dict.fromkeys(range(page_start, page_end, 0x1000), new_prot & ~0x100))
        else:
            for page in guarded:
                del self.guard_pages[page]
        block = self._block(page_start)
        alloc_b = reg["alloc_base"] if reg else block.base if block else page_start
        mtype = reg["type"] if reg else 0x20000
        mname = reg["name"] if reg else None
        self.mem_regions = [item for item in self.mem_regions
                            if not (item["alloc_base"] == alloc_b and page_start <= item["base"]
                                    and item["base"] + item["size"] <= page_end)]
        first = reg["alloc_protect"] if reg else block.protect if block else None
        self._track_region(page_start, page_end - page_start, alloc_b, new_prot, mtype, mname, first)
        return old_prot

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

    def _load_or_build_dll(self, dll_name, export_names, is_ntdll=False):
        if self.sys32_dir:
            cand = self.sys32_dir / dll_name
            if not cand.is_file():
                for p in self.sys32_dir.iterdir():
                    if p.is_file() and p.name.lower() == dll_name.lower():
                        cand = p
                        break
            if cand.is_file():
                loaded = self._load_real_dll(cand, dll_name, is_ntdll=is_ntdll)
                if loaded is not None:
                    return loaded
        return self._build_dll(dll_name, export_names, is_ntdll=is_ntdll)

    def _open_module(self, name, load):
        key = name.lower()
        local = next((item["base"] for item in self.local_dlls.values() if ntpath.basename(item["path"]).lower() == key), None)
        if local:
            return local
        if load and key not in self.dll_modules:
            self._load_or_build_dll(key, dll_exports(key))
        return self.dll_modules[key]["base"] if key in self.dll_modules else 0

    _dll_imports = staticmethod(_parse_import_dlls)

    def _dll_import_address(self, dll, name):
        module = self.dll_modules.get(dll) or self._load_or_build_dll(dll, dll_exports(dll) + [name])
        return self._resolve_export(module, name)

    def _load_real_dll(self, path, dll_name, is_ntdll=False):
        """Map a real Windows x64 System32 DLL from --sys32 and wire its real export table / SSNs."""
        from unicorn import UC_PROT_ALL
        try:
            raw = path.read_bytes()
            if len(raw) < 0x200 or raw[:2] != b"MZ":
                return None
            nt = struct.unpack_from("<I", raw, 0x3C)[0]
            if raw[nt:nt + 4] != b"PE\0\0":
                return None
            mach, nsec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", raw, nt + 4)
            opt = nt + 24
            if mach != 0x8664 or struct.unpack_from("<H", raw, opt)[0] != 0x20B:
                return None
            ep_rva = struct.unpack_from("<I", raw, opt + 16)[0]
            img_sz, hdr_sz = struct.unpack_from("<II", raw, opt + 56)
            exp_rva, exp_sz = struct.unpack_from("<II", raw, opt + 112)
            base = self.dll_cursor
            mapped_sz = _align_up(img_sz)
            if not self._memory_available(mapped_sz + len(raw)):
                return None
            self.dll_cursor += _align_up(mapped_sz, 0x01000000)
            self.mu.mem_map(base, mapped_sz, UC_PROT_ALL)
            self.mu.mem_write(base, raw[:min(hdr_sz, len(raw))])
            sec_tbl = opt + opt_sz
            for idx in range(nsec):
                _, vsz, rva, rsz, roff = struct.unpack_from("<8sIIII", raw, sec_tbl + idx * 40)
                if rsz and roff + rsz <= len(raw) and rva + rsz <= mapped_sz:
                    self.mu.mem_write(base + rva, raw[roff:roff + rsz])
            exports_map = {}
            if exp_rva and exp_sz >= 40:
                _, _, _, _, _, _, n_funcs, n_names, fn_rva, nm_rva, ord_rva = struct.unpack(
                    "<IIHHIIIIIII", bytes(self.mu.mem_read(base + exp_rva, 40))
                )
                for idx in range(min(n_names, 4096)):
                    nr = struct.unpack("<I", bytes(self.mu.mem_read(base + nm_rva + idx * 4, 4)))[0]
                    oi = struct.unpack("<H", bytes(self.mu.mem_read(base + ord_rva + idx * 2, 2)))[0]
                    fr = struct.unpack("<I", bytes(self.mu.mem_read(base + fn_rva + oi * 4, 4)))[0]
                    nm = _read_cstr(self.mu, base + nr, 128)
                    if not nm or not fr:
                        continue
                    va = base + fr
                    exports_map[nm] = va
                    self._name_export(va, dll_name, nm)
                    if is_ntdll and (nm.startswith("Nt") or nm.startswith("Zw")):
                        prologue = bytes(self.mu.mem_read(va, 8))
                        if prologue[:4] == b"\x4c\x8b\xd1\xb8":
                            ssn = struct.unpack_from("<I", prologue, 4)[0]
                            self.ssn_to_name[ssn] = "Nt" + nm[2:]
                            continue
                    self.trap_to_api[va] = (dll_name, nm)
            mod = {
                "base": base, "size": mapped_sz, "name": dll_name, "exports": exports_map,
                "next_dyn": self.trap_base + 0x10000 + len(self.dll_modules) * 0x4000,
                "raw_bytes": raw, "real_dll": True,
            }
            self.dll_modules[dll_name.lower()] = mod
            self._track_region(base, mapped_sz, base, 0x20, 0x1000000, f"\\Device\\HarddiskVolume3\\Windows\\System32\\{dll_name}")
            self._add_ldr_entry(base, mapped_sz, base + ep_rva, f"C:\\Windows\\System32\\{dll_name}", dll_name)
            self.log.append(f"Loaded real System32 DLL: {dll_name} ({len(exports_map)} exports) @ {base:#x}")
            return mod
        except Exception as exc:
            self.log.append(f"Fallback synthetic {dll_name} (real load failed: {exc})")
            return None

    def _build_dll(self, dll_name, export_names, is_ntdll=False):
        from unicorn import UC_PROT_ALL
        base = self.dll_cursor
        self.dll_cursor += 0x01000000
        names = sorted(set(export_names))

        # For ntdll.dll, lay out all Zw* stubs at exact contiguous Win10 19045 SSN order (0..max_ssn)
        # so BOTH hardcoded Win10 19045 SSNs AND VMProtect/SysWhispers2 Zw*-RVA-index resolution match 1:1!
        max_ssn = max(WIN10_19045_SSNS.values()) if is_ntdll else -1
        ssn_to_base = {ssn: bname for bname, ssn in WIN10_19045_SSNS.items()} if is_ntdll else {}
        if is_ntdll:
            extra_zws = []
            for ssn in range(max_ssn + 1):
                if ssn not in ssn_to_base:
                    bname = f"ReservedSyscall{ssn:03X}"
                    ssn_to_base[ssn] = bname
                    extra_zws.append("Zw" + bname)
            names = sorted(set(names) | set(extra_zws))

        text_rva = 0x1000
        total_slots = (max_ssn + 1 + len(names) + 64) if is_ntdll else (len(names) + 64)
        text_size = _align_up(total_slots * 16)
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
        base_to_ssn = {bname: ssn for ssn, bname in ssn_to_base.items()}
        next_non_zw_slot = (max_ssn + 1) if is_ntdll else 0
        text_buf = bytearray(text_size)
        for idx, nm in enumerate(names):
            is_nt_or_zw = is_ntdll and (nm.startswith("Nt") or nm.startswith("Zw"))
            if is_nt_or_zw:
                base_sys = nm[2:]
                if base_sys in base_to_ssn:
                    ssn = base_to_ssn[base_sys]
                else:
                    ssn = self.next_extra_ssn
                    self.next_extra_ssn += 1
                    base_to_ssn[base_sys] = ssn
                self.ssn_to_name[ssn] = "Nt" + base_sys
                # Zw* and Nt* share the exact same syscall stub VA at slot `ssn` (just like real ntdll.dll!)
                slot = ssn
                stub = b"\x4c\x8b\xd1\xb8" + struct.pack("<I", ssn) + b"\x0f\x05\xc3\x90\x90\x90\x90\x90"
            else:
                slot = next_non_zw_slot
                next_non_zw_slot += 1
                stub = BREAKPOINT_CODE.ljust(16, b"\x90") if nm in BREAKPOINT_EXPORTS else b"\xc3" + b"\x90" * 15
            stub_rva = text_rva + slot * 16
            stub_va = base + stub_rva
            struct.pack_into("<I", edata, fn_table_off + idx * 4, stub_rva)
            struct.pack_into("<I", edata, nm_table_off + idx * 4, name_rvas[idx])
            struct.pack_into("<H", edata, ord_table_off + idx * 2, idx)
            exports_map[nm] = stub_va
            self._name_export(stub_va, dll_name, nm)
            if not is_nt_or_zw and nm not in BREAKPOINT_EXPORTS:
                self.trap_to_api[stub_va] = (dll_name, nm)
            text_buf[slot * 16:slot * 16 + 16] = stub
        edata[dll_str_off:] = str_blob

        edata_size = _align_up(len(edata))
        rsrc_rva = edata_rva + edata_size
        ver_blob = (
            "CompanyName\x00Microsoft Corporation\x00"
            f"OriginalFilename\x00{dll_name}\x00"
            "FileVersion\x0010.0.19041.3636\x00"
            "ProductName\x00Microsoft Windows Operating System\x00"
        ).encode("utf-16le")
        rsrc_size = _align_up(len(ver_blob))
        image_size = max(rsrc_rva + rsrc_size, LARGE_IMAGE if dll_name.lower() in LARGE_DLLS else 0)

        hdr = bytearray(0x1000)
        hdr[:2] = b"MZ"
        struct.pack_into("<I", hdr, 0x3C, 0x80)
        hdr[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", hdr, 0x84, 0x8664, 3, STAND_IN_STAMP, 0, 0, 0xF0, 0x2022)
        opt = 0x98
        struct.pack_into("<H", hdr, opt, 0x20B)
        struct.pack_into("<II", hdr, opt + 16, text_rva, text_rva)
        struct.pack_into("<QII", hdr, opt + 24, base, 0x1000, 0x1000)
        struct.pack_into("<II", hdr, opt + 56, image_size, 0x1000)
        struct.pack_into("<I", hdr, opt + 108, 16)
        struct.pack_into("<II", hdr, opt + 112, edata_rva, len(edata))
        struct.pack_into("<8sIIIIIIHHI", hdr, opt + 0xF0, b".text\0\0\0", text_size, text_rva, text_size, text_rva, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", hdr, opt + 0x118, b".edata\0\0", len(edata), edata_rva, edata_size, edata_rva, 0, 0, 0, 0, 0x40000040)
        struct.pack_into("<8sIIIIIIHHI", hdr, opt + 0x140, b".rsrc\0\0\0", len(ver_blob), rsrc_rva, rsrc_size, rsrc_rva, 0, 0, 0, 0, 0x40000040)

        if not self._memory_available(2 * image_size):
            from unicorn import UC_ERR_NOMEM, UcError
            raise UcError(UC_ERR_NOMEM)
        full_img = bytearray(image_size)
        full_img[:0x1000] = hdr
        full_img[text_rva:text_rva + text_size] = text_buf
        full_img[edata_rva:edata_rva + len(edata)] = edata
        full_img[rsrc_rva:rsrc_rva + len(ver_blob)] = ver_blob

        self.mu.mem_map(base, image_size, UC_PROT_ALL)
        self.mu.mem_write(base, bytes(full_img))

        nt_dll_path = f"\\Device\\HarddiskVolume3\\Windows\\System32\\{dll_name}"
        self._track_region(base, 0x1000, base, 0x02, 0x1000000, nt_dll_path)
        self._track_region(base + text_rva, text_size, base, 0x20, 0x1000000, nt_dll_path)
        self._track_region(base + edata_rva, image_size - edata_rva, base, 0x02, 0x1000000, nt_dll_path)

        mod = {
            "base": base, "size": image_size, "name": dll_name, "exports": exports_map,
            "next_dyn": base + text_rva + next_non_zw_slot * 16, "raw_bytes": bytes(full_img), "real_dll": False,
        }
        self.dll_modules[dll_name.lower()] = mod
        self._export_data(mod, exports_map)
        self._add_ldr_entry(base, image_size, base + text_rva, f"C:\\Windows\\System32\\{dll_name}", dll_name)
        return mod

    def _name_export(self, address, dll, name):
        """NtX and ZwX share one address in user mode, and programs import the first name."""
        if not (name.startswith("Zw") and address in self.all_exports_va):
            self.all_exports_va[address] = (dll, name)

    def _resolve_export(self, mod, name):
        if name in mod["exports"]:
            return mod["exports"][name]
        va = mod["next_dyn"]
        mod["next_dyn"] += 16
        mod["exports"][name] = va
        self.trap_to_api[va] = (mod["name"], name)
        self.all_exports_va[va] = (mod["name"], name)
        self._export_data(mod, (name,))
        return va

    def _watch_block(self, base, size):
        return self.on_dynamic_alloc(base, size) if self.on_dynamic_alloc else None

    def _forget_block(self, base, size):
        end = base + size
        self.mem_regions = [dict(region, base=first, size=last - first) for region in self.mem_regions
                            for first, last in ((region["base"], min(base, region["base"] + region["size"])),
                                                (max(end, region["base"]), region["base"] + region["size"])) if first < last]
        for page in [page for page in self.guard_pages if base <= page < base + size]:
            del self.guard_pages[page]

    def api_EnumWindows(self, a):
        self._note_check("EnumWindows")
        if not a[0]:
            return 0
        for hwnd, _, _ in BENIGN_WINDOWS:
            result = yield a[0], [hwnd, a[1]]
            if not result & 0xFFFFFFFF:
                return 0
        return 1

    def api_EnumDisplayMonitors(self, a):
        if not a[2]:
            return 0
        rect = self._heap(16)
        self._w32(rect, 0, 0, 1920, 1080)
        result = yield a[2], [0x30000, a[0], rect, a[3]]
        return int(bool(result & 0xFFFFFFFF))

    def _fill_font_metrics(self, ptr, action, narrow):
        face = "Segoe UI"
        def logfont(height):
            lf = struct.pack("<iiiiiBBBBBBBB", height, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0)
            name = face.encode("latin-1") if narrow else face.encode("utf-16le")
            return lf + name.ljust(32 if narrow else 64, b"\x00")
        if action == 0x1F:
            self.mu.mem_write(ptr, logfont(-12))
            return
        size = struct.unpack("<I", bytes(self.mu.mem_read(ptr, 4)))[0]
        lf = logfont(-12)
        body = struct.pack("<iiiiii", 1, 17, 17, 22, 22, 0) + lf + struct.pack("<ii", 22, 22) + lf
        body += struct.pack("<ii", 19, 19) + lf + lf + lf + struct.pack("<i", 0)
        raw = struct.pack("<I", size) + body
        self.mu.mem_write(ptr, raw[:max(size, 4)] if size else raw[:4])

    def scratch_alloc(self, size):
        size = _align_up(max(size, 0x10), 0x10)
        reused = self._reuse_heap(size)
        if reused:
            return reused
        if self.heap_cursor + size > self.heap_base + 0x04000000:
            return 0
        block = self.heap_cursor
        self.heap_cursor += size
        self.mu.mem_write(block, b"\x00" * size)
        return block

    def api_address(self, dll, name):
        mod = self.dll_modules.get(dll.lower())
        if mod is None:
            return 0
        return self._resolve_export(mod, name)

    def api_name(self, va):
        hit = self.trap_to_api.get(va) or self.all_exports_va.get(va)
        return hit[1] if hit else None

    def _note_unmodeled(self, dll, name):
        key = f"{dll}!{name}"
        if key in self.unimplemented or len(self.unimplemented) < 256:
            self.unimplemented[key] = self.unimplemented.get(key, 0) + 1

    def _note_check(self, label):
        if label not in self.anti_checks and len(self.anti_checks) < 64:
            self.anti_checks.append(label)

    def _open_existing(self, path):
        if any(m in path.lower() for m in VM_NAMES):
            self._note_check(f"OpenFile({path})")
            return self.win32.fail(2)
        if self.win32.is_program(path):
            data = self.data
        else:
            data = self._system_file(path)
        if data is None:
            return self.win32.fail(2)
        handle = self._handle()
        self.win32.files[handle] = {"data": data, "pos": 0, "name": path}
        return handle

    def _system_file(self, path):
        """The contents of a DLL in the system folder, or None."""
        folder, name = ntpath.split(self.win32.full_path(path).casefold())
        return self.dll_modules[name]["raw_bytes"] if folder == SYSTEM_DIR.casefold() and self._system_dll(name) else None

    def _system_dll(self, name):
        """The address and size of a DLL that comes with Windows, or None."""
        if name not in self.dll_modules:
            if name not in unpack_x86.api_table():
                return None
            self._load_or_build_dll(name, dll_exports(name))
        module = self.dll_modules[name]
        return module["base"], module["size"]

    def _mapped_region(self, page, reach):
        region = self._find_region(page)
        if region is None:
            found = next((last + 1 for start, last, _ in self.mu.mem_regions() if start <= page <= last), None)
            return found and (page, 0x04, found, 0x04, 0x20000)
        starts, end = sorted({other["base"] for other in self.mem_regions}), page
        following = region
        while following and end < reach and all(following[key] == region[key] for key in ("alloc_base", "protect", "type")):
            end = min([following["base"] + following["size"], *(start for start in starts if start > end)])
            following = self._find_region(end)
        return region["alloc_base"], region["alloc_protect"], end, region["protect"], region["type"]

    def handle_api(self, dll, fn):
        from unicorn import UC_ERR_NOMEM, UcError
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

        try:
            self._count_call(fn, ret_addr, rcx)
            modeled = self.model(dll, fn, self.arguments())
        except UcError as exc:
            if exc.errno == UC_ERR_NOMEM:
                self.win32.last_error = 8
                modeled = 0xC0000017 if fn.startswith(("Nt", "Zw", "Ldr")) else 0
            else:
                self._model_failed(fn, exc)
                self.win32.last_error = 998
                modeled = 0
        network_result = None
        if modeled is None and fn in unpack_network.DLL_EXPORTS.get(dll.lower(), ()):
            count = unpack_network.NARGS[fn]
            args = [rcx, rdx, r8, r9][:count]
            for index in range(4, count):
                args.append(struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28 + (index - 4) * 8, 8)))[0])
            network_result = self.network.handle(dll, fn, args, ret_addr)

        ui_result = NotImplemented
        if (modeled is None and network_result is None and dll.lower() == "user32.dll" and fn not in UI_PASSTHROUGH
                and not (fn in UI_OWN_WINDOW_ONLY and self.ui.window(rcx) is None)):
            def ui_arg(index):
                if index < 4:
                    return (rcx, rdx, r8, r9)[index]
                return struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28 + (index - 4) * 8, 8)))[0]
            ui_result = self.ui.handle(fn, ui_arg)

        if modeled is not None:
            if isinstance(modeled, int):
                rax = modeled & 0xFFFFFFFFFFFFFFFF
            else:
                self.pending_seh = ("call", modeled, fn)
        elif network_result is not None:
            rax = network_result
        elif ui_result is not NotImplemented:
            if isinstance(ui_result, int):
                rax = ui_result & 0xFFFFFFFFFFFFFFFF
            else:
                self.pending_seh = ("call", ui_result, fn)
                rax = 0
        elif fn in unpack_win32io.NARGS:
            count = unpack_win32io.NARGS[fn]
            args = [rcx, rdx, r8, r9][:count]
            if count > 4:
                args.extend(struct.unpack("<" + "Q" * (count - 4), mu.mem_read(rsp + 0x28, 8 * (count - 4))))
            rax = self.win32.handle(fn, args)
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
        elif fn in ("OutputDebugStringA", "OutputDebugStringW"):
            self.win32.last_error = 0
            rax = 0
        elif fn in ("FindWindowA", "FindWindowW", "FindWindowExA", "FindWindowExW"):
            self._note_check(fn)
            rax = 0
        elif fn in ("GetPropA", "GetPropW"):
            rax = 0
        elif fn in ("GetClassNameA", "GetClassNameW", "GetWindowTextA", "GetWindowTextW"):
            win = next((w for w in BENIGN_WINDOWS if w[0] == rcx), None)
            if win and rdx >= 0x10000 and r8 > 0:
                txt = win[1] if fn.startswith("GetClassName") else win[2]
                enc = (txt[:max(0, r8 - 1)].encode("utf-16le") + b"\x00\x00") if fn.endswith("W") else (txt[:max(0, r8 - 1)].encode("ascii") + b"\x00")
                mu.mem_write(rdx, enc)
                rax = len(txt)
        elif fn == "RtlLookupFunctionEntry":
            found = self.func_tables.lookup(rcx)
            if found:
                if rdx >= 0x10000:
                    mu.mem_write(rdx, struct.pack("<Q", found[0]))
                rax = found[1]
        elif fn == "RtlCaptureContext":
            if rcx >= 0x10000:
                ctx = unpack_x64seh.read_context(mu)
                ctx["rsp"] = rsp + 8
                ctx["rip"] = ret_addr
                unpack_x64seh.store_context(mu, rcx, ctx)
            rax = 0
        elif fn == "RtlVirtualUnwind":
            ctx_ptr, data_ptr, frame_ptr = struct.unpack("<QQQ", bytes(mu.mem_read(rsp + 0x28, 24)))
            rax = 0
            if ctx_ptr >= 0x10000 and r9 >= 0x10000:
                try:
                    ctx = unpack_x64seh.load_context(mu, ctx_ptr)
                    handler, data, frame = unpack_x64seh.virtual_unwind(mu, rcx & 0xFFFFFFFF, rdx, r8, r9, ctx)
                    unpack_x64seh.store_context(mu, ctx_ptr, ctx)
                    if data_ptr >= 0x10000:
                        mu.mem_write(data_ptr, struct.pack("<Q", data))
                    if frame_ptr >= 0x10000:
                        mu.mem_write(frame_ptr, struct.pack("<Q", frame))
                    rax = handler
                except Exception as exc:
                    self._model_failed(fn, exc)
        elif fn in ("RtlUnwindEx", "RtlUnwind", "_local_unwind"):
            if fn == "RtlUnwindEx":
                ctx_buf, history = struct.unpack("<QQ", bytes(mu.mem_read(rsp + 0x28, 16)))
            else:
                ctx_buf, history = 0, 0
            record, value = (0, 0) if fn == "_local_unwind" else (r8, r9)
            self.pending_seh = ("unwind", rcx, rdx, record, value, ctx_buf, history)
        elif fn in ("RaiseException", "RtlRaiseException"):
            if fn == "RaiseException":
                count = min(r8 & 0xFFFFFFFF, 15)
                params = ()
                if count and r9 >= 0x10000:
                    params = struct.unpack(f"<{count}Q", bytes(mu.mem_read(r9, count * 8)))
                self.pending_seh = ("raise", rcx & 0xFFFFFFFF, rdx & 1, params)
            elif rcx >= 0x10000:
                self.pending_seh = ("raise_record", rcx)
        elif fn == "RtlRestoreContext":
            if rcx >= 0x10000:
                self.pending_seh = ("restore", rcx)
        elif fn == "RtlAddFunctionTable":
            self.func_tables.add(rcx, rdx & 0xFFFFFFFF, r8)
            rax = 1
        elif fn == "RtlDeleteFunctionTable":
            rax = 1 if self.func_tables.remove(rcx) else 0
        elif fn == "RtlInstallFunctionTableCallback":
            rax = 1
        elif fn in ("GetTickCount", "GetTickCount64", "timeGetTime"):
            rax = self.tick
        elif fn == "QueryPerformanceCounter":
            if rcx >= 0x10000:
                mu.mem_write(rcx, struct.pack("<Q", self.tick * 10000))
            rax = 1
        elif fn == "QueryPerformanceFrequency":
            if rcx >= 0x10000:
                mu.mem_write(rcx, struct.pack("<Q", 10000000))
            rax = 1
        elif fn in ("GetCommandLineA", "GetCommandLineW"):
            rax = self.command_line_w if fn.endswith("W") else self.command_line_a
        elif fn == "GetCurrentProcess":
            rax = 0xFFFFFFFFFFFFFFFF
        elif fn == "GetCurrentThread":
            rax = 0xFFFFFFFFFFFFFFFE
        elif fn in ("GetSystemInfo", "GetNativeSystemInfo"):
            if rcx >= 0x10000:
                si = bytearray(48)
                struct.pack_into("<HHIQQQIII", si, 0, 9, 0, 0x1000, 0x10000, 0x7FFFFFFEFFFF, 0xFF, 8, 8664, 0x10000)
                mu.mem_write(rcx, bytes(si))
        elif fn == "GetKeyState":
            rax = 0  # No key is held or toggled.
        elif fn == "GetSysColor":
            rax = SYS_COLORS.get(rcx & 0xFFFFFFFF, 0)
        elif fn in ("GetSystemMetrics", "GetSystemMetricsForDpi"):
            rax = SYSTEM_METRICS.get(rcx & 0xFFFFFFFF, 0)
        elif fn == "GetDeviceCaps":
            rax = DEVICE_CAPS.get(rdx & 0xFFFFFFFF, 0) & 0xFFFFFFFF
        elif fn in ("GetDpiForWindow", "GetDpiForSystem", "GetSystemDpiForProcess"):
            rax = 96
        elif fn == "GetDpiForMonitor":
            for ptr in (r8, r9):
                if ptr >= 0x10000:
                    mu.mem_write(ptr, struct.pack("<I", 96))
            rax = 0
        elif fn in ("SystemParametersInfoA", "SystemParametersInfoW", "SystemParametersInfoForDpi"):
            action = rcx & 0xFFFFFFFF
            if r8 >= 0x10000:
                if action == 0x30:  # SPI_GETWORKAREA
                    mu.mem_write(r8, struct.pack("<iiii", 0, 0, 1920, 1040))
                elif action in (0x29, 0x1F):  # SPI_GETNONCLIENTMETRICS, SPI_GETICONTITLELOGFONT
                    self._fill_font_metrics(r8, action, fn.endswith("A"))
                elif action in (0x0E, 0x10, 0x1A, 0x2002, 0x200A, 0x2012):
                    mu.mem_write(r8, struct.pack("<I", 1 if action in (0x1A, 0x2002) else 0))
                elif action == 0x68:  # SPI_GETWHEELSCROLLLINES
                    mu.mem_write(r8, struct.pack("<I", 3))
            rax = 1
        elif fn in ("GetTextMetricsA", "GetTextMetricsW"):
            if rdx >= 0x10000:
                tm = bytearray(0x3C if fn.endswith("W") else 0x38)
                struct.pack_into("<iiiiiiiiiii", tm, 0, 16, 13, 3, 3, 0, 7, 14, 400, 0, 96, 96)
                mu.mem_write(rdx, bytes(tm))
            rax = 1
        elif fn in ("GetTextExtentPoint32A", "GetTextExtentPoint32W", "GetTextExtentPointA",
                    "GetTextExtentPointW", "GetTextExtentExPointA", "GetTextExtentExPointW"):
            out = r9
            if fn.startswith("GetTextExtentExPoint"):
                out = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x38, 8)))[0]
            if out >= 0x10000:
                mu.mem_write(out, struct.pack("<ii", 7 * (r8 & 0xFFFFFFFF), 16))
            rax = 1
        elif fn == "MonitorFromPoint":
            rax = 0x30000
        elif fn in ("GetMonitorInfoA", "GetMonitorInfoW"):
            if rcx == 0x30000 and rdx >= 0x10000:
                size = struct.unpack("<I", bytes(mu.mem_read(rdx, 4)))[0]
                if size >= 40:
                    info = struct.pack("<IiiiiiiiiI", size, 0, 0, 1920, 1080,
                                       0, 0, 1920, 1040, 1)
                    mu.mem_write(rdx, info)
                    rax = 1
        elif fn == "ExitProcess":
            self.log.append(f"STOP via {dll}!{fn} (rcx={rcx:#x})")
            self.stopped = self.process_exited = True
            self.exit_code, self.ended = rcx & 0xFFFFFFFF, "exit"
            mu.emu_stop()
            return
        elif fn in unpack_x86.FIXED_RESULTS:
            rax = unpack_x86.FIXED_RESULTS[fn]
        else:
            # No model for this API. Record it so the report shows where fidelity ends.
            self._note_unmodeled(dll, fn)
            rax = self._unknown_answer(dll, fn)

        self._show_error()
        self.log.append(f"API #{self.api_calls}: {dll}!{fn} -> {rax:#x}", (dll, fn, ret_addr))
        mu.reg_write(UC_X86_REG_RAX, rax)
        mu.reg_write(UC_X86_REG_RSP, rsp + 8)
        mu.reg_write(UC_X86_REG_RIP, ret_addr)
        if self.pending_seh is not None or self.pending_thread_wait is not None:
            mu.emu_stop()

    def _create_thread(self, start_va, param, flags, tid_ptr=0):
        from unicorn import UC_PROT_ALL
        live = sum(1 for thread in self.threads.values() if not thread["done"])
        if live >= MAX_WORKER_THREADS or len(self.threads) >= MAX_CREATED_THREADS or start_va < 0x10000:
            return self.win32.fail(8)
        st_base = self.thread_stack_cursor
        st_size = 0x40000
        if not self._memory_available(st_size + 0x2000):
            return self.win32.fail(8)
        self.thread_stack_cursor += 0x50000
        self.mu.mem_map(st_base, st_size, UC_PROT_ALL)
        self._track_region(st_base, st_size, st_base, 0x04, 0x20000)
        teb = self.thread_teb_cursor
        self.thread_teb_cursor += 0x4000
        self.mu.mem_map(teb, 0x2000, UC_PROT_ALL)
        self._track_region(teb, 0x2000, teb, 0x04, 0x20000)
        tid = self.next_tid
        self.next_tid += 4
        self._write_teb(teb, tid, st_base, st_base + st_size)
        thread = {
            "tid": tid, "start_va": start_va, "stack_top": st_base + st_size - 0x1008, "teb": teb,
            "suspended": bool(flags & 4), "done": False, "exit_code": 0, "arguments": [param], "apcs": [],
            "context": None, "resume": 0, "running": False, "wait": None, "result": None,
        }
        h = self._object("thread", thread=thread)
        self.threads[h] = thread
        if tid_ptr >= 0x10000:
            self.mu.mem_write(tid_ptr, struct.pack("<I", tid))
        self.log.append(f"Thread created: handle={h:#x} tid={tid} start={start_va:#x} param={param:#x}")
        return h

    def _write_teb(self, teb, tid, stack_low, stack_high):
        self._wp(teb + 0x08, stack_high, stack_low)
        self._wp(teb + 0x30, teb)
        self._wp(teb + 0x40, unpack_win32io.PROCESS_ID, tid)
        self._wp(teb + 0x60, self.peb_addr)
        self._static_tls(teb)

    def handle_syscall(self):
        if self.tracing is not None:
            return self.mu.emu_stop()
        try:
            self._system_call()
        except Exception as exc:
            self._model_failed("system call", exc)

    def _system_call(self):
        from unicorn import UcError
        from unicorn.x86_const import (
            UC_X86_REG_RAX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9,
            UC_X86_REG_R10, UC_X86_REG_RIP, UC_X86_REG_RSP,
        )
        mu = self.mu
        eax = mu.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
        name = self.ssn_to_name.get(eax, f"ssn_{eax:#x}")
        first_arg = mu.reg_read(UC_X86_REG_R10)
        ret = 0
        try:
            site = 0
            if name in CLOCK_QUERIES:
                site = mu.reg_read(UC_X86_REG_RIP)
                # In a generated ntdll stub, syscall is eight bytes past the export.
                if self.all_exports_va.get(site - 8, (None,))[0] == "ntdll.dll":
                    site = self._rp(mu.reg_read(UC_X86_REG_RSP))
            self._count_call(name, site, first_arg)
            modeled = self.system_call(name[2:], [first_arg, *self.arguments()[1:]])
        except UcError as exc:
            self._model_failed(name, exc)
            modeled = 0xC0000005
        if modeled is not None:
            if isinstance(modeled, int):
                self.log.append(f"Syscall {name} -> {modeled:#x}", ("syscall", name))
                mu.reg_write(UC_X86_REG_RAX, modeled)
            else:
                self.pending_seh = ("call", modeled, name)
            if self.pending_seh is not None or self.pending_thread_wait is not None:
                mu.emu_stop()
            return

        if eax in self.ssn_to_name:
            self._note_unmodeled("ntdll.dll", name)
            ret = self._unknown_answer("ntdll.dll", name)
        mu.reg_write(UC_X86_REG_RAX, ret)


def run_unicorn_unpack(data, pe, start, destination, timeout=60, sys32_dir=None):
    """Run bounded x86-64 or x86 offline emulation to recover missing sections, IAT, OEP, and stage-2 payloads.

    start is an unpack_start.Start. The details returned hold more of them under "starts" when the program ran its own file.
    """
    prob = unicorn_problem()
    if prob:
        raise FormatError(prob)
    if pe.machine == 0x14C:
        return unpack_x86.run_unicorn_x86(data, pe, start, destination, timeout=timeout,
                                          export_names=BASE_DLL_EXPORTS)
    if pe.machine != 0x8664:
        raise FormatError("Unicorn backend expects an x86 or x64 PE")

    from unicorn import (
        Uc, UcError, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_INSN,
        UC_HOOK_INTR, UC_HOOK_MEM_INVALID, UC_MEM_WRITE_PROT, UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_PROT,
        UC_MEM_FETCH_UNMAPPED,
        UC_ERR_INSN_INVALID, UC_QUERY_TIMEOUT,
    )
    from unicorn.x86_const import (
        UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
        UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_RBP, UC_X86_REG_RSP, UC_X86_REG_RIP,
        UC_X86_REG_EFLAGS, UC_X86_REG_GS_BASE, UC_X86_INS_CPUID, UC_X86_INS_SYSCALL,
    )

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    env = _Sandbox(mu, data, pe, start, sys32_dir=sys32_dir)

    first_exec = next((s for s in pe.sections if s.flags & 0x20000000), pe.sections[0])
    target_start = pe.image_base + first_exec.rva
    target_end = target_start + max(first_exec.virtual_size, first_exec.raw_size)
    watch_oep = [False]
    in_veh = [False]

    def hook_api(uc, addr, sz, ud):
        if env.tracing is not None:
            if addr in env.all_exports_va:
                env.tracing.append(addr)
                uc.emu_stop()
            return
        if addr in (env.return_sentinel, env.veh_return_sentinel, env.thread_return_sentinel, env.seh_return_sentinel):
            uc.emu_stop()
            return
        if addr in env.trap_to_api and not env._overwritten(addr):
            rsp = uc.reg_read(UC_X86_REG_RSP)
            try:
                env.handle_api(*env.trap_to_api[addr])
            except Exception as exc:
                name = env.trap_to_api[addr][1]
                env._model_failed(name, exc)
                if isinstance(exc, UcError):
                    env.win32.last_error = 998  # A pointer argument was not readable or writable.
                uc.reg_write(UC_X86_REG_RAX, 0)
                uc.reg_write(UC_X86_REG_RIP, struct.unpack("<Q", uc.mem_read(rsp, 8))[0])
                uc.reg_write(UC_X86_REG_RSP, rsp + 8)

    def hook_dyn_exec(uc, addr, sz, region):
        if env.tracing is not None:
            return
        env._unwatch_block(region[0])
        region = env._execution_span(region[0], addr)
        if len(env.dyn_exec_hits) < 16:
            env.dyn_exec_hits.append(addr)
            env._watch_clock(region[0], env._bytes(region[0], min(region[1], MAX_CLOCK_SCAN)))
            env.log.append(f"Dynamic exec @ {addr:#x}")
        if env.program_started(addr, *region):
            uc.emu_stop()

    def watch_allocation(base, size):
        return mu.hook_add(UC_HOOK_CODE, hook_dyn_exec, (base, size), begin=base, end=base + size - 1)

    env.on_dynamic_alloc = watch_allocation

    tls_frame = [None]

    def hook_oep(uc, addr, sz, ud):
        if not watch_oep[0] or in_veh[0] or env.tracing is not None:
            return
        if bytes(uc.mem_read(addr, 1)) == b"\xC3":
            return
        rsp = uc.reg_read(UC_X86_REG_RSP)
        if tls_frame[0] is not None:
            cb_addr, cb_rsp = tls_frame[0]
            if rsp < cb_rsp or (rsp == cb_rsp and addr == cb_addr):
                return
            tls_frame[0] = None
        # Protectors call the original TLS callbacks (hModule, DLL_PROCESS_ATTACH, NULL) before OEP.
        ret = struct.unpack("<Q", bytes(uc.mem_read(rsp, 8)))[0]
        if (uc.reg_read(UC_X86_REG_RCX) == env.image_base and uc.reg_read(UC_X86_REG_RDX) in (1, 2)
                and uc.reg_read(UC_X86_REG_R8) == 0 and not target_start <= ret < target_end):
            tls_frame[0] = (addr, rsp)
            env.log.append(f"TLS callback at {addr:#x} called from {ret:#x}; still waiting for OEP")
            return
        env.oep, env.oep_reason = addr, "first instruction in the original code section"
        env.log.append(f"OEP reached at {addr:#x}")
        env.stopped = True
        uc.emu_stop()

    def hook_intr(uc, intno, ud):
        rip = uc.reg_read(UC_X86_REG_RIP)
        eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        if intno == 3:
            env._note_check("Exception:INT3")
            env.pending_exception = (0x80000003, rip - 1, 0, 0, eflags)
        elif intno == 1:
            env._note_check("Exception:SingleStep")
            env.pending_exception = (0x80000004, rip, 0, 0, eflags & ~0x100)
        elif intno == 0x2D:
            env._note_check("Exception:INT2D")
            env.pending_exception = (0x80000003, rip, 0, 0, eflags)
        elif intno == 0:
            env.pending_exception = (0xC0000094, rip, 0, 0, eflags)
        elif intno == 13:
            env._note_check("Exception:PrivInsn")
            env.pending_exception = (0xC0000096, rip, 0, 0, eflags)
        else:
            env.pending_exception = (0xC0000005, rip, 0, 0, eflags)
        env.cpu_exception = True
        uc.emu_stop()

    def hook_mem_invalid(uc, access, addr, size, val, ud):
        if env.tracing is not None:
            return False
        rip = uc.reg_read(UC_X86_REG_RIP)
        if env.trap_base + env.trap_size - 0x60 <= rip < env.trap_base + env.trap_size:
            return False  # fetch past a return sentinel's NOP sled after emu_stop
        env.log.append(f"Invalid memory access {access} at {addr:#x}, size {size}, RIP {rip:#x}")
        try:
            regs = (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
                    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9,
                    UC_X86_REG_RSP, UC_X86_REG_RBP)
            env.log.append("Fault registers: " + " ".join(f"{uc.reg_read(reg):#x}" for reg in regs)
                           + f" code={bytes(uc.mem_read(rip, 16)).hex()}")
        except Exception:
            pass
        eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        page = addr & ~0xFFF
        op = 1 if access in (UC_MEM_WRITE_PROT, UC_MEM_WRITE_UNMAPPED) else 8 if access in (UC_MEM_FETCH_PROT, UC_MEM_FETCH_UNMAPPED) else 0
        if page in env.guard_pages:
            env._note_check("Exception:PAGE_GUARD")
            base_prot = env.guard_pages.pop(page)
            env._protect(page, 0x1000, base_prot)
            env.pending_exception = (0x80000001, rip, addr, op, eflags)
        else:
            env.pending_exception = (0xC0000005, rip, addr, op, eflags)
        return False

    def hook_cpuid(uc, ud):
        eax = uc.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
        ecx = uc.reg_read(UC_X86_REG_RCX) & 0xFFFFFFFF
        regs = (0, 0, 0, 0)
        if eax == 0:
            regs = (0x16, 0x756E6547, 0x6C65746E, 0x49656E69)  # GenuineIntel
        elif eax == 1:
            regs = (0x000906EC, 0x00100800, 0x7FFAFBBF & ~(1 << 31), 0xBFEBFBFF)
        elif eax == 2:
            regs = (0x76036301, 0x00F0B5FF, 0x00000000, 0x00C30000)
        elif eax == 4:
            caches = {
                0: (0x1C004121, 0x01C0003F, 0x0000003F, 0x00000000),  # L1D 32KB
                1: (0x1C004122, 0x01C0003F, 0x0000003F, 0x00000000),  # L1I 32KB
                2: (0x1C004143, 0x00C0003F, 0x000003FF, 0x00000000),  # L2 256KB
                3: (0x1C03C163, 0x03C0003F, 0x00002FFF, 0x00000006),  # L3 12MB
            }
            regs = caches.get(ecx, (0, 0, 0, 0))
        elif eax == 7 and ecx == 0:
            regs = (0x00000000, 0x029C6FBF, 0x00000000, 0xBC002E00)  # AVX2/BMI/SMEP/SMAP
        elif eax == 0xB:
            if ecx == 0:
                regs = (0x00000000, 0x00000001, 0x00000100, 0x00000000)
            elif ecx == 1:
                regs = (0x00000003, 0x00000008, 0x00000201, 0x00000000)
        elif eax == 0xD and ecx == 0:
            regs = (0x0000001F, 0x00000340, 0x00000340, 0x00000000)
        elif eax == 0x15:
            regs = (2, 300, 24000000, 0)  # 3.60 GHz TSC
        elif eax == 0x16:
            regs = (3600, 4900, 100, 0)  # i7-9700K 3.6/4.9 GHz, 100 MHz bus
        elif eax == 0x80000000:
            regs = (0x80000008, 0, 0, 0)
        elif eax == 0x80000001:
            regs = (0, 0, 0x00000121, 0x2C100800)  # SYSCALL, NX, PDPE1GB, RDTSCP, LM
        elif eax in (0x80000002, 0x80000003, 0x80000004):
            off = (eax - 0x80000002) * 16
            r_a, r_b, r_c, r_d = struct.unpack_from("<IIII", CPU_BRAND, off)
            regs = (r_a, r_b, r_c, r_d)
        elif eax == 0x80000008:
            regs = (0x00003027, 0, 0, 0)  # 39-bit phys, 48-bit virt
        elif 0x40000000 <= eax <= 0x400000FF:
            env._note_check(f"CPUID:{eax:#x}")
            regs = (0, 0, 0, 0)
        uc.reg_write(UC_X86_REG_RAX, regs[0])
        uc.reg_write(UC_X86_REG_RBX, regs[1])
        uc.reg_write(UC_X86_REG_RCX, regs[2])
        uc.reg_write(UC_X86_REG_RDX, regs[3])
        return 1

    mu.hook_add(UC_HOOK_CODE, hook_api, begin=env.trap_base, end=env.trap_base + env.trap_size - 1)
    mu.hook_add(UC_HOOK_CODE, hook_api, begin=0x7FF800000000, end=0x7FF8FFFF0000 - 1)
    mu.hook_add(UC_HOOK_INSN, hook_cpuid, None, 1, 0, UC_X86_INS_CPUID)
    env.CLOCK_REGISTERS = UC_X86_REG_RAX, UC_X86_REG_RDX, UC_X86_REG_RIP
    env._watch_clock(env.base, env.initial)
    mu.hook_add(UC_HOOK_INSN, lambda uc, ud: env.handle_syscall(), None, 1, 0, UC_X86_INS_SYSCALL)
    mu.hook_add(UC_HOOK_INTR, hook_intr)
    mu.hook_add(UC_HOOK_MEM_INVALID, hook_mem_invalid)

    t0 = time.monotonic()
    deadline = t0 + max(5, timeout)

    seh = unpack_x64seh

    class _Transfer(Exception):
        def __init__(self, ctx):
            super().__init__("context transfer")
            self.ctx = ctx

    class _Abort(Exception):
        pass

    turn_end = [None]  # When the current export of a DLL has to make room for the next one.

    def remaining():
        return min(deadline, env.settle or deadline, turn_end[0] or deadline) - time.monotonic()

    def expired():
        return env.ended == "time" or remaining() <= 0

    def emulate(cur, count=0):
        left = remaining()
        if left > 0:
            mu.emu_start(cur, 0, timeout=max(1, int(left * 1_000_000)), count=count)
            if not mu.query(UC_QUERY_TIMEOUT):
                return True
        env.ended = "time"
        return False

    def in_trap(pc):
        return env.trap_base <= pc < env.trap_base + env.trap_size

    def call_guest(func, args, below_sp, link_ctx=None):
        """Call guest code with the x64 convention, servicing its API events, and return RAX.

        link_ctx is the context the frame walkers continue with once they unwind past the
        callback's return sentinel (the API caller that is waiting for the callback).
        """
        base = (below_sp - 0x100) & ~0xF
        call_sp = base - 0x40 - 8
        if link_ctx is not None:
            env.callback_links[call_sp + 8] = link_ctx
        mu.mem_write(call_sp, struct.pack("<Q", env.seh_return_sentinel))
        for index, value in enumerate(args[4:]):
            mu.mem_write(call_sp + 0x28 + index * 8, struct.pack("<Q", value))
        regs = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
        for reg, value in zip(regs, list(args[:4]) + [0] * (4 - min(4, len(args)))):
            mu.reg_write(reg, value)
        mu.reg_write(UC_X86_REG_RSP, call_sp)
        mu.reg_write(UC_X86_REG_EFLAGS, 0x202)
        saved_in = in_veh[0]
        in_veh[0] = True
        try:
            cur = func
            while True:
                if expired() or env.stopped:
                    raise _Abort()
                try:
                    cur = step(cur)
                except _Transfer as transfer:
                    if transfer.ctx["rsp"] > call_sp:
                        raise
                    seh.write_context(mu, transfer.ctx)
                    cur = transfer.ctx["rip"]
                    continue
                if cur is None:
                    raise _Abort()
                if cur == env.seh_return_sentinel:
                    return mu.reg_read(UC_X86_REG_RAX)
        finally:
            in_veh[0] = saved_in
            env.callback_links.pop(call_sp + 8, None)

    def run_vectored(rec_va, ctx_va, ctx, scratch):
        if not env.veh_handlers or env.veh_dispatches >= MAX_SEH_EVENTS:
            return None
        env.veh_dispatches += 1
        ep_va = scratch + 0x570
        mu.mem_write(ep_va, struct.pack("<QQ", rec_va, ctx_va))
        for _, handler_va in list(env.veh_handlers):
            result = call_guest(handler_va, [ep_va], scratch, link_ctx=ctx) & 0xFFFFFFFF
            if result == 0xFFFFFFFF:  # EXCEPTION_CONTINUE_EXECUTION
                return seh.load_context(mu, ctx_va)
        return None

    def frame_dispatch(rec_va, ctx_va, ctx, scratch):
        """Walk frames calling language handlers, as RtlDispatchException does."""
        disp_va = scratch + 0x580
        walk_va = scratch + 0x600
        walk = seh.copy_context(ctx)
        for _ in range(512):
            pc = walk["rip"]
            if pc == env.seh_return_sentinel and walk["rsp"] in env.callback_links:
                walk = seh.copy_context(env.callback_links[walk["rsp"]])
                continue
            if not pc or in_trap(pc):
                return None
            nxt = seh.copy_context(walk)
            try:
                handler, data, frame, image_base, function_va = seh.unwind_frame(
                    mu, env.func_tables, seh.UNW_FLAG_EHANDLER, nxt)
            except (UcError, LookupError, struct.error) as exc:  # Damaged unwind data.
                env.log.append(f"SEH dispatch unwind failed at {pc:#x}: {exc}")
                return None
            if SEH_DEBUG:
                env.log.append(f"dispatch pc={pc:#x} rsp={walk['rsp']:#x} frame={frame:#x} handler={handler:#x} "
                               f"next={nxt['rip']:#x}/{nxt['rsp']:#x}")
            if handler:
                seh.store_context(mu, walk_va, walk)
                mu.mem_write(disp_va, seh.pack_dispatcher_context(
                    pc, image_base, function_va, frame, 0, walk_va, handler, data))
                disposition = call_guest(handler, [rec_va, frame, ctx_va, disp_va], scratch, link_ctx=ctx) & 0xFFFFFFFF
                if disposition == 0:  # ExceptionContinueExecution
                    return seh.load_context(mu, ctx_va)
            if nxt["rsp"] <= walk["rsp"]:
                return None
            walk = nxt
        return None

    def raise_exception(ctx, record):
        """Dispatch an exception record raised in ctx. Raise _Transfer or return False."""
        scratch = (ctx["rsp"] - 0x1000) & ~0xF
        rec_va = scratch
        ctx_va = scratch + 0xA0
        mu.mem_write(rec_va, record)
        mu.mem_write(ctx_va, seh.context_to_bytes(ctx))
        code = struct.unpack_from("<I", record, 0)[0]
        resumed = run_vectored(rec_va, ctx_va, ctx, scratch)
        if resumed is None:
            resumed = frame_dispatch(rec_va, ctx_va, ctx, scratch)
        if resumed is None and env.top_filter:
            mu.mem_write(scratch + 0x570, struct.pack("<QQ", rec_va, ctx_va))
            if call_guest(env.top_filter, [scratch + 0x570], scratch, link_ctx=ctx) & 0xFFFFFFFF == 0xFFFFFFFF:
                resumed = seh.load_context(mu, ctx_va)
        if resumed is None:
            env.log.append(f"Unhandled exception {code:#x} at {struct.unpack_from('<Q', record, 0x10)[0]:#x}")
            return False
        env.log.append(f"SEH: exception {code:#x} at {ctx['rip']:#x} -> resume {resumed['rip']:#x}")
        raise _Transfer(resumed)

    def unwind_to(caller, target_frame, target_ip, rec_ptr, retval, ctx_buf, history):
        """RtlUnwindEx: run termination handlers up to target_frame, then transfer to target_ip."""
        scratch = (caller["rsp"] - 0x1000) & ~0xF
        exit_flag = 0 if target_frame else seh.EXCEPTION_EXIT_UNWIND
        if rec_ptr >= 0x10000:
            rec_va = rec_ptr
            flags = struct.unpack("<I", bytes(mu.mem_read(rec_va + 4, 4)))[0]
            mu.mem_write(rec_va + 4, struct.pack("<I", flags | seh.EXCEPTION_UNWINDING | exit_flag))
        else:
            rec_va = scratch
            mu.mem_write(rec_va, seh.pack_exception_record(
                seh.STATUS_UNWIND, seh.EXCEPTION_UNWINDING | exit_flag, caller["rip"]))
        ctx_va = ctx_buf if ctx_buf >= 0x10000 else scratch + 0xA0
        disp_va = scratch + 0x580
        cur = seh.copy_context(caller)
        for _ in range(1024):
            pc = cur["rip"]
            if pc == env.seh_return_sentinel and cur["rsp"] in env.callback_links:
                cur = seh.copy_context(env.callback_links[cur["rsp"]])
                continue
            if not pc or in_trap(pc):
                break
            nxt = seh.copy_context(cur)
            handler, data, frame, image_base, function_va = seh.unwind_frame(
                mu, env.func_tables, seh.UNW_FLAG_UHANDLER, nxt)
            if SEH_DEBUG:
                env.log.append(f"unwind pc={pc:#x} rsp={cur['rsp']:#x} frame={frame:#x} handler={handler:#x} "
                               f"next={nxt['rip']:#x}/{nxt['rsp']:#x} target={target_frame:#x}")
            if target_frame and frame > target_frame:
                env.log.append(f"RtlUnwindEx: frame {frame:#x} passed target {target_frame:#x}")
                break
            if handler:
                flags = struct.unpack("<I", bytes(mu.mem_read(rec_va + 4, 4)))[0]
                flags &= ~(seh.EXCEPTION_TARGET_UNWIND | seh.EXCEPTION_COLLIDED_UNWIND)
                if frame == target_frame:
                    flags |= seh.EXCEPTION_TARGET_UNWIND
                mu.mem_write(rec_va + 4, struct.pack("<I", flags))
                seh.store_context(mu, ctx_va, cur)
                mu.mem_write(disp_va, seh.pack_dispatcher_context(
                    pc, image_base, function_va, frame, target_ip, ctx_va, handler, data, history))
                call_guest(handler, [rec_va, frame, ctx_va, disp_va], scratch, link_ctx=caller)
                flags &= ~(seh.EXCEPTION_TARGET_UNWIND | seh.EXCEPTION_COLLIDED_UNWIND)
                mu.mem_write(rec_va + 4, struct.pack("<I", flags))
                after = seh.load_context(mu, ctx_va)
                if SEH_DEBUG:
                    changed = {k: (hex(cur[k]), hex(after[k])) for k in seh.GP_NAMES + ("rip",) if cur[k] != after[k]}
                    env.log.append(f"unwind handler {handler:#x} ctx_va={ctx_va:#x} changed={changed}")
                cur = after
            if frame == target_frame:
                cur["rax"] = retval
                cur["rip"] = target_ip
                raise _Transfer(cur)
            if nxt["rsp"] <= cur["rsp"]:
                break
            cur = nxt
        if not target_frame and target_ip:
            cur = seh.copy_context(caller)
        env.log.append(f"RtlUnwindEx: target frame {target_frame:#x} not found from {caller['rip']:#x}")
        raise _Abort()

    def handle_seh_event(event):
        env.seh_events += 1
        if env.seh_events > MAX_SEH_EVENTS:
            env.log.append("SEH event limit reached")
            raise _Abort()
        caller = seh.read_context(mu)
        kind = event[0]
        if kind == "call":
            env.seh_events -= 1
            _, gen, name = event
            result = 0
            value = None
            while True:
                try:
                    func, args = gen.send(value)
                except StopIteration as stop:
                    result = stop.value or 0
                    break
                except Exception as exc:
                    env._model_failed(name, exc)
                    break
                value = call_guest(func, args, caller["rsp"] - 8, link_ctx=caller)
                seh.write_context(mu, caller)
            if isinstance(result, tuple):  # The function does not return but unwinds the stack.
                unwind_to(caller, *result[1:])
            caller["rax"] = result & 0xFFFFFFFFFFFFFFFF
            seh.write_context(mu, caller)
            return
        if kind == "unwind":
            _, target_frame, target_ip, rec_ptr, retval, ctx_buf, history = event
            unwind_to(caller, target_frame, target_ip, rec_ptr, retval, ctx_buf, history)
        elif kind == "raise":
            _, code, flags, params = event
            record = seh.pack_exception_record(code, flags, caller["rip"], params)
            raise_exception(caller, record)
        elif kind == "raise_record":
            record = bytes(mu.mem_read(event[1], seh.EXCEPTION_RECORD_SIZE))
            raise_exception(caller, record)
        elif kind == "restore":
            raise _Transfer(seh.load_context(mu, event[1]))
        raise _Abort()

    def dispatch_exception(exc_tuple):
        """Dispatch a CPU exception through VEH and frame handlers. Return the resume RIP or None."""
        code, exc_rip, fault_addr, op, eflags = exc_tuple
        ctx = seh.read_context(mu)
        ctx["rip"] = exc_rip
        ctx["eflags"] = eflags
        params = (op, fault_addr) if fault_addr or code == 0xC0000005 else ()
        record = seh.pack_exception_record(code, 0, exc_rip, params)
        if not raise_exception(ctx, record):
            return None
        return None

    def run_worker_thread(t, count=0):
        """Run one thread until it stops or uses its instruction budget."""
        saved = mu.context_save()
        state = env.stopped, watch_oep[0], env.current_thread, env.win32.thread_id, in_veh[0]
        watch_oep[0] = env.stopped = in_veh[0] = False
        env.current_thread, env.win32.thread_id, t["running"] = t, t["tid"], True
        try:
            if t["context"] is not None:
                mu.context_restore(t["context"])
                cur = t["resume"]
                if t["result"] is not None:
                    mu.reg_write(UC_X86_REG_RAX, t["result"])
                    t["result"] = None
            else:
                cur = begin_thread(t)
            while not expired() and not env.stopped:
                t["paused"] = False
                try:
                    if t.pop("alerted", False):
                        handle_seh_event(("call", env._run_apcs(APC_RAN), "APC"))
                    cur = step(cur, count)
                except _Transfer as transfer:
                    seh.write_context(mu, transfer.ctx)
                    cur = transfer.ctx["rip"]
                except _Abort:
                    cur = None
                if cur is None or env.stopped:
                    break
                if cur == env.thread_return_sentinel:
                    if t["started"]:
                        break
                    cur = begin_thread(t)
                    continue
                if t["paused"] or count:
                    t["context"], t["resume"] = mu.context_save(), cur
                    return
            if expired():
                return
            t["exit_code"] = mu.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
            t["done"] = True
            env.log.append(f"Thread {t['tid']} finished -> exit={t['exit_code']:#x}")
        finally:
            t["running"] = False
            env.stopped, watch_oep[0], env.current_thread, env.win32.thread_id, in_veh[0] = state
            env.stopped = env.stopped or env.process_exited or env.oep is not None
            mu.context_restore(saved)

    def begin_thread(t):
        """Call the start routine of a thread, or first the APCs that are queued by now."""
        t["started"] = not t["apcs"]
        routine, arguments = (t["start_va"], t["arguments"]) if t["started"] else t["apcs"].pop(0)
        mu.mem_write(t["stack_top"], struct.pack("<Q", env.thread_return_sentinel))
        mu.reg_write(UC_X86_REG_RSP, t["stack_top"])
        mu.reg_write(UC_X86_REG_RBP, t["stack_top"] + 0x80)
        mu.reg_write(UC_X86_REG_GS_BASE, t["teb"])
        for register, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), arguments):
            mu.reg_write(register, value)
        return routine

    def run_threads(wait=None):
        """Let the other threads run until this wait is over, or until they have all ended. Returns the wait's result."""
        for _ in range(MAX_TURNS):
            if expired():
                break
            if wait and env._alerted(wait, env._this_thread()):
                return handle_seh_event(("call", env._run_apcs(APC_RAN), "APC"))
            others = [t for t in env.threads.values() if not (t["done"] or t["suspended"] or t["running"])]
            if not others and wait is None:
                break
            ready = [t for t in others if env._ready(t)]
            if not ready:
                if wait is not None and (result := env._wait_result(wait)) is not None:
                    return result
                # Everyone sleeps, so time passes until the first one wakes up.
                wakes = [tick for t in others for tick in env._wakes(t["wait"])] + (env._wakes(wait) if wait else [])
                if wakes:
                    env._advance(min(wakes))
                elif not env.unblock(others, wait):
                    if wait and any(env.objects.get(handle, {}).get("kind") == "mutex" for handle in wait["handles"]):
                        env.ended = "waiting"
                        return None
                    return 0 if wait else None
            for t in ready:
                alone = len(others) == 1 and (wait is None or any(env._thread_of(h) is t for h in wait["handles"]))
                run_worker_thread(t, 0 if alone else TURN_INSTRUCTIONS)
                if expired() or env.stopped:
                    return None
            result = env._wait_result(wait) if wait else None
            if result is not None or env.stopped:
                return result
        return None

    sentinels = (env.return_sentinel, env.veh_return_sentinel, env.thread_return_sentinel, env.seh_return_sentinel)

    def step(cur, count=0):
        """Emulate from cur until a stop, then service pending events. Return next RIP or None."""
        env.pending_exception = None
        env.pending_thread_wait = None
        env.pending_seh = None
        try:
            if not emulate(cur, count):
                return None
        except UcError as exc:
            if env.pending_exception is None and env.pending_seh is None:
                errno = getattr(exc, "errno", None)
                if errno == UC_ERR_INSN_INVALID:
                    env._note_check("Exception:UD2")
                    env.pending_exception = (
                        0xC000001D, mu.reg_read(UC_X86_REG_RIP), 0, 0, mu.reg_read(UC_X86_REG_EFLAGS)
                    )
                elif mu.reg_read(UC_X86_REG_RIP) not in sentinels:
                    env.log.append(f"Emulation exception at {mu.reg_read(UC_X86_REG_RIP):#x}: {exc}")
                    return None

        if env.cpu_exception:
            env.cpu_exception = False
            unpack_unicorn_ext.clear_pending_exception(mu, UC_MODE_64)

        rip = mu.reg_read(UC_X86_REG_RIP)
        if rip in sentinels:
            # emu_stop takes effect at the end of the sentinel's NOP block; ignore the fetch past it.
            env.pending_exception = None
            if env.pending_seh is None:
                return rip

        if env.pending_thread_wait is not None:
            wait, env.pending_thread_wait = env.pending_thread_wait, None
            if env.current_thread is not None and not in_veh[0]:
                env.current_thread.update(wait=wait, paused=True)
                return mu.reg_read(UC_X86_REG_RIP)
            result = run_threads(wait)
            if result is not None:
                mu.reg_write(UC_X86_REG_RAX, result)
            return None if env.ended in ("time", "waiting") else mu.reg_read(UC_X86_REG_RIP)

        try:
            if env.pending_seh is not None:
                event, env.pending_seh = env.pending_seh, None
                handle_seh_event(event)
            if env.pending_exception is not None:
                exc_info, env.pending_exception = env.pending_exception, None
                return dispatch_exception(exc_info)
        except UcError as exc:
            # A damaged stack or context can make exception dispatch itself impossible.
            env.log.append(f"Unhandled exception at {rip:#x} during dispatch: {exc}")
            return None

        return mu.reg_read(UC_X86_REG_RIP)

    def run_from(start_va, arguments, program):
        """Call start_va. program says that this is the program itself and not a TLS callback before it."""
        # This hook runs for every instruction, so it is only there when the program starts outside its code section.
        watch_oep[0] = program and not target_start <= start_va < target_end
        hook = mu.hook_add(UC_HOOK_CODE, hook_oep, begin=target_start,
                           end=max(target_start, target_end - 1)) if watch_oep[0] else None
        env.stopped, env.ended = False, None
        rsp = env.stack_base + env.stack_size - 0x4000
        mu.mem_write(rsp, struct.pack("<Q", env.return_sentinel))
        mu.reg_write(UC_X86_REG_RSP, rsp)
        mu.reg_write(UC_X86_REG_RBP, rsp + 0x100)
        mu.reg_write(UC_X86_REG_GS_BASE, env.teb_addr)
        for register, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8), arguments):
            mu.reg_write(register, value)
        cur = start_va
        while not expired() and not env.stopped:
            try:
                nxt = step(cur)
            except _Transfer as transfer:
                if SEH_DEBUG:
                    env.log.append(f"transfer -> rip={transfer.ctx['rip']:#x} rsp={transfer.ctx['rsp']:#x}")
                seh.write_context(mu, transfer.ctx)
                cur = transfer.ctx["rip"]
                continue
            except _Abort:
                nxt = None
            if nxt is None:
                env.ended = env.ended or "crash"
                break
            cur = nxt
            if cur == env.return_sentinel:
                env.ended = "returned"
                break
        if hook is not None:
            mu.hook_del(hook)

        # A process lives on until its last thread ends, unless it asked to exit.
        if program and not env.process_exited and env.oep is None:
            env.stopped = False
            run_threads()
        note_end()

    def note_end():
        if expired():
            env.ended = "time"
        elif env.ended == "returned" and any(not t["done"] and not t["suspended"] for t in env.threads.values()):
            env.ended = "waiting"

    def execute():
        callbacks, program = start_calls(data, pe, env.peb_addr)
        requested = start.launch.dll_calls
        callbacks[:0] = [("DLL process attach", address - env.base, args)
                        for address, args in env._bind_local_imports(env.base, env.size, env.imports)]
        for calls in (callbacks, program):
            if calls is program:
                env._watch_sections(env.stack_base + env.stack_size - 0x4000)
            for label, rva, arguments in calls:
                address = pe.image_base + rva
                if expired() or env.process_exited or not any(mu.mem_read(address, 16)):  # Empty: its code is not unpacked yet.
                    continue
                env.log.append(f"{label} @ {address:#x}")
                run_from(address, arguments, calls is program)
                if requested and label == "DllMain" and (
                        env.ended not in ("returned", "waiting") or not mu.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF):
                    return

        exports = dll_export_calls(env)
        for index, (name, rva, arguments) in enumerate(exports):
            left = deadline - time.monotonic()
            if left < 1 or not requested and env.released_something(env.dyn_exec_hits):
                break
            env.log.append(f"Export {name} @ {pe.image_base + rva:#x}")
            handle = env._new_thread(pe.image_base + rva, arguments)
            if not handle:
                break
            turn_end[0] = time.monotonic() + left / (len(exports) - index)
            env.stopped = env.process_exited = False
            env.ended, env.exports_run = "returned", index + 1
            run_threads(env._new_wait([handle]))
            note_end()

    return recover_run(env, execute, destination, t0, deadline)
