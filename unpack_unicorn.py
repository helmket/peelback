"""Portable offline x86-64 Unicorn sandbox with hardened Windows 10 22H2 emulation."""

from hashlib import sha256
from pathlib import Path
import struct
import time

from unpack_formats import FormatError
from unpack_triage import rebuild_pe_image
import unpack_unicorn_ext
import unpack_network
import unpack_x64seh
import unpack_win32ui


MAX_EMU_IMAGE = 256 * 1024 * 1024
MAX_VEH_DISPATCHES = 256
MAX_SEH_EVENTS = 20000
SEH_DEBUG = False
MAX_WORKER_THREADS = 16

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

KERNEL32_EXPORTS = sorted({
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

BENIGN_KERNEL_MODULES = (
    (0xFFFFF8004A000000, 0x01046000, "\\SystemRoot\\system32\\ntoskrnl.exe"),
    (0xFFFFF8004B100000, 0x00006000, "\\SystemRoot\\system32\\hal.dll"),
    (0xFFFFF8004B200000, 0x0000B000, "\\SystemRoot\\system32\\kdcom.dll"),
    (0xFFFFF8004B400000, 0x000E4000, "\\SystemRoot\\system32\\CI.dll"),
    (0xFFFFF8004C000000, 0x002E0000, "\\SystemRoot\\System32\\Drivers\\NTFS.sys"),
    (0xFFFFF8004C400000, 0x0016F000, "\\SystemRoot\\system32\\drivers\\ndis.sys"),
    (0xFFFFF8004C600000, 0x00310000, "\\SystemRoot\\System32\\drivers\\tcpip.sys"),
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

USER_HOME = "C:\\Users\\Alex"
SPECIAL_FOLDERS = {
    0x00: USER_HOME + "\\Desktop", 0x02: USER_HOME + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs",
    0x05: USER_HOME + "\\Documents", 0x07: USER_HOME + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    0x0D: USER_HOME + "\\Music", 0x0E: USER_HOME + "\\Videos", 0x10: USER_HOME + "\\Desktop",
    0x14: "C:\\Windows\\Fonts", 0x16: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu",
    0x17: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs", 0x19: "C:\\Users\\Public\\Desktop",
    0x1A: USER_HOME + "\\AppData\\Roaming", 0x1C: USER_HOME + "\\AppData\\Local",
    0x20: USER_HOME + "\\AppData\\Local\\Microsoft\\Windows\\INetCache",
    0x21: USER_HOME + "\\AppData\\Local\\Microsoft\\Windows\\INetCookies",
    0x22: USER_HOME + "\\AppData\\Local\\Microsoft\\Windows\\History",
    0x23: "C:\\ProgramData", 0x24: "C:\\Windows", 0x25: "C:\\Windows\\System32",
    0x26: "C:\\Program Files", 0x27: USER_HOME + "\\Pictures", 0x28: USER_HOME,
    0x29: "C:\\Windows\\SysWOW64", 0x2A: "C:\\Program Files (x86)",
    0x2B: "C:\\Program Files\\Common Files", 0x2C: "C:\\Program Files (x86)\\Common Files",
    0x2E: "C:\\Users\\Public\\Documents", 0x2F: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools",
    0x35: "C:\\Users\\Public\\Music", 0x36: "C:\\Users\\Public\\Pictures", 0x37: "C:\\Users\\Public\\Videos",
}
SYSTEM_DIR = "C:\\Windows\\System32"
WINDOWS_DIR = "C:\\Windows"
TEMP_DIR = USER_HOME + "\\AppData\\Local\\Temp"

UI_PASSTHROUGH = frozenset((
    "FindWindowA", "FindWindowW", "FindWindowExA", "FindWindowExW", "EnumWindows",
    "EnumDisplayMonitors", "MonitorFromPoint", "MonitorFromWindow", "MonitorFromRect",
    "GetMonitorInfoA", "GetMonitorInfoW", "GetSystemMetrics", "GetWindowThreadProcessId",
))
UI_OWN_WINDOW_ONLY = frozenset(("GetClassNameA", "GetClassNameW", "GetWindowTextA", "GetWindowTextW"))

ANTI_ENV_DEVICE_MARKERS = (
    "titanhide", "sice", "ntice", "syser", "sharpod", "vbox", "vmware",
    "hgfs", "vmci", "qemu", "xen", "prl_", "parallels", "sandboxie", "sbiedll",
    "hyper-v", "virtualbox", "virtio", "bochs",
)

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

CLEAN_ENV = {
    "ALLUSERSPROFILE": "C:\\ProgramData",
    "APPDATA": "C:\\Users\\Alex\\AppData\\Roaming",
    "COMPUTERNAME": "DESKTOP-7K4M9Q2",
    "ComSpec": "C:\\Windows\\system32\\cmd.exe",
    "HOMEDRIVE": "C:",
    "HOMEPATH": "\\Users\\Alex",
    "LOCALAPPDATA": "C:\\Users\\Alex\\AppData\\Local",
    "NUMBER_OF_PROCESSORS": "8",
    "OS": "Windows_NT",
    "PATH": "C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem",
    "PROCESSOR_ARCHITECTURE": "AMD64",
    "PROCESSOR_IDENTIFIER": "Intel64 Family 6 Model 158 Stepping 12, GenuineIntel",
    "PROCESSOR_LEVEL": "6",
    "PROCESSOR_REVISION": "9e0c",
    "SystemDrive": "C:",
    "SystemRoot": "C:\\Windows",
    "TEMP": "C:\\Users\\Alex\\AppData\\Local\\Temp",
    "TMP": "C:\\Users\\Alex\\AppData\\Local\\Temp",
    "USERDOMAIN": "DESKTOP-7K4M9Q2",
    "USERNAME": "Alex",
    "USERPROFILE": "C:\\Users\\Alex",
    "windir": "C:\\Windows",
}

# Realistic bare-metal Windows 10 22H2 registry values (lowercase key -> {lowercase valname: (reg_type, value)})
CLEAN_REGISTRY = {
    "hardware\\description\\system\\centralprocessor\\0": {
        "processornamestring": (1, "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz"),
        "vendoridentifier": (1, "GenuineIntel"),
        "identifier": (1, "Intel64 Family 6 Model 158 Stepping 12"),
        "~mhz": (4, 3600),
    },
    "hardware\\description\\system\\bios": {
        "biosvendor": (1, "American Megatrends Inc."),
        "biosversion": (1, "2801"),
        "biosreleasedate": (1, "07/14/2023"),
        "systemmanufacturer": (1, "ASUSTeK COMPUTER INC."),
        "systemproductname": (1, "PRIME Z390-A"),
        "baseboardmanufacturer": (1, "ASUSTeK COMPUTER INC."),
        "baseboardproduct": (1, "PRIME Z390-A"),
    },
    "software\\microsoft\\windows nt\\currentversion": {
        "productname": (1, "Windows 10 Pro"),
        "currentbuild": (1, "19045"),
        "currentbuildnumber": (1, "19045"),
        "displayversion": (1, "22H2"),
        "releaseid": (1, "2009"),
        "editionid": (1, "Professional"),
    },
    "software\\microsoft\\cryptography": {
        "machineguid": (1, "7e9a4c12-3b5d-4f8a-9c21-6e8b0d4f2a19"),
    },
}


def unicorn_problem():
    try:
        import unicorn  # noqa: F401
        return None
    except ImportError:
        return "Python unicorn package is not installed. Run 'pip install unicorn' to enable offline x64 emulation."


def _align_up(val, align=0x1000):
    return (val + align - 1) & ~(align - 1)


def _win_prot_to_uc(win_prot):
    from unicorn import UC_PROT_ALL, UC_PROT_EXEC, UC_PROT_NONE, UC_PROT_READ, UC_PROT_WRITE
    if win_prot & 0x100:  # PAGE_GUARD -> trap first access!
        return UC_PROT_NONE
    base = win_prot & 0xFF
    if base == 0x01:
        return UC_PROT_NONE
    if base == 0x02:
        return UC_PROT_READ
    if base in (0x04, 0x08):
        return UC_PROT_READ | UC_PROT_WRITE
    if base in (0x10, 0x20):
        return UC_PROT_READ | UC_PROT_EXEC
    return UC_PROT_ALL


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
        struct.pack_into("<I", ent, 0x04, 4)
        struct.pack_into("<HH4sQ", ent, 0x38, len(name_b) - 2, len(name_b), b"\x00" * 4,
                         (dest_base + cur_off + 0x100) if dest_base else 0)
        struct.pack_into("<Q", ent, 0x50, pid)
        struct.pack_into("<Q", ent, 0x58, ppid)
        ent[0x100:0x100 + len(name_b)] = name_b
        out.extend(ent)
    return bytes(out)


class _Sandbox:
    def __init__(self, mu, data, pe, filename, sys32_dir=None):
        from unicorn import UC_PROT_ALL
        self.mu = mu
        self.network = unpack_network.NetworkCapture(mu, 64)
        self.data = data
        self.pe = pe
        self.filename = filename
        self.resource_sizes = {}
        self.sys32_dir = Path(sys32_dir) if sys32_dir else None
        self.image_base = pe.image_base
        self.image_size = _align_up(pe.image_size)
        if self.image_size > MAX_EMU_IMAGE:
            raise FormatError("PE virtual image exceeds Unicorn emulation memory limit")

        self.kuser_addr = 0x7FFE0000
        self.teb_addr = 0x0000007F00000000
        self.peb_addr = 0x0000007F00002000
        self.ldr_addr = 0x0000007F00003000
        self.ldr_cursor = 0x0000007F00004000
        self.tls_array = 0x0000007F00008000
        self.proc_params = 0x0000007F00009000
        self.env_block_addr = 0x0000007F0000B000
        self.heaps_array_addr = 0x0000007F0000E000
        self.apiset_addr = 0x0000007F0000F000
        self.stack_base = 0x00100000
        nt = struct.unpack_from("<I", data, 0x3C)[0]
        stack_reserve = struct.unpack_from("<Q", data, nt + 24 + 72)[0]
        self.stack_size = _align_up(max(0x00100000, min(stack_reserve, 0x04000000)))
        self.thread_stack_cursor = _align_up(self.stack_base + self.stack_size + 0x00100000)
        self.heap_base = 0x20000000
        self.heap_cursor = self.heap_base + 0x10000
        self.vm_cursor = 0x30000000
        self.dll_cursor = 0x7FF800000000
        self.trap_base = 0x7FF900000000
        self.trap_size = 0x00200000
        self.return_sentinel = self.trap_base + self.trap_size - 0x10
        self.veh_return_sentinel = self.trap_base + self.trap_size - 0x20
        self.thread_return_sentinel = self.trap_base + self.trap_size - 0x30
        self.enum_return_sentinel = self.trap_base + self.trap_size - 0x40
        self.seh_return_sentinel = self.trap_base + self.trap_size - 0x50

        self.trap_to_api = {}
        self.all_exports_va = {}
        self.dll_modules = {}
        self.ldr_entries = []
        self.mem_regions = []
        self.dynamic_allocs = []
        self.dyn_exec_hits = []
        self.on_dynamic_alloc = None
        self.guard_pages = {}
        self.section_handles = {}
        self.file_handles = {}
        self.reg_handles = {}
        self.snap_handles = {}
        self.debug_handles = set()
        self.threads = {}
        self.next_handle = 0x100
        self.next_tid = 4668
        self.tls_slots = {}
        self.next_tls = 1
        self.last_error = 0
        self.api_calls = 0
        self.tick_ms = 1482000
        self.qpc_ticks = 9841200000
        self.thread_hidden = False
        self.veh_handlers = []  # list of (handle_id, handler_va)
        self.veh_dispatches = 0
        self.pending_exception = None
        self.pending_thread_wait = None
        self.pending_enum_windows = None
        self.pending_enum_monitors = None
        self.pending_seh = None
        self.seh_events = 0
        self.func_tables = None
        self.anti_checks = []
        self.stopped = False
        self.ssn_to_name = {}
        self.next_extra_ssn = 0x1D0
        self.log = []

        # Map PE image & track regions per section
        mu.mem_map(self.image_base, self.image_size, UC_PROT_ALL)
        mu.mem_write(self.image_base, data[:pe.headers_size])
        nt_exe_path = f"\\Device\\HarddiskVolume3\\Users\\Alex\\Desktop\\{filename}"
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
        self.find_handles = {}
        self._vfs_cache = None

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
        self._sync_kuser_time()

        # TEB & PEB
        mu.mem_write(self.teb_addr + 0x08, struct.pack("<Q", self.stack_base + self.stack_size))
        mu.mem_write(self.teb_addr + 0x10, struct.pack("<Q", self.stack_base))
        mu.mem_write(self.teb_addr + 0x30, struct.pack("<Q", self.teb_addr))
        mu.mem_write(self.teb_addr + 0x40, struct.pack("<Q", 4660))
        mu.mem_write(self.teb_addr + 0x48, struct.pack("<Q", 4664))
        mu.mem_write(self.teb_addr + 0x58, struct.pack("<Q", self.tls_array))
        mu.mem_write(self.teb_addr + 0x60, struct.pack("<Q", self.peb_addr))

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
        img_path = f"C:\\Users\\Alex\\Desktop\\{filename}".encode("utf-16le") + b"\x00\x00"
        path_addr = self.proc_params + 0x400
        self.command_line_w = self.proc_params + 0x600
        self.command_line_a = self.proc_params + 0x800
        mu.mem_write(path_addr, img_path)
        command_w = f'"C:\\Users\\Alex\\Desktop\\{filename}"'.encode("utf-16le") + b"\x00\x00"
        mu.mem_write(self.command_line_w, command_w)
        mu.mem_write(self.command_line_a, f'"C:\\Users\\Alex\\Desktop\\{filename}"'.encode("ascii", "replace") + b"\x00")
        mu.mem_write(self.proc_params + 0x60, struct.pack("<HH4sQ", len(img_path) - 2, len(img_path), b"\x00" * 4, path_addr))
        mu.mem_write(self.proc_params + 0x70, struct.pack("<HH4sQ", len(command_w) - 2, len(command_w), b"\x00" * 4, self.command_line_w))
        env_raw = "".join(f"{k}={v}\x00" for k, v in CLEAN_ENV.items()).encode("utf-16le") + b"\x00\x00"
        mu.mem_write(self.env_block_addr, env_raw)
        mu.mem_write(self.proc_params + 0x80, struct.pack("<Q", self.env_block_addr))
        mu.mem_write(self.proc_params + 0x3F0, struct.pack("<Q", len(env_raw)))

        for off in (0x10, 0x20, 0x30):
            mu.mem_write(self.ldr_addr + off, struct.pack("<QQ", self.ldr_addr + off, self.ldr_addr + off))
        self._add_ldr_entry(self.image_base, self.image_size, self.image_base + pe.entry_rva,
                            f"C:\\Users\\Alex\\Desktop\\{filename}", filename, in_init_order=False)

        self._load_or_build_dll("ntdll.dll", NTDLL_EXPORTS, is_ntdll=True)
        self._load_or_build_dll("kernel32.dll", KERNEL32_EXPORTS)
        self._load_or_build_dll("kernelbase.dll", KERNEL32_EXPORTS)

        imports = _parse_import_dlls(data, pe)
        for dll_low, info in imports.items():
            if dll_low not in self.dll_modules:
                extra = list(BASE_DLL_EXPORTS.get(dll_low, ())) + info["funcs"]
                self._load_or_build_dll(info["name"], extra)
            mod = self.dll_modules[dll_low]
            for iat_rva, fn_name in info["iat_rvas"]:
                addr = self._resolve_export(mod, fn_name)
                if iat_rva + 8 <= self.image_size:
                    mu.mem_write(self.image_base + iat_rva, struct.pack("<Q", addr))

    def _track_region(self, base, size, alloc_base, protect, mem_type, name=None):
        self.mem_regions.append({
            "base": base,
            "size": size,
            "alloc_base": alloc_base,
            "protect": protect,
            "alloc_protect": protect,
            "type": mem_type,
            "state": 0x1000,
            "name": name,
        })

    def _find_region(self, addr):
        for reg in reversed(self.mem_regions):
            if reg["base"] <= addr < reg["base"] + reg["size"]:
                return reg
        return None

    def _apply_protect(self, addr, size, new_prot):
        page_start = addr & ~0xFFF
        page_end = _align_up(addr + max(size, 1))
        reg = self._find_region(page_start)
        old_prot = reg["protect"] if reg else 0x40
        uc_prot = _win_prot_to_uc(new_prot)
        # Only invoke Unicorn's mem_protect when transitioning into/out of PAGE_NOACCESS or PAGE_GUARD;
        # avoid splitting the executing PE image MemoryRegion on normal RW/RX/RWX transitions (prevents ARM64 TCG SIGILL).
        needs_trap = bool((new_prot & 0x100) or ((new_prot & 0xFF) == 0x01))
        had_trap = bool((old_prot & 0x100) or ((old_prot & 0xFF) == 0x01) or any(pg in self.guard_pages for pg in range(page_start, page_end, 0x1000)))
        if needs_trap or had_trap:
            try:
                self.mu.mem_protect(page_start, page_end - page_start, uc_prot)
            except Exception:
                pass
        for pg in range(page_start, page_end, 0x1000):
            if new_prot & 0x100:  # PAGE_GUARD
                self.guard_pages[pg] = new_prot & ~0x100
            else:
                self.guard_pages.pop(pg, None)
        if reg and page_start == reg["base"] and (page_end - page_start) >= reg["size"]:
            reg["protect"] = new_prot
        else:
            alloc_b = reg["alloc_base"] if reg else page_start
            mtype = reg["type"] if reg else 0x20000
            mname = reg["name"] if reg else None
            self._track_region(page_start, page_end - page_start, alloc_b, new_prot, mtype, mname)
        return old_prot

    def _sync_kuser_time(self):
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
                    self.all_exports_va[va] = (dll_name, nm)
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
                stub = b"\xc3" + b"\x90" * 15
            stub_rva = text_rva + slot * 16
            stub_va = base + stub_rva
            struct.pack_into("<I", edata, fn_table_off + idx * 4, stub_rva)
            struct.pack_into("<I", edata, nm_table_off + idx * 4, name_rvas[idx])
            struct.pack_into("<H", edata, ord_table_off + idx * 2, idx)
            exports_map[nm] = stub_va
            self.all_exports_va[stub_va] = (dll_name, nm)
            if not is_nt_or_zw:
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
        image_size = rsrc_rva + rsrc_size

        hdr = bytearray(0x1000)
        hdr[:2] = b"MZ"
        struct.pack_into("<I", hdr, 0x3C, 0x80)
        hdr[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", hdr, 0x84, 0x8664, 3, 0x65123456, 0, 0, 0xF0, 0x2022)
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
        self._track_region(base + edata_rva, edata_size + rsrc_size, base, 0x02, 0x1000000, nt_dll_path)

        mod = {
            "base": base, "size": image_size, "name": dll_name, "exports": exports_map,
            "next_dyn": base + text_rva + next_non_zw_slot * 16, "raw_bytes": bytes(full_img), "real_dll": False,
        }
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
        self.all_exports_va[va] = (mod["name"], name)
        return va

    def vm_alloc(self, req_base, size, protect=0x40, track_dynamic=True):
        sz = _align_up(max(size, 0x1000))
        uc_prot = _win_prot_to_uc(protect)
        chosen = None
        if req_base and (req_base & 0xFFF) == 0:
            try:
                self.mu.mem_map(req_base, sz, uc_prot)
                chosen = req_base
            except Exception:
                pass
        if chosen is None:
            chosen = self.vm_cursor
            self.vm_cursor += _align_up(sz, 0x10000)
            self.mu.mem_map(chosen, sz, uc_prot)
        self._track_region(chosen, sz, chosen, protect, 0x20000)
        if protect & 0x100:
            for pg in range(chosen, chosen + sz, 0x1000):
                self.guard_pages[pg] = protect & ~0x100
        if track_dynamic:
            self.dynamic_allocs.append((chosen, sz))
            if self.on_dynamic_alloc is not None:
                self.on_dynamic_alloc(chosen, sz)
        return chosen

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

    def _write_path_result(self, buf, size, path, wide):
        """Write a path into a caller buffer with Win32 length rules."""
        size &= 0xFFFFFFFF
        if size <= len(path) or buf < 0x10000:
            return len(path) + 1
        mu = self.mu
        mu.mem_write(buf, (path.encode("utf-16le") + b"\x00\x00") if wide else (path.encode("latin-1", "replace") + b"\x00"))
        return len(path)

    def _cwd(self):
        return USER_HOME + "\\Desktop"

    def _full_path(self, path):
        path = path.replace("/", "\\")
        cwd = self._cwd()
        if len(path) >= 2 and path[1] == ":":
            if len(path) == 2 or path[2] != "\\":
                base = cwd if path[0].lower() == cwd[0].lower() else path[:2] + "\\"
                path = base.rstrip("\\") + "\\" + path[2:]
        elif path.startswith("\\\\"):
            return path
        elif path.startswith("\\"):
            path = cwd[:2] + path
        else:
            path = cwd + "\\" + path
        parts = []
        for part in path[3:].split("\\"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
                continue
            parts.append(part)
        trail = "\\" if path.endswith("\\") and parts else ""
        return path[:3] + "\\".join(parts) + trail

    def _vfs_paths(self):
        if getattr(self, "_vfs_cache", None) is None:
            files = {f"{USER_HOME}\\Desktop\\{self.filename}"}
            files.update(f"{SYSTEM_DIR}\\{m['name']}" for m in self.dll_modules.values())
            dirs = set(SPECIAL_FOLDERS.values()) | {SYSTEM_DIR, WINDOWS_DIR, TEMP_DIR}
            known = {}
            for path, kind in [(f, "file") for f in files] + [(d, "dir") for d in dirs]:
                pieces = path.split("\\")
                for index in range(1, len(pieces)):
                    known.setdefault("\\".join(pieces[:index]).lower(), ("\\".join(pieces[:index]), "dir"))
                known[path.lower()] = (path, kind)
            self._vfs_cache = known
        return self._vfs_cache

    def _vfs_kind(self, path):
        full = self._full_path(path).rstrip("\\").lower()
        if len(full) == 2:
            return "dir" if full == "c:" else None
        low = full
        if any(m in low for m in ANTI_ENV_DEVICE_MARKERS):
            self._note_check(f"FileProbe({path})")
            return None
        hit = self._vfs_paths().get(low)
        return hit[1] if hit else None

    def _vfs_find(self, pattern):
        full = self._full_path(pattern).rstrip("\\")
        if "*" in full or "?" in full:
            return None
        if any(m in full.lower() for m in ANTI_ENV_DEVICE_MARKERS):
            self._note_check(f"FileProbe({pattern})")
            return None
        hit = self._vfs_paths().get(full.lower())
        if not hit:
            return None
        return hit[0].rsplit("\\", 1)[-1], hit[1]

    def _find_data(self, name, kind, wide):
        size = len(self.data) if kind == "file" else 0
        attrs = 0x10 if kind == "dir" else 0x20
        ft = 0x01D9A1B2C3D4E5F6
        head = struct.pack("<IQQQIIII", attrs, ft, ft, ft, size >> 32, size & 0xFFFFFFFF, 0, 0)
        if wide:
            return head + name.encode("utf-16le").ljust(520, b"\x00") + b"\x00" * 28
        return head + name.encode("latin-1", "replace").ljust(260, b"\x00") + b"\x00" * 14 + b"\x00" * 2

    def _range_mapped(self, address, length):
        end = address + max(1, length)
        regions = sorted((begin, last) for begin, last, _perm in self.mu.mem_regions())
        cur = address
        for begin, last in regions:
            if begin <= cur <= last:
                cur = last + 1
                if cur >= end:
                    return True
        return False

    def scratch_alloc(self, size):
        size = _align_up(max(size, 0x10), 0x10)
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

    def _note_check(self, label):
        if label not in self.anti_checks and len(self.anti_checks) < 64:
            self.anti_checks.append(label)

    def _open_vfs_file(self, raw_path):
        low = raw_path.replace("/", "\\").lower()
        if any(m in low for m in ANTI_ENV_DEVICE_MARKERS):
            self._note_check(f"OpenFile({raw_path})")
            return None
        base_nm = low.rsplit("\\", 1)[-1]
        if base_nm == self.filename.lower():
            h = self.next_handle
            self.next_handle += 4
            self.file_handles[h] = {"data": self.data, "pos": 0, "name": raw_path}
            return h
        if base_nm in self.dll_modules:
            h = self.next_handle
            self.next_handle += 4
            self.file_handles[h] = {"data": self.dll_modules[base_nm]["raw_bytes"], "pos": 0, "name": raw_path}
            return h
        return None

    def _norm_reg_key(self, subkey):
        s = subkey.replace("/", "\\").strip("\\").lower()
        for prefix in ("\\registry\\machine\\", "hklm\\", "hkey_local_machine\\"):
            if s.startswith(prefix):
                s = s[len(prefix):]
        return s

    def _lookup_reg_value(self, key_path, val_name):
        tbl = CLEAN_REGISTRY.get(key_path)
        if not tbl:
            return None
        return tbl.get(val_name.lower())

    def _fill_mbi(self, addr):
        reg = self._find_region(addr)
        if not reg:
            return struct.pack("<QQIIQIIII", addr & ~0xFFF, 0, 0, 0, 0x10000, 0x10000, 0x01, 0, 0)
        base = addr & ~0xFFF
        rem = max(0x1000, (reg["base"] + reg["size"]) - base)
        return struct.pack(
            "<QQIIQIIII",
            base, reg["alloc_base"], reg["alloc_protect"], 0,
            rem, reg["state"], reg["protect"], reg["type"], 0,
        )

    def _find_resource(self, type_key, name_key):
        """Resolve one PE resource to its mapped data VA and size."""
        data, pe = self.data, self.pe
        nt = struct.unpack_from("<I", data, 0x3C)[0]
        opt = nt + 24
        res_rva, res_size = struct.unpack_from("<II", data, opt + 112 + 2 * 8)
        if not res_rva or res_size < 16:
            return 0
        base = pe.file_offset(res_rva, 16)
        if base is None:
            return 0

        def entries(rel):
            pos = base + rel
            if rel >= res_size or pos + 16 > len(data):
                return []
            named, numbered = struct.unpack_from("<HH", data, pos + 12)
            out = []
            for i in range(min(named + numbered, 256)):
                at = pos + 16 + i * 8
                if at + 8 > len(data):
                    break
                key, target = struct.unpack_from("<II", data, at)
                if key & 0x80000000:
                    name_pos = base + (key & 0x7FFFFFFF)
                    if name_pos + 2 > len(data):
                        continue
                    length = min(struct.unpack_from("<H", data, name_pos)[0], 128)
                    label = data[name_pos + 2:name_pos + 2 + length * 2].decode("utf-16le", "ignore")
                else:
                    label = key
                out.append((label, bool(target & 0x80000000), target & 0x7FFFFFFF))
            return out

        def matching(rel, key):
            return next(((is_dir, target) for label, is_dir, target in entries(rel)
                         if label == key or (isinstance(label, str) and isinstance(key, str)
                                             and label.lower() == key.lower())), None)

        type_node = matching(0, type_key)
        if not type_node or not type_node[0]:
            return 0
        name_node = matching(type_node[1], name_key)
        if not name_node or not name_node[0]:
            return 0
        lang_entries = entries(name_node[1])
        data_node = next(((is_dir, target) for _, is_dir, target in lang_entries if not is_dir), None)
        if data_node is None:
            return 0
        at = base + data_node[1]
        if at + 16 > len(data):
            return 0
        value_rva, size = struct.unpack_from("<II", data, at)
        if not size or pe.file_offset(value_rva, size) is None:
            return 0
        va = self.image_base + value_rva
        self.resource_sizes[va] = size
        return va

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

        network_result = None
        if fn in unpack_network.DLL_EXPORTS.get(dll.lower(), ()):
            count = unpack_network.NARGS[fn]
            args = [rcx, rdx, r8, r9][:count]
            for index in range(4, count):
                args.append(struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28 + (index - 4) * 8, 8)))[0])
            network_result = self.network.handle(dll, fn, args, ret_addr)

        ui_result = NotImplemented
        if (network_result is None and dll.lower() == "user32.dll" and fn not in UI_PASSTHROUGH
                and not (fn in UI_OWN_WINDOW_ONLY and self.ui.window(rcx) is None)):
            def ui_arg(index):
                if index < 4:
                    return (rcx, rdx, r8, r9)[index]
                return struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28 + (index - 4) * 8, 8)))[0]
            ui_result = self.ui.handle(fn, ui_arg)

        if network_result is not None:
            rax = network_result
        elif ui_result is not NotImplemented:
            if isinstance(ui_result, int):
                rax = ui_result & 0xFFFFFFFFFFFFFFFF
            else:
                self.pending_seh = ("call", ui_result)
                rax = 0
        elif fn in ("HeapAlloc", "RtlAllocateHeap", "LocalAlloc", "GlobalAlloc"):
            local = fn in ("LocalAlloc", "GlobalAlloc")
            sz = max(rdx if local else r8, 0x10)
            aligned_sz = _align_up(sz, 0x10)
            if self.heap_cursor + aligned_sz > self.heap_base + 0x04000000:
                rax = self.vm_alloc(0, sz, track_dynamic=False)
            else:
                rax = self.heap_cursor
                self.heap_cursor += aligned_sz
            zero_memory = (rcx & 0x40) if local else (rdx & 8)
            if zero_memory:
                mu.mem_write(rax, b"\x00" * min(sz, 0x400000))
        elif fn in ("HeapFree", "RtlFreeHeap", "HeapSetInformation", "VirtualFree", "CloseHandle", "RegCloseKey", "LocalFree", "GlobalFree"):
            if fn == "CloseHandle":
                self.debug_handles.discard(rcx)
                self.file_handles.pop(rcx, None)
                self.reg_handles.pop(rcx, None)
                self.snap_handles.pop(rcx, None)
            elif fn == "RegCloseKey":
                self.reg_handles.pop(rcx, None)
            rax = 0 if fn in ("RegCloseKey", "LocalFree", "GlobalFree") else 1
        elif fn in ("LocalLock", "GlobalLock"):
            rax = rcx
        elif fn in ("LocalUnlock", "GlobalUnlock"):
            rax = 0
        elif fn in ("SysAllocString", "SysAllocStringLen"):
            length = min(rdx & 0xFFFFFFFF, 0x100000) if fn == "SysAllocStringLen" else len(_read_wstr(mu, rcx, 1024))
            byte_count = length * 2
            alloc_size = _align_up(byte_count + 6, 0x10)
            if self.heap_cursor + alloc_size <= self.heap_base + 0x04000000:
                block = self.heap_cursor
                self.heap_cursor += alloc_size
                mu.mem_write(block, struct.pack("<I", byte_count))
                if rcx and byte_count:
                    mu.mem_write(block + 4, bytes(mu.mem_read(rcx, byte_count)))
                mu.mem_write(block + 4 + byte_count, b"\x00\x00")
                rax = block + 4
        elif fn == "SysFreeString":
            rax = 0
        elif fn == "SysStringLen":
            if rcx >= 4:
                rax = struct.unpack("<I", bytes(mu.mem_read(rcx - 4, 4)))[0] // 2
        elif fn in ("VirtualProtect", "VirtualProtectEx"):
            if fn == "VirtualProtect":
                old = self._apply_protect(rcx, rdx, r8 & 0xFFFFFFFF)
                if r9 >= 0x10000:
                    mu.mem_write(r9, struct.pack("<I", old))
            else:
                arg5 = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
                old = self._apply_protect(rdx, r8, r9 & 0xFFFFFFFF)
                if arg5 >= 0x10000:
                    mu.mem_write(arg5, struct.pack("<I", old))
            rax = 1
        elif fn == "GetProcessHeap":
            rax = self.heap_base
        elif fn in ("RtlDosPathNameToNtPathName_U", "RtlDosPathNameToNtPathName_U_WithStatus"):
            path = _read_wstr(mu, rcx, 32768)
            if path and rdx >= 0x10000:
                nt_path = ("\\??\\" + path).encode("utf-16le")
                byte_count = len(nt_path)
                alloc_size = _align_up(byte_count + 2, 0x10)
                if self.heap_cursor + alloc_size <= self.heap_base + 0x04000000:
                    buffer = self.heap_cursor
                    self.heap_cursor += alloc_size
                    mu.mem_write(buffer, nt_path + b"\x00\x00")
                    mu.mem_write(rdx, struct.pack("<HHIQ", byte_count, byte_count + 2, 0, buffer))
                    if r8 >= 0x10000:
                        file_part = max(path.rfind("\\"), path.rfind("/")) + 1
                        mu.mem_write(r8, struct.pack("<Q", buffer + (4 + file_part) * 2))
                    if r9 >= 0x10000:
                        mu.mem_write(r9, b"\x00" * 40)
                    rax = 0 if fn.endswith("WithStatus") else 1
                else:
                    rax = 0xC0000017 if fn.endswith("WithStatus") else 0
            else:
                rax = 0xC000003A if fn.endswith("WithStatus") else 0
        elif fn == "RtlFreeUnicodeString":
            rax = 0
        elif fn in ("VirtualAlloc", "VirtualAllocEx"):
            if fn == "VirtualAlloc":
                rax = self.vm_alloc(rcx, rdx, protect=(r9 & 0xFFFFFFFF) or 0x40)
            else:
                arg5 = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
                rax = self.vm_alloc(rdx, r8, protect=(arg5 & 0xFFFFFFFF) or 0x40)
        elif fn in ("VirtualQuery", "VirtualQueryEx"):
            out_ptr = rdx if fn == "VirtualQuery" else r8
            out_len = r8 if fn == "VirtualQuery" else r9
            addr = rcx if fn == "VirtualQuery" else rdx
            if out_ptr >= 0x10000 and out_len >= 48:
                mu.mem_write(out_ptr, self._fill_mbi(addr)[:48])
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
                        self._load_or_build_dll(base_nm, BASE_DLL_EXPORTS.get(base_nm, ()))
                    rax = self.dll_modules[base_nm]["base"] if base_nm in self.dll_modules else self.image_base
        elif fn in ("GetModuleFileNameA", "GetModuleFileNameW"):
            full = f"C:\\Users\\Alex\\Desktop\\{self.filename}"
            if rcx and rcx != self.image_base:
                mod = next((m for m in self.dll_modules.values() if m["base"] == rcx), None)
                if mod:
                    full = f"C:\\Windows\\System32\\{mod['name']}"
            if rdx >= 0x10000 and r8 > 0:
                if fn.endswith("W"):
                    enc = full[:max(0, r8 - 1)].encode("utf-16le") + b"\x00\x00"
                else:
                    enc = full[:max(0, r8 - 1)].encode("ascii", "replace") + b"\x00"
                mu.mem_write(rdx, enc)
                rax = len(full)
        elif fn in ("GetSystemDirectoryA", "GetSystemDirectoryW", "GetWindowsDirectoryA", "GetWindowsDirectoryW",
                    "GetSystemWindowsDirectoryA", "GetSystemWindowsDirectoryW"):
            path = SYSTEM_DIR if "SystemDirectory" in fn else WINDOWS_DIR
            rax = self._write_path_result(rcx, rdx, path, fn.endswith("W"))
        elif fn in ("GetTempPathA", "GetTempPathW", "GetTempPath2A", "GetTempPath2W"):
            rax = self._write_path_result(rdx, rcx, TEMP_DIR + "\\", fn.endswith("W"))
        elif fn in ("GetCurrentDirectoryA", "GetCurrentDirectoryW"):
            rax = self._write_path_result(rdx, rcx, self._cwd(), fn.endswith("W"))
        elif fn in ("GetFullPathNameA", "GetFullPathNameW"):
            wide = fn.endswith("W")
            src = _read_wstr(mu, rcx, 1024) if wide else _read_cstr(mu, rcx, 1024)
            full = self._full_path(src)
            rax = self._write_path_result(r8, rdx, full, wide)
            if r9 >= 0x10000 and rax and rax < (rdx & 0xFFFFFFFF):
                cut = full.rfind("\\") + 1
                mu.mem_write(r9, struct.pack("<Q", (r8 + cut * (2 if wide else 1)) if cut < len(full) else 0))
        elif fn in ("SHGetFolderPathA", "SHGetFolderPathW", "SHGetSpecialFolderPathA", "SHGetSpecialFolderPathW"):
            wide = fn.endswith("W")
            if fn.startswith("SHGetFolderPath"):
                csidl, out_ptr = rdx & 0xFF, struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
            else:
                csidl, out_ptr = r8 & 0xFF, rdx
            folder = SPECIAL_FOLDERS.get(csidl)
            if folder and out_ptr >= 0x10000:
                mu.mem_write(out_ptr, (folder.encode("utf-16le") + b"\x00\x00") if wide else (folder.encode("latin-1") + b"\x00"))
                rax = 0 if fn.startswith("SHGetFolderPath") else 1
            else:
                rax = 0x80070057 if fn.startswith("SHGetFolderPath") else 0
        elif fn in ("GetFileAttributesA", "GetFileAttributesW", "GetFileAttributesExA", "GetFileAttributesExW"):
            path = _read_wstr(mu, rcx, 1024) if "W" in fn[-1] else _read_cstr(mu, rcx, 1024)
            kind = self._vfs_kind(path)
            if kind is None:
                self.last_error = 2
                rax = 0 if "Ex" in fn else 0xFFFFFFFF
            else:
                attrs = 0x10 if kind == "dir" else 0x20
                if "Ex" in fn:
                    if r8 >= 0x10000:
                        size = len(self.data) if kind == "file" else 0
                        mu.mem_write(r8, struct.pack("<IQQQII", attrs, *([0x01D9A1B2C3D4E5F6] * 3), size >> 32, size & 0xFFFFFFFF))
                    rax = 1
                else:
                    rax = attrs
        elif fn in ("FindFirstFileA", "FindFirstFileW", "FindFirstFileExA", "FindFirstFileExW"):
            wide = fn.endswith("W")
            pattern = _read_wstr(mu, rcx, 1024) if wide else _read_cstr(mu, rcx, 1024)
            out = r8 if "Ex" in fn else rdx
            hit = self._vfs_find(pattern)
            if hit is None or out < 0x10000:
                self.last_error = 2
                rax = 0xFFFFFFFFFFFFFFFF
            else:
                name, kind = hit
                mu.mem_write(out, self._find_data(name, kind, wide))
                h = self.next_handle
                self.next_handle += 4
                self.find_handles[h] = True
                rax = h
        elif fn in ("FindNextFileA", "FindNextFileW"):
            self.last_error = 18
            rax = 0
        elif fn == "FindClose":
            rax = 1 if self.find_handles.pop(rcx, None) else 0
        elif fn in ("FileTimeToLocalFileTime", "LocalFileTimeToFileTime"):
            if rcx >= 0x10000 and rdx >= 0x10000:
                mu.mem_write(rdx, bytes(mu.mem_read(rcx, 8)))
            rax = 1
        elif fn == "FileTimeToDosDateTime":
            import datetime
            ft = struct.unpack("<Q", bytes(mu.mem_read(rcx, 8)))[0] if rcx >= 0x10000 else 0
            when = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ft // 10)
            if when.year < 1980:
                when = datetime.datetime(1980, 1, 1)
            dos_date = ((when.year - 1980) << 9) | (when.month << 5) | when.day
            dos_time = (when.hour << 11) | (when.minute << 5) | (when.second // 2)
            if rdx >= 0x10000:
                mu.mem_write(rdx, struct.pack("<H", dos_date))
            if r8 >= 0x10000:
                mu.mem_write(r8, struct.pack("<H", dos_time))
            rax = 1
        elif fn in ("CharLowerBuffA", "CharLowerBuffW", "CharUpperBuffA", "CharUpperBuffW"):
            count = rdx & 0xFFFFFFFF
            if rcx >= 0x10000 and count:
                width = 2 if fn.endswith("W") else 1
                raw = bytes(mu.mem_read(rcx, count * width))
                text = raw.decode("utf-16le" if width == 2 else "latin-1", "replace")
                text = text.lower() if "Lower" in fn else text.upper()
                mu.mem_write(rcx, text.encode("utf-16le" if width == 2 else "latin-1", "replace")[:len(raw)])
            rax = count
        elif fn in ("CharLowerA", "CharLowerW", "CharUpperA", "CharUpperW"):
            lower = "Lower" in fn
            if rcx < 0x10000:
                ch = chr(rcx & 0xFFFF)
                rax = ord(ch.lower() if lower else ch.upper()) & 0xFFFF
            else:
                wide = fn.endswith("W")
                text = _read_wstr(mu, rcx, 0x10000) if wide else _read_cstr(mu, rcx, 0x10000)
                text = text.lower() if lower else text.upper()
                mu.mem_write(rcx, text.encode("utf-16le") if wide else text.encode("latin-1", "replace"))
                rax = rcx
        elif fn in ("IsBadReadPtr", "IsBadWritePtr", "IsBadCodePtr", "IsBadStringPtrA", "IsBadStringPtrW"):
            length = 1 if fn == "IsBadCodePtr" else max(1, rdx if not fn.startswith("IsBadString") else 1)
            rax = 0 if self._range_mapped(rcx, min(length, 0x1000000)) else 1
        elif fn in ("RtlInitString", "RtlInitAnsiString", "RtlInitUnicodeString"):
            if rcx >= 0x10000:
                if rdx >= 0x10000:
                    if fn == "RtlInitUnicodeString":
                        n = len(_read_wstr(mu, rdx, 0x7FFE)) * 2
                        mu.mem_write(rcx, struct.pack("<HHIQ", n, n + 2, 0, rdx))
                    else:
                        n = len(_read_cstr(mu, rdx, 0xFFFE))
                        mu.mem_write(rcx, struct.pack("<HHIQ", n, n + 1, 0, rdx))
                else:
                    mu.mem_write(rcx, struct.pack("<HHIQ", 0, 0, 0, 0))
            rax = 0
        elif fn == "LdrGetProcedureAddress":
            mod = next((m for m in self.dll_modules.values() if m["base"] == rcx), None)
            rax = 0xC0000135
            if mod:
                if rdx >= 0x10000:
                    length, _max, _pad, buf = struct.unpack("<HHIQ", bytes(mu.mem_read(rdx, 16)))
                    nm = bytes(mu.mem_read(buf, length)).decode("latin-1") if buf and length else ""
                else:
                    nm = f"__ord_{r8 & 0xFFFF}"
                va = self._resolve_export(mod, nm)
                if r9 >= 0x10000:
                    mu.mem_write(r9, struct.pack("<Q", va))
                rax = 0
        elif fn == "GetProcAddress":
            mod = next((m for m in self.dll_modules.values() if m["base"] == rcx), None)
            if mod:
                nm = f"__ord_{rdx & 0xFFFF}" if rdx < 0x10000 else _read_cstr(mu, rdx)
                rax = self._resolve_export(mod, nm)
        elif fn in ("AddVectoredExceptionHandler", "RtlAddVectoredExceptionHandler"):
            hid = 0x77700000 + (len(self.veh_handlers) + 1) * 0x10
            if rcx:
                self.veh_handlers.insert(0, (hid, rdx))
            else:
                self.veh_handlers.append((hid, rdx))
            self.log.append(f"VEH registered: handler={rdx:#x} (first={rcx})")
            rax = hid
        elif fn in ("RemoveVectoredExceptionHandler", "RtlRemoveVectoredExceptionHandler"):
            before = len(self.veh_handlers)
            self.veh_handlers = [(h, va) for h, va in self.veh_handlers if h != rcx]
            rax = 1 if len(self.veh_handlers) < before else 0
        elif fn in ("CreateFileA", "CreateFileW"):
            path = _read_wstr(mu, rcx) if fn.endswith("W") else _read_cstr(mu, rcx)
            fh = self._open_vfs_file(path)
            if fh is not None:
                rax = fh
            else:
                self.last_error = 2
                rax = 0xFFFFFFFFFFFFFFFF
        elif fn == "ReadFile":
            finfo = self.file_handles.get(rcx)
            if finfo and rdx >= 0x10000:
                chunk = finfo["data"][finfo["pos"]:finfo["pos"] + (r8 & 0xFFFFFFFF)]
                if chunk:
                    mu.mem_write(rdx, chunk)
                    finfo["pos"] += len(chunk)
                if r9 >= 0x10000:
                    mu.mem_write(r9, struct.pack("<I", len(chunk)))
                rax = 1
        elif fn in ("GetFileSize", "GetFileSizeEx"):
            finfo = self.file_handles.get(rcx)
            if finfo:
                sz = len(finfo["data"])
                if fn == "GetFileSize":
                    if rdx >= 0x10000:
                        mu.mem_write(rdx, struct.pack("<I", sz >> 32))
                    rax = sz & 0xFFFFFFFF
                else:
                    if rdx >= 0x10000:
                        mu.mem_write(rdx, struct.pack("<Q", sz))
                    rax = 1
        elif fn in ("SetFilePointer", "SetFilePointerEx"):
            finfo = self.file_handles.get(rcx)
            if finfo:
                if fn == "SetFilePointer":
                    method = r9 & 0xFFFFFFFF
                    disp = struct.unpack("<i", struct.pack("<I", rdx & 0xFFFFFFFF))[0]
                else:
                    method = r9 & 0xFFFFFFFF
                    disp = struct.unpack("<q", struct.pack("<Q", rdx))[0]
                base_pos = 0 if method == 0 else finfo["pos"] if method == 1 else len(finfo["data"])
                finfo["pos"] = max(0, min(len(finfo["data"]), base_pos + disp))
                if fn == "SetFilePointerEx":
                    if r8 >= 0x10000:
                        mu.mem_write(r8, struct.pack("<Q", finfo["pos"]))
                    rax = 1
                else:
                    rax = finfo["pos"] & 0xFFFFFFFF
        elif fn == "CreateThread":
            start_va = r8
            param = r9
            flags = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0] & 0xFFFFFFFF
            tid_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x30, 8)))[0]
            rax = self._create_thread(start_va, param, flags, tid_ptr)
        elif fn == "ResumeThread":
            t = self.threads.get(rcx)
            if t:
                t["suspended"] = False
                rax = 1
        elif fn == "GetExitCodeThread":
            t = self.threads.get(rcx)
            if t and rdx >= 0x10000:
                mu.mem_write(rdx, struct.pack("<I", t["exit_code"] if t["done"] else 259))
                rax = 1
        elif fn == "WaitForSingleObject":
            if rcx in self.threads and not self.threads[rcx]["done"]:
                self.pending_thread_wait = rcx
                mu.reg_write(UC_X86_REG_RAX, 0)
                mu.reg_write(UC_X86_REG_RSP, rsp + 8)
                mu.reg_write(UC_X86_REG_RIP, ret_addr)
                mu.emu_stop()
                return
            rax = 0
        elif fn == "ExitThread":
            self.stopped = True
            mu.reg_write(UC_X86_REG_RAX, rcx & 0xFFFFFFFF)
            mu.emu_stop()
            return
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
        elif fn == "GetThreadContext":
            self._note_check(fn)
            if rdx >= 0x10000:
                mu.mem_write(rdx + 0x48, b"\x00" * 0x38)
            rax = 1
        elif fn in ("OutputDebugStringA", "OutputDebugStringW"):
            self.last_error = 0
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
        elif fn == "EnumWindows":
            self._note_check("EnumWindows")
            if rcx >= 0x10000:
                self.pending_enum_windows = (rcx, rdx)
                mu.reg_write(UC_X86_REG_RAX, 1)
                mu.reg_write(UC_X86_REG_RSP, rsp + 8)
                mu.reg_write(UC_X86_REG_RIP, ret_addr)
                mu.emu_stop()
                return
            rax = 1
        elif fn == "CreateToolhelp32Snapshot":
            self._note_check("CreateToolhelp32Snapshot")
            h = self.next_handle
            self.next_handle += 4
            procs = [
                (4, 0, "System"), (412, 4, "smss.exe"), (580, 412, "csrss.exe"),
                (652, 580, "wininit.exe"), (748, 652, "services.exe"), (764, 652, "lsass.exe"),
                (912, 748, "svchost.exe"), (2576, 2500, "explorer.exe"), (4660, 2576, self.filename),
            ]
            mods = [(self.image_base, self.image_size, self.filename, f"C:\\Users\\Alex\\Desktop\\{self.filename}")] + [
                (m["base"], m["size"], m["name"], f"C:\\Windows\\System32\\{m['name']}") for m in self.dll_modules.values()
            ]
            self.snap_handles[h] = {"procs": procs, "pidx": 0, "mods": mods, "midx": 0}
            rax = h
        elif fn in ("Process32FirstW", "Process32NextW", "Process32First", "Process32Next"):
            snap = self.snap_handles.get(rcx)
            wide = fn.endswith("W")
            if snap and rdx >= 0x10000:
                if fn.startswith("Process32First"):
                    snap["pidx"] = 0
                if snap["pidx"] < len(snap["procs"]):
                    pid, ppid, pname = snap["procs"][snap["pidx"]]
                    snap["pidx"] += 1
                    size = 568 if wide else 304
                    ent = bytearray(size)
                    struct.pack_into("<IIIIQIIIiI", ent, 0, size, 0, pid, 0, 0, 0, 4, ppid, 8, 0)
                    nb = (pname.encode("utf-16le") + b"\x00\x00") if wide else (pname.encode("latin-1") + b"\x00")
                    ent[44:44 + len(nb)] = nb
                    mu.mem_write(rdx, bytes(ent))
                    rax = 1
                else:
                    self.last_error = 18  # ERROR_NO_MORE_FILES
                    rax = 0
        elif fn in ("Module32FirstW", "Module32NextW", "Module32First", "Module32Next"):
            snap = self.snap_handles.get(rcx)
            wide = fn.endswith("W")
            if snap and rdx >= 0x10000:
                if fn.startswith("Module32First"):
                    snap["midx"] = 0
                if snap["midx"] < len(snap["mods"]):
                    mbase, msz, mname, mpath = snap["mods"][snap["midx"]]
                    snap["midx"] += 1
                    size = 1080 if wide else 568
                    ent = bytearray(size)
                    struct.pack_into("<IIIIQQI4xQ", ent, 0, size, 1, 4660, 0xFFFF, 0xFFFF, mbase, msz, mbase)
                    if wide:
                        nb = mname.encode("utf-16le") + b"\x00\x00"
                        pb = mpath.encode("utf-16le") + b"\x00\x00"
                        ent[48:48 + len(nb)] = nb
                        ent[560:560 + len(pb)] = pb
                    else:
                        nb = mname.encode("latin-1") + b"\x00"
                        pb = mpath.encode("latin-1") + b"\x00"
                        ent[48:48 + len(nb)] = nb
                        ent[304:304 + len(pb)] = pb
                    mu.mem_write(rdx, bytes(ent))
                    rax = 1
                else:
                    self.last_error = 18
                    rax = 0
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
                    self.log.append(f"RtlVirtualUnwind failed at {r8:#x}: {exc}")
        elif fn in ("RtlUnwindEx", "RtlUnwind"):
            if fn == "RtlUnwindEx":
                ctx_buf, history = struct.unpack("<QQ", bytes(mu.mem_read(rsp + 0x28, 16)))
            else:
                ctx_buf, history = 0, 0
            self.pending_seh = ("unwind", rcx, rdx, r8, r9, ctx_buf, history)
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
        elif fn in ("GetEnvironmentStringsW",):
            rax = self.env_block_addr
        elif fn in ("GetCommandLineA", "GetCommandLineW"):
            rax = self.command_line_w if fn.endswith("W") else self.command_line_a
        elif fn == "MultiByteToWideChar":
            dest, capacity = struct.unpack("<QQ", bytes(mu.mem_read(rsp + 0x28, 16)))
            count = r9 & 0xFFFFFFFF
            if r8 >= 0x10000 and (count == 0xFFFFFFFF or count <= 0x100000):
                try:
                    raw = bytes(mu.mem_read(r8, 4096 if count == 0xFFFFFFFF else count))
                    if count == 0xFFFFFFFF:
                        raw = raw.split(b"\x00", 1)[0] + b"\x00"
                    codec = "utf-8" if rcx == 65001 else "cp1252"
                    wide = raw.decode(codec, "replace").encode("utf-16le")
                    required = len(wide) // 2
                    if not dest or not capacity:
                        rax = required
                    elif capacity >= required:
                        mu.mem_write(dest, wide)
                        rax = required
                except Exception:
                    rax = 0
        elif fn == "WideCharToMultiByte":
            dest, capacity = struct.unpack("<QQ", bytes(mu.mem_read(rsp + 0x28, 16)))
            count = r9 & 0xFFFFFFFF
            if r8 >= 0x10000 and (count == 0xFFFFFFFF or count <= 0x100000):
                try:
                    raw = bytes(mu.mem_read(r8, 8192 if count == 0xFFFFFFFF else count * 2))
                    if count == 0xFFFFFFFF:
                        end = next((i for i in range(0, len(raw) - 1, 2)
                                    if raw[i:i + 2] == b"\x00\x00"), len(raw))
                        raw = raw[:end] + b"\x00\x00"
                    codec = "utf-8" if rcx == 65001 else "cp1252"
                    narrow = raw.decode("utf-16le", "replace").encode(codec, "replace")
                    if not dest or not capacity:
                        rax = len(narrow)
                    elif capacity >= len(narrow):
                        mu.mem_write(dest, narrow)
                        rax = len(narrow)
                except Exception:
                    rax = 0
        elif fn in ("GetFileVersionInfoSizeA", "GetFileVersionInfoSizeW"):
            if rdx >= 0x10000:
                mu.mem_write(rdx, b"\x00" * 4)
            rax = 0x100
        elif fn in ("GetFileVersionInfoA", "GetFileVersionInfoW"):
            if r9 >= 0x10000 and r8 >= 0x100:
                mu.mem_write(r9, b"\x00" * 0x100)
                rax = 1
        elif fn in ("VerQueryValueA", "VerQueryValueW"):
            if (r8 >= 0x10000 and r9 >= 0x10000 and
                    self.heap_cursor + 0x100 <= self.heap_base + 0x04000000):
                query = _read_wstr(mu, rdx) if fn.endswith("W") else _read_cstr(mu, rdx)
                block = self.heap_cursor
                self.heap_cursor += 0x100
                if "Translation" in query:
                    value = struct.pack("<HH", 0x0409, 0x04B0)
                    length = 4
                elif query == "\\":
                    value = struct.pack("<13I", 0xFEEF04BD, 0x00010000, 0x00010000, 0,
                                        0x00010000, 0, 0x3F, 0, 0x40004, 1, 0, 0, 0)
                    length = len(value)
                else:
                    value = ("1.0.0.0".encode("utf-16le") + b"\x00\x00") if fn.endswith("W") else b"1.0.0.0\x00"
                    length = len(value) // 2 if fn.endswith("W") else len(value)
                mu.mem_write(block, value)
                mu.mem_write(r8, struct.pack("<Q", block))
                mu.mem_write(r9, struct.pack("<I", length))
                rax = 1
        elif fn in ("FindResourceA", "FindResourceW", "FindResourceExA", "FindResourceExW"):
            if rcx in (0, self.image_base):
                extended = fn.startswith("FindResourceEx")
                type_arg, name_arg = (rdx, r8) if extended else (r8, rdx)
                read_name = _read_wstr if fn.endswith("W") else _read_cstr
                type_key = type_arg if type_arg < 0x10000 else read_name(mu, type_arg)
                name_key = name_arg if name_arg < 0x10000 else read_name(mu, name_arg)
                rax = self._find_resource(type_key, name_key)
        elif fn == "LoadResource":
            rax = rdx if rdx in self.resource_sizes else 0
        elif fn == "LockResource":
            rax = rcx if rcx in self.resource_sizes else 0
        elif fn == "SizeofResource":
            rax = self.resource_sizes.get(rdx, 0)
        elif fn == "FreeResource":
            rax = 0
        elif fn in ("GetEnvironmentVariableA", "GetEnvironmentVariableW"):
            nm = _read_wstr(mu, rcx) if fn.endswith("W") else _read_cstr(mu, rcx)
            val = next((v for k, v in CLEAN_ENV.items() if k.lower() == nm.lower()), None)
            if val is None:
                self.last_error = 203
                rax = 0
            else:
                if rdx >= 0x10000 and r8 > len(val):
                    raw = (val.encode("utf-16le") + b"\x00\x00") if fn.endswith("W") else (val.encode("ascii") + b"\x00")
                    mu.mem_write(rdx, raw)
                rax = len(val)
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
                mem = bytearray(64)
                struct.pack_into("<IIQQQQQQQ", mem, 0, 64, 28, 32 * (1 << 30), 22 * (1 << 30),
                                 36 * (1 << 30), 26 * (1 << 30), 1 << 47, (1 << 47) - (1 << 30), 0)
                mu.mem_write(rcx, bytes(mem))
            rax = 1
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
        elif fn == "EnumDisplayMonitors":
            if r8 >= 0x10000:
                self.pending_enum_monitors = (r8, r9)
                mu.reg_write(UC_X86_REG_RAX, 1)
                mu.reg_write(UC_X86_REG_RSP, rsp + 8)
                mu.reg_write(UC_X86_REG_RIP, ret_addr)
                mu.emu_stop()
                return
            rax = 0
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
            if rdx >= 0x10000:
                mu.mem_write(rdx, struct.pack("<Q", 620 * (1 << 30)))
            if r8 >= 0x10000:
                mu.mem_write(r8, struct.pack("<Q", 1000 * (1 << 30)))
            if r9 >= 0x10000:
                mu.mem_write(r9, struct.pack("<Q", 620 * (1 << 30)))
            rax = 1
        elif fn in ("RegOpenKeyExA", "RegOpenKeyExW"):
            subkey = _read_wstr(mu, rdx) if fn.endswith("W") else _read_cstr(mu, rdx)
            norm = self._norm_reg_key(subkey)
            if any(m in norm for m in ANTI_ENV_DEVICE_MARKERS):
                self._note_check(f"{fn}({subkey})")
                rax = 2
            else:
                arg5 = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
                h = self.next_handle
                self.next_handle += 4
                self.reg_handles[h] = norm
                if arg5 >= 0x10000:
                    mu.mem_write(arg5, struct.pack("<Q", h))
                rax = 0
        elif fn in ("RegQueryValueExA", "RegQueryValueExW"):
            key_path = self.reg_handles.get(rcx, "")
            vname = _read_wstr(mu, rdx) if fn.endswith("W") else _read_cstr(mu, rdx)
            hit = self._lookup_reg_value(key_path, vname)
            if hit is None:
                rax = 2  # ERROR_FILE_NOT_FOUND
            else:
                rtype, val = hit
                data_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
                len_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x30, 8)))[0]
                if rtype == 4:
                    raw = struct.pack("<I", val)
                elif fn.endswith("W"):
                    raw = val.encode("utf-16le") + b"\x00\x00"
                else:
                    raw = val.encode("ascii") + b"\x00"
                if r9 >= 0x10000:
                    mu.mem_write(r9, struct.pack("<I", rtype))
                if len_ptr >= 0x10000:
                    cap = struct.unpack("<I", bytes(mu.mem_read(len_ptr, 4)))[0]
                    mu.mem_write(len_ptr, struct.pack("<I", len(raw)))
                    if data_ptr >= 0x10000 and cap >= len(raw):
                        mu.mem_write(data_ptr, raw)
                rax = 0
        elif fn == "ExitProcess":
            self.log.append(f"STOP via {dll}!{fn} (rcx={rcx:#x})")
            self.stopped = True
            mu.emu_stop()
            return
        elif fn in ("EncodePointer", "DecodePointer"):
            rax = rcx
        else:
            rax = 1

        if len(self.log) < 5000:
            self.log.append(f"API #{self.api_calls}: {dll}!{fn} -> {rax:#x}")
        mu.reg_write(UC_X86_REG_RAX, rax)
        mu.reg_write(UC_X86_REG_RSP, rsp + 8)
        mu.reg_write(UC_X86_REG_RIP, ret_addr)
        if self.pending_seh is not None:
            mu.emu_stop()

    def _create_thread(self, start_va, param, flags, tid_ptr=0):
        from unicorn import UC_PROT_ALL
        if len(self.threads) >= MAX_WORKER_THREADS or start_va < 0x10000:
            return 0
        st_base = self.thread_stack_cursor
        st_size = 0x40000
        self.thread_stack_cursor += 0x50000
        self.mu.mem_map(st_base, st_size, UC_PROT_ALL)
        self._track_region(st_base, st_size, st_base, 0x04, 0x20000)
        h = self.next_handle
        self.next_handle += 4
        tid = self.next_tid
        self.next_tid += 4
        self.threads[h] = {
            "handle": h, "tid": tid, "start_va": start_va, "param": param,
            "stack_base": st_base, "stack_top": st_base + st_size - 0x1000,
            "suspended": bool(flags & 4), "done": False, "exit_code": 0,
        }
        if tid_ptr >= 0x10000:
            self.mu.mem_write(tid_ptr, struct.pack("<I", tid))
        self.log.append(f"Thread created: handle={h:#x} tid={tid} start={start_va:#x} param={param:#x}")
        return h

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

        if name == "NtQueryInformationProcess":
            cls = a2 & 0xFFFFFFFF
            ret_len_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
            if cls == 0x0:
                if a3 >= 0x10000 and a4 >= 48:
                    pbi = struct.pack("<QQQQQQ", 0, self.peb_addr, 0, 0, 4660, 2576)
                    mu.mem_write(a3, pbi[:a4])
                if ret_len_ptr >= 0x10000:
                    mu.mem_write(ret_len_ptr, struct.pack("<I", 48))
            elif cls == 0x7:
                self._note_check("Syscall:ProcessDebugPort")
                if ret_len_ptr >= 0x10000 and ret_len_ptr != a3:
                    mu.mem_write(ret_len_ptr, struct.pack("<I", 8))
                if a3 >= 0x10000 and a4 >= 8:
                    mu.mem_write(a3, b"\x00" * 8)
            elif cls == 0x1E:
                self._note_check("Syscall:ProcessDebugObjectHandle")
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
            elif cls == 0x1F:
                self._note_check("Syscall:ProcessDebugFlags")
                if a3 >= 0x10000 and a4 >= 4:
                    mu.mem_write(a3, struct.pack("<I", 1))
                if ret_len_ptr >= 0x10000:
                    mu.mem_write(ret_len_ptr, struct.pack("<I", 4))
            elif cls == 0x1B:
                nt_path = f"\\Device\\HarddiskVolume3\\Users\\Alex\\Desktop\\{self.filename}".encode("utf-16le") + b"\x00\x00"
                need = 16 + len(nt_path)
                if ret_len_ptr >= 0x10000:
                    mu.mem_write(ret_len_ptr, struct.pack("<I", need))
                if a4 < need:
                    ret = 0xC0000004
                elif a3 >= 0x10000:
                    mu.mem_write(a3, struct.pack("<HH4sQ", len(nt_path) - 2, len(nt_path), b"\x00" * 4, a3 + 16) + nt_path)
        elif name == "NtQueryVirtualMemory":
            cls = a3 & 0xFFFFFFFF
            out_buf = a4
            out_len = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
            ret_len_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x30, 8)))[0]
            if cls == 0:  # MemoryBasicInformation
                if out_buf >= 0x10000 and out_len >= 48:
                    mu.mem_write(out_buf, self._fill_mbi(a2)[:48])
                if ret_len_ptr >= 0x10000:
                    mu.mem_write(ret_len_ptr, struct.pack("<Q", 48))
            elif cls == 2:  # MemoryMappedFilenameInformation
                reg = self._find_region(a2)
                if not reg or not reg.get("name"):
                    ret = 0xC0000141  # STATUS_INVALID_ADDRESS
                else:
                    raw = reg["name"].encode("utf-16le") + b"\x00\x00"
                    need = 16 + len(raw)
                    if ret_len_ptr >= 0x10000:
                        mu.mem_write(ret_len_ptr, struct.pack("<Q", need))
                    if out_len < need:
                        ret = 0x80000005  # STATUS_BUFFER_OVERFLOW
                    elif out_buf >= 0x10000:
                        mu.mem_write(out_buf, struct.pack("<HH4sQ", len(raw) - 2, len(raw), b"\x00" * 4, out_buf + 16) + raw)
        elif name in ("NtOpenFile", "NtCreateFile"):
            path = ""
            if a3 >= 0x10000:
                oname_ptr = struct.unpack("<Q", bytes(mu.mem_read(a3 + 0x10, 8)))[0]
                if oname_ptr >= 0x10000:
                    ln, _, _, buf = struct.unpack("<HH4sQ", bytes(mu.mem_read(oname_ptr, 16)))
                    path = bytes(mu.mem_read(buf, min(ln, 256))).decode("utf-16le", "replace")
            fh = self._open_vfs_file(path) if path else None
            if fh is not None:
                if a1 >= 0x10000:
                    mu.mem_write(a1, struct.pack("<Q", fh))
            else:
                self._note_check(f"Syscall:{name}")
                ret = 0xC0000034
        elif name == "NtReadFile":
            finfo = self.file_handles.get(a1)
            buf = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x30, 8)))[0]
            ln = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x38, 8)))[0] & 0xFFFFFFFF
            if finfo and buf >= 0x10000:
                chunk = finfo["data"][finfo["pos"]:finfo["pos"] + ln]
                if chunk:
                    mu.mem_write(buf, chunk)
                    finfo["pos"] += len(chunk)
            else:
                ret = 0xC0000008
        elif name == "NtCreateDebugObject":
            self._note_check("Syscall:CreateDebugObject")
            h = self.next_handle
            self.next_handle += 4
            self.debug_handles.add(h)
            if a1 >= 0x10000:
                mu.mem_write(a1, struct.pack("<Q", h))
        elif name == "NtQueryObject":
            self._note_check("Syscall:QueryObject")
            ret_len_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
            if (a2 & 0xFFFFFFFF) == 2:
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
        elif name == "NtClose":
            self.debug_handles.discard(a1)
            self.file_handles.pop(a1, None)
            self.reg_handles.pop(a1, None)
        elif name == "NtSetInformationThread":
            if (a2 & 0xFFFFFFFF) == 0x11:
                self._note_check("Syscall:ThreadHideFromDebugger")
                if a3 != 0 or a4 != 0:
                    ret = 0xC0000004
                else:
                    self.thread_hidden = True
        elif name == "NtQueryInformationThread":
            if (a2 & 0xFFFFFFFF) == 0x11 and a3 >= 0x10000:
                mu.mem_write(a3, b"\x01" if self.thread_hidden else b"\x00")
                ret_len_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
                if ret_len_ptr >= 0x10000:
                    mu.mem_write(ret_len_ptr, struct.pack("<I", 1))
        elif name == "NtQuerySystemInformation":
            cls = a1 & 0xFFFFFFFF
            if cls == 0x23:
                self._note_check("Syscall:KernelDebuggerInfo")
                if a2 >= 0x10000 and a3 >= 2:
                    mu.mem_write(a2, b"\x00\x01")
            elif cls == 0x05:
                self._note_check("Syscall:SystemProcessInfo")
                blob = _build_process_list_blob(self.filename, dest_base=a2 if a2 >= 0x10000 else 0)
                if a4 >= 0x10000:
                    mu.mem_write(a4, struct.pack("<I", len(blob)))
                if a3 < len(blob):
                    ret = 0xC0000004
                elif a2 >= 0x10000:
                    mu.mem_write(a2, blob)
            elif cls == 0x0B:  # SystemModuleInformation (clean bare-metal Windows kernel modules)
                self._note_check("Syscall:SystemModuleInfo")
                need = 8 + len(BENIGN_KERNEL_MODULES) * 296
                if a4 >= 0x10000:
                    mu.mem_write(a4, struct.pack("<I", need))
                if a3 < need:
                    ret = 0xC0000004
                elif a2 >= 0x10000:
                    out = bytearray(need)
                    struct.pack_into("<I", out, 0, len(BENIGN_KERNEL_MODULES))
                    for idx, (mbase, msz, mpath) in enumerate(BENIGN_KERNEL_MODULES):
                        off = 8 + idx * 296
                        name_off = mpath.rfind("\\") + 1
                        struct.pack_into("<QQQIIHHH", out, off, 0, 0, mbase, msz, 0, idx, idx, 1)
                        struct.pack_into("<H", out, off + 38, name_off)
                        pb = mpath.encode("ascii")[:255] + b"\x00"
                        out[off + 40:off + 40 + len(pb)] = pb
                    mu.mem_write(a2, bytes(out))
        elif name == "NtOpenKey":
            path = ""
            if a3 >= 0x10000:
                oname_ptr = struct.unpack("<Q", bytes(mu.mem_read(a3 + 0x10, 8)))[0]
                if oname_ptr >= 0x10000:
                    ln, _, _, buf = struct.unpack("<HH4sQ", bytes(mu.mem_read(oname_ptr, 16)))
                    path = bytes(mu.mem_read(buf, min(ln, 256))).decode("utf-16le", "replace")
            norm = self._norm_reg_key(path)
            if any(m in norm for m in ANTI_ENV_DEVICE_MARKERS):
                self._note_check(f"Syscall:NtOpenKey({path})")
                ret = 0xC0000034
            else:
                h = self.next_handle
                self.next_handle += 4
                self.reg_handles[h] = norm
                if a1 >= 0x10000:
                    mu.mem_write(a1, struct.pack("<Q", h))
        elif name == "NtQueryValueKey":
            key_path = self.reg_handles.get(a1, "")
            vname = ""
            if a2 >= 0x10000:
                ln, _, _, buf = struct.unpack("<HH4sQ", bytes(mu.mem_read(a2, 16)))
                vname = bytes(mu.mem_read(buf, min(ln, 256))).decode("utf-16le", "replace")
            hit = self._lookup_reg_value(key_path, vname)
            if hit is None:
                ret = 0xC0000034
            else:
                rtype, val = hit
                raw = struct.pack("<I", val) if rtype == 4 else (val.encode("utf-16le") + b"\x00\x00")
                out_len = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
                res_len_ptr = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x30, 8)))[0]
                # KEY_VALUE_PARTIAL_INFORMATION (class 2) = TitleIndex(4) + Type(4) + DataLength(4) + Data
                need = 12 + len(raw)
                if res_len_ptr >= 0x10000:
                    mu.mem_write(res_len_ptr, struct.pack("<I", need))
                if out_len < need:
                    ret = 0x80000005
                elif a4 >= 0x10000:
                    mu.mem_write(a4, struct.pack("<III", 0, rtype, len(raw)) + raw)
        elif name == "NtCreateSection":
            h = self.next_handle
            self.next_handle += 4
            file_h = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x38, 8)))[0]
            finfo = self.file_handles.get(file_h)
            if finfo is not None:
                self.section_handles[h] = ("file", finfo["data"])
            else:
                self.section_handles[h] = ("dll", "ntdll.dll")
            if a1 >= 0x10000:
                mu.mem_write(a1, struct.pack("<Q", h))
        elif name == "NtOpenSection":
            h = self.next_handle
            self.next_handle += 4
            dll_key = "ntdll.dll"
            if a3 >= 0x10000:
                oname_ptr = struct.unpack("<Q", bytes(mu.mem_read(a3 + 0x10, 8)))[0]
                if oname_ptr >= 0x10000:
                    ln, _, _, buf = struct.unpack("<HH4sQ", bytes(mu.mem_read(oname_ptr, 16)))
                    s = bytes(mu.mem_read(buf, min(ln, 256))).decode("utf-16le", "replace")
                    dll_key = s.rsplit("\\", 1)[-1].lower() or "ntdll.dll"
            self.section_handles[h] = ("dll", dll_key)
            if a1 >= 0x10000:
                mu.mem_write(a1, struct.pack("<Q", h))
        elif name == "NtMapViewOfSection":
            sec_entry = self.section_handles.get(a1, ("dll", "ntdll.dll"))
            if sec_entry[0] == "file":
                fblob = sec_entry[1]
                view = self.vm_alloc(0, len(fblob), track_dynamic=False)
                mu.mem_write(view, fblob)
                vsz = _align_up(len(fblob))
            else:
                dll_key = sec_entry[1]
                if dll_key not in self.dll_modules:
                    self._load_or_build_dll(dll_key, BASE_DLL_EXPORTS.get(dll_key, ()))
                mod = self.dll_modules[dll_key]
                view = self.vm_alloc(0, mod["size"], track_dynamic=False)
                mu.mem_write(view, bytes(mu.mem_read(mod["base"], mod["size"])))
                vsz = mod["size"]
            if a3 >= 0x10000:
                mu.mem_write(a3, struct.pack("<Q", view))
            arg7 = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x38, 8)))[0]
            if arg7 >= 0x10000:
                mu.mem_write(arg7, struct.pack("<Q", vsz))
        elif name == "NtUnmapViewOfSection":
            pass
        elif name == "NtCreateThreadEx":
            start_va = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
            param = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x30, 8)))[0]
            flags = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x38, 8)))[0] & 0xFFFFFFFF
            th = self._create_thread(start_va, param, flags)
            if a1 >= 0x10000:
                mu.mem_write(a1, struct.pack("<Q", th))
        elif name == "NtWaitForSingleObject":
            if a1 in self.threads and not self.threads[a1]["done"]:
                self.pending_thread_wait = a1
                mu.reg_write(UC_X86_REG_RAX, 0)
                mu.emu_stop()
                return
        elif name == "NtResumeThread":
            t = self.threads.get(a1)
            if t:
                t["suspended"] = False
        elif name in ("NtTerminateProcess", "NtRaiseHardError"):
            msg_detail = ""
            if name == "NtRaiseHardError" and a4 >= 0x10000:
                try:
                    p0 = struct.unpack("<Q", bytes(mu.mem_read(a4, 8)))[0]
                    if p0 >= 0x10000:
                        ln, _, _, buf = struct.unpack("<HH4sQ", bytes(mu.mem_read(p0, 16)))
                        if buf >= 0x10000 and ln:
                            txt = bytes(mu.mem_read(buf, min(ln, 256))).decode("utf-16le", "replace").replace("\n", " ")
                            msg_detail = f" msg={txt!r}"
                except Exception:
                    pass
            self.log.append(f"STOP via Syscall:{name} (a1={a1:#x}{msg_detail})")
            self.stopped = True
            mu.emu_stop()
            return
        elif name == "NtGetContextThread":
            self._note_check("Syscall:GetContextThread")
            if a2 >= 0x10000:
                mu.mem_write(a2 + 0x48, b"\x00" * 0x38)
        elif name == "NtQueryPerformanceCounter":
            if a1 >= 0x10000:
                mu.mem_write(a1, struct.pack("<Q", self.qpc_ticks))
            if a2 >= 0x10000:
                mu.mem_write(a2, struct.pack("<Q", 10000000))
        elif name == "NtAllocateVirtualMemory":
            cur_base = struct.unpack("<Q", bytes(mu.mem_read(a2, 8)))[0] if a2 >= 0x10000 else 0
            sz = struct.unpack("<Q", bytes(mu.mem_read(a4, 8)))[0] if a4 >= 0x10000 else 0x10000
            prot = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x30, 8)))[0] & 0xFFFFFFFF
            alloc = self.vm_alloc(cur_base, max(sz, 0x1000), protect=prot or 0x40)
            if a2 >= 0x10000:
                mu.mem_write(a2, struct.pack("<Q", alloc))
            if a4 >= 0x10000:
                mu.mem_write(a4, struct.pack("<Q", _align_up(max(sz, 0x1000))))
        elif name == "NtProtectVirtualMemory":
            addr = struct.unpack("<Q", bytes(mu.mem_read(a2, 8)))[0] if a2 >= 0x10000 else 0
            sz = struct.unpack("<Q", bytes(mu.mem_read(a3, 8)))[0] if a3 >= 0x10000 else 0x1000
            oldp = struct.unpack("<Q", bytes(mu.mem_read(rsp + 0x28, 8)))[0]
            old = self._apply_protect(addr, sz, a4 & 0xFFFFFFFF) if addr else 0x40
            if oldp >= 0x10000:
                mu.mem_write(oldp, struct.pack("<I", old))
        elif name == "NtDelayExecution":
            self.tick_ms += 10
            self._sync_kuser_time()
        mu.reg_write(UC_X86_REG_RAX, ret)


def _save_gp_state(mu):
    from unicorn.x86_const import (
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_RIP, UC_X86_REG_EFLAGS,
    )
    regs = (
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_RIP, UC_X86_REG_EFLAGS,
    )
    return {r: mu.reg_read(r) for r in regs}


def _restore_gp_state(mu, state):
    for r, v in state.items():
        mu.reg_write(r, v)


def run_unicorn_unpack(data, pe, filename, destination, timeout=60, sys32_dir=None):
    """Run bounded x86-64 or x86 offline emulation to recover missing sections, IAT, OEP, and stage-2 payloads."""
    prob = unicorn_problem()
    if prob:
        raise FormatError(prob)
    if pe.machine == 0x14C:
        return unpack_unicorn_ext.run_unicorn_x86(data, pe, filename, destination, timeout=timeout)
    if pe.machine != 0x8664:
        raise FormatError("Unicorn backend expects an x86 or x64 PE")

    from unicorn import (
        Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_INSN,
        UC_HOOK_INTR, UC_HOOK_MEM_INVALID, UC_MEM_WRITE_PROT, UC_MEM_FETCH_PROT,
        UC_ERR_INSN_INVALID,
    )
    from unicorn.x86_const import (
        UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
        UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_RBP, UC_X86_REG_RSP, UC_X86_REG_RIP,
        UC_X86_REG_EFLAGS, UC_X86_REG_GS_BASE, UC_X86_INS_CPUID, UC_X86_INS_SYSCALL,
    )

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    env = _Sandbox(mu, data, pe, filename, sys32_dir=sys32_dir)

    first_exec = next((s for s in pe.sections if s.flags & 0x20000000), pe.sections[0])
    target_start = pe.image_base + first_exec.rva
    target_end = target_start + max(first_exec.virtual_size, first_exec.raw_size)
    watch_oep = [False]
    oep_va = [None]
    in_veh = [False]

    def hook_api(uc, addr, sz, ud):
        if addr in (env.return_sentinel, env.veh_return_sentinel, env.thread_return_sentinel,
                    env.enum_return_sentinel, env.seh_return_sentinel):
            uc.emu_stop()
            return
        if addr in env.trap_to_api:
            env.handle_api(*env.trap_to_api[addr])

    def hook_dyn_exec(uc, addr, sz, ud):
        if addr not in env.dyn_exec_hits and len(env.dyn_exec_hits) < 16:
            env.dyn_exec_hits.append(addr)
            env.log.append(f"Dynamic exec @ {addr:#x}")

    env.on_dynamic_alloc = lambda base, size: mu.hook_add(UC_HOOK_CODE, hook_dyn_exec, begin=base, end=base + size - 1)

    tls_frame = [None]

    def hook_oep(uc, addr, sz, ud):
        if not watch_oep[0] or in_veh[0]:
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
        oep_va[0] = addr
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
        uc.emu_stop()

    def hook_mem_invalid(uc, access, addr, size, val, ud):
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
        op = 1 if access == UC_MEM_WRITE_PROT else 8 if access == UC_MEM_FETCH_PROT else 0
        if page in env.guard_pages:
            env._note_check("Exception:PAGE_GUARD")
            base_prot = env.guard_pages.pop(page)
            env._apply_protect(page, 0x1000, base_prot)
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
            env._note_check("CPUID:leaf1")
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
    mu.hook_add(UC_HOOK_CODE, hook_oep, begin=target_start, end=max(target_start, target_end - 1))
    mu.hook_add(UC_HOOK_INSN, hook_cpuid, None, 1, 0, UC_X86_INS_CPUID)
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
                if time.monotonic() >= deadline or env.stopped:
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

    def run_vectored(rec_va, ctx_va, scratch):
        if not env.veh_handlers or env.veh_dispatches >= MAX_VEH_DISPATCHES:
            return None
        env.veh_dispatches += 1
        ep_va = scratch + 0x570
        mu.mem_write(ep_va, struct.pack("<QQ", rec_va, ctx_va))
        for _, handler_va in list(env.veh_handlers):
            result = call_guest(handler_va, [ep_va], scratch) & 0xFFFFFFFF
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
            except Exception as exc:
                env.log.append(f"SEH dispatch unwind failed at {pc:#x}: {exc}")
                return None
            if SEH_DEBUG:
                env.log.append(f"dispatch pc={pc:#x} rsp={walk['rsp']:#x} frame={frame:#x} handler={handler:#x} "
                               f"next={nxt['rip']:#x}/{nxt['rsp']:#x}")
            if handler:
                seh.store_context(mu, walk_va, walk)
                mu.mem_write(disp_va, seh.pack_dispatcher_context(
                    pc, image_base, function_va, frame, 0, walk_va, handler, data))
                disposition = call_guest(handler, [rec_va, frame, ctx_va, disp_va], scratch) & 0xFFFFFFFF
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
        resumed = run_vectored(rec_va, ctx_va, scratch)
        if resumed is None:
            resumed = frame_dispatch(rec_va, ctx_va, ctx, scratch)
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
                call_guest(handler, [rec_va, frame, ctx_va, disp_va], scratch)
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
            gen = event[1]
            result = 0
            try:
                request = next(gen)
                while True:
                    func, args = request
                    value = call_guest(func, args, caller["rsp"] - 8, link_ctx=caller)
                    seh.write_context(mu, caller)
                    request = gen.send(value)
            except StopIteration as stop:
                result = stop.value or 0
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

    def run_worker_thread(handle):
        t = env.threads.get(handle)
        if not t or t["done"] or t["suspended"]:
            return
        saved = _save_gp_state(mu)
        saved_stop = env.stopped
        saved_watch = watch_oep[0]
        watch_oep[0] = False
        env.stopped = False
        try:
            mu.mem_write(t["stack_top"], struct.pack("<Q", env.thread_return_sentinel))
            mu.reg_write(UC_X86_REG_RSP, t["stack_top"])
            mu.reg_write(UC_X86_REG_RBP, t["stack_top"] + 0x80)
            mu.reg_write(UC_X86_REG_RCX, t["param"])
            mu.reg_write(UC_X86_REG_GS_BASE, env.teb_addr)
            cur = t["start_va"]
            while time.monotonic() < deadline and not env.stopped:
                try:
                    mu.emu_start(cur, 0, timeout=5_000_000)
                except Exception:
                    break
                cur = mu.reg_read(UC_X86_REG_RIP)
                if cur == env.thread_return_sentinel:
                    break
            t["exit_code"] = mu.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
            t["done"] = True
            env.log.append(f"Thread {t['tid']} finished -> exit={t['exit_code']:#x}")
        finally:
            env.stopped = saved_stop
            watch_oep[0] = saved_watch
            _restore_gp_state(mu, saved)

    def run_enum_windows_callbacks(cb_va, lparam):
        saved = _save_gp_state(mu)
        saved_stop = env.stopped
        saved_watch = watch_oep[0]
        watch_oep[0] = False
        env.stopped = False
        try:
            for hwnd, _, _ in BENIGN_WINDOWS:
                cb_sp = (saved[UC_X86_REG_RSP] - 0x80) & ~0xF
                mu.mem_write(cb_sp, struct.pack("<Q", env.enum_return_sentinel))
                mu.reg_write(UC_X86_REG_RSP, cb_sp)
                mu.reg_write(UC_X86_REG_RCX, hwnd)
                mu.reg_write(UC_X86_REG_RDX, lparam)
                cur = cb_va
                while time.monotonic() < deadline and not env.stopped:
                    try:
                        mu.emu_start(cur, 0, timeout=2_000_000)
                    except Exception:
                        break
                    cur = mu.reg_read(UC_X86_REG_RIP)
                    if cur == env.enum_return_sentinel:
                        break
                if (mu.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF) == 0:
                    break
        finally:
            env.stopped = saved_stop
            watch_oep[0] = saved_watch
            _restore_gp_state(mu, saved)

    def run_enum_monitor_callback(cb_va, lparam):
        saved = _save_gp_state(mu)
        saved_stop = env.stopped
        saved_watch = watch_oep[0]
        watch_oep[0] = False
        env.stopped = False
        try:
            cb_sp = (saved[UC_X86_REG_RSP] - 0x80) & ~0xF
            rect_va = cb_sp + 0x30
            mu.mem_write(cb_sp, struct.pack("<Q", env.enum_return_sentinel))
            mu.mem_write(rect_va, struct.pack("<iiii", 0, 0, 1920, 1080))
            mu.reg_write(UC_X86_REG_RSP, cb_sp)
            mu.reg_write(UC_X86_REG_RCX, 0x30000)
            mu.reg_write(UC_X86_REG_RDX, 0)
            mu.reg_write(UC_X86_REG_R8, rect_va)
            mu.reg_write(UC_X86_REG_R9, lparam)
            cur = cb_va
            while time.monotonic() < deadline and not env.stopped:
                try:
                    mu.emu_start(cur, 0, timeout=2_000_000)
                except Exception as exc:
                    env.log.append(f"Monitor callback exception at {mu.reg_read(UC_X86_REG_RIP):#x}: {exc}")
                    break
                cur = mu.reg_read(UC_X86_REG_RIP)
                if cur == env.enum_return_sentinel:
                    break
        finally:
            env.stopped = saved_stop
            watch_oep[0] = saved_watch
            _restore_gp_state(mu, saved)

    sentinels = (env.return_sentinel, env.veh_return_sentinel, env.thread_return_sentinel,
                 env.enum_return_sentinel, env.seh_return_sentinel)

    def step(cur):
        """Emulate from cur until a stop, then service pending events. Return next RIP or None."""
        env.pending_exception = None
        env.pending_thread_wait = None
        env.pending_enum_windows = None
        env.pending_enum_monitors = None
        env.pending_seh = None
        rem_us = max(250_000, int((deadline - time.monotonic()) * 1_000_000))
        try:
            mu.emu_start(cur, 0, timeout=min(rem_us, 15_000_000))
        except Exception as exc:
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

        rip = mu.reg_read(UC_X86_REG_RIP)
        if rip in sentinels:
            # emu_stop takes effect at the end of the sentinel's NOP block; ignore the fetch past it.
            env.pending_exception = None
            if env.pending_seh is None:
                return rip

        if env.pending_enum_windows is not None:
            cb_va, lparam = env.pending_enum_windows
            env.pending_enum_windows = None
            run_enum_windows_callbacks(cb_va, lparam)
            return mu.reg_read(UC_X86_REG_RIP)

        if env.pending_enum_monitors is not None:
            cb_va, lparam = env.pending_enum_monitors
            env.pending_enum_monitors = None
            run_enum_monitor_callback(cb_va, lparam)
            return mu.reg_read(UC_X86_REG_RIP)

        if env.pending_thread_wait is not None:
            th = env.pending_thread_wait
            env.pending_thread_wait = None
            run_worker_thread(th)
            return mu.reg_read(UC_X86_REG_RIP)

        if env.pending_seh is not None:
            event = env.pending_seh
            env.pending_seh = None
            handle_seh_event(event)

        if env.pending_exception is not None:
            exc_info = env.pending_exception
            env.pending_exception = None
            return dispatch_exception(exc_info)

        return mu.reg_read(UC_X86_REG_RIP)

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
            try:
                nxt = step(cur)
            except _Transfer as transfer:
                if SEH_DEBUG:
                    env.log.append(f"transfer -> rip={transfer.ctx['rip']:#x} rsp={transfer.ctx['rsp']:#x}")
                seh.write_context(mu, transfer.ctx)
                cur = transfer.ctx["rip"]
                continue
            except _Abort:
                break
            if nxt is None:
                break
            cur = nxt
            if cur == env.return_sentinel:
                break

        # Run any remaining unsuspended worker threads cooperatively before leaving phase
        for th_h in list(env.threads):
            if time.monotonic() < deadline and not env.threads[th_h]["done"] and not env.threads[th_h]["suspended"]:
                run_worker_thread(th_h)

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
    network_artifact = env.network.write(destination)
    dumped = unpack_unicorn_ext.carve_dynamic_payloads(mu, env.dynamic_allocs, env.dyn_exec_hits, destination)
    veh_vas = [va for _, va in env.veh_handlers]
    if veh_vas:
        env.log.append("VEH handlers registered: " + ", ".join(hex(h) for h in veh_vas))
    if env.anti_checks:
        env.log.append("Anti-env checks satisfied: " + ", ".join(env.anti_checks))
    if dumped:
        env.log.append(f"Carved {len(dumped)} dynamic stage-2 payload(s)")
    (destination / "backend.log").write_bytes(("\n".join(env.log) + "\n").encode("utf-8"))

    if not recovered_any and oep_va[0] is None and not dumped:
        raise FormatError("Unicorn emulation did not unpack missing sections, reach OEP, or dump stage-2 payloads")

    oep_rva = (oep_va[0] - pe.image_base) if oep_va[0] is not None else pe.entry_rva
    rebuilt = rebuild_pe_image(mapped, pe, oep_rva=oep_rva)
    rebuilt, iat_info = unpack_unicorn_ext.reconstruct_iat_pe(rebuilt, env.all_exports_va, is_64=True)
    meta = (
        f"arch=x64\n"
        f"base={pe.image_base:#x}\n"
        f"size_of_image={env.image_size:#x}\n"
        f"entry_rva={pe.entry_rva:#x}\n"
        f"oep_rva={oep_rva:#x}\n"
        f"elapsed_sec={time.monotonic() - t0:.2f}\n"
        f"api_calls={env.api_calls}\n"
        f"veh_dispatches={env.veh_dispatches}\n"
        f"rebuilt_iat_entries={iat_info['entries']}\n"
        f"dumped_payloads={len(dumped)}\n"
        f"veh_handlers={','.join(hex(h) for h in veh_vas)}\n"
        f"anti_checks={','.join(env.anti_checks)}\n"
    ).encode("ascii")

    artifacts = [network_artifact]
    for name, blob in (("unpacked.bin", mapped), ("rebuilt.exe", rebuilt), ("unpacked.meta", meta)):
        (destination / name).write_bytes(blob)
        artifacts.append({"name": name, "size": len(blob), "sha256": sha256(blob).hexdigest()})

    extra = {
        "arch": "x64",
        "veh_handlers": veh_vas,
        "veh_dispatches": env.veh_dispatches,
        "anti_checks": env.anti_checks,
        "threads_executed": sum(1 for t in env.threads.values() if t["done"]),
        "rebuilt_iat_entries": iat_info["entries"],
        "rebuilt_iat_dlls": iat_info["dlls"],
        "dumped_payloads": dumped,
    }
    return mapped, rebuilt, oep_rva, artifacts, extra
