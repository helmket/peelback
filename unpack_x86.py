"""Offline 32-bit PE emulation. Runs an unpacking stub until it hands control to the restored program.

Nothing here is specific to one packer. The original entry point is recognized by what the stub does:
control reaches code that was not in the file, with the stack back at its starting height.
"""

from functools import lru_cache
import gzip
import json
import ntpath
from pathlib import Path
import re
import struct
import time
from types import GeneratorType

import unpack_network
import unpack_win32io
from unpack_carve import STAND_IN_STAMP
from unpack_cpu import ALL_PROCESSORS, PROCESSORS, REVISION, hook_cpu
from unpack_desktop import Desktop, ENVIRONMENT, MAX_CLOCK_SCAN, REGISTRY
from unpack_formats import FormatError
from unpack_guest import ProcessModel, TURN_CALLS, TURN_INSTRUCTIONS
from unpack_loader import CRuntime, Decoders, DroppedFiles, SystemText
from unpack_memory import VirtualMemory
from unpack_native import NativeCalls
from unpack_oep import EntryWatch, LARGE_DLLS, LARGE_IMAGE, PROLOGUE_X86, STARTUP_APIS, dll_export_calls, recover_run
from unpack_resources import Resources
from unpack_system import WindowsBasics
from unpack_com import METHODS, TRAMPOLINES, TRAMPOLINE_SIZE, WindowsCOM
from unpack_triage import start_calls
from unpack_unicorn_ext import BackendLog, _align_up, _parse_import_dlls_32, _read_cstr, _read_wstr
from unpack_unicorn_ext import breakpoint_pc, clear_pending_exception, new_guest
from unpack_waits import BREAKPOINT_CODE, BREAKPOINT_EXPORTS
from unpack_wincrypt import CryptoApi
from unpack_win32ui import Again, Windows

PAGE = 0x1000
DWORD = 0xFFFFFFFF
MAX_EXCEPTIONS = 4096
MAX_UNWOUND = 256  # Frames that one RtlUnwind leaves
MAX_COMMAND_LINE = 1500
MAX_MODULES = 96
HIGHEST = 0x73000000  # End of the memory for the program. System DLLs come after it.
SYSTEM_FOLDERS = ("c:\\windows\\system32", "c:\\windows\\syswow64")


TABLE = Path(__file__).with_name("data") / "winapi-x86.json.gz"


# What the import libraries behind the table leave out.
MORE_COUNTS = {
    "SetFilePointerEx": 5, "ProcessPrng": 2, "WaitOnAddress": 4, "WakeByAddressSingle": 1, "WakeByAddressAll": 1,
    "VirtualAlloc2": 7, "VirtualAlloc2FromApp": 7, "VirtualAllocFromApp": 4, "VirtualProtectFromApp": 4,
    "MapViewOfFile3": 10, "MapViewOfFile3FromApp": 10, "MapViewOfFileNuma2": 9, "UnmapViewOfFile2": 3,
    "CreateFileMapping2": 10, "OpenFileMappingFromApp": 3, "GetProcAddressForCaller": 3, "CompareObjectHandles": 2,
    "GetSystemWow64Directory2A": 3, "GetSystemWow64Directory2W": 3, "QueryVirtualMemoryInformation": 6,
    "QueryInterruptTime": 1, "QueryInterruptTimePrecise": 1, "QueryUnbiasedInterruptTimePrecise": 1, "IsApiSetImplemented": 1,
    "PathAllocCanonicalize": 3, "PathAllocCombine": 4, "PathCchAddBackslash": 2, "PathCchAddBackslashEx": 4,
    "PathCchAddExtension": 3, "PathCchAppend": 3, "PathCchAppendEx": 4, "PathCchCanonicalize": 3, "PathCchCanonicalizeEx": 4,
    "PathCchCombine": 4, "PathCchCombineEx": 5, "PathCchFindExtension": 3, "PathCchIsRoot": 1, "PathCchRemoveBackslash": 2,
    "PathCchRemoveBackslashEx": 4, "PathCchRemoveExtension": 2, "PathCchRemoveFileSpec": 2, "PathCchRenameExtension": 3,
    "PathCchSkipRoot": 2, "PathCchStripPrefix": 2, "PathCchStripToRoot": 2,
}


@lru_cache(maxsize=1)
def api_table():
    """{dll: {export: stdcall argument count}} for common 32-bit system DLLs."""
    table = json.loads(gzip.decompress(TABLE.read_bytes()))
    table["KERNELBASE.dll"] = table["kernel32.dll"]
    table["ntdll.dll"].update({"Zw" + name[2:]: count for name, count in table["ntdll.dll"].items()
                               if name.startswith("Nt")})
    for counts in (unpack_network.NARGS, unpack_win32io.NARGS, MORE_COUNTS):
        table.setdefault("", {}).update(counts)
    return table


# Exports that the table lists although Windows 10 has none of them. C runtimes ask for them and do without.
NEWER_EXPORTS = re.compile(r"(?:Fls|Tls)GetValue2|GetMachineTypeAttributes|(?:Nt|Zw)?\w*(?:IoRing|(?:Process|Thread)StateChange)\w*")
API_SETS = ("api-ms-win-", "ext-ms-win-")
# Exports that only 64-bit system DLLs have.
X64_EXPORTS = re.compile(
    r"Rtl(?:(?:Add|Delete|Grow)(?:Growable)?FunctionTable|InstallFunctionTableCallback|GetFunctionTableListHead|LookupFunctionEntry"
    r"|UnwindEx|VirtualUnwind|CaptureContext2|CopyMemory(?:NonTemporal)?|FillMemoryNonTemporal)|[GS]et(?:Class|Window)LongPtr[AW]"
    r"|__C_specific_handler|_local_unwind|(?:_|__intrinsic_)?setjmp(?:ex)?|(?:a?(?:cos|sin|tan)h?|atan2|ceil|exp|floor|fmod|log(?:10)?|modf|pow|sqrt)f"
    r"|_(?:finite|fpclass|isnan|logb|nextafter|scalb)f|\w*Ums(?:Completion|Thread|Scheduling|List|System)\w*")


@lru_cache(maxsize=4096)
def is_exported(dll, name, x64):
    """Whether a program finds this function in a DLL. Anything goes in a DLL that the table does not cover."""
    table = api_table()
    if x64 and name.startswith("ZwReservedSyscall"):  # The stand-in ntdll exports these to keep its numbering.
        return True
    if name.startswith("__ord_") or not (dll.lower() in table or dll in table or dll.lower().startswith(API_SETS)):
        return bool(name)
    # Which of the DLLs has it is not checked, because many pass functions on to another one.
    return bool(any(name in names for key, names in table.items() if key != "ordinals") and not NEWER_EXPORTS.fullmatch(name) or
                x64 and X64_EXPORTS.fullmatch(name))


def ordinal_name(dll, name):
    """The export behind an ordinal import such as __ord_2 of oleaut32.dll, when it is known."""
    if name.startswith("__ord_"):
        return api_table()["ordinals"].get(dll.lower(), {}).get(name[6:], name)
    return name


def argument_count(dll, name):
    table = api_table()
    known = table.get(dll) or table.get(dll.lower()) or {}
    if name in known:
        return known[name]
    # LARGE_INTEGER occupies two stack slots, so this table wins over the x64 counts.
    return next((names[name] for key, names in table.items() if key != "ordinals" and name in names), 0)


# APIs whose fixed answer is what an idle Windows desktop would return.
FIXED_RESULTS = {
    "SetErrorMode": 0,
    "GetErrorMode": 0,
    "OutputDebugStringA": 0, "OutputDebugStringW": 0, "GetCurrentProcess": DWORD, "GetCurrentThread": 0xFFFFFFFE,
    "SetThreadPriority": 1, "GetThreadPriority": 0, "SetPriorityClass": 1, "GetPriorityClass": 0x20,
    "HeapFree": 1, "HeapDestroy": 1, "HeapValidate": 1, "HeapSetInformation": 1, "VirtualLock": 1,
    "VirtualUnlock": 1, "FreeLibrary": 1, "FreeResource": 0, "DebugActiveProcess": 0, "WaitForDebugEvent": 0,
    "SetHandleCount": 32, "SetConsoleCtrlHandler": 1, "BlockInput": 1,
    "ReleaseMutex": 1, "WerGetFlags": 0, "WerSetFlags": 0, "IsDBCSLeadByte": 0, "IsDBCSLeadByteEx": 0,
    "FreeEnvironmentStringsA": 1, "FreeEnvironmentStringsW": 1,
    "MessageBeep": 1, "InitCommonControls": 0, "InitCommonControlsEx": 1,
    "OpenMutexA": 0, "OpenMutexW": 0, "OpenEventA": 0, "OpenFileMappingA": 0, "OpenFileMappingW": 0,
    "RtlFreeHeap": 1, "WaitForInputIdle": 0, "RtlAdjustPrivilege": 0,
    "TlsFree": 1, "SetStdHandle": 1, "FlushFileBuffers": 1, "AreFileApisANSI": 1, "UnhandledExceptionFilter": 1,
    "SetFileAttributesA": 1, "SetFileAttributesW": 1, "SetFileTime": 1,
    "AdjustTokenPrivileges": 1, "GetCurrentProcessorNumber": 0,
    "IsValidSid": 1, "CloseServiceHandle": 1,
    "IsValidLocale": 1, "Wow64DisableWow64FsRedirection": 1, "Wow64RevertWow64FsRedirection": 1,
    "SetProcessAffinityMask": 1, "SetThreadAffinityMask": ALL_PROCESSORS, "IsThreadAFiber": 0,
    "InitializeSRWLock": 0, "AcquireSRWLockExclusive": 0, "AcquireSRWLockShared": 0, "ReleaseSRWLockExclusive": 0,
    "ReleaseSRWLockShared": 0, "TryAcquireSRWLockExclusive": 1, "TryAcquireSRWLockShared": 1,
    "InitializeConditionVariable": 0, "WakeConditionVariable": 0, "WakeAllConditionVariable": 0,
    "TpReleaseWork": 0, "TpReleaseTimer": 0, "TpReleaseWait": 0, "RtlDestroyProcessParameters": 0,
    "RtlNormalizeProcessParams": 0, "SetThreadStackGuarantee": 1, "DeleteProcThreadAttributeList": 0, "FlushProcessWriteBuffers": 0,
    }
# void _initterm(PVFV *begin, PVFV *end): call each non-null pointer. Runs in the guest so callbacks nest normally.
INITTERM = bytes.fromhex("568b7424083b74240c730d8b0685c07402ffd083c604ebed31c05ec3")
# The __try handlers of the Visual C++ runtime, assembled from tests/packers/scopes.s. The address of RtlUnwind follows.
SCOPES = bytes.fromhex(
    "5589e58b450c6affff7008ff751050ff7508e877000000c9c35589e58b45146afe8b4d088b0933480883c11051ff751850ff7510e855"
    "000000c9c38b4424048b4c24086affff70085150e8d400000083c410c38b4424088b54240c8b4c24048b0933480883c1106afe515250"
    "e8b200000083c410c35589e55356576a006a006a00ff7508e8d50000005f5e5bc9c35589e55356578b5d0c8b4508f64004067563ff75"
    "10508963fc8b730c3b751874638d3c76c1e702037d148b4f0485c97413555356578d6b10ffd15f5e5b5d85c0784975048b37ebd45356"
    "576a00ff75086a0053e8780000005f5e5bff7518ff75145653e82d0000008b0789430c8b4f088d6b10ffe1ff7518ff7514ff751853e8"
    "11000000b801000000eb0231c08d65f45f5e5bc9c35589e553568b5d088b430c3b451474273b450c74228d3440c1e6020375108b0689"
    "430c837e040075df55538b4e088d6b10ffd15b5debd15e5bc9c3e80000000058ffa007000000")
SCOPE_EXPORTS = {"_except_handler3": 0, "_except_handler4_common": 0x19, "_local_unwind2": 0x3B, "_local_unwind4": 0x53,
                 "_global_unwind2": 0x75}
MAX_NESTED_CALLS = 64  # Guest code that a model called, which called a model that calls guest code.
CORE_DLLS = ("ntdll.dll", "kernel32.dll", "KERNELBASE.dll", "user32.dll", "advapi32.dll")
WOW64_GROUPS = {  # High word of the service number in ntdll 10.0.19041.3636 (SysWOW64).
    0x04: 13, 0x06: 26, 0x07: 27, 0x08: 26, 0x0A: 12, 0x0E: 7, 0x0F: 3, 0x20: 7,
    0x2C: 7, 0x31: 5, 0x34: 6, 0x39: 27, 0x46: 1, 0x4F: 8, 0x52: 7, 0x53: 7, 0x5A: 24, 0x5B: 29,
    0x61: 7, 0x6F: 3, 0x71: 4, 0xCE: 8, 0xE9: 12, 0xF4: 25, 0x13E: 7, 0x142: 5, 0x151: 4, 0x173: 8,
    0x17A: 7, 0x17B: 12, 0x17D: 3, 0x18E: 10, 0x1B6: 4, 0x1B8: 19, 0x1BD: 3, 0x1BE: 7, 0x1C2: 2,
}


class _Mapped:
    """File offsets equal RVAs in a loaded image."""

    def __init__(self, size):
        self.size = size

    def file_offset(self, rva, length=1):
        return rva if 0 < rva and rva + length <= self.size else None


class Module:
    """A synthetic system DLL with real PE headers, an export directory and trapping entry points."""

    SLOT = 16
    # mov edi, edi; push ebp; mov ebp, esp; pop ebp; jmp [forwarder], as in Windows 10 kernel32.
    # The trap sits on the jump, so code that copies the first instructions elsewhere still reaches it.
    STUB = b"\x8b\xff\x55\x8b\xec\x5d\xff\x25" + bytes(4) + b"\xcc" * 4
    TRAP = 6

    def __init__(self, box, name, exports, ordinals=0):
        names = sorted(set(exports))
        self.name = name
        self.exports = {}
        self.base = box.dll_cursor
        self.box = box
        total = len(names) + ordinals
        text_size = _align_up((total + 512) * self.SLOT)
        strings = bytearray(name.encode("latin1", "replace") + b"\0")
        edata_rva = PAGE + text_size
        functions, name_table, ordinal_table = 40, 40 + total * 4, 40 + total * 4 + len(names) * 4
        string_table = ordinal_table + len(names) * 2
        edata = bytearray(string_table)
        for index in range(total):
            struct.pack_into("<I", edata, functions + index * 4, PAGE + index * self.SLOT)
        for index, export in enumerate(names):
            struct.pack_into("<I", edata, name_table + index * 4, edata_rva + string_table + len(strings))
            # Named exports follow the ordinal-only block so ordinals match their function slot.
            struct.pack_into("<H", edata, ordinal_table + index * 2, ordinals + index)
            strings += export.encode("latin1", "replace") + b"\0"
        struct.pack_into("<IIHHIIIIIII", edata, 0, 0, 0, 0, 0, edata_rva + string_table, 1, total, len(names),
                         edata_rva + functions, edata_rva + name_table, edata_rva + ordinal_table)
        edata += strings
        self.size = edata_rva + _align_up(len(edata))
        image = bytearray(self.size)
        if name.lower() in LARGE_DLLS:
            self.size = max(self.size, LARGE_IMAGE)
        image[:2] = b"MZ"
        struct.pack_into("<I", image, 0x3C, 0x80)
        image[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", image, 0x84, 0x14C, 2, STAND_IN_STAMP, 0, 0, 0xE0, 0x2102)
        opt = 0x98
        struct.pack_into("<HBBIIIII", image, opt, 0x10B, 14, 20, text_size, len(edata), 0, PAGE, PAGE)
        struct.pack_into("<IIII", image, opt + 24, edata_rva, self.base, PAGE, PAGE)
        struct.pack_into("<HHHHHH", image, opt + 40, 10, 0, 10, 0, 10, 0)
        struct.pack_into("<IIIHH", image, opt + 56, self.size, PAGE, 0, 3, 0x4140)
        struct.pack_into("<I", image, opt + 92, 16)
        struct.pack_into("<II", image, opt + 96, edata_rva, len(edata))
        struct.pack_into("<8sIIIIIIHHI", image, opt + 0xE0, b".text", text_size, PAGE, text_size, PAGE, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", image, opt + 0x108, b".edata", len(edata), edata_rva, _align_up(len(edata)),
                         edata_rva, 0, 0, 0, 0, 0x40000040)
        image[PAGE:PAGE + text_size] = self.STUB * (text_size // self.SLOT)
        image[edata_rva:edata_rva + len(edata)] = edata
        self.header = bytes(image[:PAGE])
        box.mu.mem_map(self.base, _align_up(self.size))
        box.mu.mem_write(self.base, bytes(image))
        box.dll_cursor += _align_up(self.size, 0x10000) + 0x10000
        for ordinal in range(1, ordinals + 1):
            self._bind(f"__ord_{ordinal}", ordinal - 1)
        for index, export in enumerate(names):
            self._bind(export, ordinals + index)
        self.next_slot, self.slots = total, text_size // self.SLOT

    def _bind(self, export, slot):
        address = self.base + PAGE + slot * self.SLOT
        self.exports[export] = address
        self.box.export_code(address, self.name, export)
        self.box.api_at[address] = (self.name, export)

    def __getitem__(self, key):
        return getattr(self, key)  # unpack_win32io reads modules of both emulators.

    def __contains__(self, key):
        return hasattr(self, key)

    def resolve(self, export):
        if export not in self.exports:
            if self.next_slot >= self.slots:
                return 0
            self._bind(export, self.next_slot)
            self.next_slot += 1
        return self.exports[export]


class Sandbox32(NativeCalls, Windows, Desktop, WindowsCOM, WindowsBasics, EntryWatch, CRuntime, SystemText, Decoders, Resources,
                DroppedFiles, VirtualMemory, ProcessModel):
    USER_END = HIGHEST
    PTR, PROLOGUE = 4, PROLOGUE_X86
    ldr_count = 0
    CURRENT_THREAD = 0xFFFFFFFE
    NO_WINDOW = 0
    ENVIRONMENT = {**ENVIRONMENT, "PROCESSOR_ARCHITECTURE": "x86", "PROCESSOR_ARCHITEW6432": "AMD64",
                   "ProgramFiles": "C:\\Program Files (x86)"}
    TEB, PEB, LDR, PARAMS = 0x7EFDD000, 0x7EFDE000, 0x7EFE0000, 0x7EFE8000
    TEB64, PEB64 = 0x7EFDB000, 0x7EFDF000  # What a 32-bit process sees of its 64-bit side under WOW64.
    KUSER = 0x7FFE0000
    HEAP, HEAP_SIZE = 0x02800000, 0x02000000
    STACK_SIZE = 0x00100000

    def __init__(self, data, pe, start, export_names):
        import unicorn
        from unicorn import x86_const
        self.uc, self.x86 = unicorn, x86_const
        self.SP = x86_const.UC_X86_REG_ESP
        self.data, self.pe, self.start, self.filename = data, pe, start, start.name
        self.environment, _ = start.windows_state(self.ENVIRONMENT, REGISTRY)
        self.mu = new_guest(unicorn.UC_MODE_32)
        self.base = pe.image_base & DWORD
        self.size = _align_up(pe.image_size)
        if self.size > 128 * 1024 * 1024 or self.base + self.size > HIGHEST or self.base < 0x10000 or self.base & 0xFFFF:
            raise FormatError("PE32 virtual image exceeds Unicorn emulation limit")
        self.end = self.base + self.size
        self.log = BackendLog()
        self.api_at = {}
        self.modules = {}
        self._init_memory()
        self.dyn_exec = []
        self.anti_checks = []
        self.unmodeled = {}
        self.api_calls = 0
        self.tick = 13247519  # Milliseconds since the start of Windows, a working morning.
        self.next_handle = 0x100
        self.stopped = False
        self.model_errors = {}
        self.finished = None
        self.fault = None
        self.interrupt = None
        self.dispatches = []
        self.exceptions = 0
        self.debug_registers, self.breakpoints, self.stepped_over = (0,) * 6, [], None
        self.vectored, self.continuing = [], []
        self.top_filter = 0
        self._init_desktop()
        self._init_basics()
        self._init_com()
        self._init_runtime()
        self._init_resources()
        self._init_ui()
        self.tracing = None
        self._layout()
        self._load_image()
        self._system(export_names)
        self.network = unpack_network.NetworkCapture(self.mu, 32)
        self.win32 = unpack_win32io.Win32IO(self.mu, 4, start, self.base, self.modules)
        self.win32.expand = self._expand
        self.crypto = CryptoApi(self.mu, 4, self.win32, self._text, self.log.append)
        self.win32.clock = lambda: self.tick
        self._init_processes()
        self._init_decoders()
        self._init_files()
        self.win32.console = pe.subsystem == 3
        self._bind_imports()
        self.initial = bytes(self.mu.mem_read(self.base, self.size))
        self._watchers()

    # Memory and loader state

    def _layout(self):
        self.stack_base = 0x00100000 if self.base >= 0x00200000 or self.end <= 0x00100000 else _align_up(self.end, 0x10000)
        self.stack_top = self.stack_base + self.STACK_SIZE
        self.heap_base = self._free_range(self.HEAP_SIZE, self.HEAP)
        self.heap_cursor = self.heap_base + 0x10000
        self.vm_cursor = self._free_range(0x10000000, 0x20000000)
        self.dll_cursor = 0x74000000
        mu = self.mu
        mu.mem_map(self.base, self.size)
        mu.mem_map(self.stack_base, self.STACK_SIZE)
        mu.mem_map(self.TEB64, 0x22000)
        mu.mem_map(self.KUSER, 0x2000)
        mu.mem_map(self.heap_base, self.HEAP_SIZE)
        self.protections = {}

    def _load_image(self):
        pe, data, mu = self.pe, self.data, self.mu
        mu.mem_write(self.base, data[:min(len(data), self.size, pe.headers_size)])
        for section in pe.sections:
            size = min(section.raw_size, self.size - section.rva)
            if section.virtual_size:
                size = min(size, _align_up(section.virtual_size))
            if size > 0:
                mu.mem_write(self.base + section.rva, data[section.raw_offset:section.raw_offset + size])
        self._protect(self.base, min(_align_up(pe.headers_size), self.size), 0x02)
        for section in pe.sections:
            if section.rva < pe.headers_size:
                continue
            size = min(_align_up(max(section.virtual_size, 1)), self.size - section.rva)
            if size > 0 and not section.rva & 0xFFF:
                self._protect(self.base + section.rva, size, 0x40 if section.flags & 0x80000000 else 0x20)

    def _protect(self, address, size, protect):
        """Apply a PAGE_* value. Pages stay executable because 32-bit programs may run without DEP."""
        uc = self.uc
        kind = protect & 0xFF
        rights = uc.UC_PROT_NONE if kind in (0, 0x01) else uc.UC_PROT_READ | uc.UC_PROT_EXEC
        if kind in (0x04, 0x08, 0x40, 0x80):
            rights |= uc.UC_PROT_WRITE
        if protect & 0x100:
            rights = uc.UC_PROT_NONE
        start = address & ~0xFFF
        size = _align_up(address + size) - start
        self.mu.mem_protect(start, size, rights)
        for page in range(start, start + size, PAGE):
            self.protections[page] = protect

    def _u32(self, address):
        return struct.unpack("<I", self.mu.mem_read(address, 4))[0]

    def _w32(self, address, *values):
        self.mu.mem_write(address, struct.pack(f"<{len(values)}I", *(v & DWORD for v in values)))

    def _unicode(self, address, text):
        """Write a wide string and return its UNICODE_STRING bytes."""
        raw = text.encode("utf-16le")
        self.mu.mem_write(address, raw + b"\0\0")
        return struct.pack("<HHI", len(raw), len(raw) + 2, address)

    def table_for(self, name):
        return api_table().get(name) or api_table().get(name.lower()) or {}

    def export_code(self, address, dll, export):
        """Give the few exports that are data, or that call back into the program, real contents."""
        ssn = self.service_numbers.get(export[2:]) if dll.lower() == "ntdll.dll" and export[:2] in ("Nt", "Zw") else None
        if ssn is not None:
            count = argument_count(dll, export)
            tail = b"\xc2" + struct.pack("<H", count * 4) if count else b"\xc3"
            stub = b"\xb8" + struct.pack("<I", ssn) + b"\xba" + struct.pack("<I", self.wow64_gate) + b"\xff\xd2" + tail
            self.mu.mem_write(address, stub.ljust(Module.SLOT, b"\x90"))
        elif export in ("_initterm", "_initterm_e"):
            self.mu.mem_write(address, b"\xe9" + struct.pack("<i", self.INITTERM_VA - address - 5))
        elif export in SCOPE_EXPORTS:
            self.mu.mem_write(address, b"\xe9" + struct.pack("<i", self.SCOPES_VA + SCOPE_EXPORTS[export] - address - 5))
        elif export in ("_acmdln", "_wcmdln"):
            self._w32(address, self.api_GetCommandLine(None, export == "_wcmdln"), 0, 0, 0)
        elif export in BREAKPOINT_EXPORTS:
            self.mu.mem_write(address, BREAKPOINT_CODE)
        elif export in ("_iob", "__initenv", "_environ", "_fmode", "_commode", "_adjust_fdiv"):
            self._w32(address, 0, 0, 0, 0)
        elif export == "__mb_cur_max":
            self._w32(address, 1)
        elif export in ("_pctype", "_pwctype"):
            self._w32(address, self.crt_pctype_func(None))

    def _system(self, export_names):
        from unpack_unicorn import WIN10_19045_SSNS

        self.service_numbers = {name: number | WOW64_GROUPS.get(number, 0) << 16 for name, number in WIN10_19045_SSNS.items()}
        self.service_names = {number: "Nt" + name for name, number in self.service_numbers.items()}
        self.wow64_gate = self.PARAMS + 0x7300
        self.mu.mem_write(self.wow64_gate, b"\xc3")
        mu = self.mu
        self.command_line = self.start.command
        self.INITTERM_VA = self.PARAMS + 0x6000
        mu.mem_write(self.INITTERM_VA, INITTERM)
        self.RETURN_VA = self.INITTERM_VA + 0x80
        mu.mem_write(self.RETURN_VA, b"\x58\xc3")  # pop eax; ret: return a value that waits on the stack.
        self.DROP_VA = self.RETURN_VA + 0x10
        mu.mem_write(self.DROP_VA, b"\x83\xc4\x10\xc3")  # add esp, 16; ret: go on after a handler, which leaves its arguments.
        self.SCOPES_VA = self.INITTERM_VA + 0x100
        # Read the imports from the loaded image. Compact headers can place descriptors past the raw data.
        imports = _parse_import_dlls_32(bytes(mu.mem_read(self.base, self.size)), _Mapped(self.size))
        self.imports = imports
        # A stub that walks export tables itself resolves ordinals from them as well.
        self.ordinals = 512
        for name in CORE_DLLS:
            self._load_module(name, export_names.get(name.lower(), ()))
        for name, info in imports.items():
            self._load_module(info["name"], info["funcs"])
        mu.mem_write(self.SCOPES_VA, SCOPES + struct.pack("<I", self.modules["ntdll.dll"].resolve("RtlUnwind")))
        kernel = self.modules["kernel32.dll"]
        # Return addresses that stand for system code. The first is the caller of the entry point.
        self.exit_stub = kernel.resolve("BaseThreadInitThunk") + 0x18 & ~0xF
        kernel.next_slot += 4
        self.seh_return = self.exit_stub + 0x10
        self.filter_return = self.exit_stub + 0x20
        self.call_return = self.exit_stub + 0x30  # Where guest code that a model has called comes back.
        mu.mem_write(self.exit_stub, b"\x90" * 0x40)

        mu.mem_write(self.heap_base + 0x40, struct.pack("<II", 2, 0))
        final_handler = self.final_handler = self.modules["ntdll.dll"].resolve("_except_handler4_common")
        registration = self.stack_top - 0x20
        self._w32(registration, DWORD, final_handler)
        self._w32(self.TEB, registration, self.stack_top, self.stack_base)
        self._w32(self.TEB + 0x18, self.TEB)
        self._w32(self.TEB + 0x20, unpack_win32io.PROCESS_ID, unpack_win32io.THREAD_ID)
        self._w32(self.TEB + 0x30, self.PEB)
        self._w32(self.TEB + 0xC0, self.wow64_gate)
        self._w32(self.PEB + 0x08, self.base, self.LDR, self.PARAMS, 0, self.heap_base)
        self._w32(self.PEB + 0x64, PROCESSORS, 0)  # NumberOfProcessors, NtGlobalFlag
        self._w32(self.PEB + 0x90, self.heap_base)
        mu.mem_write(self.PEB + 0xA4, struct.pack("<IIHHI", *unpack_win32io.OS_VERSION, 0, 2))
        mu.mem_write(self.TEB64 + 0x30, struct.pack("<Q", self.TEB64))
        mu.mem_write(self.TEB64 + 0x40, struct.pack("<QQ", unpack_win32io.PROCESS_ID, unpack_win32io.THREAD_ID))
        mu.mem_write(self.TEB64 + 0x60, struct.pack("<Q", self.PEB64))
        mu.mem_write(self.PEB64 + 0x10, struct.pack("<Q", self.base))
        strings = self.PARAMS + 0x400
        self._w32(self.PARAMS, 0x1000, 0x1000, 1)
        mu.mem_write(self.PARAMS + 0x38, self._unicode(strings, self.start.program[:260]))
        mu.mem_write(self.PARAMS + 0x40, self._unicode(strings + 0x400, self.command_line[:MAX_COMMAND_LINE]))
        self._module_list()

    def _module_list(self):
        """PEB_LDR_DATA with the three module lists, so stubs can locate DLLs without GetModuleHandle."""
        self._w32(self.LDR, 0x30, 1)
        for head in (self.LDR + 0x0C, self.LDR + 0x14, self.LDR + 0x1C):
            self._w32(head, head, head)
        self.ldr_count = 0
        self._ldr_add(self.base, self.pe.entry_rva + self.base, self.size, self.filename)
        for module in list(self.modules.values()):
            self._ldr_add(module.base, 0, module.size, module.name)

    def _ldr_add(self, base, entry, size, name):
        """Link one module at the end of the lists, so what the program changed in them stays."""
        if self.ldr_count >= 48:
            return
        cursor = self.LDR + 0x40 + 0x120 * self.ldr_count
        self.ldr_count += 1
        text = cursor + 0x60
        full = (self.start.program if base == self.base else unpack_win32io.SYSTEM_DIR + "\\" + name)[:90]
        self._w32(cursor + 0x18, base, entry, size)
        full_name = self._unicode(text, full)
        tail = full.rsplit("\\", 1)[-1]
        offset = (len(full) - len(tail)) * 2
        base_name = struct.pack("<HHI", len(tail) * 2, len(tail) * 2 + 2, text + offset)
        self.mu.mem_write(cursor + 0x24, full_name + base_name)
        for index, head in enumerate((self.LDR + 0x0C, self.LDR + 0x14, self.LDR + 0x1C)):
            if index == 2 and base == self.base:
                continue  # The program itself is not in the initialization list.
            link, last = cursor + index * 8, self._u32(head + 4)
            try:
                self._w32(last, link)
            except self.uc.UcError:
                continue  # The program broke this list.
            self._w32(link, head, last)
            self._w32(head + 4, link)

    def _load_module(self, name, names=()):
        key = name.lower()
        if key not in self.modules:
            exports = {n for n in set(self.table_for(name)) | set(names)
                       if not n.startswith("__ord_") and is_exported(name, n, False)}
            self.modules[key] = Module(self, name, exports, self.ordinals)
            if self.ldr_count:
                module = self.modules[key]
                self._ldr_add(module.base, 0, module.size, module.name)
        return self.modules[key]

    def _bind_imports(self):
        for name, info in self.imports.items():
            module = self.modules[name]
            for rva, export in info["iat_rvas"]:
                if rva + 4 <= self.size:
                    self._w32(self.base + rva, module.resolve(export))

    # Entry point detection

    def _watchers(self):
        uc, mu = self.uc, self.mu
        self.entry = self.base + self.pe.entry_rva
        low, high = 0x74000000, 0x7EFD0000
        mu.hook_add(uc.UC_HOOK_CODE, self._on_system_code, begin=low, end=high)
        mu.hook_add(uc.UC_HOOK_CODE, self._on_system_code, begin=self.wow64_gate, end=self.wow64_gate)
        mu.hook_add(uc.UC_HOOK_INTR, self._on_interrupt)
        mu.hook_add(uc.UC_HOOK_MEM_INVALID, self._on_invalid)
        hook_cpu(self)
        self.KEPT_REGISTERS = (self.x86.UC_X86_REG_EBP, self.x86.UC_X86_REG_EBX, self.x86.UC_X86_REG_EDI, self.x86.UC_X86_REG_ESI)
        self.CLOCK_REGISTERS = self.x86.UC_X86_REG_EAX, self.x86.UC_X86_REG_EDX, self.x86.UC_X86_REG_EIP
        self._watch_clock(self.base, self.initial)
        self._init_watch()

    def _on_dynamic_code(self, mu, address, size, base):
        if self.tracing is not None:
            return
        self._unwatch_block(base)
        base, size = self._execution_span(base, address)
        if len(self.dyn_exec) < 16 and address not in self.dyn_exec:
            self.dyn_exec.append(address)
            self._watch_clock(base, self._bytes(base, min(size, MAX_CLOCK_SCAN)))
            self.log.append(f"Dynamic exec @ {address:#x}")
        if self.program_started(address, base, size):
            mu.emu_stop()

    def system_modules(self):
        return ((module.base, module.size) for module in self.modules.values())

    # CPU events

    def _on_interrupt(self, mu, number, user):
        self.interrupt = number
        mu.emu_stop()

    def _on_invalid(self, mu, access, address, size, value, user):
        self.fault = (access, address & DWORD)
        return False

    def _check(self, label):
        if label not in self.anti_checks:
            self.anti_checks.append(label)

    def _arm_breakpoints(self, registers, resume=None):
        """Apply DR0-DR3, DR6 and DR7. Only execution breakpoints matter to the stubs that use them."""
        # The CPU sets the resume flag, so the interrupted instruction itself runs.
        self.stepped_over = resume if resume in registers[:4] else None
        if registers == self.debug_registers:
            return
        self.debug_registers = registers
        for handle in self.breakpoints:
            self.mu.hook_del(handle)
        control = registers[5]
        self.breakpoints = [self.mu.hook_add(self.uc.UC_HOOK_CODE, self._on_breakpoint, index, registers[index],
                                             registers[index])
                            for index in range(4) if control >> 2 * index & 3 and not control >> 16 + 4 * index & 3]

    def _on_breakpoint(self, mu, address, size, index):
        if self.tracing is not None or self.interrupt is not None:
            return
        if address == self.stepped_over:
            self.stepped_over = None
            return
        self._check("hardware breakpoint")
        dr = self.debug_registers
        self.debug_registers = (*dr[:4], 0xFFFF0FF0 | 1 << index, dr[5])
        self.interrupt = 1
        mu.emu_stop()

    # Structured exception handling

    def _context_registers(self):
        x86 = self.x86
        return ((0x9C, x86.UC_X86_REG_EDI), (0xA0, x86.UC_X86_REG_ESI), (0xA4, x86.UC_X86_REG_EBX),
                (0xA8, x86.UC_X86_REG_EDX), (0xAC, x86.UC_X86_REG_ECX), (0xB0, x86.UC_X86_REG_EAX),
                (0xB4, x86.UC_X86_REG_EBP), (0xB8, x86.UC_X86_REG_EIP), (0xC0, x86.UC_X86_REG_EFLAGS),
                (0xC4, x86.UC_X86_REG_ESP))

    def _raise(self, code, address, params=(), eip=None, flags=0):
        """Start dispatching an exception. Returns the address of the first handler, or None."""
        x86, mu = self.x86, self.mu
        self.exceptions += 1
        if self.exceptions > MAX_EXCEPTIONS:
            self.log.append("Exception limit reached")
            return None
        esp = mu.reg_read(x86.UC_X86_REG_ESP)
        context = bytearray(0x2CC)
        struct.pack_into("<I", context, 0, 0x1007F)
        struct.pack_into("<6I", context, 4, *self.debug_registers)
        struct.pack_into("<4I", context, 0x8C, 0, 0x2B, 0x23, 0x23)  # GS, FS, ES, DS as WOW64 reports them
        for offset, register in self._context_registers():
            struct.pack_into("<I", context, offset, mu.reg_read(register) & DWORD)
        if eip is not None:
            struct.pack_into("<I", context, 0xB8, eip)
        struct.pack_into("<I", context, 0xBC, 0x23)
        struct.pack_into("<I", context, 0xC8, 0x2B)
        eflags = struct.unpack_from("<I", context, 0xC0)[0] & ~0x100
        struct.pack_into("<I", context, 0xC0, eflags)
        context_va = (esp - 0x2CC - 0x40) & ~0xF
        record_va = context_va - 0x60
        try:
            mu.mem_read(record_va - 0x100, 0x100)
            mu.mem_write(context_va, bytes(context))
            self._w32(record_va, code, flags, 0, address, len(params), *params)
        except self.uc.UcError:
            self.log.append(f"Unhandled exception {code:#x} at {address:#x}: no usable stack")
            return None  # No usable stack: Windows would end the process.
        mu.reg_write(x86.UC_X86_REG_EFLAGS, eflags)
        if self.exceptions <= 64:
            self.log.append(f"Exception {code:#x} at {address:#x} {' '.join(f'{p:#x}' for p in params)}".rstrip())
        state = {"context": context_va, "record": record_va, "vectored": list(self.vectored),
                 "head": self._u32(self.TEB), "frame": self._u32(self.TEB), "va": address, "code": code}
        self.dispatches = self.dispatches[-15:] + [state]
        return self._next_handler(state)

    def _call_filter(self, state, kind, routine):
        """Call a vectored handler or the top level filter. Both take one pointer to EXCEPTION_POINTERS."""
        base = state["record"] - 0x40
        state["kind"] = kind
        self._w32(base, state["record"], state["context"])
        self._w32(base - 8, self.filter_return, base)
        self.mu.reg_write(self.x86.UC_X86_REG_ESP, base - 8)
        return routine

    def _next_handler(self, state):
        x86, mu = self.x86, self.mu
        base = state["record"] - 0x40
        if state["vectored"]:
            return self._call_filter(state, "vectored", state["vectored"].pop(0))
        frame = state["frame"]
        if frame == DWORD or frame & 3 or not self.stack_base <= frame < self.stack_top - 8:
            return None
        following, handler = struct.unpack("<II", mu.mem_read(frame, 8))
        if handler == self.final_handler and following == DWORD:
            # The end of the thread's own chain, where Windows asks the filter of the whole process.
            return self._call_filter(state, "top", self.top_filter) if self.top_filter else None
        state.update(kind="frame", current=frame, frame=following)
        # ntdll registers its own frame while a handler runs, then calls it with four arguments.
        guard = base - 0x10
        self._w32(guard, state["head"], self.seh_return, state["current"])
        self._w32(self.TEB, guard)
        self._w32(guard - 0x14, self.seh_return, state["record"], state["current"], state["context"], guard - 0x20)
        mu.reg_write(x86.UC_X86_REG_ESP, guard - 0x14)
        mu.reg_write(x86.UC_X86_REG_EBP, guard + 0x20)
        for name in ("EAX", "EBX", "ESI", "EDI"):  # ntdll clears these before it calls a handler.
            mu.reg_write(getattr(x86, f"UC_X86_REG_{name}"), 0)
        return handler

    def _handler_returned(self):
        """A handler returned. Resume the interrupted code or ask the next handler."""
        if not self.dispatches:
            return None
        state = self.dispatches[-1]
        result = self.mu.reg_read(self.x86.UC_X86_REG_EAX) & DWORD
        resume = result == 0 if state["kind"] == "frame" else result == DWORD
        if state["kind"] == "frame":
            self._w32(self.TEB, state["head"])
        if state["kind"] == "continue" or resume:
            # Continue handlers see the context that the program goes on with, until one of them ends the search.
            left = state.setdefault("continuing", list(self.continuing))
            if left and not (state["kind"] == "continue" and resume):
                return self._call_filter(state, "continue", left.pop(0))
            self.dispatches.pop()
            return self._load_context(state["context"], state)
        if state["kind"] == "top":
            if result == 1:  # EXCEPTION_EXECUTE_HANDLER ends the process with the code of the exception.
                self.api_ExitProcess([state["code"]])
            return None
        if state["kind"] == "frame" and result != 1:
            return None
        return self._next_handler(state)

    def _load_context(self, address, state=None):
        context = bytes(self.mu.mem_read(address, 0x2CC))
        for offset, register in self._context_registers():
            self.mu.reg_write(register, struct.unpack_from("<I", context, offset)[0])
        resume = struct.unpack_from("<I", context, 0xB8)[0]
        self._arm_breakpoints(struct.unpack_from("<6I", context, 4), resume)
        if self.exceptions <= 64:
            self.log.append(f"Resume at {resume:#x}")
        return resume

    # Windows APIs

    def _com_trampoline(self, name):
        base = 0x73F00000
        if not self.com_traps:
            self.mu.mem_map(base, TRAMPOLINE_SIZE)
            self.mu.mem_write(base, Module.STUB * len(TRAMPOLINES))
            self.mu.hook_add(self.uc.UC_HOOK_CODE, self._on_system_code, begin=base, end=base + TRAMPOLINE_SIZE - 1)
            self.com_traps.update((base + offset, ("COM", method)) for method, offset in TRAMPOLINES.items())
        return base + TRAMPOLINES[name]

    def _on_system_code(self, mu, address, size, user):
        if address in (self.exit_stub, self.seh_return, self.filter_return):
            self.finished = address
            mu.emu_stop()
            return
        if self.tracing is not None and address in self.api_at:
            self.tracing.append(address)  # Exported variables such as _acmdln have no trap.
            mu.emu_stop()
            return
        if address == self.call_return:
            self._resume_call()
            return
        x86 = self.x86
        service = address == self.wow64_gate
        if service:
            esp = mu.reg_read(x86.UC_X86_REG_ESP)
            name = self.service_names.get(mu.reg_read(x86.UC_X86_REG_EAX))
            if name is None:
                mu.reg_write(x86.UC_X86_REG_EAX, 0xC000001C)
                mu.reg_write(x86.UC_X86_REG_ESP, esp + 4)
                mu.reg_write(x86.UC_X86_REG_EIP, self._u32(esp))
                return
            dll = "ntdll.dll"
            resume = self._u32(esp)
            esp += 4
        else:
            hit = self.api_at.get(address - Module.TRAP) or self.com_traps.get(address - Module.TRAP)
            if hit is None or self._overwritten(address, 6):
                return
            if self.tracing is not None:
                self.tracing.append(address - Module.TRAP)
                mu.emu_stop()
                return
            dll, name = hit[0], ordinal_name(*hit)
            esp = mu.reg_read(x86.UC_X86_REG_ESP)
        self.api_calls += 1
        count = METHODS[name].slots32 if dll == "COM" else argument_count(dll, name)
        try:
            words = struct.unpack(f"<{max(count, 6) + 1}I", mu.mem_read(esp, 4 * (max(count, 6) + 1)))
        except self.uc.UcError:
            mu.emu_stop()
            return
        caller, args = words[0], list(words[1:])
        self.after = (resume, esp) if service else (caller, esp + 4 + count * 4)
        self.frame, self.api_site = esp, address
        try:
            self._count_call(name, caller, args[0])
            result = self._call(dll, name, args, caller)
        except Exception as exc:
            result = 0
            if isinstance(exc, self.uc.UcError) and exc.errno == self.uc.UC_ERR_NOMEM:
                self.win32.last_error = 8
                result = 0xC0000017 if name.startswith(("Nt", "Zw", "Ldr")) else 0
            else:
                self._model_failed(name, exc)
                if isinstance(exc, self.uc.UcError):
                    self.win32.last_error = 998
                    if name.startswith(("Nt", "Zw")):
                        result = 0xC0000005
        if self.log.allows((dll, name, caller)):
            shown = " ".join(f"{a:x}" for a in args[:count])
            if name.startswith(("LoadLibrary", "GetModuleHandle")) and args[0]:
                shown = repr(self._text(args[0], name.endswith("W"), 260))
            self.log.line(f"API32 #{self.api_calls}: {dll}!{name}({shown}) from {caller:#x} -> "
                          f"{hex(result & DWORD) if isinstance(result, int) else 'transfer'}")
        if name in STARTUP_APIS and self.candidates:
            self._started(name, caller)
        if isinstance(result, GeneratorType):
            self._drive(result, (caller, esp + 4 + count * 4, esp, address), None)
            return
        if isinstance(result, Again):
            self._repeat_later(result, esp, address)
            return
        if result is None or self.stopped:
            return
        self._show_error()
        mu.reg_write(x86.UC_X86_REG_EAX, result & DWORD)
        mu.reg_write(x86.UC_X86_REG_ESP, self.after[1])
        mu.reg_write(x86.UC_X86_REG_EIP, self.after[0])
        if not self.yielded and (not self.counted or self.api_calls - self.turn_calls >= TURN_CALLS) and self._busy():
            self.yielded = self.counted  # With a new thread around, this one first has to continue in counted steps.
            mu.emu_stop()

    def _call(self, dll, name, a, caller):
        if dll == "COM":
            return self._com_call(name, a)
        for model in (lambda: self.network.handle(dll, name, a, caller), lambda: self.crypto.handle(name, a)):
            result = model()
            if result is not None:
                return result
        local = self._local_library_call(name, a)
        if local is not None:
            base, calls = local
            if calls:
                self._invoke_all(calls, base)
                return None
            return base
        if self._callback(name, a):
            return None
        result = self.crt(dll, name, a)
        if result is not None or self.stopped:
            return result
        method = getattr(self, "api_" + name, None)
        if method is None and name[-1:] in "AW":
            method = getattr(self, "api_" + name[:-1], None)
            if method is not None:
                return method(a, name.endswith("W"))
        if method is not None:
            return method(a)
        if name in unpack_win32io.NARGS:
            return self.win32.handle(name, a[:argument_count(dll, name)])
        if name.startswith(("Nt", "Zw")) and hasattr(self, "nt_" + name[2:]):
            return getattr(self, "nt_" + name[2:])(a)
        if name in FIXED_RESULTS:
            return FIXED_RESULTS[name]
        key = f"{dll}!{name}"
        if key in self.unmodeled or len(self.unmodeled) < 256:
            self.unmodeled[key] = self.unmodeled.get(key, 0) + 1
        return self._unknown_answer(dll, name)

    # Models that call guest code are generators. site is (caller, stack after the call, stack at the call, entry).

    def _repeat_later(self, again, esp, entry):
        """Let the call run again, from its own entry with its own arguments, after a while."""
        self.mu.reg_write(self.x86.UC_X86_REG_ESP, esp)
        self.mu.reg_write(self.x86.UC_X86_REG_EIP, entry)
        self._pause(self._new_wait(milliseconds=again.milliseconds))

    def _drive(self, model, site, value):
        caller, after, esp, entry = site
        try:
            routine, arguments = model.send(value)
        except StopIteration as stop:
            if isinstance(stop.value, Again):
                self._repeat_later(stop.value, esp, entry)
                return
            result = stop.value or 0
        except Exception as exc:
            self._model_failed("callback model", exc)
            result = 0
        else:
            frames = self._this_thread().setdefault("frames", [])
            if len(frames) < MAX_NESTED_CALLS:
                frames.append((model, site))
                self.counted = self.counted or self._busy()
                self._go(routine, esp - 16, [self.call_return, *arguments])  # The call's own arguments stay.
                return
            result = 0
        self._show_error()
        self.mu.reg_write(self.x86.UC_X86_REG_EAX, result & DWORD)
        self.mu.reg_write(self.x86.UC_X86_REG_ESP, after)
        self.mu.reg_write(self.x86.UC_X86_REG_EIP, caller)

    def _resume_call(self):
        """Guest code returned to a model. An exception may have skipped calls above this one."""
        esp = self.mu.reg_read(self.x86.UC_X86_REG_ESP)
        frames = self._this_thread().get("frames", [])
        while frames:
            model, site = frames.pop()
            if 0 <= site[2] - 16 - esp <= 64:  # A cdecl routine leaves its arguments.
                self.frame, self.api_site, self.after = site[2], site[3], (site[0], site[1])
                self._drive(model, site, self.mu.reg_read(self.x86.UC_X86_REG_EAX))
                return
        self.mu.emu_stop()

    def _call_key(self):
        return self._tid(), self.frame

    def _thread_ids(self):
        return [thread["id"] for thread in self.threads if thread["state"] != "done"]

    # What the shared loader models need from an emulator

    _rp, _wp = _u32, _w32

    def _parameter(self, index):
        return self._u32(self.frame + 4 + 4 * index)

    def _command_line(self, wide):
        return self.api_GetCommandLine(None, wide)

    def _module_address(self, dll, name):
        return self.modules[dll].resolve(name)

    def _system_header(self):
        return self.modules["kernel32.dll"].header

    def _quit(self, code):
        return self.api_ExitProcess([code])

    def known_apis(self):
        return self.api_at

    def _loaded_modules(self):
        return [(module.base, module.size, module.name) for module in self.modules.values()] + [
            (item["base"], item["size"], ntpath.basename(item["path"])) for item in self.local_dlls.values()]

    def _system_files(self):
        return (name for name in api_table() if name.endswith(".dll"))

    def _open_existing(self, path):
        data = self.data if self.win32.is_program(path) else self._system_file(path)
        return self._add_file(data, path) if data is not None else self.win32.fail(2)

    def _system_file(self, path):
        """The contents of a DLL in the system folder, or None. Its sections have the same place in the file as in memory."""
        folder, name = ntpath.split(self.win32.full_path(path).lower())
        place = folder in SYSTEM_FOLDERS and self._system_dll(name)
        return bytes(self.mu.mem_read(*place)) if place else None

    def _system_dll(self, name):
        """The address and size of a DLL that comes with Windows, or None."""
        name = "KERNELBASE.dll" if name == "kernelbase.dll" else name
        if name not in api_table():
            return None
        module = self._load_module(name)
        return module.base, module.size

    def _add_file(self, data, name):
        handle = self._handle()
        self.win32.files[handle] = {"data": data, "pos": 0, "name": name}
        return handle

    def _text(self, address, wide, limit=1024):
        return (_read_wstr if wide else _read_cstr)(self.mu, address, limit)

    def _handle(self):
        self.next_handle += 4
        return self.next_handle

    def _place(self, size):
        reused = self._reuse_heap(size)
        if reused:
            return reused
        if self.heap_cursor + size > self.heap_base + self.HEAP_SIZE:
            return self._allocate(size)
        address, self.heap_cursor = self.heap_cursor, self.heap_cursor + size + 16
        return address

    def _open_module(self, name, load):
        key = name.lower()
        local = next((item["base"] for item in self.local_dlls.values() if ntpath.basename(item["path"]).lower() == key), None)
        if local:
            return local
        if key not in self.modules and (not load or len(self.modules) >= MAX_MODULES):
            return 0
        return self._load_module(name).base

    def _export(self, base, name):
        local = self._local_export(base, name)
        if local is not None:
            return local
        module = next((module for module in self.modules.values() if module.base == base), None)
        if module is None:
            return None
        return module.resolve(name) if is_exported(module.name, name, False) else 0

    _dll_imports = staticmethod(_parse_import_dlls_32)

    def _dll_import_address(self, dll, name):
        return self._load_module(dll, (name,)).resolve(name)

    def _watch_block(self, base, size):
        return self.mu.hook_add(self.uc.UC_HOOK_CODE, self._on_dynamic_code, base, begin=base, end=base + size - 1)

    def _forget_block(self, base, size):
        for page in range(base, base + size, PAGE):
            self.protections.pop(page, None)

    def _mapped_region(self, page, reach):
        found = next(((start, last + 1) for start, last, _ in self.mu.mem_regions() if start <= page <= last), None)
        if found is None:
            return None
        owned = ((self.base, self.size), *self.system_modules())
        image = next(((base, base + size) for base, size in owned if base <= page < base + size), None)
        block = self._block(page)
        base, limit = image or ((block.base, block.base + block.size) if block else found)
        usual = 0x20 if image else 0x04
        protect, end = self.protections.get(page, usual), page + PAGE
        while end < min(limit, reach) and self.protections.get(end, usual) == protect:
            end += PAGE
        return base, 0x80 if image else 0x04, end, protect, 0x1000000 if image else 0x20000

    def api_IsDebuggerPresent(self, a):
        self._check("IsDebuggerPresent")
        return 0

    def api_CheckRemoteDebuggerPresent(self, a):
        self._check("CheckRemoteDebuggerPresent")
        if a[1]:
            self._w32(a[1], 0)
        return 1

    def nt_Continue(self, a):
        self.mu.reg_write(self.x86.UC_X86_REG_EIP, self._load_context(a[0]))
        if self.dispatches:
            self._w32(self.TEB, self.dispatches.pop()["head"])

    def api_GetTickCount64(self, a):
        value = super().api_GetTickCount64(a)
        self.mu.reg_write(self.x86.UC_X86_REG_EDX, value >> 32)
        return value

    def api_GetCommandLine(self, a, wide):
        address = self.PARAMS + 0xC00 + (0x800 if wide else 0)
        self.mu.mem_write(address, unpack_win32io._encoded(self.command_line, wide) + b"\0\0")
        return address

    def api_AddVectoredExceptionHandler(self, a):
        self.vectored.insert(0 if a[0] else len(self.vectored), a[1])
        return a[1]

    api_RtlAddVectoredExceptionHandler = api_AddVectoredExceptionHandler

    def api_RemoveVectoredExceptionHandler(self, a):
        if a[0] not in self.vectored:
            return 0
        self.vectored.remove(a[0])
        return 1

    api_RtlRemoveVectoredExceptionHandler = api_RemoveVectoredExceptionHandler

    def api_AddVectoredContinueHandler(self, a):
        self.continuing.insert(0 if a[0] else len(self.continuing), a[1])
        return a[1]

    api_RtlAddVectoredContinueHandler = api_AddVectoredContinueHandler

    def api_RemoveVectoredContinueHandler(self, a):
        if a[0] not in self.continuing:
            return 0
        self.continuing.remove(a[0])
        return 1

    api_RtlRemoveVectoredContinueHandler = api_RemoveVectoredContinueHandler

    def api_SetUnhandledExceptionFilter(self, a):
        previous, self.top_filter = self.top_filter, a[0]
        return previous

    def api_RaiseException(self, a):
        count = min(a[2], 15) if a[3] else 0
        params = struct.unpack(f"<{count}I", self.mu.mem_read(a[3], count * 4))
        caller, esp = self.after
        self.mu.reg_write(self.x86.UC_X86_REG_ESP, esp)
        handler = self._raise(a[0], caller, params, eip=caller, flags=a[1] & 1)
        if handler is None:
            self.ended = "crash"
            self.stopped = True
            self.mu.emu_stop()
            return None
        self.mu.reg_write(self.x86.UC_X86_REG_EIP, handler)

    def crt_setjmp(self, a):
        """Keep the registers in the layout of _JUMP_BUFFER."""
        kept = (self.mu.reg_read(register) for register in self.KEPT_REGISTERS)
        self._w32(a[0], *kept, self.after[1], self.after[0], self._u32(self.TEB))
        return 0

    crt_setjmp3 = crt_setjmp

    def crt_longjmp(self, a):
        *kept, esp, eip, frame = struct.unpack("<7I", self.mu.mem_read(a[0], 28))
        for register, value in zip(self.KEPT_REGISTERS, kept):
            self.mu.reg_write(register, value)
        self._w32(self.TEB, frame)
        self.after = eip, esp
        return a[1] or 1

    def api_RtlUnwind(self, a):
        """Leave the frames before the target. Their handlers run once more, to clean up."""
        target, _, record, result = a[:4]
        scratch = self._heap(0x340)
        context = self.dispatches.pop()["context"] if self.dispatches else scratch
        if not record:
            record = scratch + 0x2E0
            self._w32(record, 0xC0000027, 0, 0, self.after[0], 0)
        self._w32(record + 4, self._u32(record + 4) | (2 if target else 6))
        frame, words = self._u32(self.TEB), []
        while frame not in (target, DWORD) and not frame & 3 and self.stack_base <= frame < self.stack_top - 8:
            following, handler = struct.unpack("<II", self.mu.mem_read(frame, 8))
            if handler not in (self.seh_return, self.final_handler):
                words += [handler, self.DROP_VA, record, frame, context, scratch + 0x2D0]
            if following <= frame or len(words) >= 6 * MAX_UNWOUND:
                break
            frame = following
        if target:
            self._w32(self.TEB, target)
        if not words:
            return result
        self._go(words[0], self.after[1], [*words[1:], self.RETURN_VA, result, self.after[0]])

    def api_ExitProcess(self, a):
        self.log.append(f"ExitProcess({a[0]:#x})")
        self.exit_code, self.ended = a[0], "exit"
        self.stopped = True
        self.mu.emu_stop()

    api_FatalAppExitA = api_ExitProcess

    def _interlocked(self, address, change):
        value = self._u32(address)
        self._w32(address, change(value))
        return value

    def api_InterlockedIncrement(self, a):
        return self._interlocked(a[0], lambda v: v + 1) + 1

    def api_InterlockedDecrement(self, a):
        return self._interlocked(a[0], lambda v: v - 1) - 1

    def api_InterlockedExchange(self, a):
        return self._interlocked(a[0], lambda v: a[1])

    def api_InterlockedExchangeAdd(self, a):
        return self._interlocked(a[0], lambda v: v + a[1])

    def api_InterlockedCompareExchange(self, a):
        return self._interlocked(a[0], lambda v: a[1] if v == a[2] else v)

    def _store_text(self, address, text, wide):
        self.mu.mem_write(address, text.encode("utf-16le" if wide else "latin1", "replace") + bytes(2 if wide else 1))
        return address

    def api_GetSystemInfo(self, a):
        self.mu.mem_write(a[0], struct.pack("<IIIIIIIIHH", 0, 0x1000, 0x10000, 0x7FFEFFFF, ALL_PROCESSORS, PROCESSORS, 586, 0x10000,
                                                   6, REVISION))
        return 0

    def api_GetNativeSystemInfo(self, a):
        self.mu.mem_write(a[0], struct.pack("<IIIIIIIIHH", 9, 0x1000, 0x10000, 0x7FFEFFFF, ALL_PROCESSORS, PROCESSORS, 8664, 0x10000,
                                                   6, REVISION))
        return 0

    # Running

    def _start(self, address, esp):
        x86, mu = self.x86, self.mu

        def descriptor(base, limit, access, flags):
            value = (limit & 0xFFFF) | (base & 0xFFFFFF) << 16 | (access & 0xFF) << 40
            return struct.pack("<Q", value | (limit >> 16 & 0xF) << 48 | (flags & 0xF) << 52 | (base >> 24 & 0xFF) << 56)

        gdt_address, gdt = self.PARAMS + 0x7000, self.gdt
        teb_selector = 0x38 + 8 * self.threads.index(self.current)
        gdt[0x18:0x20] = descriptor(0, 0xFFFFF, 0x9A, 0xC)
        gdt[0x20:0x28] = descriptor(0, 0xFFFFF, 0x92, 0xC)
        gdt[teb_selector:teb_selector + 8] = descriptor(self.TEB, 0xFFF, 0x92, 0x4)
        mu.mem_write(gdt_address, bytes(gdt))
        mu.reg_write(x86.UC_X86_REG_GDTR, (0, gdt_address, len(gdt) - 1, 0))
        for name, selector in (("CS", 0x18), ("DS", 0x20), ("ES", 0x20), ("SS", 0x20), ("FS", teb_selector)):
            mu.reg_write(getattr(x86, f"UC_X86_REG_{name}"), selector)
        for name in ("EAX", "ECX", "EDX", "ESI", "EDI"):
            mu.reg_write(getattr(x86, f"UC_X86_REG_{name}"), address)
        mu.reg_write(x86.UC_X86_REG_EBX, self.PEB)
        mu.reg_write(x86.UC_X86_REG_ESP, esp)
        mu.reg_write(x86.UC_X86_REG_EBP, esp + 0x10)

    def _event(self):
        """Turn the reason emulation stopped into the next address, or None to give up."""
        x86, mu = self.x86, self.mu
        eip = mu.reg_read(x86.UC_X86_REG_EIP)
        if self.finished is not None:
            where, self.finished = self.finished, None
            if where != self.exit_stub:
                return self._handler_returned()
            self.ended = "returned"
            # A process lives on until its last thread ends, unless it asked to exit.
            self.exited = self.exited or self.started_program
            return None
        if self.fault is not None:
            (access, address), self.fault = self.fault, None
            uc = self.uc
            kind = (1 if access in (uc.UC_MEM_WRITE_UNMAPPED, uc.UC_MEM_WRITE_PROT) else
                    8 if access in (uc.UC_MEM_FETCH_UNMAPPED, uc.UC_MEM_FETCH_PROT) else 0)
            page = address & ~0xFFF
            if self.protections.get(page, 0) & 0x100:
                self._check("PAGE_GUARD")
                self._protect(page, 1, self.protections[page] & ~0x100)
                return self._raise(0x80000001, eip, (kind, address))
            handler = self._raise(0xC0000005, eip, (kind, address))
            if handler is None and kind == 1 and self.base <= address < self.end:
                # Nothing handles a write to the sample's own read-only section, so its flags are probably wrong.
                self.log.append(f"Made {page:#x} writable to continue")
                self._protect(page, 1, 0x40)
                return eip
            return handler
        if self.interrupt is not None:
            number, self.interrupt = self.interrupt, None
            clear_pending_exception(mu, self.uc.UC_MODE_32)
            if number in (3, 0x2D):
                self._check("INT3" if number == 3 else "INT 2D")
                address = breakpoint_pc(mu, number, eip, x86.UC_X86_REG_EAX)
                return self._raise(0x80000003, address, (0,), eip=address)
            if number == 1:
                self._check("single step")
                return self._raise(0x80000004, eip)
            code = {0: 0xC0000094, 4: 0xC0000095, 5: 0xC000008C, 6: 0xC000001D, 13: 0xC0000096}.get(number)
            if code:
                return self._raise(code, eip)
            return self._raise(0xC0000005, eip, (0, DWORD))
        return eip

    def run(self, address, deadline):
        uc, mu = self.uc, self.mu
        running = None
        while address is not None and not self.stopped:
            limit = min(deadline, self.settle or deadline)
            remaining = limit - time.monotonic()
            if remaining <= 0:
                self.ended = self._out_of_time(deadline)
                break
            self.finished = self.fault = self.interrupt = None
            # Stay in native execution while there is only one runnable thread.
            if running is not self.current:
                running, self.turn_calls = self.current, self.api_calls
            self.counted = self._busy()
            try:
                mu.emu_start(address, 0, timeout=max(20_000, int(remaining * 1_000_000)),
                             count=TURN_INSTRUCTIONS if self.counted else 0)
            except uc.UcError as exc:
                if self.stopped:
                    break
                if self.fault is None and self.interrupt is None:
                    if exc.errno == uc.UC_ERR_INSN_INVALID:
                        eip = mu.reg_read(self.x86.UC_X86_REG_EIP)
                        self.interrupt = 6
                        if bytes(mu.mem_read(eip, 1)) == b"\xf1":  # ICEBP raises a single-step exception after itself.
                            mu.reg_write(self.x86.UC_X86_REG_EIP, eip + 1)
                            self.interrupt = 1
                    elif exc.errno == uc.UC_ERR_EXCEPTION:
                        self.interrupt = 1
                    else:
                        self.log.append(f"Emulation32 exception at {mu.reg_read(self.x86.UC_X86_REG_EIP):#x}: {exc}")
                        self.ended = "crash"
                        return
            if self.stopped:
                break
            if mu.query(uc.UC_QUERY_TIMEOUT):
                self.ended = self._out_of_time(deadline)
                break
            interrupted = self.finished is None and self.fault is None and self.interrupt is None
            address = self._event()
            if self.stopped:
                break
            if address is None and self.ended != "returned" and not self.exited:
                self.ended = "crash"
            if interrupted and self.counted and self._busy():
                self.yielded = True
            running = None if self.yielded else running
            address = self._next_thread(address)
        if not self.stopped:
            eip = mu.reg_read(self.x86.UC_X86_REG_EIP)
            self.log.append(f"Emulation32 ended at {eip:#x}")

    def trace_pointer(self, address):
        """Follow a redirected import until it reaches a system API. Returns that API's address or None."""
        x86, mu = self.x86, self.mu
        state = mu.context_save()
        scratch = self.stack_base + 0x8000
        saved = bytes(mu.mem_read(scratch - 0x1000, 0x1100))
        self.tracing = []
        try:
            self._w32(scratch, self.exit_stub)
            mu.reg_write(x86.UC_X86_REG_ESP, scratch)
            mu.emu_start(address, 0, timeout=200_000, count=5000)
            # The API must see the caller's own return address, or this was not a plain redirect.
            if self.tracing and mu.reg_read(x86.UC_X86_REG_ESP) == scratch:
                return self.tracing[0]
        except self.uc.UcError:
            pass
        finally:
            self.tracing = None
            self.fault = self.interrupt = self.finished = None
            mu.mem_write(scratch - 0x1000, saved)
            mu.context_restore(state)
        return None

    def trace_exit(self, address):
        """Run a replaced import until the process ends. Returns ExitProcess when it passed on the exit code it got."""
        scratch, code = self.stack_base + 0x8000, 0x5EED
        state, self.stopped, self.settle, self.exit_code = self.mu.context_save(), False, None, None
        if self.accepted and self.accepted["image"]:
            self.mu.mem_write(self.base, self.accepted["image"])  # Earlier traces stopped halfway through a protector's code.
        self._w32(scratch, self.exit_stub, code, 0, 0)
        self.mu.reg_write(self.x86.UC_X86_REG_ESP, scratch)
        self.run(address, time.monotonic() + 2)
        self.stopped = True
        self.mu.context_restore(state)
        return self._module_address("kernel32.dll", "ExitProcess") if self.exit_code == code else None

    def execute(self, deadline):
        callbacks, program = start_calls(self.data, self.pe, self.PEB)
        requested = self.start.launch.dll_calls
        callbacks[:0] = [("DLL process attach", address - self.base, args)
                        for address, args in self._bind_local_imports(self.base, self.size, self.imports)]
        for calls in (callbacks, program):
            self.started_program = calls is program
            if calls is program:
                self._watch_sections(self.threads[0]["stack"][1] - 0xB0, callbacks)
            for label, rva, arguments in calls if not self.stopped else ():
                esp = self.entry_sp if calls is program else self.stack_top - 0xC0
                self._w32(esp, self.exit_stub, *arguments)
                self._start(self.base + rva, esp)
                self.log.append(f"{label} {self.base + rva:#x}")
                self.ended = None
                self.run(self.base + rva, deadline)
                if requested and label == "DllMain" and (
                        self.ended != "returned" or not self.mu.reg_read(self.x86.UC_X86_REG_EAX)):
                    return
                if self.stopped:
                    break
        exports = dll_export_calls(self)
        for index, (name, rva, arguments) in enumerate(exports):
            left = deadline - time.monotonic()
            if left < 1 or not requested and self.released_something():
                break
            self.log.append(f"Export {name} {self.base + rva:#x}")
            if not self._new_thread(self.base + rva, arguments):
                break
            self.exited, self.stopped, self.exports_run = True, False, index + 1
            self.run(self._next_thread(None), time.monotonic() + left / (len(exports) - index))


def run_unicorn_x86(data, pe, start, destination, timeout=60, export_names=None):
    """Emulate a packed PE32 and return its image, a rebuilt PE, the entry RVA, artifacts and details.

    The rebuilt PE is None when only payloads came out, and the entry RVA when no entry point was recognized.
    """
    started = time.monotonic()
    box = Sandbox32(data, pe, start, export_names or {})
    deadline = started + max(5, timeout)
    return recover_run(box, lambda: box.execute(deadline), destination, started, deadline)
