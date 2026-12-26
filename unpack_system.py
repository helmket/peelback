"""Small Windows services that behave the same in both emulators.

Heaps, loaded modules, counted strings, one-time initialization, interlocked lists, versions, dates, paths and
character types. Programs use most of them before their own code starts, and loaders depend on the exact answers.
A host class provides what unpack_loader and unpack_waits need and

    _place(size)               zeroed memory of this size, or 0
    _open_module(name, load)   the base of a system DLL, or 0 when it is not there
    _export(base, name)        the address of an export, 0 without it, or None when base is no system DLL
"""

import datetime
import hashlib
import ipaddress
import ntpath
import re
import struct
import unicodedata
import uuid

from unpack_cpu import ALL_PROCESSORS
from unpack_desktop import ADAPTER, HOST, VM_NAMES, VOLUME
from unpack_network import parse_inet_addr
import unpack_win32io
from unpack_win32io import (CODECS, LCID_EN_US, LOCALE_EN_US, OS_VERSION, PROCESS_ID, SPECIAL_FOLDERS, SYSTEM_DIR,
                            WINDOWS_DIR)

DWORD = 0xFFFFFFFF
NOTHING_MADE = re.compile(r"(?:Nt|Zw)(?:Create|Open|Query|Read|Enumerate|Get)")  # Their caller would use what is not there.
MAX_STRING = 0xFFFE
MAX_SAME_ANSWER = 1000
MAX_LIST = 0xFFFF
FIRST_DATE = datetime.datetime(1601, 1, 1)
SERVICES = {"ftp": 21, "smtp": 25, "http": 80, "https": 443}
URL_PARTS = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://(?:([^/?#@:]*)(?::([^/?#@]*))?@)?(\[[^\]]*\]|[^:/?#]*)(?::(\d{0,5}))?"
                       r"([^?#]*)(.*)", re.DOTALL)
DOS_ERRORS = {0: 0, 0xC0000005: 998, 0xC0000008: 6, 0xC000000D: 87, 0xC0000017: 8, 0xC0000022: 5, 0xC0000034: 2,
              0xC0000135: 126, 0xC0000139: 127}
# The buttons of message boxes by their type, and which one to press when the program does not name a default.
BUTTONS = ((1,), (1, 2), (3, 4, 5), (6, 7, 2), (6, 7), (4, 2), (2, 10, 11))
AGREE = (0, 0, 2, 0, 0, 1, 2)
FOLDER_IDS = {"f1b32785-6fba-4fcf-9d55-7b8e7f157091": 0x1C, "3eb685db-65f9-4cf6-a03a-e3ef65729f3d": 0x1A,
              "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97": 0x23, "b97d20bb-f46a-4c97-ba10-5e3608430854": 0x07,
              "b4bfcc3a-db2c-424c-b029-7fe99a87c641": 0x00, "fdd39ad0-238f-46af-adb4-6c85480369c7": 0x05,
              "5e6c858f-0e22-4760-9afe-ea3317b67173": 0x28, "f38bf404-1d43-42f2-9305-67de0b28fc23": 0x24,
              "1ac14e77-02e7-4e5d-b744-2eb1ae5198b7": 0x25, "905e63b6-c1bf-494e-b29c-65b732d3d21a": 0x26}


def _align_up(value, step):
    return value + step - 1 & ~(step - 1)


def character_type(char):
    """The CT_CTYPE1 bits of a character."""
    kind = unicodedata.category(char)
    flags = (char.isupper(), char.islower(), kind == "Nd", char.isspace(), kind[0] in "PS", kind == "Cc",
             char in "\t \xa0", char in "0123456789abcdefABCDEF", char.isalpha(), kind != "Cn")
    return sum(1 << bit for bit, value in enumerate(flags) if value)


class WindowsBasics:
    def _init_basics(self):
        self.blocks = {}  # Heap blocks by address: the size the program asked for and the room there is.
        self.once_contexts = {}
        self.random_reads = 0
        self.unknown_calls = {}
        self.host_results = {}  # The buffers that some name functions of Winsock use again with each call.

    def _unknown_answer(self, dll, name):
        """The result of a function without a model: failure where nothing was created, else success.

        A program that keeps asking hears the opposite now and then, so that a loop which waits for it can end.
        """
        self.unknown_calls[name] = count = self.unknown_calls.get(name, 0) + 1
        weary = count > MAX_SAME_ANSWER and count & 1
        if dll.lower() in ("ole32.dll", "oleaut32.dll", "combase.dll"):
            return 0x80004005  # E_FAIL
        native = name.startswith(("Nt", "Zw", "Rtl", "Ldr"))
        if NOTHING_MADE.match(name) or native and weary:
            return 0xC0000002  # STATUS_NOT_IMPLEMENTED
        return int(not native and not weary)

    # Heaps. Freed blocks stay, so that a payload can still be found in them.

    def _heap(self, size, room=0):
        room = _align_up(max(size, room, 16), 16)
        block = self._place(room)
        if not block:
            return self.win32.fail(8)
        self.blocks[block] = size, room
        return block

    def _grow(self, block, size, stay=False):
        """Change the size of a block, which moves when it does not fit unless it has to stay."""
        used, room = self.blocks.get(block, (0, 0))
        if room and size <= room:
            self.mu.mem_write(block + used, bytes(max(size - used, 0)))
            self.blocks[block] = size, room
            return block
        if stay:
            return self.win32.fail(8)
        moved = self._heap(size, size + size // 2)  # Growing a block step by step would fill the memory with copies.
        if moved and used:
            self.mu.mem_write(moved, bytes(self.mu.mem_read(block, min(used, size))))
        return moved

    def _block_size(self, block, unknown):
        return self.blocks.get(block, (unknown, 0))[0]

    def api_HeapAlloc(self, a):
        return self._heap(a[2])

    api_RtlAllocateHeap = api_HeapAlloc

    def api_HeapReAlloc(self, a):
        return self._grow(a[2], a[3], bool(a[1] & 0x10))

    api_RtlReAllocateHeap = api_HeapReAlloc

    def api_HeapSize(self, a):
        return self._block_size(a[2], -1)

    api_RtlSizeHeap = api_HeapSize

    def api_GetProcessHeap(self, a):
        return self.heap_base

    api_HeapCreate = api_RtlCreateHeap = api_GetProcessHeap

    def api_GetProcessHeaps(self, a):
        if a[0] & DWORD:
            self._wp(a[1], self.heap_base)
        return 1

    def api_GlobalAlloc(self, a):
        return self._heap(a[1])

    def api_GlobalReAlloc(self, a):
        return a[0] if a[2] & 0x80 else self._grow(a[0], a[1])

    def api_GlobalLock(self, a):
        return a[0]

    def api_GlobalFree(self, a):
        return 0

    def api_GlobalSize(self, a):
        return self._block_size(a[0], 0)

    api_LocalAlloc, api_LocalReAlloc, api_LocalSize = api_GlobalAlloc, api_GlobalReAlloc, api_GlobalSize
    api_LocalLock = api_GlobalHandle = api_LocalHandle = api_GlobalLock
    api_LocalFree = api_GlobalUnlock = api_LocalUnlock = api_GlobalFlags = api_LocalFlags = api_GlobalFree

    def api_CoTaskMemAlloc(self, a):
        return self._heap(a[0])

    def api_CoTaskMemRealloc(self, a):
        return self._grow(a[0], a[1])

    def api_CoTaskMemFree(self, a):
        return 0

    # OLE strings, whose length in bytes stands before the text, and variants

    def _ole_string(self, data):
        block = self._heap(self.PTR + len(data) + 2)
        if not block:
            return 0
        self._w32(block + self.PTR - 4, len(data))
        self.mu.mem_write(block + self.PTR, data)
        return block + self.PTR

    def api_SysAllocStringLen(self, a):
        size = 2 * (a[1] & DWORD)
        return self._ole_string(self._bytes(a[0], size) if a[0] else bytes(size)) if size <= 1 << 24 else 0

    def api_SysAllocStringByteLen(self, a):
        size = a[1] & DWORD
        return self._ole_string(self._bytes(a[0], size) if a[0] else bytes(size)) if size <= 1 << 24 else 0

    def api_SysAllocString(self, a):
        return self._ole_string(self._text(a[0], True, 1 << 20).encode("utf-16le", "surrogatepass")) if a[0] else 0

    def api_SysReAllocString(self, a):
        self._wp(a[0], self.api_SysAllocString(a[1:]))
        return 1

    def api_SysReAllocStringLen(self, a):
        self._wp(a[0], self.api_SysAllocStringLen(a[1:]))
        return 1

    def api_SysFreeString(self, a):
        return 0

    def api_SysStringByteLen(self, a):
        return self._u32(a[0] - 4) if a[0] else 0

    def api_SysStringLen(self, a):
        return self.api_SysStringByteLen(a) // 2

    def api_VariantInit(self, a):
        self.mu.mem_write(a[0], bytes(8 + 2 * self.PTR))
        return 0

    # Pointers, one-time initialization and lists that threads share

    def api_EncodePointer(self, a):
        return a[0]

    api_DecodePointer = api_EncodeSystemPointer = api_DecodeSystemPointer = api_EncodePointer
    api_RtlEncodePointer = api_RtlDecodePointer = api_RtlEncodeSystemPointer = api_RtlDecodeSystemPointer = api_EncodePointer

    def api_InitOnceInitialize(self, a):
        self.once_contexts.pop(a[0], None)
        self._wp(a[0], 0)
        return 0

    def _once_context(self, once):
        """The value kept for a finished initialization: in its word, or where the routine stored it."""
        place = self.once_contexts.get(once)
        return self._rp(place) if place else self._rp(once) & ~3

    def _after_once(self, once, finish):
        """Call finish now, or when another thread is done with this initialization."""
        if self._rp(once) & 3 != 1:
            return finish(0)
        handle = self._object("once", word=once)

        def ended(result):
            self.objects.pop(handle, None)
            return finish(result)

        return self._wait([handle], False, DWORD, ended)

    def api_InitOnceBeginInitialize(self, a):
        once, check_only, shared = a[0], a[1] & 1, a[1] & 2  # INIT_ONCE_CHECK_ONLY, INIT_ONCE_ASYNC

        def begin(_):
            done = self._rp(once) & 3 == 2
            if not done and check_only:
                return self.win32.fail(31)
            self._w32(a[2], 0 if done else 1)
            if done and a[3]:
                self._wp(a[3], self._once_context(once))
            elif not done and not shared:
                self._wp(once, 1)
            return 1

        return begin(0) if check_only or shared else self._after_once(once, begin)

    def api_InitOnceComplete(self, a):
        self.once_contexts.pop(a[0], None)
        self._wp(a[0], 0 if a[1] & 4 else a[2] & ~3 | 2)
        return 1

    def api_InitOnceExecuteOnce(self, a):
        """Run the routine the first time only. Later callers get the context that it stored, once it has ended."""
        def finished(_):
            if self._rp(a[0]) & 3 != 2:
                return 0
            if a[3]:
                self._wp(a[3], self._once_context(a[0]))
            return 1

        if self._rp(a[0]) & 3:
            return self._after_once(a[0], finished)
        # The routine stores the context where it stays. When it succeeds, the caller gets a copy.
        place = self.once_contexts[a[0]] = self._heap(self.PTR)
        self._wp(place, 0)
        self._wp(a[0], 1)
        return self._run_once(a[1], a[0], a[2], place, a[3])

    api_RtlRunOnceExecuteOnce = api_InitOnceExecuteOnce

    def _first_entry(self, head):
        return head if self.PTR == 4 else head + 8

    def api_InitializeSListHead(self, a):
        self.mu.mem_write(a[0], bytes(2 * self.PTR))
        return 0

    def api_InterlockedPushEntrySList(self, a):
        place = self._first_entry(a[0])
        previous = self._rp(place)
        self._wp(a[1], previous)
        self._wp(place, a[1])
        return previous

    def api_InterlockedPopEntrySList(self, a):
        place = self._first_entry(a[0])
        entry = self._rp(place)
        if entry:
            self._wp(place, self._rp(entry))
        return entry

    def api_InterlockedFlushSList(self, a):
        place = self._first_entry(a[0])
        entry = self._rp(place)
        self._wp(place, 0)
        return entry

    def api_RtlFirstEntrySList(self, a):
        return self._rp(self._first_entry(a[0]))

    def api_QueryDepthSList(self, a):
        depth, entry = 0, self.api_RtlFirstEntrySList(a)
        while entry and depth < MAX_LIST:
            depth, entry = depth + 1, self._rp(entry)
        return depth

    api_RtlInitializeSListHead, api_RtlQueryDepthSList = api_InitializeSListHead, api_QueryDepthSList
    api_RtlInterlockedPushEntrySList = api_InterlockedPushEntrySList
    api_RtlInterlockedPopEntrySList = api_InterlockedPopEntrySList
    api_RtlInterlockedFlushSList = api_InterlockedFlushSList

    def api_SleepConditionVariableCS(self, a):
        """Let other threads run and report a wake-up. Programs check their condition again after each one."""
        return self._wait([], False, min(a[2] & DWORD, 1), lambda result: 1)

    api_SleepConditionVariableSRW = api_SleepConditionVariableCS

    # Loaded modules

    def _modules(self):
        return [(self.base, self.size, self.filename), *self._loaded_modules()]

    def _module_at(self, address):
        """The base of the module that contains an address, or 0."""
        return next((base for base, size, _ in self._modules() if base <= address < base + size), 0)

    def _module_path(self, base):
        name = next((name for start, _, name in self._loaded_modules() if start == base), None)
        return f"{SYSTEM_DIR}\\{name}" if name else self.win32.program if base in (0, self.base) else None

    def _find_module(self, path, load):
        """The base of a module by its name or path, or 0 with the last error set."""
        name = ntpath.basename(path.replace("/", "\\"))
        name = name.rstrip(".") if name.endswith(".") else name if "." in name else name + ".dll"
        if any(part in name.lower() for part in VM_NAMES):
            self._check(f"{'LoadLibrary' if load else 'GetModuleHandle'}({name})")
        elif name.lower() == self.filename.lower() and not load:
            return self.base
        elif len(name) >= 5 and name.isascii():
            base = self._open_module(name, load)
            if base:
                if load:
                    self.win32.note_started(ntpath.join(ntpath.dirname(path), name))
                return base
        return self.win32.fail(126)

    def api_LoadLibrary(self, a, wide):
        return self._find_module(self._text(a[0], wide), True) if a[0] else self.win32.fail(87)

    api_LoadLibraryEx = api_LoadLibrary

    def api_GetModuleHandle(self, a, wide):
        return self._find_module(self._text(a[0], wide), False) if a[0] else self.base

    def api_GetModuleHandleEx(self, a, wide):
        base = self._module_at(a[1]) if a[0] & 4 and a[1] else self.api_GetModuleHandle(a[1:], wide)
        self._wp(a[2], base)
        return 1 if base else self.win32.fail(126)

    def _give_module(self, name, pointer, load):
        base = self._find_module(self._counted_text(name, True), load) if name else self.base
        self._wp(pointer, base)
        return 0 if base else 0xC0000135

    def api_LdrLoadDll(self, a):
        return self._give_module(a[2], a[3], True)

    def api_LdrGetDllHandle(self, a):
        return self._give_module(a[2], a[3], False)

    def api_LdrGetDllHandleEx(self, a):
        return self._give_module(a[3], a[4], False)

    def api_GetProcAddress(self, a):
        name = f"__ord_{a[1] & 0xFFFF}" if a[1] < 0x10000 else self._text(a[1], False, 256)
        address = self._export(a[0], name)
        if address:
            self.win32.last_error = 0
        return address or self.win32.fail(126 if address is None else 127)

    def api_LdrGetProcedureAddress(self, a):
        address = 0
        if a[1] or a[2] & 0xFFFF:
            name = self._counted_text(a[1], False) if a[1] else f"__ord_{a[2] & 0xFFFF}"
            address = self._export(a[0], name)
        self._wp(a[3], address or 0)
        return 0 if address else 0xC0000135 if address is None else 0xC0000139

    api_GetProcAddressForCaller = api_GetProcAddress
    api_LdrGetProcedureAddressEx = api_LdrGetProcedureAddressForCaller = api_LdrGetProcedureAddress

    def api_ResolveDelayLoadedAPI(self, a):
        """Bind one delay-loaded import. The descriptor names the DLL, its handle and both of its tables."""
        _, name, handle, table, names = struct.unpack("<5I", self.mu.mem_read(a[1], 20))
        module = self._find_module(self._text(a[0] + name, False, 260), True)
        thunk = self._rp(a[0] + names + a[4] - (a[0] + table))
        by_number = thunk >> 8 * self.PTR - 1
        address = self.api_GetProcAddress([module, thunk & 0xFFFF if by_number else a[0] + thunk + 2]) if module else 0
        if address:
            self._wp(a[0] + handle, module)
            self._wp(a[4], address)
        return address

    def api_RtlGetCurrentPeb(self, a):
        return self.PEB

    def api_RtlPcToFileHeader(self, a):
        base = self._module_at(a[0])
        self._wp(a[1], base)
        return base

    def _is_own(self, process):
        return self.objects.get(process, {}).get("kind") != "process" or self._child(process) is None

    def api_EnumProcessModules(self, a):
        if not self._is_own(a[0]):
            return self.win32.fail(299)
        bases = [base for base, _, _ in self._modules()]
        self._wp(a[1], *bases[:(a[2] & DWORD) // self.PTR])
        self._w32(a[3], self.PTR * len(bases))
        return 1

    def api_GetModuleInformation(self, a):
        base = a[1] or self.base
        size = next((size for start, size, _ in self._modules() if start == base), 0)
        if not size or not self._is_own(a[0]):
            return self.win32.fail(6)
        self._wp(a[2], base, 0, self.entry if base == self.base else 0)
        self._w32(a[2] + self.PTR, size)
        return 1

    def _give_path(self, path, buffer, room, wide):
        """Store a path the way the process status functions do, cut off when it is too long. Returns its length."""
        if path is None or not room & DWORD:
            return self.win32.fail(6)
        path = path[:(room & DWORD) - 1]
        self._store_text(buffer, path, wide)
        return len(path)

    def api_GetModuleFileNameEx(self, a, wide):
        own = self._is_own(a[0])
        path = self._module_path(a[1]) if own else None if a[1] else self._process_path(a[0])
        return self._give_path(path, a[2], a[3], wide)

    def api_GetModuleBaseName(self, a, wide):
        path = self._module_path(a[1]) if self._is_own(a[0]) else None
        return self._give_path(path and ntpath.basename(path), a[2], a[3], wide)

    def _mapped_file(self, process, address):
        """The file behind the image at an address of a process, or None."""
        child = self._child(process)
        if child is not None:
            return self._process_path(process) if child._find(address) == child.base else None
        base = self._module_at(address) if self._is_own(process) else 0
        return self._module_path(base) if base else None

    def api_GetMappedFileName(self, a, wide):
        path = self._mapped_file(a[0], a[1])
        return self._give_path(path and "\\Device\\HarddiskVolume3" + path[2:], a[2], a[3], wide)

    def _process_path(self, handle):
        child = self._child(handle)
        if child is None:
            return self.win32.program if self._is_own(handle) else None
        return child.path or (child.name if "\\" in child.name else "C:\\Windows\\System32\\" + child.name)

    def api_QueryFullProcessImageName(self, a, wide):
        path = self._process_path(a[0])
        if path and self._u32(a[3]) <= len(path):
            return self.win32.fail(122)
        length = self._give_path(path, a[2], self._u32(a[3]), wide)
        self._w32(a[3], length)
        return 1 if length else 0

    def api_GetProcessImageFileName(self, a, wide):
        path = self._process_path(a[0])
        return self._give_path(path and "\\Device\\HarddiskVolume3" + path[2:], a[1], a[2], wide)

    api_K32GetProcessImageFileName = api_GetProcessImageFileName
    api_K32EnumProcessModules = api_EnumProcessModulesEx = api_K32EnumProcessModulesEx = api_EnumProcessModules
    api_K32GetModuleInformation, api_K32GetModuleFileNameEx = api_GetModuleInformation, api_GetModuleFileNameEx
    api_K32GetModuleBaseName, api_K32GetMappedFileName = api_GetModuleBaseName, api_GetMappedFileName

    def api_RtlImageNtHeader(self, a):
        header = a[0] + self._u32(a[0] + 0x3C) if self._bytes(a[0], 2) == b"MZ" else 0
        return header if header and self._bytes(header, 4) == b"PE\0\0" else 0

    def api_RtlImageDirectoryEntryToData(self, a):
        header = self.api_RtlImageNtHeader([a[0] & ~3])
        if not header:
            return 0
        wide = self._bytes(header + 24, 2) == b"\x0b\x02"
        start, size = struct.unpack("<II", self.mu.mem_read(header + (136 if wide else 120) + 8 * (a[2] & 15), 8))
        self._w32(a[3], size)
        if not start or a[1] & 0xFF and not a[0] & 1:
            return (a[0] & ~3) + start if start else 0
        count, optional = self._u32(header + 4) >> 16, self._u32(header + 20) & 0xFFFF
        for index in range(count):  # A file that nobody mapped as an image.
            _, rva, length, offset = struct.unpack("<4I", self.mu.mem_read(header + 24 + optional + 40 * index + 8, 16))
            if rva <= start < rva + length:
                return (a[0] & ~3) + offset + start - rva
        return (a[0] & ~3) + start

    # Counted strings: the length and the room in bytes, then the address of the text

    def _counted_text(self, address, wide):
        size = struct.unpack("<H", self.mu.mem_read(address, 2))[0]
        return self._bytes(self._rp(address + self.PTR), size).decode("utf-16le" if wide else "cp1252", "replace")

    def _count(self, address, size, room, text):
        self.mu.mem_write(address, struct.pack("<HH", size, room) + bytes(self.PTR - 4))
        self._wp(address + self.PTR, text)

    def _init_counted(self, address, source, wide):
        text = unpack_win32io._encoded(self._text(source, wide, MAX_STRING), wide) if source else b""
        size = min(len(text), MAX_STRING - 1 - wide)
        self._count(address, size, size + (2 if wide else 1) if source else 0, source)
        return 0

    def api_RtlInitUnicodeString(self, a):
        return self._init_counted(a[0], a[1], True)

    def api_RtlInitAnsiString(self, a):
        return self._init_counted(a[0], a[1], False)

    api_RtlInitUnicodeStringEx, api_RtlInitString = api_RtlInitUnicodeString, api_RtlInitAnsiString
    api_RtlInitAnsiStringEx = api_RtlInitAnsiString

    def _give_counted(self, address, text, wide, allocate, start=0):
        """Store text in a counted string after the first start bytes, in new memory on request. Returns a status."""
        data = text.encode("utf-16le" if wide else "cp1252", "replace")
        size, end = start + len(data), bytes(2 if wide else 1)
        if size > MAX_STRING:
            return 0xC00000F0
        if allocate:
            self._count(address, size, size + len(end), self._heap(size + len(end)))
        room = struct.unpack("<H", self.mu.mem_read(address + 2, 2))[0]
        if room < size:
            return 0x80000005
        self.mu.mem_write(address, struct.pack("<H", size))
        self.mu.mem_write(self._rp(address + self.PTR) + start, data + (end if room >= size + len(end) else b""))
        return 0

    def api_RtlAnsiStringToUnicodeString(self, a):
        return self._give_counted(a[0], self._counted_text(a[1], False), True, a[2] & 0xFF)

    def api_RtlUnicodeStringToAnsiString(self, a):
        return self._give_counted(a[0], self._counted_text(a[1], True), False, a[2] & 0xFF)

    def api_RtlCreateUnicodeString(self, a):
        return 0 if self._give_counted(a[0], self._text(a[1], True, MAX_STRING), True, True) else 1

    def api_RtlCopyUnicodeString(self, a):
        text, room = self._counted_text(a[1], True) if a[1] else "", self._u32(a[0]) >> 16
        return self._give_counted(a[0], text[:room // 2], True, False)

    def _append(self, address, text):
        used = self._u32(address) & 0xFFFF
        return 0xC0000023 if self._give_counted(address, text, True, False, used) else 0

    def api_RtlAppendUnicodeToString(self, a):
        return self._append(a[0], self._text(a[1], True, MAX_STRING)) if a[1] else 0

    def api_RtlAppendUnicodeStringToString(self, a):
        return self._append(a[0], self._counted_text(a[1], True))

    def api_RtlFreeUnicodeString(self, a):
        self._count(a[0], 0, 0, 0)
        return 0

    api_RtlFreeAnsiString = api_RtlFreeUnicodeString

    def _compare_counted(self, a, wide):
        left, right = (self._counted_text(address, wide) for address in a[:2])
        if a[2] & 0xFF:
            left, right = left.upper(), right.upper()
        return (left > right) - (left < right)

    def api_RtlCompareUnicodeString(self, a):
        return self._compare_counted(a, True)

    def api_RtlEqualUnicodeString(self, a):
        return int(not self._compare_counted(a, True))

    def api_RtlEqualString(self, a):
        return int(not self._compare_counted(a, False))

    def api_RtlUpcaseUnicodeChar(self, a):
        return ord(chr(a[0] & 0xFFFF).upper()[:1])

    def api_RtlDosPathNameToNtPathName_U(self, a):
        path = self._text(a[0], True, 32768)
        if not path or self._give_counted(a[1], "\\??\\" + self.win32.full_path(path), True, True):
            return 0
        if a[2]:
            text = self._counted_text(a[1], True)
            self._wp(a[2], self._rp(a[1] + self.PTR) + 2 * (text.rfind("\\") + 1))
        if a[3]:
            self.mu.mem_write(a[3], bytes(4 * self.PTR))  # RTL_RELATIVE_NAME_U: a counted string and two pointers.
        return 1

    def api_RtlDosPathNameToNtPathName_U_WithStatus(self, a):
        return 0 if self.api_RtlDosPathNameToNtPathName_U(a) else 0xC000003A

    # Versions, processes and random numbers

    def api_RtlGetVersion(self, a):
        if not self.win32.handle("GetVersionExW", [a[0]]):
            self._w32(a[0] + 4, *OS_VERSION, 2)  # The size is not checked here.
        return 0

    def api_RtlGetNtVersionNumbers(self, a):
        for pointer, value in zip(a, (*OS_VERSION[:2], OS_VERSION[2] | 0xF0000000)):
            if pointer:
                self._w32(pointer, value)
        return 0

    def api_IsWow64Process(self, a):
        self._w32(a[1], 1 if self.PTR == 4 else 0)
        return 1

    def api_IsWow64Process2(self, a):
        for pointer, value in zip(a[1:3], (0x14C if self.PTR == 4 else 0, 0x8664)):
            if pointer:
                self.mu.mem_write(pointer, struct.pack("<H", value))
        return 1

    def api_GetProcessId(self, a):
        child = self._child(a[0])
        return child.pid if child else PROCESS_ID

    def api_GetProcessAffinityMask(self, a):
        self._wp(a[1], ALL_PROCESSORS)
        self._wp(a[2], ALL_PROCESSORS)
        return 1

    def api_GetProcessTimes(self, a):
        now = self.win32.clock() * 10000
        started = unpack_win32io.FILETIME_BASE + now - 5_000_000
        for pointer, value in zip(a[1:5], (started, 0, 156250, 312500)):
            self.mu.mem_write(pointer, struct.pack("<Q", value))
        return 1

    api_GetThreadTimes = api_GetProcessTimes

    def api_RtlNtStatusToDosError(self, a):
        return DOS_ERRORS.get(a[0] & DWORD, 317)

    def api_GetSystemWow64Directory(self, a, wide):
        return self.win32.write_path(a[0], a[1], SPECIAL_FOLDERS[0x29], wide)

    def _random(self, size):
        """Bytes that look random and are the same in every run."""
        self.random_reads += 1
        return hashlib.shake_128(b"peelback %d" % self.random_reads).digest(size)

    def api_SystemFunction036(self, a):  # RtlGenRandom
        self.mu.mem_write(a[0], self._random(min(a[1] & DWORD, 1 << 20)))
        return 1

    api_ProcessPrng = api_SystemFunction036

    def api_BCryptGenRandom(self, a):
        self.mu.mem_write(a[1], self._random(min(a[2] & DWORD, 1 << 20)))
        return 0

    def api_RtlRandomEx(self, a):
        value = int.from_bytes(self._random(4), "little") >> 1
        self._w32(a[0], value)
        return value

    api_RtlRandom = api_RtlUniform = api_RtlRandomEx

    def api_CoCreateGuid(self, a):
        self.mu.mem_write(a[0], uuid.UUID(bytes=self._random(16), version=4).bytes_le)
        return 0

    api_UuidCreate = api_CoCreateGuid

    def _guid(self, address):
        return "{" + str(uuid.UUID(bytes_le=self._bytes(address, 16))).upper() + "}"

    def api_StringFromGUID2(self, a):
        if a[2] & DWORD < 39:
            return 0
        self._store_text(a[1], self._guid(a[0]), True)
        return 39

    def api_StringFromCLSID(self, a):
        self._wp(a[1], self._store_text(self._heap(80), self._guid(a[0]), True))
        return 0

    api_StringFromIID = api_StringFromCLSID

    # Dates. The emulated PC runs on UTC.

    def _filetime(self, address):
        return struct.unpack("<Q", self.mu.mem_read(address, 8))[0]

    def api_FileTimeToSystemTime(self, a):
        try:
            moment = FIRST_DATE + datetime.timedelta(microseconds=self._filetime(a[0]) // 10)
        except OverflowError:
            return self.win32.fail(87)
        self.mu.mem_write(a[1], struct.pack("<8H", moment.year, moment.month, moment.isoweekday() % 7, moment.day,
                                            moment.hour, moment.minute, moment.second, moment.microsecond // 1000))
        return 1

    def api_SystemTimeToFileTime(self, a):
        year, month, _, *rest, thousandths = struct.unpack("<8H", self.mu.mem_read(a[0], 16))
        try:
            moment = datetime.datetime(year, month, *rest, thousandths * 1000)
        except ValueError:
            return self.win32.fail(87)
        self.mu.mem_write(a[1], struct.pack("<Q", (moment - FIRST_DATE) // datetime.timedelta(microseconds=1) * 10))
        return 1

    def api_FileTimeToLocalFileTime(self, a):
        self.mu.mem_write(a[1], bytes(self.mu.mem_read(a[0], 8)))
        return 1

    api_LocalFileTimeToFileTime = api_FileTimeToLocalFileTime

    def api_SystemTimeToTzSpecificLocalTime(self, a):
        self.mu.mem_write(a[2], bytes(self.mu.mem_read(a[1], 16)))
        return 1

    api_TzSpecificLocalTimeToSystemTime = api_SystemTimeToTzSpecificLocalTime

    def api_CompareFileTime(self, a):
        left, right = self._filetime(a[0]), self._filetime(a[1])
        return (left > right) - (left < right)

    def api_FileTimeToDosDateTime(self, a):
        moment = max(FIRST_DATE + datetime.timedelta(microseconds=self._filetime(a[0]) // 10), datetime.datetime(1980, 1, 1))
        self.mu.mem_write(a[1], struct.pack("<H", moment.year - 1980 << 9 | moment.month << 5 | moment.day))
        self.mu.mem_write(a[2], struct.pack("<H", moment.hour << 11 | moment.minute << 5 | moment.second // 2))
        return 1

    def api_GetSystemTimePreciseAsFileTime(self, a):
        return self.win32.handle("GetSystemTimeAsFileTime", a[:1])

    def api_QueryUnbiasedInterruptTime(self, a):
        self.mu.mem_write(a[0], struct.pack("<Q", self.win32.clock() * 10000))
        return 1

    # Languages and characters

    def _give_locale(self, buffer, room):
        if not room & DWORD:
            return 6
        if room & DWORD < 6:
            return self.win32.fail(122)
        self._store_text(buffer, "en-US", True)
        return 6

    def api_GetUserDefaultLocaleName(self, a):
        return self._give_locale(a[0], a[1])

    def api_LCIDToLocaleName(self, a):
        return self._give_locale(a[1], a[2])

    api_GetSystemDefaultLocaleName, api_ResolveLocaleName = api_GetUserDefaultLocaleName, api_LCIDToLocaleName

    def api_LocaleNameToLCID(self, a):
        return LCID_EN_US

    def api_GetLocaleInfoEx(self, a):
        return self.win32.handle("GetLocaleInfoW", [LCID_EN_US, *a[1:4]])

    def api_CompareStringEx(self, a):
        return self.win32.handle("CompareStringW", [LCID_EN_US, *a[1:6]])

    def _piece(self, address, count, wide):
        """A string of count characters, or one up to its end when count is -1, which then belongs to it."""
        if count & DWORD == DWORD:
            return self._text(address, wide, 1 << 20) + "\0"
        return self._bytes(address, (count & DWORD) << wide).decode("utf-16le" if wide else "cp1252", "replace")

    def api_CompareStringOrdinal(self, a):
        left, right = self._piece(a[0], a[1], True), self._piece(a[2], a[3], True)
        if a[4] & DWORD:
            left, right = left.upper(), right.upper()
        return 2 + (left > right) - (left < right)

    def api_IsValidCodePage(self, a):
        return int(a[0] & DWORD in CODECS and a[0] & DWORD > 3)

    def _string_types(self, kind, text, buffer):
        if kind & DWORD != 1:  # Direction and use are only of interest to text layout.
            self.mu.mem_write(buffer, bytes(2 * len(text)))
            return 1
        self.mu.mem_write(buffer, b"".join(struct.pack("<H", character_type(char)) for char in text))
        return 1

    def api_GetStringTypeW(self, a):
        return self._string_types(a[0], self._piece(a[1], a[2], True), a[3])

    def api_GetStringTypeA(self, a):
        return self._string_types(a[1], self._piece(a[2], a[3], False), a[4])

    def api_GetStringTypeEx(self, a, wide):
        return self._string_types(a[1], self._piece(a[2], a[3], wide), a[4])

    def api_LCMapString(self, a, wide):
        flags, text, buffer, room = a[1] & DWORD, self._piece(a[2], a[3], wide), a[4], a[5] & DWORD
        if flags & 0x400:  # LCMAP_SORTKEY
            data = text.rstrip("\0").upper().encode("utf-16be", "replace") + b"\1\1\1\1\0"
            units = len(data)
        else:
            text = text.lower() if flags & 0x100 else text.upper() if flags & 0x200 else text
            data = unpack_win32io._encoded(text, wide)
            units = len(data) >> wide
        if room and room < units:
            return self.win32.fail(122)
        if room:
            self.mu.mem_write(buffer, data)
        return units

    def api_LCMapStringEx(self, a):
        return self.api_LCMapString(a, True)

    def api_FormatMessage(self, a, wide):
        flags = a[0] & DWORD
        if flags & 0x400:
            text = self._text(a[1], wide, 1 << 16)
        elif flags & 0x1000:
            text = f"The operation ended with error {a[2] & DWORD}.\r\n"
        else:
            return self.win32.fail(317)
        if flags & 0x100:  # The function allocates the buffer.
            self._wp(a[4], self._store_text(self._heap(2 * len(text) + 2), text, wide))
        elif a[5] & DWORD <= len(text):
            return self.win32.fail(122)
        else:
            self._store_text(a[4], text, wide)
        return len(text)

    def _give_moment(self, a, wide, usual):
        """GetDateFormat and GetTimeFormat with a picture of the date, or the one people use in the United States."""
        if a[2]:
            year, month, _, *rest = struct.unpack("<7H", self.mu.mem_read(a[2], 14))
            try:
                moment = datetime.datetime(year, month, *rest)
            except ValueError:
                return self.win32.fail(87)
        else:
            moment = FIRST_DATE + datetime.timedelta(
                microseconds=unpack_win32io.FILETIME_BASE // 10 + self.win32.clock() * 1000)
        names = {"d": LOCALE_EN_US[0x2A + moment.weekday()], "M": LOCALE_EN_US[0x37 + moment.month]}
        values = {"d": moment.day, "M": moment.month, "h": moment.hour % 12 or 12, "H": moment.hour,
                  "m": moment.minute, "s": moment.second}

        def expand(match):
            letter, size = match[0][0], len(match[0])
            if letter == "'":
                return match[0][1:-1]
            if letter == "y":
                return str(moment.year if size > 2 else f"{moment.year % 100:02}")
            if letter == "t":
                return ("AM" if moment.hour < 12 else "PM")[:size]
            if size > 2 and letter in names:
                return names[letter] if size > 3 else names[letter][:3]
            return str(values[letter]).zfill(min(size, 2))
        picture = self._text(a[3], wide, 128) if a[3] else usual
        text = re.sub(r"'[^']*'|d+|M+|y+|h+|H+|m+|s+|t+", expand, picture)
        if not a[5] & DWORD:
            return len(text) + 1
        if a[5] & DWORD <= len(text):
            return self.win32.fail(122)
        self._store_text(a[4], text, wide)
        return len(text) + 1

    def api_GetDateFormat(self, a, wide):
        return self._give_moment(a, wide, LOCALE_EN_US[0x1F])

    def api_GetTimeFormat(self, a, wide):
        return self._give_moment(a, wide, LOCALE_EN_US[0x1003])

    api_GetDateFormatEx, api_GetTimeFormatEx = api_GetDateFormat, api_GetTimeFormat

    def api_htons(self, a):
        return int.from_bytes((a[0] & 0xFFFF).to_bytes(2, "little"), "big")

    def api_htonl(self, a):
        return int.from_bytes((a[0] & DWORD).to_bytes(4, "little"), "big")

    api_ntohs, api_ntohl = api_htons, api_htonl

    # Host names and addresses. Nothing is looked up, and what stands for an answer leads a connection back to the name.

    def _host_result(self, kind, size):
        if kind not in self.host_results:
            self.host_results[kind] = self._place(size)
        return self.host_results[kind]

    def _socket_error(self, code):
        self.win32.last_error = code
        return DWORD

    def api_inet_addr(self, a):
        address = parse_inet_addr(self._text(a[0], False)) if a[0] else None
        return DWORD if address is None else int.from_bytes(address.packed, "little")

    def api_inet_ntoa(self, a):
        block = self._host_result("ntoa", 16)
        if block:
            text = str(ipaddress.IPv4Address((a[0] & DWORD).to_bytes(4, "little")))
            self.mu.mem_write(block, text.encode() + b"\0")
        return block

    def api_InetPton(self, a, wide):
        family = a[0] & DWORD
        if family not in (2, 23):
            return self._socket_error(10047)
        try:
            address = ipaddress.ip_address(self._text(a[1], wide))
        except ValueError:
            return 0
        if address.version != (4 if family == 2 else 6):
            return 0
        self.mu.mem_write(a[2], address.packed)
        return 1

    def api_inet_pton(self, a):
        return self.api_InetPton(a, False)

    def api_InetNtop(self, a, wide):
        family = a[0] & DWORD
        if family not in (2, 23):
            return 0
        raw = bytes(self.mu.mem_read(a[1], 4 if family == 2 else 16))
        text = str(ipaddress.ip_address(raw))
        if len(text) >= a[3] & DWORD:
            return 0
        self._store_text(a[2], text, wide)
        return a[2]

    def api_inet_ntop(self, a):
        return self.api_InetNtop(a, False)

    def _socket_address(self, address, port):
        head = struct.pack("<H", 2 if address.version == 4 else 23) + port.to_bytes(2, "big")
        return head + (address.packed + bytes(8) if address.version == 4 else bytes(4) + address.packed + bytes(4))

    def api_WSAStringToAddress(self, a, wide):
        family, text = a[1] & DWORD, self._text(a[0], wide)
        match = re.fullmatch(r"\[(.*)\](?::(\d+))?|([^:]*)(?::(\d+))?" if family == 23 else r"()()([^:]*)(?::(\d+))?", text)
        address, port = None, 0
        if match:
            host = match[1] or match[3] or ""
            port = int(match[2] or match[4] or 0)
            if family == 2:
                address = parse_inet_addr(host)
        if family == 23:
            try:
                address = ipaddress.IPv6Address(match[1] if match and match[1] else text)
            except ValueError:
                pass
        if address is None or port > 0xFFFF:
            return self._socket_error(10022)
        blob = self._socket_address(address, port)
        if self._u32(a[4]) < len(blob):
            return self._socket_error(10014)
        self.mu.mem_write(a[3], blob)
        self._w32(a[4], len(blob))
        return 0

    def _lookup(self, function, name, **fields):
        """The address for a host name. This computer answers to its own name with the address of its adapter."""
        if name.casefold().rstrip(".") in ("", HOST.casefold()):
            return ipaddress.IPv4Address(ADAPTER["address"])
        return self.network.lookup("ws2_32.dll!" + function, name, HOST, **fields)

    def api_gethostname(self, a):
        if len(HOST) >= a[1] & DWORD:
            return self._socket_error(10014)
        self._store_text(a[0], HOST, False)
        return 0

    def api_gethostbyname(self, a):
        name = self._text(a[0], False) if a[0] else ""
        address = self._lookup("gethostbyname", name)
        block = self._host_result("hostent", 0x200)
        if not block or address is None or address.version != 4:
            self.win32.last_error = 11001
            return 0
        aliases, addresses, packed, text = block + 0x20, block + 0x28, block + 0x38, block + 0x40
        self._wp(block, text, aliases)
        self.mu.mem_write(block + 2 * self.PTR, struct.pack("<HH", 2, 4))
        self._wp(block + (24 if self.PTR == 8 else 12), addresses)
        self._wp(addresses, packed)
        self.mu.mem_write(packed, address.packed)
        self._store_text(text, (name or HOST)[:255], False)
        return block

    def _address_list(self, function, a, wide, hints, result, header):
        node = self._text(a[0], wide) if a[0] else ""
        service = self._text(a[1], wide) if a[1] else ""
        flags, family, kind, protocol = struct.unpack("<4i", self.mu.mem_read(hints, 16)) if hints else (0, 0, 0, 0)
        self._wp(result, 0)
        if node:
            address = self._lookup(function, node, **({"service": service} if service else {}))
        else:
            address = ipaddress.IPv4Address("0.0.0.0" if flags & 1 else "127.0.0.1")
        if address is not None and family == 23 and address.version == 4:
            address = ipaddress.IPv6Address(f"::ffff:{address}")
        if address is None or family == 2 and address.version != 4:
            return 11001
        port = int(service) & 0xFFFF if service.isdecimal() else SERVICES.get(service.casefold(), 0)
        where = self._socket_address(address, port)
        block = self._heap(header + len(where) + 2 * len(node) + 2)
        if not block:
            return 8
        name = block + header + len(where)
        self.mu.mem_write(block, bytes(header) + where)
        self.mu.mem_write(block, struct.pack("<4i", flags, 2 if address.version == 4 else 23, kind or 1, protocol or 6))
        self._store_text(name, node, wide)
        self._wp(block + 16, len(where), name if flags & 2 else 0, block + header)
        self._wp(result, block)
        return 0

    def api_getaddrinfo(self, a):
        return self._address_list("getaddrinfo", a, False, a[2], a[3], 16 + 4 * self.PTR)

    def api_GetAddrInfoW(self, a):
        return self._address_list("GetAddrInfoW", a, True, a[2], a[3], 16 + 4 * self.PTR)

    def api_GetAddrInfoEx(self, a, wide):
        header = 72 if self.PTR == 8 else 44
        return self._address_list("GetAddrInfoEx" + "AW"[wide], a, wide, a[4], a[5], header)

    def api_freeaddrinfo(self, a):
        return 0

    api_FreeAddrInfoW = api_FreeAddrInfoEx = api_FreeAddrInfoExW = api_freeaddrinfo

    def api_DnsQuery_(self, a, wide):
        self.network.record("dnsapi.dll!DnsQuery_" + "AW"[wide], host=self._text(a[0], wide), record_type=a[1] & 0xFFFF)
        return 9003  # There is no such name.

    def _crack_url(self, a, wide, numbers):
        """Fill URL_COMPONENTS. numbers are the values that this library gives the schemes."""
        url = self._text(a[0], wide, min(a[1] & DWORD or 8192, 8192))
        match = URL_PARTS.match(url)
        scheme = match and match[1].lower()
        if scheme not in numbers:
            return self.win32.fail(12006)  # The scheme is not known.
        wide_pointers = self.PTR == 8
        number, port = (20, 36) if wide_pointers else (12, 24)
        # Where the pointer and the length of scheme, host, user, password, path and the rest are.
        fields = (((8, 16), (24, 32), (40, 48), (56, 64), (72, 80), (88, 96)) if wide_pointers else
                  ((4, 8), (16, 20), (28, 32), (36, 40), (44, 48), (52, 56)))
        host = match.span(4)
        if match[4].startswith("["):
            host = host[0] + 1, host[1] - 1
        spans = [match.span(1), host, match.span(2), match.span(3), match.span(6), match.span(7)]
        if not self._u32(a[3] + fields[5][1]):  # Nobody asks for the rest, so it stays with the path.
            spans[4] = spans[4][0], len(url)
        fits = True
        for (pointer, length), (start, end) in zip(fields, spans):
            buffer, room = self._rp(a[3] + pointer), self._u32(a[3] + length)
            if not buffer and not room:
                continue
            start, end = max(start, 0), max(end, 0)
            if not buffer:
                self._wp(a[3] + pointer, a[0] + start * (2 if wide else 1) if end > start else 0)
            elif room > end - start:
                self._store_text(buffer, url[start:end], wide)
            else:
                fits = False
                self._w32(a[3] + length, end - start + 1)
                continue
            self._w32(a[3] + length, end - start)
        self._w32(a[3] + number, numbers[scheme])
        self.mu.mem_write(a[3] + port, struct.pack("<H", int(match[5] or {"ftp": 21, "http": 80, "https": 443}[scheme]) & 0xFFFF))
        return 1 if fits else self.win32.fail(122)

    def api_InternetCrackUrl(self, a, wide):
        return self._crack_url(a, wide, {"ftp": 1, "http": 3, "https": 4})

    def api_WinHttpCrackUrl(self, a):
        return self._crack_url(a, True, {"http": 1, "https": 2})

    def api_MulDiv(self, a):
        number, by, divisor = ((value & DWORD ^ 1 << 31) - (1 << 31) for value in a[:3])
        if not divisor:
            return DWORD
        product = abs(number * by) + abs(divisor) // 2
        result = product // abs(divisor) * (-1 if (number < 0) ^ (by < 0) ^ (divisor < 0) else 1)
        return result & DWORD if -1 << 31 <= result < 1 << 31 else DWORD

    # Files

    def _file_record(self, handle):
        file = self.win32.files.get(handle)
        if file is None:
            self.win32.last_error = 6
        return file

    def api_GetFileInformationByHandle(self, a):
        file = self._file_record(a[0])
        if file is None:
            return 0
        when = self._file_time(file.get("name") or self.win32.program)
        self.mu.mem_write(a[1], struct.pack("<I3Q6I", 0x20, *[when] * 3, VOLUME, 0, len(file["data"]), 1, 0x20000,
                                            a[0] & DWORD))
        return 1

    def api_GetFileInformationByHandleEx(self, a):
        file = self._file_record(a[0])
        if file is None:
            return 0
        size, when = len(file["data"]), self._file_time(file.get("name") or self.win32.program)
        reply = {0: struct.pack("<4QQ", *[when] * 4, 0x20), 1: struct.pack("<QQIHxx", size + 4095 & ~4095, size, 1, 0),
                 9: struct.pack("<II", 0x20, 0)}.get(a[1] & DWORD)
        if reply is None or a[3] & DWORD < len(reply):
            return self.win32.fail(87)
        self.mu.mem_write(a[2], reply)
        return 1

    def api_GetFileTime(self, a):
        file = self._file_record(a[0])
        if file is None:
            return 0
        when = self._file_time(file.get("name") or self.win32.program)
        for pointer in a[1:4]:
            if pointer:
                self.mu.mem_write(pointer, struct.pack("<Q", when))
        return 1

    def api_GetFinalPathNameByHandle(self, a, wide):
        file = self._file_record(a[0])
        if file is None:
            return 0
        return self.win32.write_path(a[1], a[2], "\\\\?\\" + (file.get("name") or self.win32.program), wide)

    def api_GetLongPathName(self, a, wide):
        path = self._text(a[0], wide)
        return self.win32.write_path(a[1], a[2], path, wide) if self._attributes(path) else self.win32.fail(2)

    api_GetShortPathName = api_GetLongPathName

    def api_SearchPath(self, a, wide):
        name, extension = self._text(a[1], wide), self._text(a[2], wide, 16) if a[2] else ""
        folders = self._text(a[0], wide, 4096).split(";") if a[0] else [
            ntpath.dirname(self.win32.program), SYSTEM_DIR, WINDOWS_DIR, self.win32.cwd]
        for folder in folders:
            path = ntpath.join(folder, name if ntpath.splitext(name)[1] else name + extension)
            if self._attributes(path):
                length = self.win32.write_path(a[4], a[3], path, wide)
                if a[5] and length < a[3] & DWORD:
                    self._wp(a[5], a[4] + (path.rfind("\\") + 1 << wide))
                return length
        return self.win32.fail(2)

    def api_SHGetFolderPath(self, a, wide):
        folder = SPECIAL_FOLDERS.get(a[1] & 0xFF)
        if folder is None:
            return 0x80070057
        self._store_text(a[4], folder, wide)
        return 0

    def api_SHGetSpecialFolderPath(self, a, wide):
        return 0 if self.api_SHGetFolderPath([a[0], a[2], 0, 0, a[1]], wide) else 1

    def api_SHGetKnownFolderPath(self, a):
        folder = SPECIAL_FOLDERS.get(FOLDER_IDS.get(self._guid(a[0]).strip("{}").lower()))
        self._wp(a[3], self._store_text(self._heap(2 * len(folder) + 2), folder, True) if folder else 0)
        return 0 if folder else 0x80070002

    def api_GetFileVersionInfoSize(self, a, wide):
        path = self._text(a[0], wide)
        if a[1]:
            self._w32(a[1], 0)
        return 0x100 if self._attributes(path if "\\" in path else f"{SYSTEM_DIR}\\{path}") else self.win32.fail(2)

    def api_GetFileVersionInfo(self, a, wide):
        self.mu.mem_write(a[3], bytes(min(a[2] & DWORD, 0x100)))
        return 1

    def api_VerQueryValue(self, a, wide):
        """Every file has the version of Windows, for which system DLLs are asked most often."""
        query, (major, minor, build) = self._text(a[1], wide), OS_VERSION
        if query == "\\":
            version = major << 16 | minor, build << 16 | 3636
            data = struct.pack("<13I", 0xFEEF04BD, 0x10000, *version, *version, 0x3F, 0, 0x40004, 2, 0, 0, 0)
        elif "Translation" in query:
            data = struct.pack("<HH", LCID_EN_US, 1200)
        else:
            data = unpack_win32io._encoded(f"{major}.{minor}.{build}.3636\0", wide)
        block = self._heap(len(data))
        self.mu.mem_write(block, data)
        self._wp(a[2], block)
        self._w32(a[3], len(data) >> (wide and query.startswith("\\String")))
        return 1

    # Path and text functions of shlwapi and user32

    def _edit_path(self, address, wide, change):
        path = self._text(address, wide)
        changed = change(path)
        if changed == path:
            return 0
        self._store_text(address, changed, wide)
        return 1

    def api_PathFindFileName(self, a, wide):
        return a[0] + (len(self._text(a[0], wide)) - len(ntpath.basename(self._text(a[0], wide))) << wide)

    def api_PathFindExtension(self, a, wide):
        path = self._text(a[0], wide)
        return a[0] + (len(path) - len(ntpath.splitext(path)[1]) << wide)

    def api_PathRemoveFileSpec(self, a, wide):
        return self._edit_path(a[0], wide, ntpath.dirname)

    def api_PathStripPath(self, a, wide):
        return self._edit_path(a[0], wide, ntpath.basename)

    def api_PathRemoveExtension(self, a, wide):
        return self._edit_path(a[0], wide, lambda path: ntpath.splitext(path)[0])

    def api_PathRenameExtension(self, a, wide):
        extension = self._text(a[1], wide, 64)
        self._edit_path(a[0], wide, lambda path: ntpath.splitext(path)[0] + extension)
        return 1

    def api_PathUnquoteSpaces(self, a, wide):
        return self._edit_path(a[0], wide, lambda path: path[1:-1] if re.fullmatch('".*"', path) else path)

    def api_PathQuoteSpaces(self, a, wide):
        return self._edit_path(a[0], wide, lambda path: f'"{path}"' if " " in path else path)

    def api_PathAddBackslash(self, a, wide):
        self._edit_path(a[0], wide, lambda path: path if path.endswith("\\") else path + "\\")
        return a[0] + (len(self._text(a[0], wide)) << wide)

    def api_PathAppend(self, a, wide):
        more = self._text(a[1], wide).lstrip("\\")
        self._edit_path(a[0], wide, lambda path: ntpath.normpath(ntpath.join(path, more)))
        return 1

    def api_PathCombine(self, a, wide):
        parts = [self._text(address, wide) for address in a[1:3] if address]
        return self._store_text(a[0], ntpath.normpath(ntpath.join(*parts)), wide) if parts else 0

    # The same with a length and an HRESULT

    def api_PathCchCombine(self, a):
        self.api_PathCombine((a[0], *a[2:4]), True)
        return 0

    def api_PathCchAppend(self, a):
        self.api_PathAppend((a[0], a[2]), True)
        return 0

    api_PathCchCombineEx, api_PathCchAppendEx = api_PathCchCombine, api_PathCchAppend

    def api_PathCchRemoveFileSpec(self, a):
        return 0 if self.api_PathRemoveFileSpec(a, True) else 1

    def api_PathCchRenameExtension(self, a):
        self.api_PathRenameExtension((a[0], a[2]), True)
        return 0

    def api_PathFileExists(self, a, wide):
        return 1 if self._attributes(self._text(a[0], wide)) else self.win32.fail(2)

    def api_PathIsDirectory(self, a, wide):
        found = self._attributes(self._text(a[0], wide))
        return found[0] & 0x10 if found else 0

    def api_PathIsRelative(self, a, wide):
        return int(not re.match(r"\\|[A-Za-z]:", self._text(a[0], wide)))

    def _find_text(self, a, wide, fold):
        if not a[0] or not a[1]:
            return 0
        text, wanted = self._text(a[0], wide, 1 << 20), self._text(a[1], wide, 1 << 16)
        found = text.lower().find(wanted.lower()) if fold else text.find(wanted)
        return a[0] + (found << wide) if found >= 0 else 0

    def api_StrStr(self, a, wide):
        return self._find_text(a, wide, False)

    def api_StrStrI(self, a, wide):
        return self._find_text(a, wide, True)

    def _find_character(self, a, wide, last):
        text, wanted = self._text(a[0], wide, 1 << 20), chr(a[1] & (0xFFFF if wide else 0xFF))
        found = text.rfind(wanted) if last else text.find(wanted)
        return a[0] + (found << wide) if found >= 0 else 0

    def api_StrChr(self, a, wide):
        return self._find_character(a, wide, False)

    def api_StrRChr(self, a, wide):
        return self._find_character([a[0], a[2]], wide, True)

    def api_StrCmp(self, a, wide):
        return self._order(a, wide, False)

    def api_StrCmpI(self, a, wide):
        return self._order(a, wide, True)

    def _compare_starts(self, a, wide, change):
        left, right = (change(self._text(address, wide, a[2] & DWORD)) for address in a[:2])
        return (left > right) - (left < right)

    def api_StrCmpN(self, a, wide):
        return self._compare_starts(a, wide, str)

    def api_StrCmpNI(self, a, wide):
        return self._compare_starts(a, wide, str.casefold)

    def api_StrToInt(self, a, wide):
        number = re.match(r"\s*([+-]?\d+)", self._text(a[0], wide, 64))
        return int(number[1]) & DWORD if number else 0

    def api_StrDup(self, a, wide):
        text = self._text(a[0], wide, 1 << 20)
        return self._store_text(self._heap(len(text) + 1 << wide), text, wide)

    def api_CharNext(self, a, wide):
        return a[0] + (1 << wide) if self._text(a[0], wide, 1) else a[0]

    def api_CharPrev(self, a, wide):
        return max(a[1] - (1 << wide), a[0])

    def _set_case(self, a, wide, change):
        """CharUpper and CharLower: a single character, or a whole string in place."""
        if a[0] < 0x10000:
            return ord(change(chr(a[0]))[0])
        return self._store_text(a[0], change(self._text(a[0], wide, 1 << 20)), wide)

    def api_CharUpper(self, a, wide):
        return self._set_case(a, wide, str.upper)

    def api_CharLower(self, a, wide):
        return self._set_case(a, wide, str.lower)

    def _change_buffer(self, a, wide, change):
        text = change(self._piece(a[0], a[1], wide))
        self.mu.mem_write(a[0], unpack_win32io._encoded(text, wide)[:(a[1] & DWORD) << wide])
        return a[1] & DWORD

    def api_CharUpperBuff(self, a, wide):
        return self._change_buffer(a, wide, str.upper)

    def api_CharLowerBuff(self, a, wide):
        return self._change_buffer(a, wide, str.lower)

    # Messages for a person, who presses the button that the program marks as the default, or else agrees

    def api_MessageBox(self, a, wide):
        text, title = (self._text(address, wide) if address else "" for address in a[1:3])
        self.log.append(f"MessageBox: {text[:160]!r} ({title[:80]!r})")
        kind, default = min(a[3] & 15, len(BUTTONS) - 1), a[3] >> 8 & 3
        return BUTTONS[kind][min(default or AGREE[kind], len(BUTTONS[kind]) - 1)]

    api_MessageBoxEx = api_MessageBoxTimeout = api_MessageBox

    def api_MessageBoxIndirect(self, a, wide):
        text, title = (self._rp(a[0] + index * self.PTR) for index in (3, 4))
        return self.api_MessageBox([0, *(value if value > 0xFFFF else 0 for value in (text, title)),
                                    self._u32(a[0] + 5 * self.PTR)], wide)
