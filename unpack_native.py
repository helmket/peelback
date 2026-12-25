"""System calls and ntdll functions that do what a documented function does, shared by both emulators.

Loaders use them to get past programs that watch the documented ones. A host class provides the models of those, and
_end_thread(code), which ends the current thread.
"""

import ntpath
import struct

import unpack_win32io

DWORD = 0xFFFFFFFF
INVALID_CLASS, INVALID_HANDLE, END_OF_FILE = 0xC0000003, 0xC0000008, 0xC0000011
WRONG_SIZE, ACCESS_DENIED, TOO_SMALL, NOT_FOUND = 0xC0000004, 0xC0000022, 0xC0000023, 0xC0000034
FILE_ATTRIBUTE = 0x20
# FILE_INFORMATION_CLASS
BASIC, STANDARD, POSITION, END = 4, 5, 14, 20
# Address of each driver without its high bits, its size and its path.
DRIVERS = (
    (0x4A000000, 0x01046000, "\\SystemRoot\\system32\\ntoskrnl.exe"),
    (0x4B100000, 0x00006000, "\\SystemRoot\\system32\\hal.dll"),
    (0x4B200000, 0x0000B000, "\\SystemRoot\\system32\\kdcom.dll"),
    (0x4B400000, 0x000E4000, "\\SystemRoot\\system32\\CI.dll"),
    (0x4C000000, 0x002E0000, "\\SystemRoot\\System32\\Drivers\\NTFS.sys"),
    (0x4C400000, 0x0016F000, "\\SystemRoot\\system32\\drivers\\ndis.sys"),
    (0x4C600000, 0x00310000, "\\SystemRoot\\System32\\drivers\\tcpip.sys"),
)
OBJECT_TYPES = {"debug": "DebugObject", "process thread": "Thread"}
PARENT_ID, PROCESSORS, ALL_PROCESSORS = 2576, 8, 0xFF
HIDE_FROM_DEBUGGER = 0x11  # THREADINFOCLASS


class NativeCalls:
    hidden = False  # Whether the program told Windows to keep a thread from debuggers.

    def api_HeapReAlloc(self, a):
        if a[2] not in self.blocks:
            return self.win32.fail(87)
        result = super().api_HeapReAlloc(a)
        if result and result != a[2]:
            self._free_heap(a[2])
        return result

    api_RtlReAllocateHeap = api_HeapReAlloc

    def _answer(self, buffer, room, returned, answer, status=0):
        """Give the answer to a question, and its size."""
        if room & DWORD >= len(answer):
            self.mu.mem_write(buffer, answer)
        else:
            status = WRONG_SIZE
        if returned:
            self._w32(returned, len(answer))
        return status

    def _words(self, *values):
        return struct.pack(f"<{len(values)}{'I' if self.PTR == 4 else 'Q'}", *values)

    def _named(self, buffer, text, extra=b""):
        """A UNICODE_STRING at buffer, more fields after it, and then its text."""
        raw, start = text.encode("utf-16le"), 2 * self.PTR + len(extra)
        head = struct.pack("<HH", len(raw), len(raw) + 2).ljust(self.PTR, b"\0") + self._words(buffer + start)
        return head + extra + raw + b"\0\0"

    # Questions about processes, the system and memory

    def nt_QueryInformationProcess(self, a):
        child, kind, buffer = self._child(a[0]), a[1] & DWORD, a[2]
        room, returned = a[3:5]
        if kind == 0:  # Exit status, PEB, affinity, priority, process and parent.
            peb, identity = (child.peb, child.pid) if child else (self.PEB, unpack_win32io.PROCESS_ID)
            return self._answer(buffer, room, returned, self._words(self._child_exit_code(child), peb, ALL_PROCESSORS, 8, identity, PARENT_ID))
        if kind == 0x1E:
            self._check("ProcessDebugObjectHandle")
            if room & DWORD == self.PTR and buffer & 3:
                return 0x80000002  # STATUS_DATATYPE_MISALIGNMENT
            return self._answer(buffer, room, returned, self._words(0), 0xC0000353)  # STATUS_PORT_NOT_SET
        if kind == 0x1F:
            self._check("ProcessDebugFlags")
            return self._answer(buffer, room, returned, struct.pack("<I", 1))
        if kind == 0x1B:
            path = "\\Device\\HarddiskVolume3" + (self._process_path(a[0]) or "C:")[2:]
            return self._answer(buffer, room, returned, self._named(buffer, path))
        if kind == 7:
            self._check("ProcessDebugPort")
        if kind == 0x1A:  # A 32-bit program gets the address of its PEB, others nothing.
            return self._answer(buffer, room, returned, self._words(self.PEB if self.PTR == 4 else 0))
        return self._answer(buffer, room, returned, bytes(self.PTR if kind == 7 else 4))

    def nt_SetInformationProcess(self, a):
        return 0

    def nt_QuerySystemInformation(self, a):
        kind, buffer, room, returned = a[:4]
        kind &= DWORD
        if kind == 0:  # Timer, page size, memory, granularity, addresses, processors.
            answer = struct.pack("<7I", 0, 156250, 0x1000, 0x3FD5F1, 1, 0x43FFFF, 0x10000).ljust(24 + self.PTR, b"\0")
            answer += self._words(0x10000, self.USER_END - 1, ALL_PROCESSORS) + struct.pack("<B", PROCESSORS).ljust(self.PTR, b"\0")
        elif kind == 5:
            self._check("SystemProcessInformation")
            answer = self._process_information(buffer)
        elif kind == 0x0B:
            self._check("SystemModuleInformation")
            answer = struct.pack("<I", len(DRIVERS)).ljust(self.PTR, b"\0")
            for index, (base, size, path) in enumerate(DRIVERS):
                base |= 0x80000000 if self.PTR == 4 else 0xFFFFF800 << 32
                answer += self._words(0, 0, base) + struct.pack("<IIHHHH", size, 0, index, index, 1, path.rindex("\\") + 1)
                answer += path.encode().ljust(256, b"\0")
        elif kind == 0x23:
            self._check("SystemKernelDebuggerInformation")
            answer = b"\0\1"
        elif kind == 0x67:  # Code integrity is on and accepts no test signatures.
            answer = struct.pack("<II", 8, 1)
        else:
            answer = bytes(min(room & DWORD, 0x40))
        return self._answer(buffer, room, returned, answer)

    def nt_QueryVirtualMemory(self, a):
        if a[2] & DWORD != 2:
            return INVALID_CLASS if a[2] & DWORD else super().nt_QueryVirtualMemory(a)
        base = self._module_at(a[1])
        if not base:
            return 0xC0000141  # STATUS_INVALID_ADDRESS
        path = "\\Device\\HarddiskVolume3" + self._module_path(base)[2:]
        return self._answer(a[3], a[4], a[5], self._named(a[3], path))

    def nt_CreateDebugObject(self, a):
        self._check("NtCreateDebugObject")
        self._wp(a[0], self._object("debug"))
        return 0

    def nt_QueryObject(self, a):
        """What kind of object a handle stands for, and how many of them there are."""
        if a[1] & DWORD != 2:
            return INVALID_CLASS
        self._check("NtQueryObject")
        kind = self.objects.get(a[0], {}).get("kind", "file")
        count = max(1, sum(item["kind"] == kind for item in self.objects.values()))
        extra = struct.pack("<II", count, count) + bytes(80)
        return self._answer(a[2], a[3], a[4], self._named(a[2], OBJECT_TYPES.get(kind, kind.title()), extra))

    def nt_RaiseHardError(self, a):
        """Show an error message. The process is over afterwards."""
        if a[1] & a[2] & 1 and a[3]:
            self.log.append(f"Error message {self._counted_text(self._rp(a[3]), True)[:256]!r}")
        return self._quit(1)

    # Processes and threads

    def api_RtlExitUserProcess(self, a):
        return self._quit(a[0] & DWORD)

    def nt_TerminateProcess(self, a):
        # Without a handle, the call ends all other threads. Programs do that first when they exit.
        if not a[0]:
            return 0
        if a[0] == self.CURRENT_PROCESS:
            return self._quit(a[1] & DWORD)
        if not self.api_TerminateProcess(a):
            return 0xC0000008 if self.win32.last_error == 6 else 0xC0000022
        return 0

    def api_RtlExitUserThread(self, a):
        return self._end_thread(a[0] & DWORD)

    def nt_TerminateThread(self, a):
        done = self.api_TerminateThread((a[0] or self.CURRENT_THREAD, a[1]))
        return done if done is None else 0

    def nt_SuspendThread(self, a):
        count = self.api_SuspendThread(a)
        if a[1]:
            self._w32(a[1], count)
        return 0

    def nt_SetInformationThread(self, a):
        if a[1] & DWORD == HIDE_FROM_DEBUGGER:
            self._check("ThreadHideFromDebugger")
            if a[2] or a[3] & DWORD:
                return WRONG_SIZE
            self.hidden = True
        return 0

    def nt_QueryInformationThread(self, a):
        thread, kind = self._thread_of(a[0]), a[1] & DWORD
        if thread is None:
            return INVALID_HANDLE
        if kind == 0:  # Exit status, TEB, process and thread, affinity, priorities.
            words = 259, thread["teb"], unpack_win32io.PROCESS_ID, self._thread_id(thread), ALL_PROCESSORS
            answer = struct.pack("<5I2i" if self.PTR == 4 else "<5Q2i", *words, 8, 8)
        elif kind == HIDE_FROM_DEBUGGER:
            answer = bytes((self.hidden,))
        else:
            return INVALID_CLASS
        return self._answer(a[2], a[3], a[4], answer)

    def nt_Close(self, a):
        return 0 if self.api_CloseHandle(a) else INVALID_HANDLE

    def nt_QueryInformationToken(self, a):
        return 0 if self.api_GetTokenInformation(a) else TOO_SMALL

    def api_DuplicateHandle(self, a):
        source = a[1]
        pseudo = (DWORD, DWORD - 1, *unpack_win32io.STANDARD_HANDLES)
        if source & DWORD not in pseudo and source not in self.objects and source not in self.win32.files:
            return self.win32.fail(6)
        return super().api_DuplicateHandle(a)

    def nt_DuplicateObject(self, a):
        if not a[3]:
            return self.nt_Close(a[1:])
        return 0 if self.api_DuplicateHandle((*a[:5], 0, a[6])) else INVALID_HANDLE

    # Events, timers and other things to wait for

    def nt_ResetEvent(self, a):
        self._set_event(a[0], False)
        return 0

    nt_ClearEvent = nt_ResetEvent

    def nt_CreateMutant(self, a):
        self._wp(a[0], self.api_CreateMutex((0, 0, 0), True))
        return 0

    def nt_CreateSemaphore(self, a):
        self._wp(a[0], self.api_CreateSemaphore((0, a[3]), True))
        return 0

    def nt_ReleaseSemaphore(self, a):
        return 0 if self.api_ReleaseSemaphore(a) else INVALID_HANDLE

    def nt_CreateTimer(self, a):
        self._wp(a[0], self.api_CreateWaitableTimer((0, not a[3] & DWORD), True))
        return 0

    def nt_SetTimer(self, a):
        return 0 if self.api_SetWaitableTimer((a[0], a[1], a[5], a[2], a[3])) else INVALID_HANDLE

    def nt_CancelTimer(self, a):
        self.api_CancelWaitableTimer(a)
        return 0

    def nt_OpenEvent(self, a):
        return NOT_FOUND  # Every named object is new.

    nt_OpenMutant = nt_OpenSemaphore = nt_OpenTimer = nt_OpenEvent

    # Time

    def nt_QuerySystemTime(self, a):
        date = unpack_win32io.FILETIME_BASE + self.win32.clock() * 10000
        self.mu.mem_write(a[0], struct.pack("<Q", date))
        return 0

    def nt_QueryPerformanceCounter(self, a):
        self.mu.mem_write(a[0], struct.pack("<Q", self.tick * 10000))
        if a[1]:
            self.mu.mem_write(a[1], struct.pack("<Q", 10000000))
        return 0

    # Files and sections

    def nt_OpenSection(self, a):
        mapping = self.named_maps.get(self._section_name(a[2]))
        if mapping is not None:
            self._wp(a[0], self._mapping_handle(mapping))
            return 0
        path = self._object_name(a[2]).lower()
        place = self._system_dll(ntpath.basename(path)) if path.startswith(("\\knowndlls\\", "\\knowndlls32\\")) else None
        if place is None:
            return NOT_FOUND
        self._wp(a[0], self._object("system section", place=place))
        return 0

    def _map_other_section(self, a):
        address, size = self.objects.get(a[0], {}).get("place", (0, 0))
        view = size and self._allocate(size)
        if not view:
            return 0xC0000017 if size else INVALID_HANDLE
        self.mu.mem_write(view, bytes(self.mu.mem_read(address, size)))
        self.views[view] = ({}, size, None, 0)
        self._wp(a[2], view)
        if a[6]:
            self._wp(a[6], size)
        return 0x40000003  # STATUS_IMAGE_NOT_AT_BASE

    def nt_OpenFile(self, a):
        return self.nt_CreateFile((*a[:4], 0, 0, a[4], 1, a[5]))

    def nt_ReadFile(self, a):
        file, size = self.win32.files.get(a[0]), a[6] & DWORD
        if file is None or file.get("mapping"):
            return INVALID_HANDLE
        self._sync_file(file["data"])
        if a[7]:
            file["pos"] = struct.unpack("<Q", self.mu.mem_read(a[7], 8))[0] & 0x7FFFFFFF
        data = bytes(file["data"][file["pos"]:file["pos"] + size])
        if size and not data:
            return END_OF_FILE
        self.mu.mem_write(a[5], data)
        file["pos"] += len(data)
        self._wp(a[4], 0, len(data))
        self._set_event(a[1], True)
        return 0

    def nt_QueryInformationFile(self, a):
        file, kind = self.win32.files.get(a[0]), a[4] & DWORD
        if file is None:
            return INVALID_HANDLE
        size, date = len(file["data"]), unpack_win32io.FILETIME_BASE
        answer = {BASIC: struct.pack("<4QII", date, date, date, date, FILE_ATTRIBUTE, 0),
                  STANDARD: struct.pack("<QQIBBH", size + 0xFFF & ~0xFFF, size, 1, 0, 0, 0),
                  POSITION: struct.pack("<Q", file["pos"])}.get(kind)
        if answer is None:
            return INVALID_CLASS
        if a[3] & DWORD < len(answer):
            return WRONG_SIZE
        self.mu.mem_write(a[2], answer)
        self._wp(a[1], 0, len(answer))
        return 0

    def _set_size(self, handle, size):
        file = self.win32.files[handle]
        file["pos"], before = size, file["pos"]
        done = self.win32.handle("SetEndOfFile", (handle,))
        file["pos"] = before
        return done

    def nt_SetInformationFile(self, a):
        file, kind = self.win32.files.get(a[0]), a[4] & DWORD
        if file is None:
            return INVALID_HANDLE
        if kind in (POSITION, END):
            value = struct.unpack("<Q", self.mu.mem_read(a[2], 8))[0] & 0x7FFFFFFF
            if kind == POSITION:
                file["pos"] = value
            elif not self._set_size(a[0], value):
                return ACCESS_DENIED
        self._wp(a[1], 0, 0)
        return 0

    def api_SetFileInformationByHandle(self, a):
        if a[0] not in self.win32.files:
            return self.win32.fail(6)
        if a[1] & DWORD == 6:  # FileEndOfFileInfo
            return self._set_size(a[0], struct.unpack("<Q", self.mu.mem_read(a[2], 8))[0] & 0x7FFFFFFF)
        return 1

    def nt_QueryAttributesFile(self, a):
        found = self._attributes(self._object_name(a[0]))
        if found is None:
            return NOT_FOUND
        date = unpack_win32io.FILETIME_BASE
        self.mu.mem_write(a[1], struct.pack("<4QII", date, date, date, date, found[0], 0))
        return 0

    # Registry

    def _open_native_key(self, attributes, result, create):
        parent = self._rp(attributes + self.PTR)
        return NOT_FOUND if self._open_key(parent, self._object_name(attributes), result, create) else 0

    def nt_OpenKey(self, a):
        return self._open_native_key(a[2], a[0], False)

    nt_OpenKeyEx = nt_OpenKey

    def nt_CreateKey(self, a):
        if a[6]:
            self._w32(a[6], 1)
        return self._open_native_key(a[2], a[0], True)

    def nt_SetValueKey(self, a):
        return INVALID_HANDLE if self._set_value(a[0], self._path_text(a[1]), a[3], a[4], a[5], True) else 0

    def nt_QueryValueKey(self, a):
        found = self._lookup_reg_value(self.reg_handles.get(a[0], ""), self._path_text(a[1]))
        if found is None:
            return NOT_FOUND
        if a[2] & DWORD != 2:  # KeyValuePartialInformation
            return INVALID_CLASS
        data = self._value_bytes(found[1], True)
        self._w32(a[5], 12 + len(data))
        if a[4] & DWORD < 12:
            return TOO_SMALL
        self._w32(a[3], 0, found[0], len(data))
        if a[4] & DWORD < 12 + len(data):
            return 0x80000005
        self.mu.mem_write(a[3] + 12, data)
        return 0

    def nt_DeleteValueKey(self, a):
        known = self.registry.get(self.reg_handles.get(a[0]), {}).pop(self._path_text(a[1]).lower(), None)
        return NOT_FOUND if known is None else 0

    # Resources

    def api_LdrFindResource_U(self, a):
        kind, name = self._rp(a[1]), self._rp(a[1] + self.PTR)
        entry = self._find_resource_entry(a[0], kind, name, True)
        if not entry:
            return 0xC000008B  # STATUS_RESOURCE_NAME_NOT_FOUND
        self._wp(a[3], entry)
        return 0

    def api_LdrAccessResource(self, a):
        if a[2]:
            self._wp(a[2], self.base + self._u32(a[1]))
        if a[3]:
            self._w32(a[3], self._u32(a[1] + 4))
        return 0
