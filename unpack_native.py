"""System calls and ntdll functions that do what a documented function does, shared by both emulators.

Loaders use them to get past programs that watch the documented ones. A host class provides the models of those, and
_end_thread(code), which ends the current thread.
"""

import ntpath
import struct

from unpack_cpu import ALL_PROCESSORS, CYCLES_PER_MS, PROCESSORS
from unpack_desktop import DRIVER_FILES, firmware_table, firmware_tables
import unpack_win32io
from unpack_waits import QPC_FREQUENCY

DWORD = 0xFFFFFFFF
INVALID_CLASS, INVALID_HANDLE, END_OF_FILE = 0xC0000003, 0xC0000008, 0xC0000011
WRONG_SIZE, ACCESS_DENIED, TOO_SMALL, NOT_FOUND = 0xC0000004, 0xC0000022, 0xC0000023, 0xC0000034
NOT_SUPPORTED, INVALID_PARAMETER = 0xC00000BB, 0xC000000D
TYPE_MISMATCH, NAME_EXISTS, NOT_OWNED = 0xC0000024, 0x40000000, 0xC0000046
HANDLE_NOT_CLOSABLE, MISALIGNED, ACCESS_VIOLATION = 0xC0000235, 0x80000002, 0xC0000005
FILE_ATTRIBUTE = 0x20
# FILE_INFORMATION_CLASS
BASIC, STANDARD, RENAME, DISPOSITION, POSITION, ALLOCATION, END = 4, 5, 10, 13, 14, 19, 20
DISPOSITION_EX, RENAME_EX = 64, 65
NT_HINTS = (BASIC, 30, 41, 43)  # Times, completion ports and priorities change nothing that the model shows.
# FILE_INFO_BY_HANDLE_CLASS as the Nt class it stands for.
BY_HANDLE = {3: RENAME, 4: DISPOSITION, 5: ALLOCATION, 6: END, 21: DISPOSITION_EX, 22: RENAME_EX}
HANDLE_HINTS = (0, 12)
END_OF_FILE_OFFSET, CURRENT_OFFSET = (1 << 64) - 1, (1 << 64) - 2  # ByteOffset values with a meaning.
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
# A PC has the other drivers of its system folder loaded as well.
DRIVERS += tuple((0x4D000000 + index * 0x200000, 0x40000, "\\SystemRoot\\System32\\drivers\\" + name)
                 for index, name in enumerate(DRIVER_FILES)
                 if name.lower() not in {path.rsplit("\\", 1)[1].lower() for _, _, path in DRIVERS})
OBJECT_TYPES = {"debug": "DebugObject", "process thread": "Thread", "pipe": "File", "mutex": "Mutant"}
HIDE_FROM_DEBUGGER = 0x11  # THREADINFOCLASS


class NativeCalls:
    contents_moved = False  # Whether the program moved its own contents into a stream to delete its file.

    def api_HeapReAlloc(self, a):
        if a[2] not in self.blocks:
            return self.win32.fail(87)
        result = super().api_HeapReAlloc(a)
        if result and result != a[2]:
            self._free_heap(a[2])
        return result

    api_RtlReAllocateHeap = api_HeapReAlloc

    def _refused(self, buffer, room, returned, alignment=4):
        """Windows looks at both places before it looks at the question, and writes nothing if one of them is no good."""
        room &= DWORD
        if room and buffer % alignment:
            return MISALIGNED
        if room and not self._usable(buffer, room, write=True) or returned and not self._usable(returned, 4, write=True):
            return ACCESS_VIOLATION
        return 0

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
        if refused := self._refused(buffer, room, returned):
            return refused
        if child is None and a[0] != self.CURRENT_PROCESS or self.objects.get(a[0], {}).get("kind") == "process thread":
            return INVALID_HANDLE
        if kind == 0:  # Exit status, PEB, affinity, priority, process and parent.
            peb, identity = (child.peb, child.pid) if child else (self.PEB, unpack_win32io.PROCESS_ID)
            default = unpack_win32io.PROCESS_ID if child else 0
            parent = next((parent for pid, parent, _ in self._processes() if pid == identity), default)
            answer = self._words(self._child_exit_code(child), peb, ALL_PROCESSORS, 8, identity, parent)
        elif kind in (7, 0x1E, 0x1F):
            self._check({7: "ProcessDebugPort", 0x1E: "ProcessDebugObjectHandle", 0x1F: "ProcessDebugFlags"}[kind])
            size = 4 if kind == 0x1F else self.PTR
            if room & DWORD != size:
                return WRONG_SIZE
            answer = int(kind == 0x1F).to_bytes(size, "little")
            return self._answer(buffer, room, returned, answer, 0xC0000353 if kind == 0x1E else 0)
        elif kind in (0x1B, 0x2B):
            path = self._process_path(a[0])
            if not path:
                return NOT_FOUND
            answer = self._named(buffer, "\\Device\\HarddiskVolume3" + path[2:] if kind == 0x1B else path)
        elif kind == 0x1A:  # ProcessWow64Information
            answer = self._words((child.peb if child else self.PEB) if self.PTR == 4 else 0)
        elif kind == 0x1D:  # ProcessBreakOnTermination
            answer = bytes(4)
        else:
            return INVALID_CLASS
        return self._answer(buffer, room, returned, answer)

    def nt_SetInformationProcess(self, a):
        return 0

    def nt_QuerySystemInformation(self, a):
        kind, buffer, room, returned = a[:4]
        kind &= DWORD
        if refused := self._refused(buffer, room, returned, 1 if kind == 0x23 else 4):
            return refused
        if kind == 0:  # Timer, page size, memory, granularity, addresses, processors.
            answer = struct.pack("<7I", 0, 156250, 0x1000, 0x3FD5F1, 1, 0x43FFFF, 0x10000).ljust(24 + self.PTR, b"\0")
            answer += self._words(0x10000, self.USER_END - 1, ALL_PROCESSORS) + struct.pack("<B", PROCESSORS).ljust(self.PTR, b"\0")
        elif kind == 3:  # Boot time and system time.
            answer = struct.pack("<QQqIIQQ", unpack_win32io.FILETIME_BASE,
                                 unpack_win32io.FILETIME_BASE + self.tick * 10000, 0, 0, 0, 0, 0)
        elif kind == 5:
            self._check("SystemProcessInformation")
            answer = self._process_information(buffer)
        elif kind == 0x0B:
            self._check("SystemModuleInformation")
            answer = struct.pack("<I", len(DRIVERS)).ljust(self.PTR, b"\0")
            for index, (base, size, path) in enumerate(DRIVERS):
                base = self._driver_base(base)
                answer += self._words(0, 0, base) + struct.pack("<IIHHHH", size, 0, index, index, 1, path.rindex("\\") + 1)
                answer += path.encode().ljust(256, b"\0")
        elif kind == 0x23:
            self._check("SystemKernelDebuggerInformation")
            answer = b"\0\1"
        elif kind == 0x95:
            self._check("SystemKernelDebuggerInformationEx")
            answer = bytes(3)
        elif kind == 0x4C:  # SystemFirmwareTableInformation
            return self._firmware_information(buffer, room, returned)
        elif kind == 0x67:  # Code integrity is on and accepts no test signatures.
            answer = struct.pack("<II", 8, 1)
        else:
            return INVALID_CLASS
        return self._answer(buffer, room, returned, answer)

    def _firmware_information(self, buffer, room, returned):
        """SYSTEM_FIRMWARE_TABLE_INFORMATION: list the tables of a provider, or give one of them."""
        if room & DWORD < 16:
            return 0xC0000004  # STATUS_INFO_LENGTH_MISMATCH
        self._check("SystemFirmwareTableInformation")
        provider, action, name = struct.unpack("<III", self.mu.mem_read(buffer, 12))
        names = firmware_tables(provider)
        table = None if names is None else struct.pack(f"<{len(names)}I", *names) if action == 0 else firmware_table(provider, name)
        if table is None:
            return 0xC0000225  # STATUS_NOT_FOUND
        self._w32(buffer + 12, len(table))
        if returned:
            self._w32(returned, 16 + len(table))
        if room & DWORD < 16 + len(table):
            return 0xC0000023  # STATUS_BUFFER_TOO_SMALL
        self.mu.mem_write(buffer + 16, table)
        return 0

    def _driver_base(self, low):
        return low | (0x80000000 if self.PTR == 4 else 0xFFFFF800 << 32)

    def api_EnumDeviceDrivers(self, a):
        bases = [self._driver_base(base) for base, _, _ in DRIVERS]
        self._wp(a[0], *bases[:(a[1] & DWORD) // self.PTR])
        self._w32(a[2], len(bases) * self.PTR)
        return 1

    def _driver_name(self, a, wide, whole):
        path = next((path for base, _, path in DRIVERS if self._driver_base(base) == a[0]), None)
        if path is None:
            return self.win32.fail(87)
        name = (path if whole else path.rsplit("\\", 1)[1])[:max((a[2] & DWORD) - 1, 0)]
        if a[2] & DWORD:
            self._store_text(a[1], name, wide)
        return len(name)

    def api_GetDeviceDriverBaseName(self, a, wide):
        return self._driver_name(a, wide, False)

    def api_GetDeviceDriverFileName(self, a, wide):
        return self._driver_name(a, wide, True)

    api_K32EnumDeviceDrivers = api_EnumDeviceDrivers

    # Questions that only a debugger or a sandbox check asks

    def api_WudfIsAnyDebuggerPresent(self, a):
        return 0

    api_WudfIsKernelDebuggerPresent = api_WudfIsUserDebuggerPresent = api_WudfIsAnyDebuggerPresent

    def api_CsrGetProcessId(self, a):
        return 620  # The csrss.exe of session 1 in the process list.

    def api_GetBinaryType(self, a, wide):
        path = self.win32.full_path(self._text(a[0], wide))
        data = self.data if self.win32.is_program(path) else self._system_file(path)
        if not data:
            return self.win32.fail(2)
        machine = struct.unpack_from("<H", data, struct.unpack_from("<I", data, 0x3C)[0] + 4)[0]
        self._w32(a[1], 6 if machine == 0x8664 else 0)
        return 1

    def api_CallNtPowerInformation(self, a):
        """The power capabilities of a desktop PC: sleep S3, hibernation, thermal control and processor throttling."""
        if a[0] & DWORD != 4:  # SystemPowerCapabilities is the only level that is known.
            return 0xC0000002
        if a[4] & DWORD < 76:
            return 0xC0000023
        answer = bytearray(76)
        for offset in (0, 5, 6, 7, 8, 9, 13, 14, 18, 19):
            answer[offset] = 1
        answer[15], answer[16] = 5, 100
        self.mu.mem_write(a[3], bytes(answer))
        return 0

    nt_PowerInformation = api_CallNtPowerInformation

    def nt_QueryLicenseValue(self, a):
        if self._counted_text(a[0], True) != "Kernel-VMDetection-Private":
            return 0xC0000034
        if a[1]:
            self._w32(a[1], 4)  # REG_DWORD
        self._w32(a[4], 4)
        if a[3] < 4:
            return 0xC0000023
        self._w32(a[2], 0)
        return 0

    def api_HeapQueryInformation(self, a):
        if a[1] & DWORD:  # Only the compatibility class can be asked. Windows 10 heaps use the low fragmentation heap.
            return self.win32.fail(87)
        if a[3] < 4:
            return self.win32.fail(122)
        self._w32(a[2], 2)
        return 1
    api_K32GetDeviceDriverBaseNameA = lambda self, a: self._driver_name(a, False, False)
    api_K32GetDeviceDriverBaseNameW = lambda self, a: self._driver_name(a, True, False)

    def nt_QueryVirtualMemory(self, a):
        kind = a[2] & DWORD
        if kind == 0:
            return super().nt_QueryVirtualMemory(a)
        if kind == 2:
            path = self._mapped_file(a[0], a[1])
            if not path:
                return 0xC0000141  # STATUS_INVALID_ADDRESS
            answer = self._named(a[3], "\\Device\\HarddiskVolume3" + path[2:])
            if a[5]:
                self._wp(a[5], len(answer))
            return self._answer(a[3], a[4], 0, answer)
        if kind == 4:
            error = self._working_set(a[0], a[3], a[4])
            return {0: 0, 6: INVALID_HANDLE, 87: WRONG_SIZE}[error]
        return INVALID_CLASS

    def nt_IsProcessInJob(self, a):
        if a[0] != self.CURRENT_PROCESS and self._child(a[0]) is None or a[1]:
            return INVALID_HANDLE
        return 0x123  # STATUS_PROCESS_NOT_IN_JOB

    def api_IsProcessInJob(self, a):
        if self.nt_IsProcessInJob(a) == INVALID_HANDLE:
            return self.win32.fail(6)
        self._w32(a[2], 0)
        return 1

    def nt_QueryInformationJobObject(self, a):
        return INVALID_HANDLE if a[0] else ACCESS_DENIED

    def api_QueryInformationJobObject(self, a):
        return self.win32.fail(6 if a[0] else 5)

    def nt_CreateDebugObject(self, a):
        self._check("NtCreateDebugObject")
        self._wp(a[0], self._object("debug"))
        return 0

    def nt_QueryObject(self, a):
        """What kind of object a handle stands for, and how many of them there are."""
        handle, kind, buffer, room, returned = a[:5]
        kind &= DWORD
        if refused := self._refused(buffer, room, returned):
            return refused
        if kind not in (0, 2, 3, 4):
            return INVALID_CLASS
        self._check("NtQueryObject")
        if kind == 3:
            types = ("debug", "event", "file", "mutex", "process", "section", "semaphore", "thread", "timer", "token")
            answer = self._words(len(types))
            for name in types:
                entry = self._object_type(buffer + len(answer), name)
                answer += entry.ljust(len(entry) + (-len(entry) % self.PTR), b"\0")
        elif self._handle_known(handle, pseudo=True):
            if kind == 2:
                name = {self.CURRENT_PROCESS: "process", self.CURRENT_THREAD: "thread"}.get(handle)
                answer = self._object_type(buffer, name or self.objects.get(handle, {}).get("kind", "file"))
            else:
                flags = self.handle_flags.get(handle, 0)
                answer = bytes((flags & 1, flags >> 1)) if kind == 4 else struct.pack("<4I", flags, 0, 1, 1) + bytes(40)
        else:
            return INVALID_HANDLE
        return self._answer(buffer, room, returned, answer)

    def _object_type(self, buffer, kind):
        objects = {id(item) for item in self.objects.values() if item["kind"] == kind}
        count = sum(item["kind"] == kind for item in self.objects.values())
        return self._named(buffer, OBJECT_TYPES.get(kind, kind.title()), struct.pack("<II", len(objects), count) + bytes(80))

    def nt_SystemDebugControl(self, a):
        self._check("NtSystemDebugControl")
        return 0xC0000354 if a[0] & DWORD == 20 else ACCESS_DENIED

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
            if a[3] & DWORD:
                return WRONG_SIZE
            thread = self._thread_of(a[0])
            if thread is None:
                return INVALID_HANDLE
            thread["hidden"] = True
        return 0

    def nt_QueryInformationThread(self, a):
        thread, kind = self._thread_of(a[0]), a[1] & DWORD
        if refused := self._refused(*a[2:5]):
            return refused
        if thread is None:
            return INVALID_HANDLE
        if kind == 0:  # Exit status, TEB, process and thread, affinity, priorities.
            words = 259, thread["teb"], unpack_win32io.PROCESS_ID, self._thread_id(thread), ALL_PROCESSORS
            answer = struct.pack("<5I2i" if self.PTR == 4 else "<5Q2i", *words, 8, 8)
        elif kind == HIDE_FROM_DEBUGGER:
            if a[3] & DWORD != 1:
                return WRONG_SIZE
            answer = bytes((thread.get("hidden", False),))
        else:
            return INVALID_CLASS
        return self._answer(a[2], a[3], a[4], answer)

    def _handle_known(self, handle, pseudo=False):
        return (handle in self.objects or handle in self.win32.files or handle in self.reg_handles
                or handle in unpack_win32io.STANDARD_HANDLES or pseudo and handle in (self.CURRENT_PROCESS, self.CURRENT_THREAD))

    def _set_handle_flags(self, handle, mask, flags):
        if not self._handle_known(handle):
            return False
        value = self.handle_flags.get(handle, 0) & ~(mask & 3) | flags & mask & 3
        if value:
            self.handle_flags[handle] = value
        else:
            self.handle_flags.pop(handle, None)
        return True

    def api_SetHandleInformation(self, a):
        return 1 if self._set_handle_flags(*a[:3]) else self.win32.fail(6)

    def api_GetHandleInformation(self, a):
        if not self._handle_known(a[0]):
            return self.win32.fail(6)
        self._w32(a[1], self.handle_flags.get(a[0], 0))
        return 1

    def nt_SetInformationObject(self, a):
        if a[1] & DWORD != 4:
            return INVALID_CLASS
        if a[3] & DWORD != 2:
            return WRONG_SIZE
        inherit, protect = self.mu.mem_read(a[2], 2)
        return 0 if self._set_handle_flags(a[0], 3, bool(inherit) | bool(protect) << 1) else INVALID_HANDLE

    def api_CloseHandle(self, a):
        self._cpu_cycles(1500)  # A call into the kernel. Sandbox checks time it against one that stays in user mode.
        status = self.nt_Close(a)
        return self.win32.fail(6) if status else 1

    def nt_Close(self, a):
        handle = a[0]
        if not self._handle_known(handle):
            return INVALID_HANDLE
        if self.handle_flags.get(handle, 0) & 2:
            return HANDLE_NOT_CLOSABLE
        self._close_pipe(handle)
        self._close_named_object(handle)
        self._close_file(handle)
        self.reg_handles.pop(handle, None)
        self.handle_flags.pop(handle, None)
        return 0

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
        return self._nt_event(a[0], False)

    nt_ClearEvent = nt_ResetEvent

    def _create_named(self, result, attributes, kind, **fields):
        """The Nt forms, which share their names with the documented ones."""
        name = self._object_name(attributes).rpartition("BaseNamedObjects\\")[2]
        handle = self._open_object(name, kind, **fields)
        if not handle:
            return NOT_FOUND if self.win32.last_error == 2 else TYPE_MISMATCH
        self._wp(result, handle)
        return NAME_EXISTS if fields and self.win32.last_error == 183 else 0

    def nt_CreateEvent(self, a):
        return self._create_named(a[0], a[2], "event", manual=not a[3] & DWORD, signaled=bool(a[4] & 0xFF))

    def nt_CreateMutant(self, a):
        return self._create_named(a[0], a[2], "mutex", **self._new_mutex(a[3] & 0xFF))

    def nt_ReleaseMutant(self, a):
        return 0 if self.api_ReleaseMutex(a) else NOT_OWNED if self.win32.last_error == 288 else INVALID_HANDLE

    def nt_CreateSemaphore(self, a):
        count, maximum = a[3] & DWORD, a[4] & DWORD
        if not 0 < maximum <= 0x7FFFFFFF or count > maximum:
            return INVALID_PARAMETER
        return self._create_named(a[0], a[2], "semaphore", count=count, maximum=maximum)

    def nt_ReleaseSemaphore(self, a):
        if self.api_ReleaseSemaphore(a):
            return 0
        # Win32 names these errors for the same three reasons.
        return {87: INVALID_PARAMETER, 298: 0xC0000047}.get(self.win32.last_error, INVALID_HANDLE)

    def nt_CreateTimer(self, a):
        return self._create_named(a[0], a[2], "timer", manual=not a[3] & DWORD, signaled=False)

    def nt_SetTimer(self, a):
        signaled = self._signaled(a[0])
        if not self.api_SetWaitableTimer((a[0], a[1], a[5], a[2], a[3])):
            return INVALID_HANDLE
        if a[6]:
            self.mu.mem_write(a[6], bytes((signaled,)))
        return 0

    def nt_CancelTimer(self, a):
        signaled = self._signaled(a[0])
        if not self.api_CancelWaitableTimer(a):
            return INVALID_HANDLE
        if a[1]:
            self.mu.mem_write(a[1], bytes((signaled,)))
        return 0

    def nt_QueryTimer(self, a):
        item = self.objects.get(a[0], {})
        if item.get("kind") != "timer":
            return INVALID_HANDLE
        if a[1] & DWORD:
            return INVALID_CLASS
        remaining = max(0, (item.get("due") or self.tick) - self.tick)
        return self._answer(a[2], a[3], a[4], struct.pack("<QB7x", remaining * 10000, self._signaled(a[0])))

    def nt_OpenEvent(self, a):
        return self._create_named(a[0], a[2], "event")

    def nt_OpenMutant(self, a):
        return self._create_named(a[0], a[2], "mutex")

    def nt_OpenSemaphore(self, a):
        return self._create_named(a[0], a[2], "semaphore")

    def nt_OpenTimer(self, a):
        return self._create_named(a[0], a[2], "timer")

    # Time

    def _on_rdtsc(self, mu, address, size, length):
        opcode = b"\x0f\x31" if length == 2 else b"\x0f\x01\xf9"
        if size != length or mu.mem_read(address, length) != opcode:
            return
        from unicorn.x86_const import UC_X86_REG_ECX, UC_X86_REG_EFLAGS, UC_X86_REG_RCX

        self.clock_reads += 1
        self._cpu_cycles(32 if self.clock_reads <= 5000 else CYCLES_PER_MS // 10)
        low, high, pointer = self.CLOCK_REGISTERS
        mu.reg_write(low, self.tsc & DWORD)
        mu.reg_write(high, self.tsc >> 32)
        if length == 3:
            mu.reg_write(UC_X86_REG_ECX if self.PTR == 4 else UC_X86_REG_RCX, 0)
        mu.reg_write(pointer, address + length)
        flags = mu.reg_read(UC_X86_REG_EFLAGS)
        if flags & 0x100:  # The instruction is answered here, so the single step behind it is raised here as well.
            if self.PTR == 4:
                self.interrupt = 1
            else:
                self.pending_exception = (0x80000004, address + length, 0, 0, flags & ~0x100)
            mu.emu_stop()

    def api_GetTickCount64(self, a):
        return self.tick

    def api_GetTickCount(self, a):
        return self.tick & DWORD

    api_timeGetTime = api_GetTickCount

    def api_QueryPerformanceCounter(self, a):
        self.mu.mem_write(a[0], struct.pack("<Q", self._counter()))
        return 1

    def api_QueryPerformanceFrequency(self, a):
        self.mu.mem_write(a[0], struct.pack("<Q", QPC_FREQUENCY))
        return 1

    def nt_QuerySystemTime(self, a):
        date = unpack_win32io.FILETIME_BASE + self.win32.clock() * 10000
        self.mu.mem_write(a[0], struct.pack("<Q", date))
        return 0

    def nt_QueryPerformanceCounter(self, a):
        self.api_QueryPerformanceCounter(a)
        if a[1]:
            self.api_QueryPerformanceFrequency(a[1:])
        return 0

    # Files and sections

    def nt_OpenSection(self, a):
        name = self._section_name(a[2])
        if name in self.named_objects:
            return TYPE_MISMATCH
        mapping = self.named_maps.get(name)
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

    def _byte_offset(self, file, pointer):
        """Where a system call reads or writes: the offset it names, the end, or the file's position."""
        offset = struct.unpack("<Q", self.mu.mem_read(pointer, 8))[0] if pointer else CURRENT_OFFSET
        if offset == CURRENT_OFFSET:
            return file["pos"]
        return len(file["data"]) if offset == END_OF_FILE_OFFSET else offset & 0x7FFFFFFF

    def nt_ReadFile(self, a):
        file, size = self.win32.files.get(a[0]), a[6] & DWORD
        if file is None or file.get("mapping"):
            return INVALID_HANDLE
        self._sync_file(file["data"])
        if a[7] and struct.unpack("<Q", self.mu.mem_read(a[7], 8))[0] == END_OF_FILE_OFFSET:
            return INVALID_PARAMETER
        file["pos"] = self._byte_offset(file, a[7])
        data = bytes(file["data"][file["pos"]:file["pos"] + size])
        if size and not data:
            return END_OF_FILE
        self.mu.mem_write(a[5], data)
        file["pos"] += len(data)
        self._wp(a[4], 0, len(data))
        self._set_event(a[1], True)
        return 0

    def nt_WriteFile(self, a):
        file = self.win32.files.get(a[0])
        if file is not None and not file.get("mapping"):
            self._sync_file(file["data"])
            file["pos"] = self._byte_offset(file, a[7])
        return super().nt_WriteFile((*a[:7], 0, *a[8:]))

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

    def _rename_handle(self, file, info, replace, native):
        """FILE_RENAME_INFORMATION through the model of MoveFile. An NTSTATUS."""
        root, length = self._rp(info + self.PTR), self._u32(info + 2 * self.PTR)
        name = self._bytes(info + 2 * self.PTR + 4, min(length, 0xFFFE)).decode("utf-16le", "replace").split("\0")[0]
        name = name.removeprefix("\\??\\")
        own = self.win32.is_program(file.get("name", ""))
        source = file["name"] if own else next(
            (item["path"] for item in self.win32.disk.values() if item["data"] is file["data"]), None)
        if name.startswith(":"):
            # Programs move their contents into a stream so that Windows lets them delete their running file.
            self.contents_moved |= own
            return 0
        if source is None or root:
            self.log.append(f"Rename of {file.get('name', 'a file')!r} to {name!r} is not modeled")
            return NOT_SUPPORTED
        if native and not ntpath.dirname(name):
            name = ntpath.join(ntpath.dirname(source), name)
        share = file.get("share")
        file["share"] = 7  # The handle that renames does not stand in its own way.
        done = self._move_file(source, name, replace)
        file["share"] = 7 if share is None else share
        return 0 if done else {183: 0xC0000035, 32: 0xC0000043}.get(self.win32.last_error, ACCESS_DENIED)

    def _set_disposition(self, file, delete):
        """Delete the file when its last handle closes, or take that back. An NTSTATUS."""
        key = next((key for key, item in self.win32.disk.items() if item["data"] is file["data"]), None)
        if not delete:
            self.delete_on_close.pop(id(file["data"]), None)
            return 0
        if key is None:
            return 0 if self.contents_moved and self.win32.is_program(file.get("name", "")) else ACCESS_DENIED
        if self.win32.disk[key].get("readonly"):
            return ACCESS_DENIED
        self.delete_on_close[id(file["data"])] = self.win32.disk[key]["path"]
        return 0

    def _set_file_information(self, handle, kind, info):
        """Do what a file information class asks for, or say that it was not done."""
        file = self.win32.files[handle]
        if kind in NT_HINTS:
            return 0
        if kind in (RENAME, RENAME_EX, DISPOSITION, DISPOSITION_EX):
            if not file.get("modes", 4) & 4:  # Opened without the right to delete.
                return ACCESS_DENIED
            if kind in (RENAME, RENAME_EX):
                return self._rename_handle(file, info, bool(self.mu.mem_read(info, 1)[0] & 1), True)
            return self._set_disposition(file, self.mu.mem_read(info, 1)[0] & (1 if kind == DISPOSITION_EX else 0xFF))
        if kind not in (POSITION, ALLOCATION, END):
            return INVALID_CLASS
        value = struct.unpack("<Q", self.mu.mem_read(info, 8))[0] & 0x7FFFFFFF
        if kind == POSITION:
            file["pos"] = value
        elif not file.get("writes"):
            return ACCESS_DENIED
        elif (kind == END or value < len(file["data"])) and not self._set_size(handle, value):  # Allocation only cuts.
            return ACCESS_DENIED
        return 0

    def nt_SetInformationFile(self, a):
        if a[0] not in self.win32.files:
            return INVALID_HANDLE
        status = self._set_file_information(a[0], a[4] & DWORD, a[2])
        if not status:
            self._wp(a[1], 0, 0)
        return status

    def api_SetFileInformationByHandle(self, a):
        if a[0] not in self.win32.files:
            return self.win32.fail(6)
        kind = a[1] & DWORD
        if kind in HANDLE_HINTS:
            return 1
        kind = BY_HANDLE.get(kind)
        if kind is None:
            return self.win32.fail(87)
        if kind in (RENAME, RENAME_EX):  # A path without a folder is relative to the current one here.
            file = self.win32.files[a[0]]
            status = (self._rename_handle(file, a[2], bool(self.mu.mem_read(a[2], 1)[0] & 1), False)
                      if file.get("modes", 4) & 4 else ACCESS_DENIED)
        else:
            status = self._set_file_information(a[0], kind, a[2])
        if not status:
            return 1
        return self.win32.fail({NOT_SUPPORTED: 50, 0xC0000035: 183, 0xC0000043: 32}.get(status, 5))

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
        return 0 if self._delete_value(a[0], self._path_text(a[1])) else NOT_FOUND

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
