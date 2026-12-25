"""What threads wait for and what each one has for itself, shared by both emulators.

Each emulator switches threads in its own way. Events, timers, semaphores, completion ports, thread-local memory
and the clock page behave the same in both. A host class provides guest memory, _heap, _handle, win32, objects and

    _pause(wait)              let other threads run until the wait is over
    _run_apcs(result)         run the queued APCs of the current thread, after which the call returns this result
    _teb()                    the address of the current thread's TEB
    _this_thread()            the record of the current thread
    _thread_ended(thread)     whether that thread is done
"""

import struct

import unpack_win32io
from unpack_triage import tls_directory

DWORD = 0xFFFFFFFF
WAIT_TIMEOUT, APC_RAN, WAIT_ABANDONED = 0x102, 0xC0, 0x80
STATUS_CANCELLED = 0xC0000120
CLOCK_PAGE = 0x7FFE0000  # KUSER_SHARED_DATA
CYCLES_PER_MS = 2_600_000
TICKS_PER_SECOND = 64
CALLS_PER_MS = 32
CLOCK_QUERIES = frozenset((
    "GetTickCount", "GetTickCount64", "timeGetTime", "QueryPerformanceCounter",
    "GetSystemTime", "GetLocalTime", "GetSystemTimeAsFileTime", "GetSystemTimePreciseAsFileTime",
    "NtQuerySystemTime", "ZwQuerySystemTime", "NtQueryPerformanceCounter", "ZwQueryPerformanceCounter",
    "QueryUnbiasedInterruptTime",
))
CLOCK_HELPERS = frozenset((
    "SystemTimeToFileTime", "FileTimeToSystemTime", "FileTimeToLocalFileTime", "LocalFileTimeToFileTime",
    "SystemTimeToTzSpecificLocalTime", "TzSpecificLocalTimeToSystemTime", "CompareFileTime",
    "QueryPerformanceFrequency", "SwitchToThread", "NtYieldExecution", "ZwYieldExecution",
))
MAX_STATIC_TLS = 1 << 20
MAX_NAMED_OBJECTS = 64
# Offsets in the TEB.
TLS_POINTER, TLS_SLOTS, LAST_ERROR = {4: 0x2C, 8: 0x58}, {4: 0xE10, 8: 0x1480}, {4: 0x34, 8: 0x68}
TEB_SLOTS = 64
# Exports that raise a breakpoint exception inside the system DLL: int3; ret.
BREAKPOINT_EXPORTS, BREAKPOINT_CODE = frozenset(("DebugBreak", "DbgBreakPoint")), b"\xcc\xc3"


class Waits:
    def _init_waits(self):
        self.tsc = 0x1000000000
        self.clock_calls = 0
        self.tls_used, self.more_tls = 0, {}
        self.named_objects = {}
        start, end, index, _, zeros = tls_directory(self.data, self.pe)
        first, last = self.pe.image_base, self.pe.image_base + self.pe.image_size
        size = end - start + min(zeros, MAX_STATIC_TLS)
        self.static_tls = (start, end - start, size) if first <= start <= end <= last and size <= 2 * MAX_STATIC_TLS else None
        if self.static_tls and first <= index <= last - 4 and self._u32(index):
            self._w32(index, 0)

    def _object(self, kind, **fields):
        handle = self._handle()
        self.objects[handle] = {"kind": kind, **fields}
        return handle

    def _advance(self, tick):
        if tick > self.tick:
            self.tsc += (tick - self.tick) * CYCLES_PER_MS
            self.tick = tick
            self._show_time()

    def _count_call(self, name, caller, first_arg):
        # Group calls so a burst of cheap APIs does not run timers ahead of guest work.
        self.clock_calls += 1
        elapsed = int(self.clock_calls % CALLS_PER_MS == 0)
        thread = self._this_thread()
        if name in CLOCK_QUERIES:
            site = (name, caller)
            last, reads = thread.get("clock_poll", (None, 0))
            reads = reads + 1 if site == last else 1
            thread["clock_poll"] = site, reads
            # Double the step every eight reads at the same site, up to 256 ms.
            if reads >= 8:
                elapsed = 1 << min((reads - 8) // 8, 8)
        elif name not in CLOCK_HELPERS and not (name in ("Sleep", "SleepEx") and (first_arg & DWORD) <= 1):
            thread.pop("clock_poll", None)
        if elapsed:
            self._advance(self.tick + elapsed)

    def _show_time(self):
        """Put the time where programs read it without a call."""
        elapsed = self.win32.clock() * 10000
        date = unpack_win32io.FILETIME_BASE + elapsed
        self.mu.mem_write(CLOCK_PAGE + 8, struct.pack("<6I", elapsed & DWORD, elapsed >> 32, elapsed >> 32,
                                                      date & DWORD, date >> 32, date >> 32))
        self.mu.mem_write(CLOCK_PAGE + 0x320, struct.pack("<Q", self.win32.clock() * TICKS_PER_SECOND // 1000))

    def _free_range(self, size, start):
        """First 64 KiB aligned range at or above start that does not touch the image."""
        while start < self.end and start + size > self.base:
            start = self.end + 0xFFFF & ~0xFFFF
        return start

    # Memory of one thread

    def _show_error(self):
        self._w32(self._teb() + LAST_ERROR[self.PTR], self.win32.last_error)

    def _static_tls(self, teb):
        """Give a new thread its copy of the program's thread-local variables."""
        if self.static_tls is None:
            return
        start, initialized, size = self.static_tls
        block, pointers = self._heap(size + 16), self._heap(64)
        self.mu.mem_write(block, bytes(self.mu.mem_read(start, initialized)) + bytes(size - initialized))
        self._wp(pointers, block)
        self._wp(teb + TLS_POINTER[self.PTR], pointers)

    def _tls_slot(self, index):
        return self._teb() + TLS_SLOTS[self.PTR] + index * self.PTR

    def api_TlsAlloc(self, a):
        self.tls_used += 1
        return self.tls_used

    def api_TlsSetValue(self, a):
        index = a[0] & DWORD
        if index < TEB_SLOTS:
            self._wp(self._tls_slot(index), a[1])
        else:
            self.more_tls[self._teb(), index] = a[1]
        return 1

    def api_TlsGetValue(self, a):
        self.win32.last_error = 0
        index = a[0] & DWORD
        return self._rp(self._tls_slot(index)) if index < TEB_SLOTS else self.more_tls.get((self._teb(), index), 0)

    # Objects

    def _due(self, pointer):
        """The tick a LARGE_INTEGER stands for: an interval when negative, or else a date."""
        value = struct.unpack("<q", self.mu.mem_read(pointer, 8))[0]
        now = self.win32.clock()
        return now - value // 10000 if value < 0 else max(now, (value - unpack_win32io.FILETIME_BASE) // 10000)

    def api_CreateEvent(self, a, wide):
        return self._named_object(a[3], wide, "event", manual=bool(a[1] & DWORD), signaled=bool(a[2] & DWORD))

    def api_CreateEventEx(self, a, wide):
        return self.api_CreateEvent((0, a[2] & 1, a[2] & 2, a[1]), wide)

    def api_CreateMutex(self, a, wide):
        owned = bool(a[1] & DWORD)
        return self._named_object(a[2], wide, "mutex", owner=self._this_thread() if owned else None, depth=int(owned))

    def api_CreateMutexEx(self, a, wide):
        return self.api_CreateMutex((0, a[2] & 1, a[1]), wide)

    def api_OpenEvent(self, a, wide):
        return self._named_object(a[2], wide, "event")

    def api_OpenMutex(self, a, wide):
        return self._named_object(a[2], wide, "mutex")

    def _named_object(self, address, wide, kind, **fields):
        name = self._text(address, wide, 260) if address else ""
        item = self.named_objects.get(name)
        if item is None and not fields:
            return self.win32.fail(2)
        if item is not None and item["kind"] != kind:
            return self.win32.fail(6)
        if item is None:
            handle = self._object(kind, **fields)
            if name and len(self.named_objects) < MAX_NAMED_OBJECTS:
                self.named_objects[name] = self.objects[handle]
            self.win32.last_error = 0
        else:
            handle = self._handle()
            self.objects[handle] = item
            self.win32.last_error = 183 if fields else 0
        return handle

    def api_ReleaseMutex(self, a):
        item = self.objects.get(a[0], {})
        if item.get("kind") != "mutex":
            return self.win32.fail(6)
        if item.get("owner") is not self._this_thread():
            return self.win32.fail(288)  # ERROR_NOT_OWNER
        item["depth"] -= 1
        if not item["depth"]:
            item["owner"] = None
        return 1

    def _mutex_abandoned(self, item):
        owner = item.get("owner")
        return item.get("abandoned", False) or isinstance(owner, dict) and self._thread_ended(owner)

    def _close_named_object(self, handle):
        item = self.objects.pop(handle, None)
        if item is not None and not any(other is item for other in self.objects.values()):
            for name in [name for name, other in self.named_objects.items() if other is item]:
                del self.named_objects[name]
        return item is not None

    def api_CreateWaitableTimer(self, a, wide):
        return self.api_CreateEvent((0, a[1], 0, 0), wide)

    def api_CreateWaitableTimerEx(self, a, wide):
        return self.api_CreateEvent((0, a[2] & 1, 0, 0), wide)

    def api_SetWaitableTimer(self, a):
        item = self.objects.get(a[0], {})
        if item.get("kind") != "event":
            return self.win32.fail(6)
        item.update(signaled=False, due=self._due(a[1]), period=a[2] & DWORD)
        if a[3]:
            self.own_QueueApc(self.CURRENT_THREAD, a[3], (a[4], 0, 0))
        return 1

    api_SetWaitableTimerEx = api_SetWaitableTimer

    def api_CancelWaitableTimer(self, a):
        self.objects.get(a[0], {}).update(due=None)
        return 1

    def api_CreateSemaphore(self, a, wide):
        self.win32.last_error = 0
        return self._object("semaphore", count=a[1] & DWORD)

    api_CreateSemaphoreEx = api_CreateSemaphore

    def api_ReleaseSemaphore(self, a):
        item = self.objects.get(a[0], {})
        if item.get("kind") != "semaphore":
            return self.win32.fail(6)
        if a[2]:
            self._w32(a[2], item["count"])
        item["count"] += a[1] & DWORD
        return 1

    def _set_event(self, handle, signaled):
        item = self.objects.get(handle, {})
        if item.get("kind") == "event":
            item["signaled"] = signaled
        return 1

    def api_SetEvent(self, a):
        return self._set_event(a[0], True)

    def api_ResetEvent(self, a):
        return self._set_event(a[0], False)

    def nt_CreateEvent(self, a):
        self._wp(a[0], self._object("event", manual=not a[3] & DWORD, signaled=bool(a[4] & 0xFF)))
        return 0

    def nt_SetEvent(self, a):
        self._set_event(a[0], True)
        return 0

    def api_DuplicateHandle(self, a):
        source = a[1] & DWORD
        if source == DWORD:
            copy = self.CURRENT_PROCESS
        elif source in unpack_win32io.STANDARD_HANDLES:
            copy = source
        else:
            copy = self._handle()
            if source == DWORD - 1:
                self.objects[copy] = {"kind": "thread", "thread": self._this_thread()}
            for table in (self.objects, self.win32.files):
                if a[1] in table:
                    table[copy] = table.pop(a[1]) if a[6] & 1 else table[a[1]]  # DUPLICATE_CLOSE_SOURCE
        if a[3]:
            self._wp(a[3], copy)
        return 1

    # Completion ports, and the packets that let a port wait for a timer. The Go runtime sleeps on both.

    def api_CreateIoCompletionPort(self, a):
        return a[1] or self._object("port", queue=[])

    def api_PostQueuedCompletionStatus(self, a):
        port = self.objects.get(a[0], {})
        if port.get("kind") != "port":
            return self.win32.fail(6)
        port["queue"].append((a[2], a[3], 0, a[1] & DWORD))
        return 1

    def _take_packets(self, port, room, milliseconds, store):
        """Wait until the port has packets and hand them to store."""
        item = self.objects.get(port, {})
        if item.get("kind") != "port":
            return self.win32.fail(6)

        def finish(result):
            if result:
                return self.win32.fail(result)
            packets, item["queue"] = item["queue"][:room], item["queue"][room:]
            store(packets)
            return 1

        return self._wait([port], False, milliseconds, finish)

    def api_GetQueuedCompletionStatus(self, a):
        def store(packets):
            for key, overlapped, _, size in packets:
                self._w32(a[1], size)
                self._wp(a[2], key)
                self._wp(a[3], overlapped)
        return self._take_packets(a[0], 1, a[4], store)

    def api_GetQueuedCompletionStatusEx(self, a):
        def store(packets):
            for index, packet in enumerate(packets):
                self._wp(a[1] + index * 4 * self.PTR, *packet)
            self._w32(a[3], len(packets))
        return self._take_packets(a[0], max(a[2] & DWORD, 1), a[4], store)

    def nt_CreateWaitCompletionPacket(self, a):
        self._wp(a[0], self._object("packet", port=None))
        return 0

    def nt_AssociateWaitCompletionPacket(self, a):
        # (packet, port, target, key, APC context, status, information, already signaled)
        packet = self.objects.get(a[0], {})
        if packet.get("kind") != "packet" or self.objects.get(a[1], {}).get("kind") != "port":
            return 0xC0000008
        packet.update(port=a[1], target=a[2], entry=(a[3], a[4], a[5] & DWORD, a[6]))
        if a[7]:
            self.mu.mem_write(a[7], bytes((self._signaled(a[2]),)))
        return 0

    def nt_CancelWaitCompletionPacket(self, a):
        packet = self.objects.get(a[0], {})
        waiting, packet["port"] = packet.get("port"), None
        return 0 if waiting else STATUS_CANCELLED

    def _packets(self, handle):
        """The packets that wait for something on behalf of this handle, when it is a port."""
        if self.objects.get(handle, {}).get("kind") != "port":
            return []
        return [item for item in self.objects.values() if item["kind"] == "packet" and item["port"] == handle]

    # Waiting

    def _signaled(self, handle, thread=None):
        """Whether a wait for this handle can end. What is not modeled counts as signaled."""
        item = self.objects.get(handle, {})
        kind = item.get("kind")
        if kind == "event":
            return item["signaled"] or item.get("due") is not None and self.win32.clock() >= item["due"]
        if kind == "mutex":
            owner = item.get("owner")
            return owner is None or owner is thread or self._mutex_abandoned(item)
        if kind == "semaphore":
            return item["count"] > 0
        if kind == "thread":
            return self._thread_ended(item["thread"])
        if kind == "process":
            return self._child_ended(item.get("child"))
        if kind == "process thread":
            return item["child"].exit_code is not None or item["remote"]["started"]
        if kind == "port":
            for packet in self._packets(handle):
                if self._signaled(packet["target"], thread):
                    self._consume(packet["target"], thread)
                    item["queue"].append(packet["entry"])
                    packet["port"] = None
            return bool(item["queue"])
        return True

    def _consume(self, handle, thread=None):
        item = self.objects.get(handle, {})
        if item.get("kind") == "semaphore":
            item["count"] -= 1
        elif item.get("kind") == "mutex":
            abandoned = self._mutex_abandoned(item)
            depth = item["depth"] + 1 if item.get("owner") is thread and thread is not None else 1
            item.update(owner=thread, depth=depth, abandoned=False)
            return abandoned
        elif item.get("kind") == "event" and not item["manual"]:
            due = self.win32.clock() + item["period"] if item.get("due") is not None and item.get("period") else None
            item.update(signaled=False, due=due)
        return False

    def _new_wait(self, handles=(), every=False, milliseconds=DWORD, finish=None, alertable=False):
        handles = list(handles)
        milliseconds &= DWORD
        until = None if milliseconds == DWORD else self.win32.clock() + milliseconds
        if milliseconds:
            for handle in handles:
                child = self.objects.get(handle, {}).get("child")
                if child is not None:
                    child.waited = True
        return {"handles": handles, "all": every, "until": until, "finish": finish, "alertable": alertable}

    def _alerted(self, wait, thread):
        """Whether an APC ends this wait of a thread."""
        return bool(wait["alertable"] and thread["apcs"])

    def _wait_result(self, wait, thread=None):
        """What the waiting call returns, or None while the wait goes on."""
        handles = wait["handles"]
        thread = self._this_thread() if thread is None else thread
        states = [self._signaled(handle, thread) for handle in handles]
        if wait.get("inbox") and not any(states):
            return len(handles)
        if states and (all(states) if wait["all"] else any(states)):
            result = 0 if wait["all"] else states.index(True)
            first = result
            for index, handle in enumerate(handles if wait["all"] else handles[first:first + 1], first):
                if self._consume(handle, thread) and result < WAIT_ABANDONED:
                    result = WAIT_ABANDONED + index
        elif wait["until"] is not None and self.win32.clock() >= wait["until"]:
            result = WAIT_TIMEOUT if handles else 0
        else:
            return None
        if wait["finish"] is None:
            return result
        try:
            return wait["finish"](result)
        except Exception as exc:
            self._model_failed("wait completion", exc)
            return self.win32.fail(998)

    def _wakes(self, wait):
        """The ticks at which a timer or a time limit ends this wait."""
        targets = [target for handle in wait["handles"] for target in
                   (handle, *(packet["target"] for packet in self._packets(handle)))]
        ticks = [self.objects.get(target, {}).get("due") for target in targets] + [wait["until"]]
        now = self.win32.clock()
        return [tick for tick in ticks if tick is not None and tick > now]

    def _wait(self, handles, every, milliseconds, finish=None, alertable=0):
        wait = self._new_wait(handles, every, milliseconds, finish, bool(alertable & 0xFF))
        if self._alerted(wait, self._this_thread()):
            return self._run_apcs(APC_RAN)
        result = self._wait_result(wait)
        if result is None:
            self._pause(wait)
            return 0
        return result

    def api_WaitForSingleObject(self, a):
        return self._wait([a[0]], False, a[1])

    def api_WaitForSingleObjectEx(self, a):
        return self._wait([a[0]], False, a[1], alertable=a[2])

    def _handles(self, count, address):
        count = min(count & DWORD, 64)
        return struct.unpack(f"<{count}{'Q' if self.PTR == 8 else 'I'}", self.mu.mem_read(address, self.PTR * count))

    def api_WaitForMultipleObjects(self, a):
        return self._wait(self._handles(a[0], a[1]), bool(a[2] & DWORD), a[3])

    def api_WaitForMultipleObjectsEx(self, a):
        return self._wait(self._handles(a[0], a[1]), bool(a[2] & DWORD), a[3], alertable=a[4])

    def api_SignalObjectAndWait(self, a):
        kind = self.objects.get(a[0], {}).get("kind")
        if kind == "semaphore":
            self.api_ReleaseSemaphore((a[0], 1, 0))
        elif kind == "mutex" and not self.api_ReleaseMutex(a):
            return DWORD
        self._set_event(a[0], True)
        return self._wait([a[1]], False, a[2], alertable=a[3])

    def api_WaitOnAddress(self, a):
        """Wait until another thread changes a value. Waking up early is allowed, so nothing has to watch the value."""
        if self.mu.mem_read(a[0], a[2]) != self.mu.mem_read(a[1], a[2]):
            return 1
        limit = a[3] & DWORD
        return self._wait((), False, min(limit, 10), lambda _: 1 if limit > 10 else self.win32.fail(1460))

    def _interval(self, pointer):
        """The milliseconds of a system call's time limit."""
        if not pointer:
            return DWORD
        value = struct.unpack("<q", self.mu.mem_read(pointer, 8))[0]
        return min(abs(value) // 10000, DWORD - 1)

    def nt_WaitForSingleObject(self, a):
        return self._wait([a[0]], False, self._interval(a[2]), alertable=a[1])

    def nt_WaitForMultipleObjects(self, a):
        return self._wait(self._handles(a[0], a[1]), not a[2] & DWORD, self._interval(a[4]), alertable=a[3])

    def nt_SignalAndWaitForSingleObject(self, a):
        return self.api_SignalObjectAndWait((a[0], a[1], self._interval(a[3]), a[2]))

    def nt_TestAlert(self, a):
        return self._run_apcs(0) if self._this_thread()["apcs"] else 0

    def _sleep(self, milliseconds, alertable=0):
        self.win32.sleeps += 1
        wait = self._new_wait(milliseconds=milliseconds, alertable=bool(alertable & 0xFF))
        if self._alerted(wait, self._this_thread()):
            return self._run_apcs(APC_RAN)
        self._pause(wait)  # Even a sleep of no time lets the other threads run.
        return 0

    def api_Sleep(self, a):
        return self._sleep(a[0])

    def api_SleepEx(self, a):
        return self._sleep(a[0], a[1])

    def api_SwitchToThread(self, a):
        return self.api_Sleep([0])

    nt_YieldExecution = api_SwitchToThread

    def nt_DelayExecution(self, a):
        return self._sleep(self._interval(a[1]), a[0])
