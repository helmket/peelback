"""Threads, callbacks and child processes for the 32-bit emulator.

Protectors wait for helper threads. Custom loaders start their payload from a thread, a system callback
or a process they created suspended, so all of these have to run or at least be recorded.
"""

import struct

from unpack_loader import ChildProcesses
from unpack_waits import APC_RAN
import unpack_win32io

DWORD = 0xFFFFFFFF
GWL_WNDPROC = DWORD - 3
MAX_THREADS = 24
MAX_SELECTORS = 48
MAX_APCS = 64  # Run by one wait.
THREAD_MEMORY = 0x44000
# What follows the routine of a one-time initialization, with (once, out, place, caller) on the stack:
# pop ecx; pop edx; and dword ptr [ecx], 0; test eax, eax; jz end; or dword ptr [ecx], 2; test edx, edx; jz end;
# mov ecx, [esp]; mov ecx, [ecx]; mov [edx], ecx; end: pop ecx; ret
FINISH_ONCE = bytes.fromhex("595a83210085c0740e83090285d274078b0c248b09890a59c3")
# Counted stops preserve the instruction pointer when a thread gives up the processor.
TURN_INSTRUCTIONS, TURN_CALLS = 2_000_000, 128
# (message, wParam, lParam): left button down and up, Enter down and up, close.
USER_INPUT = ((0x0201, 1, 0x00100010), (0x0202, 0, 0x00100010), (0x0100, 13, 0x001C0001), (0x0101, 13, 0xC01C0001),
              (0x0010, 0, 0))

# API: (index of the callback argument, arguments the callback receives). "text" stands for a string pointer.
CALLBACKS = {
    "EnumWindows": (0, lambda a: (0x10010, a[1])),
    "EnumChildWindows": (1, lambda a: (0x10012, a[2])),
    "EnumThreadWindows": (1, lambda a: (0x10010, a[2])),
    "EnumDesktopWindows": (1, lambda a: (0x10010, a[2])),
    "EnumDesktops": (1, lambda a: ("text", a[2])),
    "EnumWindowStations": (0, lambda a: ("text", a[1])),
    "EnumDisplayMonitors": (2, lambda a: (0x10001, a[0], 0, a[3])),
    "EnumProps": (1, lambda a: (a[0], "text", 0)),
    "EnumSystemLocales": (0, lambda a: ("text",)),
    "EnumSystemLocalesEx": (0, lambda a: ("text", 1, a[2])),
    "EnumUILanguages": (0, lambda a: ("text", a[2])),
    "EnumSystemCodePages": (0, lambda a: ("text",)),
    "EnumSystemLanguageGroups": (0, lambda a: (1, "text", "text", 1, a[2])),
    "EnumLanguageGroupLocales": (0, lambda a: (1, 0x409, "text", a[3])),
    "EnumSystemGeoID": (2, lambda a: (244,)),
    "EnumDateFormats": (0, lambda a: ("text",)),
    "EnumDateFormatsEx": (0, lambda a: ("text", 1)),
    "EnumTimeFormats": (0, lambda a: ("text",)),
    "EnumCalendarInfo": (0, lambda a: ("text",)),
    "EnumCalendarInfoEx": (0, lambda a: ("text", 1)),
    "EnumResourceTypes": (1, lambda a: (a[0], 10, a[2])),
    "EnumFonts": (2, lambda a: ("text", "text", 1, a[3])),
    "EnumFontFamilies": (2, lambda a: ("text", "text", 1, a[3])),
    "EnumFontFamiliesEx": (2, lambda a: ("text", "text", 1, a[3])),
    "EnumObjects": (2, lambda a: ("text", a[3])),
    "EnumPageFiles": (0, lambda a: (a[1], "text", "text")),
    "CallWindowProc": (0, lambda a: tuple(a[1:5])),
    "LineDDA": (4, lambda a: (a[0], a[1], a[5])),
    "GrayString": (2, lambda a: (a[0], a[3], a[4])),
    "CertEnumSystemStore": (3, lambda a: ("text", a[0], "text", 0, a[2])),
    "CopyFileEx": (2, lambda a: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a[3])),
    "MoveFileWithProgress": (2, lambda a: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a[3])),
    "CertEnumSystemStoreLocation": (2, lambda a: ("text", 0, 0, a[1])),
    "EnumPropsEx": (1, lambda a: (a[0], "text", 0, a[2])),
    "EnumMetaFile": (2, lambda a: (a[0], "text", "text", 1, a[3])),
    "EnumEnhMetaFile": (2, lambda a: (a[0], "text", "text", 1, a[3])),
    "EnumPwrSchemes": (0, lambda a: (0, 5, "text", 5, "text", "text", a[1])),
    "EnumerateLoadedModules": (1, lambda a: ("text", 0x400000, 0x1000, a[2])),
    "EnumerateLoadedModules64": (1, lambda a: ("text", 0x400000, 0x1000, a[2])),
    "EnumDirTree": (4, lambda a: ("text", a[5])),
    "SymEnumProcesses": (0, lambda a: (unpack_win32io.PROCESS_ID, a[1])),
    "SymFindFileInPath": (8, lambda a: ("text", a[9])),
    "ImageGetDigestStream": (2, lambda a: (a[3], "text", 4)),
    "EnumICMProfiles": (1, lambda a: ("text", a[2])),
    "ImmEnumInputContext": (1, lambda a: (1, a[2])),
    "DrawState": (2, lambda a: (a[0], a[3], a[4], a[7], a[8])),
    "LdrEnumerateLoadedModules": (1, lambda a: ("text", a[2], "text")),
    "NotifyIpInterfaceChange": (1, lambda a: (a[2], 0, 0)),
    "NotifyUnicastIpAddressChange": (1, lambda a: (a[2], 0, 0)),
    "NotifyRouteChange2": (1, lambda a: (a[2], 0, 0)),
    "SetupCommitFileQueue": (2, lambda a: (a[3], 1, 0, 0)),
    "DSA_EnumCallback": (1, lambda a: ("text", a[2])),
    "DPA_EnumCallback": (1, lambda a: ("text", a[2])),
}


class ProcessModel(ChildProcesses):
    """Mixed into Sandbox32, which provides guest memory, registers, handles and the run loop."""

    def _init_processes(self):
        self.objects = {}
        self._init_children()
        self.classes, self.windows = {}, {}
        self.gdt = bytearray(0x200)
        self.exited = self.started_program = False
        self.yielded = self.counted = False
        self.next_id = unpack_win32io.THREAD_ID + 4
        self.current = {"id": unpack_win32io.THREAD_ID, "teb": self.TEB, "stack": (self.stack_base, self.stack_top),
                        "dispatches": self.dispatches, "state": "ready", "apcs": [], "main": True,
                        "messages": [], "timers": {}, "prods": 0}
        self.threads = [self.current]
        self._init_waits()
        self._static_tls(self.TEB)
        self._show_time()

    # Threads

    def _new_id(self):
        self.next_id += 8
        return self.next_id

    def _new_thread(self, start, arguments, suspended=False):
        """Create a thread that begins at start with stdcall arguments. Returns its handle or 0."""
        live = [t for t in self.threads if t["state"] != "done"]
        if len(live) >= MAX_THREADS or len(self.threads) >= MAX_SELECTORS:
            return self.win32.fail(8)
        base = self._free_range(THREAD_MEMORY, self.vm_cursor)
        self.vm_cursor = base + THREAD_MEMORY + 0xFFFF & ~0xFFFF
        self.mu.mem_map(base, THREAD_MEMORY)
        teb, low, top = base, base + 0x2000, base + THREAD_MEMORY
        identity = self._new_id()
        self._w32(top - 0x20, DWORD, self.final_handler)
        self._w32(teb, top - 0x20, top, low)
        self._w32(teb + 0x18, teb)
        self._w32(teb + 0x20, unpack_win32io.PROCESS_ID, identity)
        self._w32(teb + 0x30, self.PEB)
        self._static_tls(teb)
        esp = top - 0x90
        self._w32(esp, self.exit_stub, *arguments)
        thread = {"id": identity, "teb": teb, "stack": (low, top), "dispatches": [], "apcs": [], "eip": start,
                  "start": start, "esp": esp, "state": "suspended" if suspended else "ready", "context": None, "main": False,
                  "messages": [], "timers": {}, "prods": 0}
        self.threads.append(thread)
        handle = self._handle()
        self.objects[handle] = {"kind": "thread", "thread": thread}
        self.log.append(f"Thread {identity} at {start:#x}{' (suspended)' if suspended else ''}")
        return handle

    def _thread_of(self, handle):
        if handle & DWORD == self.CURRENT_THREAD:
            return self.current
        return self.objects.get(handle, {}).get("thread")

    def _ready(self, thread):
        """Whether a thread can run now. Sets the wait result when its wait is over."""
        if thread["state"] != "waiting":
            return thread["state"] == "ready"
        if self._alerted(thread["wait"], thread):
            thread.update(state="ready", alerted=True)
            return True
        result = self._wait_result(thread["wait"], thread)
        if result is None:
            return False
        thread["result"], thread["state"] = result, "ready"
        return True

    def _next_thread(self, address):
        """Continue the current thread at address, or switch when it yielded, waits or ended."""
        current = self.current
        if address is None:
            if current["main"] and not self.exited:
                return None
            self.exited = False
            current["state"] = "done"
            current.setdefault("code", self.mu.reg_read(self.x86.UC_X86_REG_EAX))
        elif current["state"] == "ready" and not self.yielded:
            return address
        self.yielded = False
        order = self.threads[self.threads.index(current) + 1:] + self.threads[:self.threads.index(current) + 1]
        order = [t for t in order if t["state"] != "done"]
        while (chosen := next((t for t in order if self._ready(t)), None)) is None:
            # A timer can expire without satisfying a wait for all handles.
            wakes = [tick for t in order if t["state"] == "waiting" for tick in self._wakes(t["wait"])]
            if not wakes:
                free = self._unblock([t["wait"] for t in order if t["state"] == "waiting"]) if order else None
                if free is None:
                    return None
                free["thread"].update(state="ready", result=0)
                continue
            self._advance(min(wakes))
        x86, mu = self.x86, self.mu
        if chosen is not current:
            if current["state"] != "done":
                current["eip"], current["context"] = address, mu.context_save()
            current["dispatches"] = self.dispatches
            self.current = chosen
            self.TEB = chosen["teb"]
            self.stack_base, self.stack_top = chosen["stack"]
            self.dispatches = chosen["dispatches"]
            self.win32.thread_id = chosen["id"]
            if chosen["context"] is not None:
                mu.context_restore(chosen["context"])
            else:
                # APCs that are queued by now run before the thread's own start routine.
                for routine, arguments in reversed(chosen["apcs"][:MAX_APCS]):
                    chosen["esp"] -= 4 * (len(arguments) + 1)
                    self._w32(chosen["esp"], chosen["eip"], *arguments)
                    chosen["eip"] = routine
                chosen["apcs"].clear()
                self._start(chosen["start"], chosen["esp"])
            address = chosen["eip"]
        if chosen.get("result") is not None:
            mu.reg_write(x86.UC_X86_REG_EAX, chosen["result"])
            chosen["result"] = None
        if chosen.pop("alerted", False):
            self.after = address, mu.reg_read(x86.UC_X86_REG_ESP)
            self._run_apcs(APC_RAN)
            address = mu.reg_read(x86.UC_X86_REG_EIP)
        return address

    def _busy(self):
        """Whether another thread could use the processor."""
        return any(t is not self.current and self._ready(t) for t in self.threads)

    def _pause(self, wait):
        """Give up the processor until this wait is over."""
        self.current.update(wait=wait, state="waiting")
        self.yielded = True
        self.mu.emu_stop()

    def _teb(self):
        return self.TEB

    def _this_thread(self):
        return self.current

    def _thread_ended(self, thread):
        return thread["state"] == "done"

    def _run_apcs(self, result):
        calls = self.current["apcs"][:MAX_APCS]
        del self.current["apcs"][:MAX_APCS]
        self._invoke_all(calls, result)

    def _invoke(self, routine, arguments):
        """Replace the running API with a stdcall call to guest code that returns to the API's caller."""
        caller, esp = self.after
        self._go(routine, esp, [caller, *arguments])

    def _invoke_all(self, calls, result):
        """Replace the running API with stdcall calls, one after the other. The API's caller gets this result."""
        caller, esp = self.after
        following = [routine for routine, _ in calls[1:]] + [self.RETURN_VA]
        words = [word for target, (_, arguments) in zip(following, calls) for word in (target, *arguments)]
        self._go(calls[0][0], esp, [*words, result, caller])

    def _go(self, routine, esp, words):
        self._w32(esp - 4 * len(words), *words)
        self.mu.reg_write(self.x86.UC_X86_REG_ESP, esp - 4 * len(words))
        self.mu.reg_write(self.x86.UC_X86_REG_EIP, routine)

    def _callback(self, name, a):
        """Start the callback of an enumeration API. False when name is not one, or it has no callback."""
        entry = CALLBACKS.get(name) or CALLBACKS.get(name[:-1] if name[-1:] in "AW" else name)
        if entry is None or not a[entry[0]]:
            return False
        text = self._heap(64)
        self._store_text(text, "0409", name.endswith(("W", "Ex")))
        self.log.append(f"{name} calls back {a[entry[0]]:#x}")
        self._invoke(a[entry[0]], [text if value == "text" else value for value in entry[1](a)])
        return True

    def api_GetCurrentThreadId(self, a):
        return self.current["id"]

    def api_CreateThread(self, a):
        handle = self._new_thread(a[2], [a[3]], bool(a[4] & 4))
        if handle and a[5]:
            self._w32(a[5], self.objects[handle]["thread"]["id"])
        return handle

    def api__beginthreadex(self, a):
        return self.api_CreateThread(a)

    def api__beginthread(self, a):
        return self._new_thread(a[0], [a[2]])

    def _delay_thread(self, handle, wait):
        thread = wait["thread"] = self.objects[handle]["thread"]
        thread.update(wait=wait, state="waiting")

    def _call_guest(self, routine, *arguments):
        self._invoke(routine, arguments)

    def _run_once(self, routine, once, parameter, place, out):
        """Run a one-time initialization in place of the running API. After a failure the next caller tries again."""
        caller, esp = self.after
        self.mu.mem_write(self.RETURN_VA + 0x20, FINISH_ONCE)
        self._go(routine, esp, [self.RETURN_VA + 0x20, once, parameter, place, once, out, place, caller])

    def _notify_guest(self, routine, *arguments):
        self._invoke_all([(routine, arguments)], 1)

    def _thread_id(self, thread):
        return thread["id"]

    def _end_thread(self, code):
        # The run loop treats this address as the end of a thread. The process lives on while others run.
        self.current["code"] = code
        self.finished = self.exit_stub
        self.exited = True
        self.mu.emu_stop()

    def api_ExitThread(self, a):
        return self._end_thread(a[0])

    def api_TerminateThread(self, a):
        thread = self._thread_of(a[0])
        if thread is self.current:
            return self._end_thread(a[1])
        if thread and thread["state"] != "done":
            thread.update(state="done", code=a[1])
        return 1

    def api_GetExitCodeThread(self, a):
        if self._child_thread(a[0]) is not None:
            self._w32(a[1], self._child_thread_exit_code(a[0]))
            return 1
        thread = self._thread_of(a[0])
        self._w32(a[1], thread.get("code", 0) if thread and thread["state"] == "done" else 259)
        return 1

    def api_GetThreadId(self, a):
        thread = self._thread_of(a[0])
        return thread["id"] if thread else 0

    def api_OpenThread(self, a):
        thread = next((t for t in self.threads if t["id"] == a[2]), None)
        if thread is None:
            return self._open_child_thread(a[2])
        handle = self._handle()
        self.objects[handle] = {"kind": "thread", "thread": thread}
        return handle

    def own_ResumeThread(self, handle):
        thread = self.objects.get(handle, {}).get("thread")
        if not thread or thread["state"] != "suspended":
            return 0
        thread["state"] = "ready"
        return 1

    def own_QueueApc(self, handle, routine, arguments):
        thread = self._thread_of(handle)
        if thread:
            thread["apcs"].append((routine, arguments))
        return thread is not None

    def _own_context(self, handle, address):
        """Fill the parts of CONTEXT that matter for a thread of the sample itself."""
        thread = self._thread_of(handle)
        if thread is None:
            return False
        context = bytearray(self.mu.mem_read(address, 0xCC))
        registers = self.mu if thread is self.current else thread["context"]
        if struct.unpack_from("<I", context, 0)[0] & 0x10:
            struct.pack_into("<6I", context, 4, *self.debug_registers)
        struct.pack_into("<4I", context, 0x8C, 0x2B, 0x53, 0x2B, 0x2B)
        struct.pack_into("<I", context, 0xC8, 0x2B)
        for offset, register in self._context_registers():
            struct.pack_into("<I", context, offset, registers.reg_read(register) & DWORD if registers else 0)
        if registers is None:  # It waits in front of its start routine.
            struct.pack_into("<I", context, 0xA4, self._u32(thread["esp"] + 4))
            struct.pack_into("<3I", context, 0xB0, thread["start"], 0, self._module_address("ntdll.dll", "RtlUserThreadStart"))
            struct.pack_into("<2I", context, 0xC0, 0x202, thread["esp"])
        elif thread is not self.current:
            struct.pack_into("<I", context, 0xB8, thread["eip"])
        struct.pack_into("<I", context, 0xBC, 0x23)
        self.mu.mem_write(address, bytes(context))
        return True

    def _set_own_context(self, handle, address):
        thread, flags = self._thread_of(handle), self._u32(address)
        if thread is None:
            return False
        if flags & 0x10:
            self._arm_breakpoints(struct.unpack("<6I", self.mu.mem_read(address + 4, 24)))
        if thread is self.current or not flags & 3:
            return True
        eip, esp = self._u32(address + 0xB8), self._u32(address + 0xC4)
        if thread["context"] is not None:
            for offset, register in self._context_registers():
                if flags & (1 if offset >= 0xB4 else 2):
                    thread["context"].reg_write(register, self._u32(address + offset))
            thread["eip"] = eip if flags & 1 else thread["eip"]
        elif flags & 1 and eip != self._module_address("ntdll.dll", "RtlUserThreadStart"):
            thread.update(start=eip, eip=eip, esp=esp)
        elif flags & 2:
            thread["start"] = thread["eip"] = self._u32(address + 0xB0)
            self._w32(thread["esp"] + 4, self._u32(address + 0xA4))
        return True

    def api_SuspendThread(self, a):
        remote = self._child_thread(a[0])
        if remote is not None:
            return self._suspend_child_thread(remote)
        thread = self._thread_of(a[0])
        if thread and thread is not self.current and thread["state"] == "ready":
            thread["state"] = "suspended"
        return 0

    # Windows and messages, for protectors that show a notice from a helper thread and wait for it

    def api_RegisterClass(self, a, wide):
        return self._register_class(a[0] + 4, a[0] + 36, wide)

    def api_RegisterClassEx(self, a, wide):
        return self._register_class(a[0] + 8, a[0] + 40, wide)

    def _register_class(self, procedure, name, wide):
        atom = 0xC100 + len(self.classes)
        pointer = self._u32(name)
        self.classes[atom] = self._u32(procedure)
        if pointer >> 16:
            self.classes[self._text(pointer, wide, 256).casefold()] = self.classes[atom]
        return atom

    def api_CreateWindowEx(self, a, wide):
        key = self._text(a[1], wide, 256).casefold() if a[1] >> 16 else a[1]
        handle = 0x20000 + 2 * (len(self.windows) + 1)
        self.windows[handle] = {"procedure": self.classes.get(key, 0), "thread": self.current}
        if self.windows[handle]["procedure"]:
            self.current["messages"].append((handle, 0x0001, 0, 0))  # WM_CREATE
        return handle

    def api_SetTimer(self, a):
        identity = a[1] or 1 + len(self.current["timers"])
        period = min(max(a[2], 10), 0x7FFFFFFF)
        self.current["timers"][a[0], identity] = [self.tick + period, period, a[3]]
        return identity

    def api_KillTimer(self, a):
        return 1 if self.current["timers"].pop((a[0], a[1]), None) else 0

    def _message(self, remove=True):
        """The next message for this thread, or None."""
        thread = self.current
        if thread["messages"]:
            return thread["messages"].pop(0) if remove else thread["messages"][0]
        for (window, identity), timer in thread["timers"].items():
            if self.tick >= timer[0]:
                if remove:
                    timer[0] = self.tick + timer[1]
                return window, 0x0113, identity, timer[2]
        return None

    def _next_timer(self):
        """The milliseconds until a timer of this thread is due, or DWORD without one."""
        return min((max(timer[0] - self.tick, 0) for timer in self.current["timers"].values()), default=DWORD)

    def _use_window(self):
        """Nobody sits at this desktop, so dismiss a notice the way a user would: click, Enter, close."""
        window = next((w for w, item in self.windows.items() if item["thread"] is self.current), None)
        if not window or self.current["prods"] >= len(USER_INPUT):
            return False
        self.current["messages"].append((window, *USER_INPUT[self.current["prods"]]))
        self.current["prods"] += 1
        return True

    def api_GetMessage(self, a, wide):
        message = self._message()
        if message is None:
            # Returning without a result repeats the call once the thread runs again.
            timer = self._next_timer()
            if timer < DWORD:
                self._pause(self._new_wait(milliseconds=timer))
            else:
                self._pause(self._new_wait(milliseconds=500 if self._use_window() else DWORD))
            return None
        self._w32(a[0], *message, self.tick, 100, 100)
        return 0 if message[1] == 0x0012 else 1

    def api_MsgWaitForMultipleObjects(self, a):
        return self._wait_for_input(a[0], a[1], a[3])

    def api_MsgWaitForMultipleObjectsEx(self, a):
        return self._wait_for_input(a[0], a[1], a[2])

    def _wait_for_input(self, count, pointer, milliseconds):
        handles = struct.unpack(f"<{min(count, 63)}I", self.mu.mem_read(pointer, 4 * min(count, 63)))
        timer = self._next_timer()
        if timer == milliseconds == DWORD and not self.current["messages"] and self._use_window():
            timer = 0
        wait = self._new_wait(handles, False, min(timer, milliseconds),
                              lambda result: result if result < len(handles) else len(handles) if timer <= milliseconds else 258)
        wait["inbox"] = self.current["messages"]
        result = self._wait_result(wait)
        if result is None:
            self._pause(wait)
            return 0
        return result

    def api_PeekMessage(self, a, wide):
        message = self._message(bool(a[4] & 1))
        if message is None:
            return 0
        self._w32(a[0], *message, self.tick, 100, 100)
        return 1

    def api_DispatchMessage(self, a, wide):
        window, message, first, second = struct.unpack("<4I", self.mu.mem_read(a[0], 16))
        if message == 0x0113 and second:
            self._invoke(second, [window, message, first, self.tick])
            return None
        return self.api_SendMessage([window, message, first, second], wide)

    def api_SendMessage(self, a, wide):
        procedure = self.windows.get(a[0], {}).get("procedure")
        if not procedure:
            return 0
        self._invoke(procedure, a[:4])
        return None

    api_SendMessageTimeout = api_SendMessage

    def api_GetWindowLong(self, a, wide):
        window = self.windows.get(a[0], {})
        return window.get("procedure" if a[1] == GWL_WNDPROC else a[1], 0)

    def api_SetWindowLong(self, a, wide):
        old = self.api_GetWindowLong(a, wide)
        if a[0] in self.windows:
            self.windows[a[0]]["procedure" if a[1] == GWL_WNDPROC else a[1]] = a[2]
        return old

    def api_PostMessage(self, a, wide):
        window = self.windows.get(a[0])
        (window["thread"] if window else self.current)["messages"].append(tuple(a[:4]))
        return 1

    def api_PostThreadMessage(self, a, wide):
        thread = next((t for t in self.threads if t["id"] == a[0]), None)
        if thread is None:
            return self.win32.fail(1444)
        thread["messages"].append((0, *a[1:4]))
        return 1

    def api_PostQuitMessage(self, a):
        self.current["messages"].append((0, 0x0012, a[0], 0))
        return 0

    def api_DestroyWindow(self, a):
        window = self.windows.pop(a[0], None)
        if window is None:
            return 0
        thread = window["thread"]
        thread["timers"] = {key: timer for key, timer in thread["timers"].items() if key[0] != a[0]}
        if window["procedure"]:
            self._invoke(window["procedure"], [a[0], 0x0002, 0, 0])
            return None
        return 1

    def _own_window(self, handle):
        return handle in self.windows

    def api_IsWindow(self, a):
        return 1 if a[0] in self.windows or a[0] in (0x10000, 0x10010) else 0

    def api_DefWindowProc(self, a, wide):
        return self.api_DestroyWindow(a) if a[1] == 0x0010 else 0
