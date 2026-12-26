"""Connects the shared loader models to the 64-bit emulator.

The emulator asks Loader64.model first. None means that its own API models should answer.
"""

import ntpath
import struct

from unpack_desktop import Desktop
from unpack_guest import CALLBACKS
from unpack_loader import CRuntime, ChildProcesses, Decoders, DroppedFiles, SystemText
from unpack_memory import VirtualMemory
from unpack_native import NativeCalls
from unpack_oep import EntryWatch, PROLOGUE_X64, STARTUP_APIS
from unpack_resources import Resources
from unpack_system import WindowsBasics
from unpack_com import TRAMPOLINES, WindowsCOM
from unpack_unicorn_ext import _read_cstr, _read_wstr
from unpack_wincrypt import CryptoApi
from unpack_win32ui import Windows
from unpack_x64seh import (CONTEXT_PARTS, CONTEXT_SIZE, context_to_bytes, GP_NAMES, load_context, read_context, scope_handler,
                           store_context, write_context)
from unpack_x86 import api_table, is_exported, ordinal_name

DWORD = 0xFFFFFFFF
QWORD = 0xFFFFFFFFFFFFFFFF
MAX_ARGUMENTS = 14
MAX_BLOCK = 0x10000000
KEPT = "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"  # What setjmp saves next to rbx and rsp.


class Loader64(NativeCalls, Windows, Desktop, WindowsCOM, WindowsBasics, EntryWatch, CRuntime, SystemText, Decoders, Resources,
               DroppedFiles, VirtualMemory, ChildProcesses):
    """Mixed into the 64-bit sandbox, which provides mu, pe, data, filename and win32."""

    PTR, PROLOGUE = 8, PROLOGUE_X64
    MAX_COMMIT, MAX_RESERVE, USER_END = 1 << 32, 1 << 40, 0x7FFFFFFF0000
    CURRENT_PROCESS = INVALID_HANDLE = QWORD
    CURRENT_THREAD = QWORD - 1
    NO_WINDOW = None  # The window model of the emulator knows the others.

    def _init_loader(self):
        import unicorn
        from unicorn import x86_const
        self.uc, self.SP = unicorn, x86_const.UC_X86_REG_RSP
        self.argument_registers = (x86_const.UC_X86_REG_RCX, x86_const.UC_X86_REG_RDX,
                                   x86_const.UC_X86_REG_R8, x86_const.UC_X86_REG_R9)
        self.entry, self.PEB = self.base + self.pe.entry_rva, self.peb_addr
        self.initial = bytes(self.mu.mem_read(self.base, self.size))
        self.objects = {}
        self.debug_hooks = {}
        self.crypto = CryptoApi(self.mu, 8, self.win32, self._text, self.log.append)
        self._init_desktop()
        self._init_ui()
        self._init_com()
        self._init_runtime()
        self._init_decoders()
        self._init_files()
        self._init_children()
        self._init_watch()
        for module in self.dll_modules.values():
            self._export_data(module, module["exports"])

    RUNTIME_DATA = {"_acmdln", "_wcmdln", "_iob", "__initenv", "_environ", "_fmode", "_commode", "__mb_cur_max", "_pctype", "_pwctype"}

    def _export_data(self, module, names):
        """Give the few exports that are data real contents, once the C runtime is there."""
        for name in self.RUNTIME_DATA.intersection(names if self.crt_statics is not None else ()):
            self._wp(module["exports"][name], self.command_line_a if name == "_acmdln" else
                     self.command_line_w if name == "_wcmdln" else 1 if name == "__mb_cur_max" else
                     self.crt_pctype_func(None) if name in ("_pctype", "_pwctype") else 0)

    # What the shared models need from an emulator

    def _u32(self, address):
        return struct.unpack("<I", self.mu.mem_read(address, 4))[0]

    def _w32(self, address, *values):
        self.mu.mem_write(address, struct.pack(f"<{len(values)}I", *(v & DWORD for v in values)))

    def _rp(self, address):
        return struct.unpack("<Q", self.mu.mem_read(address, 8))[0]

    def _wp(self, address, *values):
        self.mu.mem_write(address, struct.pack(f"<{len(values)}Q", *(v & QWORD for v in values)))

    def _place(self, size):
        block = self.scratch_alloc(size)
        if not block and size <= MAX_BLOCK:
            block = self._allocate(size)
        return block

    def _export(self, base, name):
        local = self._local_export(base, name)
        if local is not None:
            return local
        module = next((module for module in self.dll_modules.values() if module["base"] == base), None)
        if module is None:
            return None
        if not is_exported(module["name"], name, True):
            return 0
        return self._resolve_export(module, ordinal_name(module["name"], name))

    def _handle(self):
        self.next_handle += 4
        return self.next_handle - 4

    def _new_id(self):
        self.next_tid += 8
        return self.next_tid

    def _text(self, address, wide, limit=1024):
        return (_read_wstr if wide else _read_cstr)(self.mu, address, limit)

    def _store_text(self, address, text, wide):
        self.mu.mem_write(address, text.encode("utf-16le" if wide else "latin1", "replace") + bytes(2 if wide else 1))
        return address

    def _parameter(self, index):
        if index < 4:
            return self.mu.reg_read(self.argument_registers[index])
        return self._rp(self.mu.reg_read(self.SP) + 8 + 8 * index)

    def _command_line(self, wide):
        return self.command_line_w if wide else self.command_line_a

    def _module_address(self, dll, name):
        return self.api_address(dll, name)

    def _system_header(self):
        return bytes(self.mu.mem_read(self.dll_modules["kernel32.dll"]["base"], 0x1000))

    def _check(self, label):
        self._note_check(label)

    def _quit(self, code):
        self.log.append(f"Process exit with code {code:#x}")
        self.exit_code, self.ended = code, "exit"
        self.stopped = self.process_exited = True
        self.mu.emu_stop()
        return 0

    def _thread_id(self, thread):
        return thread["tid"]

    def _thread_ids(self):
        return [thread["tid"] for thread in (self.main_thread, *self.threads.values()) if not thread.get("done")]

    def _call_key(self):
        return self._tid(), self.mu.reg_read(self.SP)

    def _end_thread(self, code):
        thread = self._this_thread()
        thread.update(done=True, exit_code=code)
        if thread is self.main_thread:
            self.ended = "returned"  # The process lives on while other threads run.
        self.stopped = True
        self.mu.emu_stop()
        return code

    def known_apis(self):
        return self.all_exports_va

    def _loaded_modules(self):
        return [(module["base"], module["size"], module["name"]) for module in self.dll_modules.values()] + [
            (item["base"], item["size"], ntpath.basename(item["path"])) for item in self.local_dlls.values()]

    def _system_files(self):
        return (*(name for name in api_table() if name.endswith(".dll")), *(m["name"] for m in self.dll_modules.values()))

    def trace_pointer(self, address):
        """Follow a redirected import until it reaches a system API. Returns that API's address or None."""
        mu, scratch = self.mu, self.stack_base + 0x8000
        state = mu.context_save()
        saved = bytes(mu.mem_read(scratch - 0x1000, 0x1100))
        self.tracing = []
        try:
            mu.mem_write(scratch, struct.pack("<Q", self.return_sentinel))
            mu.reg_write(self.SP, scratch)
            mu.emu_start(address, 0, timeout=200_000, count=5000)
            # The API must see the caller's own return address, or this was not a plain redirect.
            if self.tracing and mu.reg_read(self.SP) == scratch:
                return self.tracing[0]
        except self.uc.UcError:
            pass
        finally:
            self.tracing = None
            self.pending_exception, self.cpu_exception = None, False
            mu.mem_write(scratch - 0x1000, saved)
            mu.context_restore(state)
        return None

    # setjmp and longjmp, with the layout of _JUMP_BUFFER

    def crt_setjmp(self, a):
        context = read_context(self.mu)
        stack = context["rsp"]
        self.mu.mem_write(a[0], struct.pack("<11Q", a[1], context["rbx"], stack + 8, *(context[name] for name in KEPT), self._rp(stack)))
        return 0

    crt_setjmpex = crt_intrinsic_setjmp = crt_intrinsic_setjmpex = crt_setjmp

    def crt_longjmp(self, a):
        _, rbx, rsp, *kept, rip = struct.unpack("<11Q", self.mu.mem_read(a[0], 88))
        context = {**read_context(self.mu), **dict(zip(KEPT, kept)), "rbx": rbx, "rsp": rsp, "rip": rip, "rax": a[1] & DWORD or 1}
        store = self._heap(CONTEXT_SIZE)
        store_context(self.mu, store, context)
        self.pending_seh = ("restore", store)
        return 0

    def _own_context(self, handle, address):
        """Fill the parts of CONTEXT that its flags ask for."""
        thread = self._thread_of(handle)
        if thread is None:
            return False
        self._check("GetThreadContext")
        if thread is self._this_thread():
            context = read_context(self.mu)
        elif thread["context"] is not None:
            context = {**read_context(thread["context"]), "rip": thread["resume"]}
        else:
            context = {**dict.fromkeys(GP_NAMES, 0), "rcx": thread["start_va"], "rdx": thread["arguments"][0],
                       "rsp": thread["stack_top"], "rip": self._module_address("ntdll.dll", "RtlUserThreadStart")}
        fresh, flags = bytearray(context_to_bytes(context)), self._u32(address + 0x30)
        fresh[0x48:0x78] = thread.get("debug", bytes(0x30))
        for flag, start, end in CONTEXT_PARTS:
            if flags & flag:
                self.mu.mem_write(address + start, bytes(fresh[start:end]))
        return True

    def _set_own_context(self, handle, address):
        """Change the registers of a thread that does not run now."""
        thread, flags = self._thread_of(handle), self._u32(address + 0x30)
        if thread is None:
            return False
        if flags & 0x10:
            thread["debug"] = bytes(self.mu.mem_read(address + 0x48, 0x30))
            if thread is self._this_thread():
                self._watch_debug_registers(thread)
        if thread["running"] or not flags & 0xB:
            return True
        context = load_context(self.mu, address)
        if thread["context"] is not None:
            old = read_context(thread["context"])
            kept = [name for name in (*GP_NAMES, "rip") if not flags & (1 if name in ("rsp", "rip") else 2)]
            if not flags & 1:
                kept.append("eflags")
            if not flags & 8:
                kept.extend(("xmm", "mxcsr", "x87", "x87_control"))
            write_context(thread["context"], {**old, **context, **{name: old[name] for name in kept}})
            thread["resume"] = context["rip"] if flags & 1 else thread["resume"]
        elif flags & 1 and context["rip"] != self._module_address("ntdll.dll", "RtlUserThreadStart"):
            thread["start_va"] = context["rip"]
            thread["arguments"] = [context[name] for name in ("rcx", "rdx", "r8", "r9")]
        elif flags & 2:
            thread["start_va"], thread["arguments"] = context["rcx"], [context["rdx"]]
        return True

    def _watch_debug_registers(self, thread):
        """Only execution breakpoints are watched, and only while that thread can run."""
        dr0, dr1, dr2, dr3, _, control = struct.unpack("<6Q", thread.get("debug", bytes(0x30)))
        sites = {}
        for index, address in enumerate((dr0, dr1, dr2, dr3)):
            if 0 < address < self.USER_END and control >> (2 * index) & 3 and not control >> (16 + 4 * index) & 3:
                sites[address] = sites.get(address, 0) | 1 << index
        for address in self.debug_hooks.keys() - sites.keys():
            self.mu.hook_del(self.debug_hooks.pop(address))
        for address in sites.keys() - self.debug_hooks.keys():
            self.debug_hooks[address] = self.mu.hook_add(self.uc.UC_HOOK_CODE, self._debug_breakpoint, begin=address, end=address)
        self.debug_sites = sites

    def _debug_breakpoint(self, mu, address, size, user):
        if self.tracing is not None or self.pending_exception is not None:
            return
        from unicorn.x86_const import UC_X86_REG_EFLAGS

        thread = self._this_thread()
        if thread.pop("debug_resume", None) == address:
            return
        self._check("Exception:HardwareBreakpoint")
        debug = thread["debug"]
        thread["debug"] = debug[:0x20] + struct.pack("<Q", 0xFFFF0FF0 | self.debug_sites[address]) + debug[0x28:]
        flags = mu.reg_read(UC_X86_REG_EFLAGS) & ~0x100
        self.pending_exception = (0x80000004, address, 0, 0, flags | 0x10000)
        mu.emu_stop()

    def _new_thread(self, start, arguments, suspended=False):
        handle = self._create_thread(start, arguments[0] if arguments else 0, 4 if suspended else 0)
        if handle:
            self.threads[handle]["arguments"] = list(arguments)
        return handle

    def api_CreateThread(self, a):
        return self._create_thread(a[2], a[3], a[4] & DWORD, a[5])

    def api__beginthreadex(self, a):
        return self.api_CreateThread(a)

    def api__beginthread(self, a):
        return self._new_thread(a[0], [a[2]])

    def own_QueueApc(self, handle, routine, arguments):
        (self._thread_of(handle) or self._this_thread())["apcs"].append((routine, arguments))
        return True

    def _run_apcs(self, result):
        """Run the queued user APCs of the current thread. The emulator services this generator."""
        queue = self._this_thread()["apcs"]
        while queue:
            routine, arguments = queue.pop(0)
            yield routine, arguments
        return result

    def _run_table(self, start, end, stop_on_error):
        """_initterm and _initterm_e: call each pointer that is set."""
        for address in range(start, min(end, start + 8 * 4096), 8):
            function = self._rp(address)
            if function:
                result = yield function, []
                if stop_on_error and result & DWORD:
                    return result
        return 0

    def _call_back(self, name, a):
        entry = CALLBACKS[name]
        text = self._store_text(self._heap(64), "0409", name.endswith("Ex"))
        self.log.append(f"{name} calls back {a[entry[0]]:#x}")
        result = yield a[entry[0]], [text if value == "text" else value & QWORD for value in entry[1](a)]
        return result

    def _delay_thread(self, handle, wait):
        thread = wait["thread"] = self.threads[handle]
        thread["wait"] = wait

    def _call_guest(self, routine, *arguments):
        """The emulator services this generator."""
        result = yield routine, list(arguments)
        return result

    def _notify_guest(self, routine, *arguments):
        yield routine, list(arguments)
        return 1

    def _run_once(self, routine, once, parameter, place, out):
        """Run a one-time initialization. After a failure the next caller tries again."""
        done = (yield routine, [once, parameter, place]) & DWORD
        self._wp(once, 2 if done else 0)
        if not done:
            return 0
        if out:
            self._wp(out, self._rp(place))
        return 1

    # What unpack_waits needs to know

    def _teb(self):
        return self._this_thread()["teb"]

    def _this_thread(self):
        return self.current_thread or self.main_thread

    def _thread_of(self, handle):
        return self._this_thread() if handle == self.CURRENT_THREAD else self.objects.get(handle, {}).get("thread")

    def _thread_ended(self, thread):
        return thread["done"]

    def _pause(self, wait):
        self.pending_thread_wait = wait

    def _busy(self):
        return any(not (t["done"] or t["suspended"] or t["running"]) and self._ready(t) for t in self.threads.values())

    def _ready(self, thread):
        """Whether another thread can run now. Keeps the result of its wait when that is over."""
        if thread["wait"] is not None and self._alerted(thread["wait"], thread):
            thread.update(wait=None, alerted=True)
        elif thread["wait"] is not None:
            thread["result"] = self._wait_result(thread["wait"], thread)
            if thread["result"] is None:
                return False
            thread["wait"] = None
        return True

    # Threads

    def own_ResumeThread(self, handle):
        thread = self._thread_of(handle)
        if thread is None:
            return None
        count, thread["suspended"] = int(thread["suspended"]), False
        return count

    def api_OpenThread(self, a):
        identity = a[2] & DWORD
        thread = next((t for t in (self.main_thread, *self.threads.values()) if t["tid"] == identity), None)
        return self._object("thread", thread=thread) if thread else self._open_child_thread(identity)

    def api_SuspendThread(self, a):
        remote = self._child_thread(a[0])
        if remote is not None:
            return self._suspend_child_thread(remote)
        thread = self._thread_of(a[0])
        if thread and not thread["running"]:
            thread["suspended"] = True
        return 0

    def api_TerminateThread(self, a):
        thread = self._thread_of(a[0])
        if thread is self._this_thread():
            return self._end_thread(a[1] & DWORD)
        if thread is None or thread["running"]:
            return None
        if not thread["done"]:
            thread.update(done=True, exit_code=a[1] & DWORD)
        return 1

    def api_GetExitCodeThread(self, a):
        if self._child_thread(a[0]) is not None:
            self._w32(a[1], self._child_thread_exit_code(a[0]))
            return 1
        thread = self._thread_of(a[0])
        if thread is None:
            return self.win32.fail(6)
        self._w32(a[1], thread["exit_code"] if thread["done"] else 259)
        return 1

    def api_AddVectoredExceptionHandler(self, a):
        handle = self._handle()
        self.veh_handlers.insert(0 if a[0] & DWORD else len(self.veh_handlers), (handle, a[1]))
        self.log.append(f"VEH registered: handler={a[1]:#x} (first={a[0] & DWORD})")
        return handle

    api_RtlAddVectoredExceptionHandler = api_AddVectoredExceptionHandler

    def api_RemoveVectoredExceptionHandler(self, a):
        before = len(self.veh_handlers)
        self.veh_handlers = [(handle, routine) for handle, routine in self.veh_handlers if handle != a[0]]
        return int(len(self.veh_handlers) < before)

    api_RtlRemoveVectoredExceptionHandler = api_RemoveVectoredExceptionHandler

    def api_AddVectoredContinueHandler(self, a):
        handle = self._handle()
        self.continue_handlers.insert(0 if a[0] & DWORD else len(self.continue_handlers), (handle, a[1]))
        return handle

    api_RtlAddVectoredContinueHandler = api_AddVectoredContinueHandler

    def api_RemoveVectoredContinueHandler(self, a):
        before = len(self.continue_handlers)
        self.continue_handlers = [entry for entry in self.continue_handlers if entry[0] != a[0]]
        return int(len(self.continue_handlers) < before)

    api_RtlRemoveVectoredContinueHandler = api_RemoveVectoredContinueHandler

    def api_SetUnhandledExceptionFilter(self, a):
        self.top_filter, previous = a[0], self.top_filter
        return previous

    def api_ExitThread(self, a):
        return self._end_thread(a[0] & DWORD)

    # Dispatch

    def system_call(self, name, a):
        """Answer a system call by its name without Nt. None when the emulator's own model should."""
        method = getattr(self, "nt_" + name, None)
        return method(a) if method else None

    def nt_Continue(self, a):
        self.pending_seh = ("restore", a[0])
        return 0

    def nt_RaiseException(self, a):
        self.pending_seh = ("raise_record", a[0], a[1])
        return 0

    def arguments(self):
        """The register arguments followed by those on the stack."""
        stack = struct.unpack(f"<{MAX_ARGUMENTS - 4}Q",
                              self.mu.mem_read(self.mu.reg_read(self.SP) + 0x28, 8 * (MAX_ARGUMENTS - 4)))
        return [self.mu.reg_read(register) for register in self.argument_registers] + list(stack)

    def model(self, dll, name, a):
        """Answer an API call. Returns its result, a generator that calls guest code first, or None."""
        if dll == "COM":
            return self._com_call(name, a)
        if name in STARTUP_APIS and self.candidates:
            self._started(name, self._rp(self.mu.reg_read(self.SP)))
        if name in ("_initterm", "_initterm_e"):
            return self._run_table(a[0], a[1], name.endswith("_e"))
        local = self._local_library_call(name, a)
        if local is not None:
            base, calls = local
            if calls:
                def attach():
                    for routine, arguments in calls:
                        yield routine, arguments
                    return base
                return attach()
            return base
        if name == "__C_specific_handler":
            return scope_handler(self.mu, a[0], a[1], a[3])
        base = name[:-1] if name[-1:] in "AW" else name
        entry = CALLBACKS.get(base)
        if entry is not None and base not in ("EnumWindows", "EnumDisplayMonitors") and a[entry[0]]:
            return self._call_back(base, a)
        result = self.crypto.handle(name, a)
        if result is None:
            result = self.crt(dll, name, a)
        if result is None and name[:2] in ("Nt", "Zw"):
            method = getattr(self, "nt_" + name[2:], None)
            return method(a) if method else None
        if result is None:
            method = getattr(self, "api_" + name, None)
            if method is not None:
                return method(a)
            method = getattr(self, "api_" + base, None) if base != name else None
            if method is not None:
                return method(a, name.endswith("W"))
        return result

    def system_modules(self):
        return ((module["base"], module["size"]) for module in self.dll_modules.values())

    def _com_trampoline(self, name):
        address = self.trap_base + TRAMPOLINES[name]
        if address not in self.trap_to_api:
            self.mu.mem_write(address, b"\xc3")
            self.trap_to_api[address] = ("COM", name)
        return address
