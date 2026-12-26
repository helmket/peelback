"""Recognize the moment an unpacking stub hands control to the restored program, for both emulators.

Control reaches code that differs from the loaded file. The stack is back at its starting height, or the
code looks like the start of a program and soon makes the calls a C runtime makes first.
"""

from dataclasses import replace
from hashlib import sha256
import json
import ntpath
import re
import struct
import time

from unpack_carve import image_identity, pe_at, restore_signatures, wrap_image
from unpack_formats import FormatError
from unpack_iat import rebuild_with_imports
from unpack_start import Launch, RUN_RANK, Start, WRITTEN_TO
from unpack_triage import _pe_data_directory, exports_to_run, parse_pe_exports
import unpack_unicorn_ext

PAGE = 0x1000
MAX_CANDIDATES = 12
MAX_WATCH_CHANGES = 256
MAX_BALANCED_HITS = 4
MAX_STARTED = 8
MIN_IMPORTS = 5
MAX_LITERAL_CODE = 256
LOOP_STEPS = 4096
MAX_LOOPS = 32
MAX_STARTED_IMAGE = 64 * 1024 * 1024
CHILD_OVERLAP_MS = 10
# Calls a C runtime makes first. One of them from freshly written code means the program has started.
STARTUP_APIS = frozenset(("GetVersion", "GetVersionExA", "GetVersionExW", "GetCommandLineA", "GetCommandLineW",
                          "GetStartupInfoA", "GetStartupInfoW", "GetSystemTimeAsFileTime", "HeapCreate",
                          "HeapSetInformation", "GetProcessHeap", "IsProcessorFeaturePresent", "GetModuleHandleA",
                          "GetModuleHandleW", "QueryPerformanceCounter", "__set_app_type", "__getmainargs",
                          "_initterm", "_initterm_e", "_controlfp", "InitCommonControls", "InitCommonControlsEx"))
# Loaders and protectors call these for their own reasons.
WEAK_STARTUP_APIS = frozenset(("GetModuleHandleA", "GetModuleHandleW", "GetProcessHeap", "GetVersion", "GetVersionExA",
                               "QueryPerformanceCounter"))
# System DLLs that loaders overwrite with a payload, because their images take several megabytes on Windows.
LARGE_DLLS = frozenset(("chakra.dll", "ieframe.dll", "mshtml.dll", "msi.dll", "setupapi.dll", "shell32.dll",
                        "windows.storage.dll", "wmp.dll", "xpsservices.dll"))
LARGE_IMAGE = 0x800000
MAX_MODULES_WATCHED = 8
MAX_PATCHES = 16
ACCEPT_SCORE = 5
SETTLE_SECONDS = 3
MAX_SNAPSHOT_BYTES = 256 * 1024 * 1024
PROLOGUE_X86 = re.compile(rb"\x55\x8b\xec|\x8b\xff\x55\x8b\xec|\x6a.\x68|\x68.{4}\x68|\xe8.{4}\xe9|\x83\xec|\x81\xec|\x53|"
                      rb"\x64\xa1|\x6a\x00\xe8|\x6a.\x6a|\xeb\x10fb:C\+\+|\x55\x89\xe5|\x56\x57|\xb8.{4}\xe8", re.S)
PROLOGUE_X64 = re.compile(rb"\x48\x83\xec|\x48\x81\xec|\x40[\x53\x55-\x57]|\x48\x89[\x4c\x54\x5c\x6c\x74\x7c]\x24|\x4c\x89[\x44\x4c]\x24|"
                          rb"\x48\x8b\xc4|\x41[\x54-\x57]|\x55\x48|[\x53\x56\x57]\x48\x83\xec|\x55\x41|\x55[\x56\x57]|\xe8.{4}\xe9", re.S)


class NothingUnpacked(FormatError):
    """Emulation ended without a program or a payload. What the sample did on the way is still worth reporting."""

    def __init__(self, message, details):
        super().__init__(message)
        self.details = details


def dll_export_rva(data, pe, name, *, suffix=False, code=True):
    """Resolve a named export or an ordinal, including exports absent from the name table."""
    export_rva, size = _pe_data_directory(data, pe, 0)
    header = pe.file_offset(export_rva, 40) if pe.is_dll and size >= 40 else None
    if header is None or header + 40 > len(data):
        return None
    ordinal = re.fullmatch(r"#(\d{1,5})|__ord_(\d{1,5})", name)
    if ordinal:
        base, count, _, functions = struct.unpack_from("<4I", data, header + 16)
        index = int(ordinal[1] or ordinal[2]) - base
        offset = pe.file_offset(functions + 4 * index, 4) if functions and 0 <= index < count else None
        rva = struct.unpack_from("<I", data, offset)[0] if offset is not None and offset + 4 <= len(data) else 0
    else:
        named = {item["name"]: item["rva"] for item in (parse_pe_exports(data, pe) or {}).get("exports", ())}
        candidates = (name + "W", name + "A", name) if suffix and not name.endswith(("A", "W")) else (name,)
        name, rva = next(((candidate, named[candidate]) for candidate in candidates if candidate in named), (name, 0))
    if rva and not export_rva <= rva < export_rva + size and any(
            (not code or s.flags & 0x20000000) and 0 <= rva - s.rva < max(s.virtual_size, s.raw_size) for s in pe.sections):
        return name, rva
    return None


def dll_export_calls(box):
    """The export entry points for this launch and the arguments passed by its Windows runner."""
    requested = box.start.launch.dll_calls
    if not requested:
        if box.start.launch.mapped_dll:
            return []  # Its actual calls were executed in the host.
        return [(name, rva, [0, box.base, box._command_line(False), 1])
                for name, rva in exports_to_run(box.data, box.pe)[0]]
    calls = []
    for runner, name, argument in requested:
        export = dll_export_rva(box.data, box.pe, name, suffix=runner == "rundll32")
        if not export:
            box.log.append(f"Requested DLL export {name} was not found")
            continue
        name, rva = export
        if runner == "rundll32":
            text, = box._new_texts([argument], name.endswith("W"))
            args = [0, box.base, text, 1]
        elif runner in ("install", "uninstall"):
            text, = box._new_texts([argument], True)
            args = [runner == "install", text]
        else:
            args = []
        calls.append((name, rva, args))
    return calls


def recover_run(box, execute, destination, started, deadline=None):
    """Run the guest and save each kind of evidence independently, even after an emulator fault."""
    wide, pe = box.PTR == 8, box.pe
    details = {"arch": "x64" if wide else "x86"}
    journal = unpack_unicorn_ext.PayloadJournal(destination / "early", details["arch"], box.start.command)

    def attempt(action, *args, default=None):
        try:
            return action(*args)
        except unpack_unicorn_ext.HostDeadline:
            box.host_timed_out = True
            return default
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            details.setdefault("emulator_error", error)
            where = "guest execution" if action is execute else getattr(action, "__name__", "result collection")
            box.log.append(f"Emulator fault in {where}: {error}")
            return default

    def saved_payloads():
        found = []
        for item in box.captured:
            origin, va, blob, ran = attempt(box._resolve_copy, item, default=(*item[:3], None))
            found.append((origin, va, blob, ran))
        return found

    def saved_files():
        # Reading another process can fail before collect_children gets to the files.
        return [(WRITTEN_TO + file["path"], ntpath.basename(file["path"]), file["data"],
                 max((launch.run for launch in file.get("launches", ())), key=RUN_RANK.get, default=None))
                for file in box._changed_files()]

    saved_events = 0

    def checkpoint(captured, launches=(), replace_files=False):
        nonlocal saved_events
        attempt(journal.add, captured, launches, replace_files)
        if len(box.network.events) != saved_events:
            saved_events = len(box.network.events)
            attempt(save_network)

    def lost_starts(captured):
        """Memory that was started and that a later write, or a fault, took out of the final collection."""
        held = {(origin, va, image_identity(blob)) for origin, va, blob, _ in captured}
        saved = ((item, (journal.folder / item["path"]).read_bytes()) for item in journal.items.values()
                 if item.get("started") and item["va"] is not None)
        return [(item["origin"], item["va"], blob, True) for item, blob in saved
                if (item["origin"], item["va"], image_identity(blob)) not in held]

    note_started = box.win32.note_started

    def note_and_save(*args, **kwargs):
        before = box.win32.launch_count
        note_started(*args, **kwargs)
        if box.win32.launch_count != before:
            checkpoint(attempt(saved_files, default=[]), attempt(box.started_files, default=[]))

    box.win32.note_started = note_and_save
    box.checkpoint_payloads = checkpoint

    def rebuild():
        entry = pe.entry_rva if oep_rva is None else oep_rva
        return rebuild_with_imports(mapped, pe, entry, box.known_apis(), trace=box.trace_pointer,
                                    original=box.data, trace_exit=None if wide else box.trace_exit)

    def describe(name, blob):
        return {"name": name, "size": len(blob), "sha256": sha256(blob).hexdigest()}

    def save(name, blob):
        unpack_unicorn_ext.atomic_write(destination / name, blob)
        artifacts.append(describe(name, blob))
        return blob

    def save_log():
        box.log.write(destination / "backend.log")

    def save_network():
        record = box.network.write(journal.folder)
        (journal.folder / "network.json").replace(destination / "network.json")
        return record

    token = unpack_unicorn_ext.HOST_DEADLINE.set(deadline)
    try:
        attempt(execute)
    finally:
        unpack_unicorn_ext.HOST_DEADLINE.reset(token)
    box.checkpoint_payloads = None
    box.win32.note_started = note_started
    ending = attempt(box.how_it_ended, default={})
    if box.host_timed_out:
        ending["ended"] = "time"
    tick, sleeps = box.win32.clock(), box.win32.sleeps
    waited = {child.pid for child in box.children.values() if child.waited}
    parent_running = bool(ending) and ending.get("ended") in (None, "time", "settled", "waiting")
    destination.mkdir(parents=True, exist_ok=True)
    network = attempt(save_network)
    artifacts = [network] if network else []
    attempt(box.settle_best)
    attempt(box.sync_sections)
    attempt(box.win32.resolve_scheduled_launches)
    captured = attempt(box.collect_children)
    if captured is None:
        captured = attempt(saved_payloads, default=[])
        captured.extend(attempt(saved_files, default=[]))
    captured = captured + attempt(lost_starts, captured, default=[])
    attempt(journal.publish, {"artifacts": artifacts, "started_files": attempt(box.started_files, default=[]),
                              "behavior": attempt(box.behavior, default={})})
    hits = box.dyn_exec_hits if wide else box.dyn_exec
    carved = attempt(unpack_unicorn_ext.carve_dynamic_payloads, box.mu, box._payload_blocks(), hits, destination,
                     captured, attempt(box.payload_regions, default=[]), journal)
    if carved is None and captured:
        checkpoint(captured, attempt(box.started_files, default=[]))
        carved = attempt(unpack_unicorn_ext.carve_dynamic_payloads, box.mu, (), (), destination, captured, (), journal)
    dumped, missed = carved or ([], 0)
    unimplemented = box.unimplemented if wide else box.unmodeled

    def finish_launch(launch):
        """Keep volatile Windows objects only when the parent and child could overlap."""
        overlaps = (parent_running or launch.child_pid in waited or sleeps > launch.sleeps or
                    tick - launch.tick >= CHILD_OVERLAP_MS)
        if launch.context and (launch.run != "started" or not overlaps):
            snapshot = json.loads(launch.context)
            if "objects" in snapshot or "mappings" in snapshot:
                snapshot.pop("objects", None)
                snapshot.pop("mappings", None)
                launch = replace(launch, context=json.dumps(snapshot, sort_keys=True, separators=(",", ":")) if snapshot else "",
                                 named_changes="")
        return replace(launch, tick=0, sleeps=0, child_pid=0)

    def next_starts():
        starts = box.next_starts()
        versions = getattr(box.win32, "file_versions", {})
        for start in starts:
            start.launch = finish_launch(start.launch)
            start.disk = Start.child_disk(start.disk, start.launch, versions)
        return starts

    def started_files():
        return [vars(finish_launch(Launch(**item))) for item in box.started_files()]

    details.update(anti_checks=box.anti_checks, unimplemented_apis=unimplemented, model_errors=box.model_errors,
                   behavior=attempt(box.behavior, default={}), payloads_left_out=missed,
                   starts=attempt(next_starts, default=[]), started_files=attempt(started_files, default=[]), **ending)
    if wide:
        handlers = [va for _, va in box.veh_handlers]
        details.update(veh_handlers=handlers, veh_dispatches=box.veh_dispatches,
                       threads_executed=sum(1 for t in box.threads.values() if t["done"]))
        if handlers:
            box.log.append("VEH handlers registered: " + ", ".join(map(hex, handlers)))
        if box.anti_checks:
            box.log.append("Anti-env checks satisfied: " + ", ".join(box.anti_checks))
    if unimplemented:
        box.log.append("Unimplemented APIs (returned 1): " + ", ".join(
            f"{name} x{count}" for name, count in sorted(unimplemented.items(), key=lambda kv: -kv[1])))
    if dumped:
        box.log.append(f"Carved {len(dumped)} dynamic stage-2 payload(s)")

    mapped = (box.accepted or {}).get("image") or bytes(attempt(box.mu.mem_read, box.base, box.size, default=b""))
    oep_rva = box.oep - box.base if box.oep is not None else None
    # What the stub put into the sections that the file lacks is worth keeping, though no entry point was recognized.
    filled = any(any(mapped[s.rva:s.rva + s.virtual_size]) for s in pe.missing_sections)
    rebuilt, iat, image_saved = None, {"entries": 0, "dlls": 0}, False
    if mapped and (oep_rva is not None or filled):
        # The record comes with the image, so that a death while rebuilding still leaves an image to offer.
        attempt(journal.publish, {"oep": oep_rva, "oep_reason": box.oep_reason,
                                  "artifacts": [*artifacts, describe("unpacked.bin", mapped)]})
        image_saved = attempt(save, "unpacked.bin", mapped) is not None
    if image_saved:
        rebuilt, iat = attempt(rebuild, default=(None, iat))
        if rebuilt is not None:
            rebuilt = attempt(save, "rebuilt.exe", rebuilt)
    if rebuilt is None and not dumped and not image_saved:
        attempt(save_log)
        if details.get("ended") == "time":
            message = "Unicorn emulation reached its time limit"
        elif wide:
            message = "Unicorn emulation did not unpack missing sections, reach OEP, or dump stage-2 payloads"
        else:
            message = "Unicorn x86 emulation did not reach an OEP or dump a stage-2 payload"
        raise NothingUnpacked(message, details)

    meta = (f"arch={details['arch']}\nbase={box.base:#x}\nsize_of_image={box.size:#x}\nentry_rva={pe.entry_rva:#x}\n"
            f"oep_rva={'none' if oep_rva is None else hex(oep_rva)}\noep_reason={box.oep_reason}\n"
            f"elapsed_sec={time.monotonic() - started:.2f}\napi_calls={box.api_calls}\n"
            f"rebuilt_iat_entries={iat['entries']}\ndumped_payloads={len(dumped)}\n")
    if wide:
        meta += (f"veh_dispatches={box.veh_dispatches}\nveh_handlers={','.join(map(hex, handlers))}\n"
                 f"anti_checks={','.join(box.anti_checks)}\n")
    attempt(save, "unpacked.meta", meta.encode("ascii", "replace"))
    attempt(save_log)
    details.update(oep_reason=box.oep_reason, rebuilt_iat_entries=iat["entries"], rebuilt_iat_dlls=iat["dlls"],
                   resolved_redirects=iat.get("redirected"), import_source=iat.get("source"), dumped_payloads=dumped)
    return mapped, rebuilt, oep_rva, artifacts, details


def _pages(size):
    return (size + PAGE - 1) & -PAGE


class EntryWatch:
    """Mixed into an emulator that provides uc, mu, pe, base, size, end, initial, log, SP and PROLOGUE."""

    tracing = None
    # How the last thing that ran came to its end: "returned", "exit", "time", "settled", "crash" or "waiting".
    ended = exit_code = None
    exports_run = 0
    checkpoint_payloads = None
    host_timed_out = False
    # System DLLs the sample may write to: base address to (bytes before that, hook handle).
    module_watch, module_patches = {}, 0

    def how_it_ended(self):
        return {"ended": self.ended, "exit_code": self.exit_code, "exports_run": self.exports_run}

    def released_something(self):
        """Whether calling exports of a DLL is no longer needed."""
        return self.oep is not None or bool(self.captured)

    def _init_watch(self):
        self.candidates = []
        self.oep = self.oep_reason = self.accepted = self.settle = None
        self.hop = False
        self.snapshot_bytes = 0
        self.stub_sections = set()
        self.watch, self.loops = {}, {}
        self.watch_changes = 0
        self.balanced_hits, self.interpreters = {}, set()
        self.entry_section = None
        self.left_stub = False

    def _out_of_time(self, deadline):
        """How a run ends when its time is up. A started payload leaves it only a little, long before the limit."""
        return "settled" if self.settle and self.settle < deadline else "time"

    def _watch_sections(self, entry_sp, callbacks=()):
        """Called right before the entry point runs. Code that ran earlier, in TLS callbacks, is no entry point."""
        self.entry_sp = entry_sp
        self.entry_section = self._section_index(self.entry)
        # A callback elsewhere, or one that ran code of its own, may have restored the program.
        # The file's entry point is then where the program starts.
        restorer = self.left_stub or any(self._section_index(self.base + rva) not in (None, self.entry_section)
                                         for _, rva, _ in callbacks)
        for index in range(len(self.pe.sections)):
            if index != self.entry_section or restorer:
                self._arm(index)

    def _model_failed(self, name, exc):
        """Note a fault in the emulator itself, so that it shows in the report instead of ending the analysis."""
        if isinstance(exc, unpack_unicorn_ext.HostDeadline):
            self.host_timed_out = self.stopped = True
            self.ended = "time"
            self.log.append(f"Emulation time limit reached in {name}")
            self.mu.emu_stop()
            return
        if isinstance(exc, self.uc.UcError):
            return  # The sample passed a bad pointer, and the call fails as it does on Windows.
        where = exc.__traceback__
        while where.tb_next:
            where = where.tb_next
        place = f"{where.tb_frame.f_code.co_filename.rsplit('/', 1)[-1]}:{where.tb_lineno}"
        if len(self.model_errors) < 64:
            self.model_errors.setdefault(name, f"{type(exc).__name__}: {exc} ({place})")
        self.log.append(f"Emulator fault in {name}: {type(exc).__name__}: {exc} ({place})")

    def program_started(self, address, base, size):
        """Called for the first instruction executed in an allocation. True when a payload took over."""
        self._left_stub()
        before = len(self.captured)
        started = self._program_started(address, base, size)
        if self.checkpoint_payloads is not None and len(self.captured) > before:
            self.checkpoint_payloads(self.captured[before:])
        if started and not self.candidates:
            # The payload is on hand. A little more time shows whether anything else follows.
            self.settle = time.monotonic() + SETTLE_SECONDS
            return True
        return False

    def _child_start(self, child, address, how="remote thread"):
        super()._child_start(child, address, how)
        if self.checkpoint_payloads is not None and (child.written or child.shared) and len(child.starts) <= MAX_STARTED:
            try:
                captured = self.collect_children()
            except Exception as exc:
                self._model_failed(how, exc)
            else:
                self.checkpoint_payloads(item for item in captured if item[3])

    def _close_file(self, handle):
        file = self.win32.files.get(handle)
        closed = super()._close_file(handle)
        if self.checkpoint_payloads is not None and file and file.get("writes") and file.get("name"):
            item = self.win32.created(file["name"])
            if item and item["data"] and item["data"] != item.get("known"):
                path = item["path"]
                self.checkpoint_payloads([(WRITTEN_TO + path, ntpath.basename(path), item["data"], None)], replace_files=True)
        return closed

    def _watch_module(self, address):
        """The sample is about to write over a system DLL, where a payload can hide. Watch for code that is not the DLL's."""
        found = next(((base, size) for base, size in self.system_modules() if base <= address < base + size), None)
        if found is None or found[0] in self.module_watch or len(self.module_watch) >= MAX_MODULES_WATCHED:
            return
        base, size = found
        hook = self.mu.hook_add(self.uc.UC_HOOK_CODE, self._on_module_code, base, begin=base, end=base + size - 1)
        self.module_watch = {**self.module_watch, base: (bytes(self.mu.mem_read(base, size)), hook)}

    def _overwritten(self, address, size=8):
        """Whether the sample replaced this code of a system DLL."""
        for base, (before, _) in self.module_watch.items():
            if base <= address < base + len(before):
                return bytes(self.mu.mem_read(address, size)) != before[address - base:address - base + size]
        return False

    def _on_module_code(self, mu, address, size, base):
        if self.tracing is not None or not self._overwritten(address):
            return
        before, hook = self.module_watch[base]
        now = bytes(mu.mem_read(base, len(before)))
        first = next(page for page in range(0, len(before), PAGE) if now[page:page + PAGE] != before[page:page + PAGE])
        self.module_patches += 1
        self.log.append(f"Code written over a system DLL runs at {address:#x}")
        started = self.program_started(address, base + first, len(before) - first)
        # A patched function is not a payload. Several of them are common, so look a few times.
        if started or self.module_patches >= MAX_PATCHES:
            mu.hook_del(hook)
        if started:
            mu.emu_stop()

    def payload_regions(self):
        """Memory outside VirtualAlloc that may hold a payload, for carving."""
        return [("on the heap", self.heap_base, self.heap_cursor - self.heap_base, b""),
                ("on the stack", self.stack_base, self.stack_size if self.PTR == 8 else self.STACK_SIZE, b""),
                ("decoded inside the image", self.base, self.size, self.initial), *self.stomped_regions()]

    def stomped_regions(self):
        """System DLLs the sample asked to write to, for carving."""
        return [("written over a system DLL", base, len(before), before) for base, (before, _) in self.module_watch.items()]

    def _program_started(self, address, base, size):
        """Keep a program that the sample starts from allocated memory, before it changes its own data.

        Returns True when a complete executable starts at its own entry point.
        """
        if sum(started is True for *_, started in self.captured) >= MAX_STARTED:
            return False
        image = bytes(self.mu.mem_read(base, min(size, MAX_STARTED_IMAGE)))
        intact, found = image, pe_at(image, 0, None, base, mapped=True)
        if found is None:
            image = restore_signatures(image)
            found = pe_at(image, 0, None, base, mapped=True)
        if found is None:
            return self._headerless_started(address, base, image)
        optional = struct.unpack_from("<I", image, 0x3C)[0] + 24
        if struct.unpack_from("<I", image, optional + 16)[0] != address - base:
            return False
        blob = self._link(found[0], base, address)
        self.captured.append(("program started from memory" if image is intact else
                              "program started from memory, signatures restored", base, blob, True))
        self.log.append(f"Program at {base:#x} started at its entry point {address:#x}")
        return not struct.unpack_from("<H", image, optional - 2)[0] & 0x2000

    def _link(self, blob, base, entry):
        """Give a program taken from memory its import table back. Offsets in blob equal RVAs."""
        try:
            return rebuild_with_imports(blob, type(self.pe).parse(blob), entry - base, self.known_apis(), original=blob)[0]
        except (FormatError, ValueError, struct.error, IndexError) as exc:
            self.log.append(f"Imports of the program at {base:#x} stay as loaded: {exc}")
            return blob

    def _headerless_started(self, address, base, memory):
        """Wrap a program whose headers the loader left out. Its resolved imports tell it from plain shellcode."""
        memory = memory.rstrip(b"\0")
        known = self.known_apis()
        pointers = sum(value in known for value, in struct.iter_unpack("<Q" if self.PTR == 8 else "<I",
                                                                       memory[:len(memory) // self.PTR * self.PTR]))
        blob = wrap_image(memory, base, address, self.PTR == 8) if pointers >= MIN_IMPORTS else None
        if blob is None:
            return False
        image_base = base if address - base >= PAGE else base - 0x10000
        self.captured.append(("program without headers, started from memory", base,
                              self._link(blob, image_base, address), True))
        self.log.append(f"Program without headers at {base:#x} started at {address:#x}, {pointers} resolved imports")
        return True

    def _section_index(self, address):
        rva = address - self.base
        for index, section in enumerate(self.pe.sections):
            if 0 <= rva - section.rva < _pages(max(section.virtual_size, section.raw_size, 1)):
                return index
        return None

    def _arm(self, index):
        """Watch a section for code that differs from the file, except for the loops that may run unwatched."""
        if index is None or index in self.watch or index in self.interpreters or self.watch_changes > MAX_WATCH_CHANGES:
            return
        self.watch_changes += 1
        section = self.pe.sections[index]
        position = self.base + section.rva
        end = min(position + _pages(max(section.virtual_size, section.raw_size, 1)), self.end)
        self.watch[index] = []
        for low, high in [*sorted(self.loops.get(index, ())), (end, end)]:
            if low > position:
                self.watch[index].append(self.mu.hook_add(self.uc.UC_HOOK_CODE, self._on_image_code, index,
                                                          begin=position, end=low - 1))
            position = max(position, high)

    def _disarm(self, index):
        for handle in self.watch.pop(index, ()):
            self.mu.hook_del(handle)

    def _let_loop_run(self, index, low, high):
        """Stop watching one long loop, which would take minutes that way. The rest of the section stays watched."""
        if high - low < PAGE and len(self.loops.setdefault(index, [])) < MAX_LOOPS:
            self.loops[index].append((low, high))
            self._disarm(index)
            self._arm(index)

    def _left_stub(self):
        """Control moved away from the stub, so code it rewrote there can now be the program."""
        self.left_stub = True
        for index in list(self.stub_sections | {self.entry_section}):
            self._arm(index)

    def _changed(self, address, size=16):
        offset = address - self.base
        size = min(size, self.size - offset)
        return bytes(self.mu.mem_read(address, size)) != self.initial[offset:offset + size]

    def _on_image_code(self, mu, address, size, index):
        if self.tracing is not None or self.stopped:
            return
        sp = mu.reg_read(self.SP)
        balanced = sp == self.entry_sp
        last = self.candidates[-1] if self.candidates else None
        near = last is not None and last["section"] == index and abs(address - last["last"]) < PAGE and not self.hop
        changed = self._changed(address)
        if not changed:
            if near and index != self.entry_section and last["literal"] < MAX_LITERAL_CODE:
                # Data that does not compress stays as it is, and a stub's last instructions can be such data.
                last["last"], last["literal"] = address, last["literal"] + 1
                return
            rewritten = index not in self.stub_sections and balanced and self._code_rewritten()
            if not rewritten or address == self.entry:
                if rewritten:
                    # A TLS callback changed the program. This is its start, unless other code takes over soon.
                    self._note(address, index, balanced, sp, bytes(mu.mem_read(address, 16)))
                    self.settle = time.monotonic() + SETTLE_SECONDS
                    mu.emu_stop()  # Restart with the shorter time limit.
                # Code from the file: this section holds part of the stub.
                self.stub_sections.add(index)
                self._disarm(index)
                if index != self.entry_section:
                    self._arm(self.entry_section)
                return
        code = bytes(mu.mem_read(address, 16))
        if code[:1] in (b"\xc3", b"\xc2"):
            return
        if near:
            last["last"], last["steps"] = address, last["steps"] + 1
            low, high = last["span"]
            last["span"] = min(low, address), max(high, address + size)
            if last["steps"] % LOOP_STEPS == 0:
                self._let_loop_run(index, *last["span"])
                last["span"] = address, address + size
            if not balanced or last["balanced"]:
                return
        if balanced and (code[:1] in (b"\xe9", b"\xeb") or code[:2] == b"\xff\x25"):
            self.hop = True  # A trampoline. Judge the code it leads to.
            return
        self.hop = False
        for finished in [i for i in self.loops if i in self.watch]:  # Watch all of these sections again.
            self.loops.pop(finished)
            self._disarm(finished)
            self._arm(finished)
        if balanced and index:
            hits = self.balanced_hits.setdefault(index, set())
            hits.add(address)
            if len(hits) > MAX_BALANCED_HITS:
                self._ignore_interpreter(index)
                return
        self._note(address, index, balanced, sp, code)
        if balanced and index == 0:
            evidence = "rewritten code reached" if changed else "code reached after changes in an executable section"
            self._accept(self.candidates[-1], f"{evidence} with the entry stack restored")
        elif balanced:
            # Packers with several stages also start later ones this way. Allow time for a better match.
            self.settle = time.monotonic() + SETTLE_SECONDS
            mu.emu_stop()  # Restart with the shorter time limit.

    def _ignore_interpreter(self, index):
        """A program starts once. Code that keeps restoring the entry stack is a protector's virtual machine."""
        self.interpreters.add(index)
        self._disarm(index)
        for candidate in [c for c in self.candidates if c["section"] == index]:
            self.candidates.remove(candidate)
            self.snapshot_bytes -= self.size if candidate["image"] else 0
        if self.settle is not None:
            self.settle = None
            self.mu.emu_stop()  # The running timer still has the short limit, and nothing can continue after it fires.
        name = self.pe.sections[index].name.strip() or f"#{index}"
        self.log.append(f"Section {name} runs a code virtualizer; no longer looking for the entry point there")

    def _accept(self, candidate, reason):
        self.oep, self.oep_reason = candidate["va"], reason
        self.accepted = candidate
        self.log.append(f"OEP reached at {candidate['va']:#x}: {reason}")
        self.stopped = True
        self.mu.emu_stop()

    def _note(self, address, index, balanced, sp, code):
        self.log.append(f"Entry candidate at {address:#x} sp={sp:#x} balanced={balanced} code={code.hex()}")
        prologue = bool(self.PROLOGUE.match(code))
        entry = {"va": address, "last": address, "section": index, "balanced": balanced, "prologue": prologue,
                 "startup": False, "image": None, "literal": 0, "steps": 0, "span": (address, address)}
        if (balanced or prologue) and self.snapshot_bytes + self.size <= MAX_SNAPSHOT_BYTES:
            entry["image"] = bytes(self.mu.mem_read(self.base, self.size))
            self.snapshot_bytes += self.size
        self.candidates.append(entry)
        if len(self.candidates) > MAX_CANDIDATES:
            weakest = min(self.candidates[:-1], key=self._score)
            self.snapshot_bytes -= self.size if weakest["image"] else 0
            self.candidates.remove(weakest)

    def _score(self, candidate):
        return (4 * candidate["balanced"] + 3 * candidate["startup"] + 2 * candidate["prologue"] +
                (candidate["section"] == 0) + (candidate["section"] not in self.stub_sections))

    def _started(self, name, caller):
        """A C runtime startup call from rewritten code confirms the latest candidate in that section."""
        section = self._section_index(caller) if self.base <= caller < self.end else None
        if section is None or section in self.stub_sections and section == self.entry_section:
            return
        candidate = next((c for c in self.candidates if c["section"] == section and c["prologue"]), None)
        if candidate is not None and not candidate["startup"]:
            candidate["calls"] = candidate.get("calls", set()) | {name}
            # Protectors keep their own runtime in later sections, and that calls a few of these too.
            if section and len(candidate["calls"] - WEAK_STARTUP_APIS) < 2:
                return
            candidate["startup"] = True
            if self._score(candidate) >= ACCEPT_SCORE:
                self._accept(candidate, f"code that starts like a program and calls {name}")

    def settle_best(self):
        """Pick the most convincing candidate once emulation ends without a definite entry point."""
        if self.oep is None and self.candidates:
            best = max(self.candidates, key=self._score)
            # A single jump to code that starts like a program, never followed by the stub again, also counts.
            alone = len(self.candidates) == 1 and best["prologue"] and best["section"] == 0
            if self._score(best) >= ACCEPT_SCORE - alone:
                self._accept(best, "best match among the entry candidates")

    def _code_rewritten(self):
        # An entry point can be stored verbatim even when the stub that hands control to it was decoded.
        return any(self._changed(self.base + section.rva, max(section.virtual_size, section.raw_size))
                   for section in self.pe.sections if section.flags & 0x20000000 and section.rva < self.size)
