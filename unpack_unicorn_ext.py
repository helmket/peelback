"""Helpers shared by the x86 and x64 emulators: guest strings, payload carving and import parsing."""

from contextvars import ContextVar
import ctypes
from functools import lru_cache
from hashlib import sha256
import json
import os
import re
import struct
import threading
import time
import weakref

from unpack_carve import changes_since_loading, find_pes, image_identity, is_dll, is_stand_in, pe_at
from unpack_cpu import XCR0
from unpack_start import RUN_RANK, WRITTEN_TO


HOST_DEADLINE = ContextVar("host_deadline", default=None)
HOST_CHUNK = 64 * 1024
MAX_UNCHECKED_READ = 1024 * 1024
STOP_AGAIN = 0.25  # Seconds after a time limit, and between two looks at it.


def breakpoint_pc(mu, vector, pc, accumulator):
    if vector == 0x2D:
        return pc + int((mu.reg_read(accumulator) & 0xFFFFFFFF) in (1, 3, 4, 5))
    from unicorn import UcError

    try:
        if mu.mem_read(pc - 2, 2) == b"\xcd\x03":
            return pc - 2
    except UcError:
        pass
    return pc - 1


class HostDeadline(TimeoutError):
    """The guest exhausted its emulation time inside a Windows API model."""


def check_deadline(deadline=None):
    deadline = HOST_DEADLINE.get() if deadline is None else deadline
    if deadline is not None and time.monotonic() >= deadline:
        raise HostDeadline("Time limit reached inside a Windows API")


def new_guest(mode):
    """An empty emulator with two repairs.

    mem_read checks a large range first, because Unicorn sets memory aside before it looks. A program can pass any
    length to a function, and on Linux a made-up one would take gigabytes and end the worker.
    emu_start is stopped again after its time limit, because Unicorn now and then loses its own stop and never returns.
    """
    from unicorn import Uc, UcError, unicorn_const
    from unicorn import x86_const as x86

    mu = Uc(unicorn_const.UC_ARCH_X86, mode)
    mu.reg_write(x86.UC_X86_REG_IDTR, (0, 0xFFFFF80432000000, 0xFFF, 0))
    mu.reg_write(x86.UC_X86_REG_TR, (0x40, 0, 0x67, 0x8B00))  # Windows keeps its task state segment at 0x40.
    mu.reg_write(x86.UC_X86_REG_FPCW, 0x027F)
    mu.reg_write(x86.UC_X86_REG_FPTAG, 0xFFFF)
    mu.reg_write(x86.UC_X86_REG_MXCSR, 0x1F80)
    # Set XCR0 with xsetbv, which Unicorn doesn't expose through reg_write.
    scratch = 0x1000
    setup = b"\xb8" + struct.pack("<I", XCR0) + b"\x0f\x01\xd1"
    mu.mem_map(scratch, 0x1000)
    mu.mem_write(scratch, setup)
    mu.emu_start(scratch, scratch + len(setup), timeout=0, count=2)
    mu.reg_write(x86.UC_X86_REG_EAX, 0)
    mu.reg_write(x86.UC_X86_REG_EIP, 0)
    mu.mem_unmap(scratch, 0x1000)
    read, start, limit = mu.mem_read, mu.emu_start, [None]

    def mem_read(address, size):
        if size > MAX_UNCHECKED_READ:
            end = address
            for first, last, _ in sorted(mu.mem_regions()):
                if first <= end <= last:
                    end = last + 1
            if end < address + size:
                raise UcError(unicorn_const.UC_ERR_READ_UNMAPPED)
        return read(address, size)

    def emu_start(begin, until, timeout=0, count=0):
        outer, limit[0] = limit[0], time.monotonic() + timeout / 1_000_000 + STOP_AGAIN if timeout else None
        try:
            start(begin, until, timeout=timeout, count=count)
        finally:
            limit[0] = outer

    mu.mem_read, mu.emu_start = mem_read, emu_start
    threading.Thread(target=_stop_again, args=(weakref.ref(mu), limit), daemon=True).start()
    return mu


def _stop_again(guest, limit):
    while (mu := guest()) is not None:
        if limit[0] is not None and time.monotonic() > limit[0]:
            mu.emu_stop()
        del mu
        time.sleep(STOP_AGAIN)


def guest_chunks(mu, address, size):
    for offset in range(0, size, HOST_CHUNK):
        check_deadline()
        yield mu.mem_read(address + offset, min(HOST_CHUNK, size - offset))


class BackendLog:
    """Keep a bounded prefix of the trace with three examples of each repeated event."""

    LIMIT = 256 * 1024
    LINE = 2048

    def __init__(self):
        self.data = bytearray()
        self.repeats = {}
        self.omitted = 0

    def allows(self, key):
        if len(self.data) < self.LIMIT - self.LINE and self.repeats.get(key, 0) < 3:
            self.repeats[key] = self.repeats.get(key, 0) + 1
            return True
        self.omitted += 1
        return False

    def line(self, message):
        raw = message[:self.LINE].replace("\r", r"\r").replace("\n", r"\n").encode("utf-8", "backslashreplace")
        if len(message) > self.LINE or len(raw) >= self.LINE:
            raw = raw[:self.LINE - 4].decode("utf-8", "ignore").encode("utf-8") + b"..."
        if len(self.data) + len(raw) + 1 <= self.LIMIT - 80:
            self.data.extend(raw + b"\n")
        else:
            self.omitted += 1

    def append(self, message, key=None):
        if self.allows(message[:self.LINE] if key is None else key):
            self.line(message)

    def write(self, path):
        suffix = f"{self.omitted} log lines omitted (repeats or size limit).\n".encode("ascii") if self.omitted else b""
        atomic_write(path, self.data + suffix)


def _align_up(val, align=0x1000):
    return (val + align - 1) & ~(align - 1)


@lru_cache(maxsize=2)
def _pending_exception_offset(mode):
    """Locate QEMU's old_exception field in a saved CPU context by watching a division fault set it."""
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_HOOK_INTR
    probe = Uc(UC_ARCH_X86, mode)
    probe.mem_map(0x1000, 0x1000)
    probe.mem_write(0x1000, b"\xf7\xf3")
    probe.hook_add(UC_HOOK_INTR, lambda uc, number, user: uc.emu_stop())
    before = probe.context_save()
    try:
        probe.emu_start(0x1000, 0x1002)
    except UcError:
        return None
    after = probe.context_save()
    old, new = (ctypes.string_at(context._context, context.size) for context in (before, after))
    found = [i for i in range(0, len(old) - 3, 4) if old[i:i + 4] == b"\xff" * 4 and new[i:i + 4] == bytes(4)]
    return found[0] if len(found) == 1 else None


def clear_pending_exception(mu, mode):
    """Forget the last CPU exception once its handler is about to run.

    Unicorn keeps it marked as in flight, so a second division error would become a double fault
    and the exceptions after that would be lost.
    """
    offset = _pending_exception_offset(mode)
    if offset is not None:
        context = mu.context_save()
        ctypes.memset(ctypes.cast(context._context, ctypes.c_void_p).value + offset, 0xFF, 4)
        mu.context_restore(context)


def _read_text(mu, addr, unit, maxlen):
    """Read up to a terminator one page at a time. A string may end right before unmapped memory."""
    raw = bytearray()
    while addr and len(raw) < maxlen * unit:
        if raw:
            check_deadline()
        size = min(0x1000 - (addr & 0xFFF), maxlen * unit - len(raw))
        try:
            chunk = bytes(mu.mem_read(addr, size))
        except Exception:
            break
        start = len(raw) - len(raw) % unit
        raw += chunk
        for end in range(start, len(raw) - unit + 1, unit):
            if not any(raw[end:end + unit]):
                return bytes(raw[:end])
        addr += size
    return bytes(raw)


def _read_cstr(mu, addr, maxlen=256):
    return _read_text(mu, addr, 1, maxlen).decode("latin1", "replace")


def _read_wstr(mu, addr, maxlen=256):
    return _read_text(mu, addr, 2, maxlen).decode("utf-16le", "replace")


MAX_COPIES = 16
MAX_DUMPS = 16  # For executables, and once more for everything else.
MAX_REGION = 32 * 1024 * 1024
MAX_DUMP_BYTES = 128 * 1024 * 1024
ATOMIC_DIR = ".peelback-write"
PAYLOAD_RANK = {**RUN_RANK, "uncertain": 1.5}
RUN_FIELDS = {"started": "started", "scheduled": "scheduled", "uncertain": "launch_uncertain"}


def payload_record(blob, va, kind, origin, run, digest, index):
    if isinstance(va, str):
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", va).strip(".")[-64:] or "file"
        name = f"dumped/file-{index}-{safe}"
    else:
        stem, extension = ("payload", "dll" if is_dll(blob) else "exe") if kind == "pe" else ("shellcode", "bin")
        name = f"dumped/{stem}-{index}-{va:x}.{extension}"
    return {"path": name, "va": va if isinstance(va, int) else None, "size": len(blob), "sha256": digest,
            "kind": kind, "origin": origin, **({RUN_FIELDS[run]: True} if run in RUN_FIELDS else {})}


def payload_rank(item):
    return next((PAYLOAD_RANK[run] for run, field in RUN_FIELDS.items() if item.get(field)), 0)


def lost_record(item):
    """What stays known of a payload that is not kept, or None for one that cannot be the final program."""
    if item["kind"] == "shellcode" or item["kind"] == "file" and not payload_rank(item):
        return None
    return {key: item[key] for key in ("sha256", "size", "kind", *RUN_FIELDS.values()) if key in item}


def strongest_lost(records):
    """One record of each program that was not kept, the strongest evidence first."""
    strongest = {}
    for item in sorted(records, key=payload_rank, reverse=True):
        strongest.setdefault(item["sha256"], item)
    return list(strongest.values())[:MAX_DUMPS]


def merge_payload_record(prior, item):
    origins = dict.fromkeys([prior["origin"], *prior.get("copies", ()), item["origin"], *item.get("copies", ())])
    path = prior["path"]
    merged = dict(item if payload_rank(item) > payload_rank(prior) else prior, path=path)
    merged.pop("copies", None)
    del origins[merged["origin"]]
    if origins:
        merged["copies"] = list(origins)[:MAX_COPIES]
    return merged


def without_replaced_files(item, replaced):
    """Drop obsolete copies unless their bytes were started or scheduled."""
    if payload_rank(item) >= RUN_RANK["scheduled"]:
        return item
    origins = [item["origin"], *item.get("copies", ())]
    kept = [origin for origin in origins if not origin.startswith(WRITTEN_TO) or origin.casefold() not in replaced]
    if kept == origins:
        return item
    if not kept:
        return None
    origin, *copies = kept
    item = dict(item, origin=origin, copies=copies)
    if origin != origins[0]:
        item.pop("launch_uncertain", None)
    return item


def atomic_write(path, data):
    temporary = path.parent / ATOMIC_DIR / path.name
    temporary.parent.mkdir(parents=True, exist_ok=True)
    temporary.write_bytes(data)
    temporary.replace(path)
    try:
        temporary.parent.rmdir()
    except OSError:
        pass


class PayloadJournal:
    """What a run has saved so far, for when it does not finish. A record is published after its file is on disk."""

    def __init__(self, folder, arch, command):
        self.folder = folder
        self.arch = arch
        self.command = command
        self.items = {}
        self.missed = 0
        self.lost = {}
        self.launches = []
        self.progress = {}
        self.carved = []

    def add(self, captured, launches=(), replace_files=False):
        """Keep each payload once. With replace_files, the files in `captured` are what their paths hold now,
        and earlier contents of those paths only stay when they were started or scheduled."""
        changed = bool(launches and launches != self.launches)
        if changed:
            self.launches = launches
        for origin, address, blob, run in captured:
            if not blob or blob.count(0) == len(blob) or is_stand_in(blob):
                continue  # A file that is wiped before it is deleted holds no new payload.
            run = "started" if run is True else run or None
            digest = sha256(blob).hexdigest()
            kind = "pe" if blob[:2] == b"MZ" else "file" if isinstance(address, str) else "shellcode"
            old = self.items.get(digest)
            item = payload_record(blob, address, kind, origin, run, digest, "early-" + digest)
            rows = dict(self.items)
            if replace_files:
                replaced = {origin.casefold()}
                for key, row in self.items.items():
                    if key != digest:
                        remaining = without_replaced_files(row, replaced)
                        if remaining is None:
                            del rows[key]
                        else:
                            rows[key] = remaining
            rows[digest] = merge_payload_record(old, item) if old else item
            if rows == self.items:
                continue
            kept, size, counts = {}, 0, {True: 0, False: 0}
            for row in sorted(rows.values(), key=lambda row: -payload_rank(row)):
                is_pe = row["kind"] == "pe"
                if counts[is_pe] < MAX_DUMPS and size + row["size"] <= MAX_DUMP_BYTES:
                    counts[is_pe] += 1
                    size += row["size"]
                    kept[row["sha256"]] = row
            if digest not in kept:
                # An omitted replacement still invalidates the previous contents at its path.
                kept = {key: rows[key] for key in self.items if key in rows}
            elif old is None:
                atomic_write(self.folder / item["path"], blob)
            removed = [row for key, row in self.items.items() if key not in kept]
            for key, row in rows.items():
                if key not in kept:
                    self.lose(row)
            self.items, self.missed = kept, self.missed + len(rows) - len(kept)
            self.publish()
            changed = False
            for row in removed:
                (self.folder / row["path"]).unlink(missing_ok=True)
        if changed:
            self.publish()

    def lose(self, item):
        record = lost_record(item)
        if record is not None and payload_rank(record) >= payload_rank(self.lost.get(record["sha256"], {})):
            self.lost[record["sha256"]] = record
        if len(self.lost) > 4 * MAX_DUMPS:
            self.lost = {item["sha256"]: item for item in strongest_lost(self.lost.values())}

    def publish(self, details=None):
        """Replace the one record of the run."""
        self.progress.update(details or {})
        record = {"arch": self.arch, "command": self.command, "started_files": self.launches, "payloads_left_out": self.missed,
                  "dumped_payloads": list(self.items.values()), **self.progress}
        held = {item["sha256"] for item in self.carved or self.items.values()}
        record["lost_payloads"] = strongest_lost(item for key, item in self.lost.items() if key not in held)
        atomic_write(self.folder / "evidence.json", json.dumps(record).encode("utf-8"))


def _damaged_pe(raw):
    """Offset of a PE whose signatures survive although its headers no longer parse, as some loaders leave it."""
    position = raw.find(b"MZ")
    while 0 <= position <= len(raw) - 0x40:
        nt = position + struct.unpack_from("<I", raw, position + 0x3C)[0]
        if 0x40 <= nt - position <= 0x1000 and raw[nt:nt + 4] == b"PE\0\0":
            return position
        position = raw.find(b"MZ", position + 2)
    return None


def carve_dynamic_payloads(mu, blocks, exec_hits, destination, captured=(), others=(), journal=None):
    """Dump PE images and executed shellcode from memory the sample allocated.

    `blocks` are the allocations of the sample, with the last contents of those that it freed. One with a start
    address holds what was there when code first ran in it. Code that decodes itself has other contents later.
    `captured` lists (origin, address, bytes, launch evidence) for payloads seen on their way out, with
    a file name instead of an address for files.
    `others` lists (label, address, size, bytes at load time) for the heap, the stack and the image itself.
    Returns the saved payloads and the number of payloads left out.
    """
    found, held, missed = {}, 0, 0

    def lose(digest, item):
        nonlocal missed
        missed += 1
        if journal is not None:
            run = {RUN_FIELDS[item["run"]]: True} if item["run"] in RUN_FIELDS else {}
            journal.lose({"sha256": digest, "size": len(item["blob"]), "kind": item["kind"], **run})

    def add(blob, va, kind, origin, started=False):
        nonlocal held
        if is_stand_in(blob):
            return  # Peelback's own file, not something that the sample carried.
        digest = sha256(blob).hexdigest()
        item = found.get(digest)
        run = "started" if started is True else started or None
        if item is not None:
            item["copies"].append(origin)
            if PAYLOAD_RANK[run] > PAYLOAD_RANK[item["run"]]:
                # The copy that runs tells where the program is and what it gets.
                item["copies"][-1] = item["origin"]
                item.update(va=va, kind=kind, origin=origin, run=run)
            return
        found[digest] = {"blob": blob, "va": va, "kind": kind, "origin": origin, "run": run, "copies": []}
        held += len(blob)
        # A sample can release any number of files. What it started matters most, and then what came first.
        while held > MAX_DUMP_BYTES:
            last = min(reversed(found), key=lambda key: PAYLOAD_RANK[found[key]["run"]])
            gone = found.pop(last)
            held -= len(gone["blob"])
            lose(last, gone)

    for origin, va, blob, started in captured:
        add(blob, va, "pe" if blob[:2] == b"MZ" else "file" if isinstance(va, str) else "shellcode", origin, started)
    rebuilt = {item["va"]: digest for digest, item in found.items()
               if item["kind"] == "pe" and item["origin"].startswith("program started from memory")}
    for block in sorted(blocks, key=lambda block: block.start is None):
        base, size, raw = block.base, block.size, block.contents
        if raw is None:
            try:
                raw = bytes(mu.mem_read(base, min(size, MAX_REGION)))
            except Exception:
                continue
        known = False
        hit = block.start if block.start is not None else next((va for va in exec_hits if base <= va < base + size), None)
        for offset, blob, layout in find_pes(raw, address=base):
            known = True
            started = block.start is not None and base + offset <= block.start < base + offset + len(blob)
            original = found.get(rebuilt.get(base + offset)) if layout == "loaded image" else None
            if original is not None and started and original["run"] != "started":
                original = None  # The start belongs to these contents, not to those that were there before.
            identity = image_identity(blob) if original is not None else None
            if (identity is not None and identity == image_identity(original["blob"]) and
                    changes_since_loading(original["blob"], blob, ignore_bss=True) is not None):
                original["copies"].append("loaded image in memory")
                continue
            add(blob, base + offset, "pe", layout + " in memory", started)
            if started or block.start is not None and base + offset not in rebuilt:
                rebuilt[base + offset] = sha256(blob).hexdigest()
        trimmed = raw.rstrip(b"\0")
        damaged = None if known else _damaged_pe(raw)
        if damaged is not None:
            known = True
            add(raw[damaged:max(len(trimmed), damaged + 0x200)], base + damaged, "pe", "damaged PE headers in memory")
        if not known and hit is not None and len(trimmed) >= 8:
            ran = block.start is not None and base <= hit < base + len(trimmed)
            origin = "executed memory" if ran else "contents from a previously executed address"
            add(trimmed, hit, "shellcode", origin, ran)
    for label, base, size, initial in others:
        try:
            raw = bytes(mu.mem_read(base, min(size, 4 * MAX_REGION)))
        except Exception:
            continue
        # Offset 0 of the image is the sample itself. What was already in the file is found there.
        for offset, blob, layout in find_pes(raw, start=1 if initial else 0, address=base):
            before = pe_at(initial, offset, image_base=base + offset) if initial else None
            if before is not None and before[0] == blob and before[2] == layout:
                continue
            add(blob, base + offset, "pe", f"{layout} {label}")

    dumped = journal.carved if journal is not None else []
    saved = {item["sha256"] for item in dumped}
    count = {True: sum(item["kind"] == "pe" for item in dumped)}
    count[False] = len(dumped) - count[True]
    for digest, item in sorted(found.items(), key=lambda pair: -PAYLOAD_RANK[pair[1]["run"]]):
        if digest in saved:
            continue
        blob, va, kind = item["blob"], item["va"], item["kind"]
        if count[kind == "pe"] >= MAX_DUMPS:
            lose(digest, item)
            continue
        count[kind == "pe"] += 1
        record = payload_record(blob, va, kind, item["origin"], item["run"], digest, f"{len(dumped):02d}")
        copies = list(dict.fromkeys(origin for origin in item["copies"] if origin != item["origin"]))
        if copies:
            record["copies"] = copies[:MAX_COPIES]
        path = destination / record["path"]
        prior = journal.items.get(digest) if journal is not None else None
        if prior and (journal.folder / prior["path"]).is_file():
            path.parent.mkdir(parents=True, exist_ok=True)
            os.link(journal.folder / prior["path"], path)
        else:
            atomic_write(path, blob)
        dumped.append(record)
        if journal is not None:
            journal.publish({"carved_payloads": dumped})
    if journal is not None:
        journal.publish({"carved_payloads": dumped, "carving_complete": True, "carving_missed": missed})
    return dumped, missed


def _parse_import_dlls_32(data, pe):
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    opt = nt + 24
    imp_rva, imp_size = struct.unpack_from("<II", data, opt + 96 + 8)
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
        entry = imports.setdefault(dll.lower(), {"name": dll, "funcs": [], "iat_rvas": []})
        t_off = pe.file_offset(orig_first or first_thunk, 4)
        idx = 0
        while t_off is not None and t_off + 4 <= len(data) and idx < 2048:
            val = struct.unpack_from("<I", data, t_off)[0]
            if not val:
                break
            iat_rva = first_thunk + idx * 4
            if val & 0x80000000:
                fn = f"__ord_{val & 0xFFFF}"
            else:
                h_off = pe.file_offset(val & 0x7FFFFFFF, 3)
                fn = data[h_off + 2:h_off + 130].split(b"\x00", 1)[0].decode("ascii", "replace") if h_off is not None else f"__imp_{idx}"
            entry["funcs"].append(fn)
            entry["iat_rvas"].append((iat_rva, fn))
            t_off += 4
            idx += 1
    return imports
