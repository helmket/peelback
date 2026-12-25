"""Rebuild a loadable PE from an unpacked memory image, including its import table."""

from array import array
from functools import lru_cache
from itertools import islice
import re
import struct
import sys
import time

from unpack_triage import rebuild_pe_image

PAGE = 0x1000
MAX_SLOTS = 16384
MAX_TRACES = 4096
TRACE_SECONDS = 6
MAX_EXIT_TRACES = 4
MAX_DLL_NAMES = 4096
MAX_DESCRIPTORS = 8192
DLL_NAME = re.compile(rb"[A-Za-z0-9_.+-]{1,60}\.(?:dll|drv|exe|ocx|cpl|bpl|sys)\0", re.I)
IMPORT_NAME = re.compile(rb"[!-~]{1,250}\0")


def _align(value, size=PAGE):
    return (value + size - 1) & ~(size - 1)


class _Headers:
    """Offsets of the optional header fields and section table inside a PE image."""

    def __init__(self, image):
        self.nt = struct.unpack_from("<I", image, 0x3C)[0]
        self.count, = struct.unpack_from("<H", image, self.nt + 6)
        self.optional_size, = struct.unpack_from("<H", image, self.nt + 20)
        self.optional = self.nt + 24
        self.wide = struct.unpack_from("<H", image, self.optional)[0] == 0x20B
        self.directories = self.optional + (112 if self.wide else 96)
        self.table = self.optional + self.optional_size

    def sections(self, image):
        for index in range(self.count):
            size, rva = struct.unpack_from("<II", image, self.table + index * 40 + 8)
            yield self.table + index * 40, rva, size


def standard_headers(image):
    """Lay the headers out the usual way when the packer overlapped them or left no spare section entry."""
    old = _Headers(image)
    first = min((rva for _, rva, _ in old.sections(image)), default=PAGE)
    needed = old.table + (old.count + 2) * 40
    if old.nt >= 0x40 and old.optional_size == (0xF0 if old.wide else 0xE0) and needed <= first:
        size = struct.unpack_from("<I", image, old.optional + 60)[0]
        if needed > size:
            struct.pack_into("<I", image, old.optional + 60, min(_align(needed), first))
        return image
    optional_size = 0xF0 if old.wide else 0xE0
    fixed = old.directories - old.optional
    nt = 0x80
    if nt + 24 + optional_size + (old.count + 2) * 40 > first:
        return image
    coff = bytearray(image[old.nt:old.nt + 24])
    struct.pack_into("<H", coff, 20, optional_size)
    optional = bytearray(image[old.optional:old.optional + fixed])
    kept = min(struct.unpack_from("<I", optional, fixed - 4)[0], 16, max(0, old.optional_size - fixed) // 8)
    directories = bytes(image[old.directories:old.directories + kept * 8]).ljust(128, b"\0")
    struct.pack_into("<I", optional, fixed - 4, 16)
    struct.pack_into("<I", optional, 20, first)  # BaseOfCode may have doubled as e_lfanew.
    struct.pack_into("<I", optional, 60, min(PAGE, first))
    table = bytes(image[old.table:old.table + old.count * 40])
    dos = bytearray(nt)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, nt)
    headers = bytes(dos + coff + optional + directories + table)
    image[:min(PAGE, first)] = headers.ljust(min(PAGE, first), b"\0")
    return image


def _pointers(image, wide):
    values = array("Q" if wide else "I")
    size = values.itemsize
    values.frombytes(bytes(image[:len(image) // size * size]))
    if sys.byteorder != "little":
        values.byteswap()
    return values


def _code_slots(image, base, wide, sections):
    """RVAs of memory operands used by indirect calls, jumps and pointer loads."""
    found = set()
    pattern = (re.compile(rb"\xff[\x15\x25](.{4})|[\x48\x4c]\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](.{4})", re.S) if wide else
               re.compile(rb"(?:\xff[\x15\x25]|\x8b[\x0d\x15\x1d\x25\x2d\x35\x3d]|\xa1)(.{4})", re.S))
    align = 7 if wide else 3
    for start, end in sections:
        position = start
        while len(found) < MAX_SLOTS:
            hit = pattern.search(image, position, end)
            if hit is None:
                break
            position = hit.start() + 1
            raw = next(group for group in hit.groups() if group is not None)
            if wide:
                slot = hit.end() + struct.unpack("<i", raw)[0]
            else:
                slot = struct.unpack("<I", raw)[0] - base
            if PAGE <= slot <= len(image) - 8 and not slot & align:
                found.add(slot)
    return found


def _without_coincidences(slots, named, step):
    """Leave out data that only looks like an API address, as text can on x86.

    An import table has several entries side by side, or code that names one of them.
    """
    kept, group = {}, []
    for slot in [*sorted(slots), None]:
        if group and (slot is None or slot - group[-1] > 2 * step):
            if len(group) >= 3 or not named.isdisjoint(group):
                kept.update((member, slots[member]) for member in group)
            group = []
        group.append(slot)
    return kept


def find_slots(image, base, api_at, wide, code, trace=None, trace_exit=None, excluded=frozenset()):
    """Map each import slot RVA to its (DLL, name). Redirected slots are resolved through trace.

    trace_exit runs a pointer to its end and tells which API closed the process, or returns None.
    """
    step = 8 if wide else 4
    values = _pointers(image, wide)
    slots = {}
    lowest, highest = (min(api_at), max(api_at)) if api_at else (0, -1)
    for index, value in enumerate(values):
        if lowest <= value <= highest and value in api_at and index * step >= PAGE and index * step not in excluded:
            slots[index * step] = api_at[value]
            if len(slots) >= MAX_SLOTS:
                break
    named = _code_slots(image, base, wide, code) if slots or trace is not None else set()
    if not wide:  # Eight bytes never look like an API address by chance.
        slots = _without_coincidences(slots, named, step)
    redirected = 0
    if trace is not None:
        known = {}
        deadline = time.monotonic() + TRACE_SECONDS

        def resolve(slot):
            nonlocal redirected
            if slot in excluded:
                return False
            value = values[slot // step]
            if slot in slots or value < 0x10000:
                return slot in slots
            if value not in known:
                if len(known) >= MAX_TRACES or time.monotonic() > deadline:
                    return False
                known[value] = trace(value)
            if known[value] not in api_at:
                return False
            slots[slot] = api_at[known[value]]
            redirected += 1
            return True

        for slot in sorted(named):
            resolve(slot)
        # A redirected entry that no instruction names directly still sits next to its neighbours.
        for slot in sorted(slots):
            for direction in (-step, step):
                near = slot + direction
                while PAGE <= near <= len(image) - step and near not in slots and resolve(near):
                    near += direction
        # Protectors replace ExitProcess with their own shutdown, which only shows its purpose at the end.
        tries = 0
        for slot in sorted(slots) if trace_exit is not None else ():
            near = slot + step
            if tries >= MAX_EXIT_TRACES or near in slots or near in excluded or near + step not in slots:
                continue
            value = values[near // step]
            if value in known and known[value] is None:
                tries += 1
                target = trace_exit(value)
                if target in api_at:
                    slots[near] = api_at[target]
                    redirected += 1
                    break
    return slots, redirected


def _runs(slots, step):
    """Group neighbouring slots of the same DLL. Each group becomes one import descriptor."""
    runs = []
    for slot in sorted(slots):
        dll, name = slots[slot]
        if runs and runs[-1][1].lower() == dll.lower() and runs[-1][0] + len(runs[-1][2]) * step == slot:
            runs[-1][2].append(name)
        else:
            runs.append((slot, dll, [name]))
    return runs


def _cstring(image, start):
    return image[start:image.index(b"\0", start)].decode("latin1")


def _called_slots(image, base, wide, start, end):
    """RVAs of the pointers that calls and jumps in one code range go through."""
    found = set()
    for hit in re.finditer(rb"\xff[\x15\x25](.{4})", image[start:end], re.S):
        slot = start + hit.end() + struct.unpack("<i", hit[1])[0] if wide else struct.unpack("<I", hit[1])[0] - base
        if PAGE <= slot <= len(image) - 8 and not slot & 3:
            found.add(slot)
    return found


def _original_directory(image, slots, step, wide, called=frozenset()):
    """Find an intact original import directory that explains the resolved slots or the program's own calls.

    The second case covers virtualizers such as Enigma Virtual Box, which keep the program's directory
    in place and bind it later than the point where emulation stopped.
    """
    flag = 1 << 63 if wide else 1 << 31
    form = "<Q" if wide else "<I"
    examined = 0

    @lru_cache(maxsize=None)
    def descriptor(offset):
        """Return (slot count, thunk RVA, lookup RVA) for a valid descriptor, or None."""
        nonlocal examined
        examined += 1
        if offset < 0 or offset + 20 > len(image) or examined > MAX_DESCRIPTORS:
            return None
        lookup, _, _, name, thunk = struct.unpack_from("<5I", image, offset)
        if not PAGE <= name < len(image) or not DLL_NAME.match(image, name):
            return None
        lookup = lookup or thunk  # Some linkers leave out the lookup table, and the slots then name the functions.
        if not PAGE <= thunk < len(image) - step or not PAGE <= lookup < len(image) - step:
            return None
        count = 0
        while lookup + (count + 1) * step <= len(image) and count < 4096:
            value = struct.unpack_from(form, image, lookup + count * step)[0]
            if not value:
                break
            if not value & flag and (value + 2 >= len(image) or not IMPORT_NAME.match(image, value + 2)):
                return None
            count += 1
        return (count, thunk, lookup) if count else None

    # A descriptor holds the address of a DLL name. The match may start early, at a character before the name.
    names = {position for match in islice(DLL_NAME.finditer(image), MAX_DLL_NAMES)
             for position in range(match.start(), match.end() - 5)}
    tried = set()
    for index, value in enumerate(_pointers(image, False) if names else ()):
        start = index * 4 - 12
        if value not in names or start < PAGE or start in tried or not descriptor(start):
            continue
        while descriptor(start - 20):
            start -= 20
        found = []
        while descriptor(start + len(found) * 20):
            tried.add(start + len(found) * 20)
            found.append(descriptor(start + len(found) * 20))
        covered = {thunk + i * step for count, thunk, _ in found for i in range(count)}
        if (len(covered & set(slots)) >= max(1, len(slots) * 3 // 5) or
                len(called) >= 8 and len(covered & called) >= len(called) * 3 // 5):
            return start, found
    return None


def _write_import_directory(image, headers, rva, size):
    directories = headers.directories
    count = struct.unpack_from("<I", image, directories - 4)[0]
    if not count:
        struct.pack_into("<II", image, directories, 0, 0)
    if count < 2:
        struct.pack_into("<I", image, directories - 4, 2)
    struct.pack_into("<II", image, directories + 8, rva, size)
    if count > 12 and directories + 104 <= headers.table:
        struct.pack_into("<II", image, directories + 96, 0, 0)


def _append_directory(image, headers, runs, wide, kept=b""):
    """Write an import directory into a new last section. `kept` holds descriptors that stay as they are."""
    step, flag, form = (8, 1 << 63, "<Q") if wide else (4, 1 << 31, "<I")
    rva = _align(len(image))
    image.extend(bytes(rva - len(image)))
    directory = len(kept) + (len(runs) + 1) * 20
    blob = bytearray(kept).ljust(directory, b"\0")
    names = {}
    for index, (thunk, dll, functions) in enumerate(runs, len(kept) // 20):
        if dll.lower() not in names:
            names[dll.lower()] = rva + len(blob)
            blob += dll.encode("ascii", "replace") + b"\0"
        hints = []
        for function in functions:
            if function.startswith("__ord_"):
                hints.append(flag | int(function[6:]) & 0xFFFF)
                continue
            blob += bytes(len(blob) & 1)
            hints.append(rva + len(blob))
            blob += b"\0\0" + function.encode("ascii", "replace") + b"\0"
        blob += bytes(-len(blob) % step)
        lookup = rva + len(blob)
        table = b"".join(struct.pack(form, hint) for hint in hints)
        blob += table + bytes(step)
        struct.pack_into("<5I", blob, index * 20, lookup, 0, 0, names[dll.lower()], thunk)
        # Unbound slots hold the same values as the lookup table until Windows fills them in.
        image[thunk:thunk + len(table)] = table
    size = _align(len(blob))
    blob += bytes(size - len(blob))
    struct.pack_into("<8sIIIIIIHHI", image, headers.table + headers.count * 40, b".iatfix", size, rva, size, rva,
                     0, 0, 0, 0, 0xC0000040)
    struct.pack_into("<H", image, headers.nt + 6, headers.count + 1)
    struct.pack_into("<I", image, headers.optional + 56, rva + size)
    _write_import_directory(image, headers, rva, directory)
    image += blob


def _restore_headers(mapped, pe, original):
    """Protectors damage the loaded headers so dumps will not parse. Use the file's own when they no longer agree."""
    try:
        headers = _Headers(mapped)
        intact = (mapped[:2] == b"MZ" and mapped[headers.nt:headers.nt + 4] == b"PE\0\0" and
                  headers.count == len(pe.sections) and
                  [rva for _, rva, _ in headers.sections(mapped)] == [section.rva for section in pe.sections] and
                  struct.unpack_from("<I", mapped, headers.optional + 56)[0] >= pe.sections[-1].rva)
    except (struct.error, IndexError):
        intact = False
    if intact or not original:
        return mapped
    size = min(pe.headers_size, len(original), min((s.rva for s in pe.sections), default=PAGE))
    return bytes(original[:size]) + bytes(mapped[size:])


def _reloc_size(image, s, base, wide):
    """Validate a surviving .reloc table before advertising it to the Windows loader."""
    kind, width = (10, 8) if wide else (3, 4)
    pos, end = s.rva, min(s.rva + s.virtual_size, len(image))
    last, targets = 0, 0
    while pos + 8 <= end:
        page, length = struct.unpack_from("<II", image, pos)
        if not length:
            break
        if page <= last or page % PAGE or length < 8 or length % 4 or pos + length > end:
            return 0
        for entry, in struct.iter_unpack("<H", image[pos + 8:pos + length]):
            if not entry >> 12:
                continue
            at = page + (entry & 0xFFF)
            if entry >> 12 != kind or at + width > len(image):
                return 0
            if not base <= int.from_bytes(image[at:at + width], "little") <= base + len(image):
                return 0
            targets += 1
        last, pos = page, pos + length
    return pos - s.rva if targets and not any(image[pos:end]) else 0


def _tls_record(image, sections, base, wide):
    """Find MinGW's TLS directory when the sections survived but its directory entry did not."""
    tls, rdata = sections.get(".tls"), sections.get(".rdata")
    if not (tls and rdata):
        return 0, 0
    crt = sections.get(".CRT", rdata)
    pointer, width = ("Q", 8) if wide else ("I", 4)
    record = struct.Struct("<" + 4 * pointer + "II")
    ranges = tuple(sections.values())
    begin = struct.pack("<" + pointer, base + tls.rva)
    search, end = rdata.rva, min(len(image), rdata.rva + rdata.virtual_size)
    matches = []
    while (at := image.find(begin, search, end)) >= 0:
        search = at + 1
        if at % width or at + record.size > end:
            continue
        start, stop, index, callbacks, _, _ = record.unpack_from(image, at)
        if not start <= stop <= start + tls.virtual_size or not any(
            s.flags & 0x80000000 and s.rva <= index - base <= s.rva + s.virtual_size - 4 for s in ranges
        ):
            continue
        pos, limit = callbacks - base, min(crt.rva + crt.virtual_size, len(image))
        if not crt.rva <= pos <= limit - width or pos % width:
            continue
        for slot in range(pos, min(limit - width + 1, pos + 64 * width), width):
            target = struct.unpack_from("<" + pointer, image, slot)[0]
            if not target:
                if slot > pos:
                    matches.append(at)
                break
            if not any(s.flags & 0x20000000 and s.rva <= target - base < s.rva + s.virtual_size for s in ranges):
                break
    return (matches[0], record.size) if len(matches) == 1 else (0, 0)


def _restore_delay_imports(image, pe, headers, api_at):
    """Recover a unique terminated delay table and put its IAT back in the lazy state."""
    entry = headers.directories + 13 * 8
    if entry + 8 > headers.table or struct.unpack_from("<I", image, headers.directories - 4)[0] <= 13:
        return frozenset()
    declared, declared_size = struct.unpack_from("<II", image, entry)
    if bool(declared) != bool(declared_size):
        return frozenset()
    base = pe.image_base
    thunk = struct.Struct("<Q" if headers.wide else "<I")
    step = thunk.size
    ordinal_flag = 1 << (8 * step - 1)
    record = struct.Struct("<8I")
    spans = []
    for section, rva, virtual_size in headers.sections(image):
        raw_size = struct.unpack_from("<I", image, section + 16)[0]
        flags = struct.unpack_from("<I", image, section + 36)[0]
        spans.append((max(rva, pe.headers_size), min(len(image), rva + (virtual_size or raw_size)), flags))

    def end_of(rva, size, flag):
        return next((end for start, end, flags in spans if flags & flag == flag and start <= rva <= end - size), 0)

    def dll_at(rva):
        end = end_of(rva, 1, 0x40000000)
        return DLL_NAME.match(image, rva, end) if end else None

    def delay_thunk(at):
        """The IAT slot named by an MSVC or GNU lazy thunk at this code RVA."""
        end = end_of(at, 1, 0x20000000)
        if not end:
            return None
        if headers.wide:
            if at + 7 > end or image[at:at + 3] != b"\x48\x8d\x05":
                return None
            slot = at + 7 + struct.unpack_from("<i", image, at + 3)[0]
            jump = at + 7
        else:
            if at + 5 > end or image[at] != 0xB8:
                return None
            slot = struct.unpack_from("<I", image, at + 1)[0] - base
            jump = at + 5
        for opcode, size, fmt in ((0xE9, 5, "<i"), (0xEB, 2, "<b")):
            if jump + size <= end and image[jump] == opcode:
                target = jump + size + struct.unpack_from(fmt, image, jump + 1)[0]
                return slot if end_of(target, 1, 0x20000000) else None
        return None

    @lru_cache(maxsize=1)
    def lazy_thunks():
        pattern = re.compile(rb"\x48\x8d\x05.{4}[\xe9\xeb]" if headers.wide else rb"\xb8.{4}[\xe9\xeb]", re.S)
        found = {}
        for start, end, flags in spans:
            if flags & 0x20000000:
                for hit in pattern.finditer(image, start, end):
                    slot = delay_thunk(hit.start())
                    if slot is not None and not slot % step and end_of(slot, step, 0x40000000):
                        found[slot] = None if slot in found else base + hit.start()
                        if len(found) >= MAX_SLOTS:
                            return {}
        return found

    def descriptor(at, stop):
        attr, dll, handle, iat, names, bound, unload, _ = record.unpack_from(image, at)
        if attr not in (0, 1) or not attr and headers.wide:
            return None
        bias = 0 if attr else base
        dll, handle, iat, names, bound, unload = (value - bias if value else 0
                                                  for value in (dll, handle, iat, names, bound, unload))
        library = dll_at(dll)
        if not library:
            return None
        handle_end = end_of(handle, step, 0x40000000)
        if handle % step or not handle_end:
            return None
        ints, iats = (end_of(rva, step, 0x40000000) for rva in (names, iat))
        if not ints or not iats or names % step or iat % step:
            return None
        # Some packers fold all the program sections into read-only executable code.
        if not end_of(handle, step, 0x80000000) and (
            not end_of(handle, step, 0x20000000) or handle_end != iats or thunk.unpack_from(image, handle)[0]
        ):
            return None
        if not end_of(iat, step, 0x80000000) and iats != handle_end and not any(
            s.rva <= iat < s.rva + s.virtual_size and s.name.lower() == ".didat" for s in pe.sections
        ):
            return None
        dll_name = library[0][:-1].decode("ascii").lower()
        updates = []
        limit = min((ints - names) // step, (iats - iat) // step, 4096)
        for index in range(limit):
            slot = iat + index * step
            name = thunk.unpack_from(image, names + index * step)[0]
            value = thunk.unpack_from(image, slot)[0]
            if not name or not value:
                if name or value or not updates:
                    return None
                break
            if name & ordinal_flag:
                if name & ~(ordinal_flag | 0xFFFF):
                    return None
                function = f"__ord_{name & 0xFFFF}"
            else:
                hint = name - bias
                hint_end = end_of(hint, 3, 0x40000000)
                match = IMPORT_NAME.match(image, hint + 2, hint_end) if hint_end and not hint % 2 else None
                if not match:
                    return None
                function = match[0][:-1].decode("ascii")
            if unload:
                if not end_of(unload + index * step, step, 0x40000000):
                    return None
                lazy = thunk.unpack_from(image, unload + index * step)[0]
                if delay_thunk(lazy - base) != slot:
                    return None
            else:
                lazy = None
            if delay_thunk(value - base) == slot:
                if lazy is not None and lazy != value:
                    return None
                lazy = value
            else:
                resolved_dll, resolved_name = api_at.get(value, ("", ""))
                if resolved_name != function or resolved_dll.lower() != dll_name:
                    return None
                if lazy is None:
                    lazy = lazy_thunks().get(slot)
                    if lazy is None:
                        return None
            updates.append((slot, lazy))
        else:
            return None
        size = (len(updates) + 1) * step
        ranges = [(at, stop), (handle, handle + step), (iat, iat + size), (names, names + size)]
        for table in (bound, unload):
            if table:
                if table % step or not end_of(table, size, 0x40000000) or thunk.unpack_from(image, table + size - step)[0]:
                    return None
                ranges.append((table, table + size))
        ordered = sorted(ranges)
        if any(end > start for (_, end), (start, _) in zip(ordered, ordered[1:])):
            return None
        return handle, updates, ranges[1:]

    def table_at(start, end):
        records, ranges = [], []
        for at in range(start, min(end - record.size + 1, start + 129 * record.size), record.size):
            if not any(image[at:at + record.size]):
                stop = at + record.size
                ordered = sorted([*ranges, (start, stop)])
                if records and all(left <= right for (_, left), (right, _) in zip(ordered, ordered[1:])):
                    return stop, records
                return None
            item = descriptor(at, at + record.size)
            if item is None:
                return None
            handle, updates, covered = item
            records.append((handle, updates))
            ranges.extend(covered)
        return None

    if declared:
        end = end_of(declared, record.size, 0x40000000)
        table = table_at(declared, min(end, declared + declared_size + record.size)) if end else None
        start = declared
    else:
        # Find descriptors by the first four mandatory pointers. Zero-filled sections are not candidates.
        pattern = re.compile(rb"(?=[\0\1]\0{3}(?:(?!\0{4}).{4}){4})", re.S)
        table, start, checked = None, 0, 0
        for low, end, flags in spans:
            if not flags & 0x40000000 or not flags & 0x60:
                continue
            for hit in pattern.finditer(image, low, end):
                at = hit.start()
                if at % 4 or table and start <= at < table[0]:
                    continue
                attr, dll = struct.unpack_from("<II", image, at)
                if not dll_at(dll if attr else dll - base):
                    continue
                if at - record.size >= low:
                    # Never treat the valid suffix of a damaged descriptor list as a second table.
                    previous = struct.unpack_from("<5I", image, at - record.size)
                    if all(previous[1:]) and (dll_at(previous[1]) or dll_at(previous[1] - base)):
                        continue
                checked += 1
                if checked > MAX_DESCRIPTORS:
                    return frozenset()
                candidate = table_at(at, end)
                if candidate:
                    if table:
                        return frozenset()
                    table, start = candidate, at
    if table is None:
        return frozenset()
    stop, records = table
    if not declared:
        struct.pack_into("<II", image, entry, start, stop - start)
    slots = set()
    for handle, updates in records:
        thunk.pack_into(image, handle, 0)
        for slot, value in updates:
            thunk.pack_into(image, slot, value)
            slots.add(slot)
    if not declared:
        for section, rva, size in headers.sections(image):
            flags = struct.unpack_from("<I", image, section + 36)[0]
            if not flags & 0x80000000 and any(rva <= handle < rva + size for handle, _ in records):
                struct.pack_into("<I", image, section + 36, flags | 0x80000000)
    return slots


def _restore_startup_directories(image, pe, headers):
    """Restore cleared startup directory entries when the original tables can be identified."""
    count = struct.unpack_from("<I", image, headers.directories - 4)[0]
    sections = {s.name: s for s in pe.sections}
    for index in (5, 9):
        entry = headers.directories + index * 8
        if index >= count or entry + 8 > headers.table or any(image[entry:entry + 8]):
            continue
        if index == 5:
            reloc = sections.get(".reloc")
            size = _reloc_size(image, reloc, pe.image_base, headers.wide) if reloc else 0
            if not size:
                continue
            rva = reloc.rva
            flags = struct.unpack_from("<H", image, headers.nt + 22)[0]
            struct.pack_into("<H", image, headers.nt + 22, flags & ~1)
        else:
            rva, size = _tls_record(image, sections, pe.image_base, headers.wide)
        if size:
            struct.pack_into("<II", image, entry, rva, size)


def rebuild_with_imports(mapped, pe, oep_rva, api_at, trace=None, original=None, trace_exit=None):
    """Return (PE bytes, details). Offsets in the result equal RVAs. `original` is the packed file."""
    mapped = _restore_headers(mapped, pe, original)
    image = standard_headers(bytearray(rebuild_pe_image(mapped, pe, oep_rva=oep_rva)))
    headers = _Headers(image)
    if oep_rva != pe.entry_rva:
        _restore_startup_directories(image, pe, headers)
    wide = headers.wide
    code, own = [], []  # The sections with code, and those of them that belong to the program and not to the packer.
    for entry, rva, size in headers.sections(image):
        flags = struct.unpack_from("<I", image, entry + 36)[0]
        if rva <= oep_rva < rva + max(size, 1):
            struct.pack_into("<I", image, entry + 36, flags | 0x20000020)
        elif not flags & 0x20000000:
            continue
        code.append((rva, min(rva + size, len(image))))
        # Packers write to their own code, and compilers never ask for that.
        if rva <= oep_rva < rva + max(size, 1) or not flags & 0x80000000 and not rva <= pe.entry_rva < rva + size:
            own.append(code[-1])
    delay_slots = _restore_delay_imports(image, pe, headers, api_at)
    details = {"entries": 0, "dlls": [], "redirected": 0, "source": None}
    if not api_at:
        return bytes(image), details
    if headers.directories + 16 > headers.table:
        details["source"] = "no room for an import directory header"
        return bytes(image), details
    slots, details["redirected"] = find_slots(image, pe.image_base, api_at, wide, code, trace, trace_exit, delay_slots)
    step = 8 if wide else 4
    program = next(((rva, rva + size) for _, rva, size in headers.sections(image) if rva <= oep_rva < rva + size), (0, 0))
    directory = _original_directory(image, slots, step, wide, _called_slots(image, pe.image_base, wide, *program))
    room = headers.table + (headers.count + 1) * 40 <= min((rva for _, rva, _ in headers.sections(image)), default=PAGE)
    if directory is not None:
        start, found = directory
        for count, thunk, lookup in found:
            image[thunk:thunk + count * step] = image[lookup:lookup + count * step]
        _write_import_directory(image, headers, start, (len(found) + 1) * 20)
        covered = {thunk + i * step for count, thunk, _ in found for i in range(count)}
        details.update(entries=len(covered), source="original import directory",
                       dlls=sorted({_cstring(image, struct.unpack_from("<I", image, start + 20 * i + 12)[0])
                                    for i in range(len(found))}))
        # Functions that the program's code uses without the directory naming them still need an entry.
        used = _code_slots(image, pe.image_base, wide, own)
        extra = _runs({slot: slots[slot] for slot in slots if slot in used and slot not in covered}, step)[:1024]
        if extra and room:
            _append_directory(image, headers, extra, wide, bytes(image[start:start + len(found) * 20]))
            details.update(entries=len(covered) + sum(len(names) for _, _, names in extra),
                           source="original import directory and resolved API pointers",
                           dlls=sorted({*details["dlls"], *(dll for _, dll, _ in extra)}))
        return bytes(image), details
    if not slots:
        return bytes(image), details
    if not room:
        details["source"] = "no room for an import section header"
        return bytes(image), details
    runs = _runs(slots, step)[:1024]
    _append_directory(image, headers, runs, wide)
    details.update(entries=sum(len(names) for _, _, names in runs), source="resolved API pointers",
                   dlls=sorted({dll for _, dll, _ in runs}))
    return bytes(image), details
