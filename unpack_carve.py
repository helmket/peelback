"""Find PE images inside buffers and turn loaded images back into files."""

from hashlib import sha256
from itertools import islice
import re
import struct

PAGE = 0x1000
MAX_IMAGE = 64 * 1024 * 1024
MAX_IMPORT_SLOTS = 0x10000
MAX_HEADERS = 4096  # Places in one buffer that are tried as the start of a program.
MAX_PLACES = 4096  # Of programs in one buffer, copies included.
MAX_DRIFT = 0.05  # Share of a section that a program may change in its own data while it starts.
# Payloads that a loader has already changed in memory, unlike a file it wrote or carried.
LOADED_ORIGINS = ("loaded image", "process image", "memory of", "program started", "program without", "damaged")
MACHINES = {0x14C: 0x10B, 0x8664: 0x20B, 0x1C0: 0x10B, 0x1C4: 0x10B, 0xAA64: 0x20B}
STAND_IN_STAMP = 0x65123456  # The time stamp of the system DLLs that the emulators build.
# Their code in units of 16 bytes: the start of a 32-bit function (or a jump or a breakpoint over it), a system call of
# either width (the 64-bit one takes two units), a return or a breakpoint, data such as the command line of msvcrt, and
# the NOPs where 32-bit programs return to system code.
STUB_SLOT = re.compile(rb"(?s)(?:\x8b\xff\x55\x8b\xec|\xe9....|\xcc\xc3\x55\x8b\xec)\x5d\xff\x25\0{4}\xcc{4}"
                       rb"|\x4c\x8b\xd1\xb8....\xf6\x04\x25\x08\x03\xfe\x7f\x01"
                       rb"|\x75\x03\x0f\x05\xc3\xcd\x2e\xc3\x0f\x1f\x84\0{5}|\xb8....\xba....\xff\xd2(?:\xc2.\0|\xc3\x90\x90)\x90"
                       rb"|\xc3\x90{15}|\xcc\xc3\x90{14}|.{4}\0{12}|\x90{16}")
TEXT_BYTES = bytes((0, *range(32, 127)))


def _headers(data, start):
    """Parse the PE headers at start. Returns None unless they are consistent."""
    if data[start:start + 2] != b"MZ" or len(data) - start < 0x100:
        return None
    nt = struct.unpack_from("<I", data, start + 0x3C)[0]
    if not 4 <= nt <= 0x1000 or start + nt + 0x108 > len(data) or data[start + nt:start + nt + 4] != b"PE\0\0":
        return None
    machine, count = struct.unpack_from("<HH", data, start + nt + 4)
    optional_size = struct.unpack_from("<H", data, start + nt + 20)[0]
    optional = start + nt + 24
    if MACHINES.get(machine) != struct.unpack_from("<H", data, optional)[0] or not 1 <= count <= 96:
        return None
    section_alignment, file_alignment = struct.unpack_from("<II", data, optional + 32)
    image_size, headers_size = struct.unpack_from("<II", data, optional + 56)
    table = optional + optional_size
    if table - start + 40 * count > image_size or image_size > MAX_IMAGE or table + 40 * count > len(data):
        return None
    sections = [struct.unpack_from("<IIII", data, table + 40 * i + 8) for i in range(count)]
    if any(rva >= image_size for _, rva, _, _ in sections):
        return None
    return {"nt": nt, "optional": optional - start, "table": table - start, "count": count, "image_size": image_size,
            "headers_size": headers_size, "section_alignment": section_alignment, "file_alignment": file_alignment,
            "sections": sections}


def _tables_moved(data, start, info):
    """Whether an import, resource or relocation table sits at its virtual address where that differs from the file."""
    optional = start + info["optional"]
    moved = [(rva, rva + size) for _, rva, size, raw in info["sections"] if size and raw != rva]
    for index in (1, 2, 5):
        rva, size = _directory(data, optional, index)
        position = start + rva
        if size < 8 or position + 20 > len(data) or not any(low <= rva < high for low, high in moved):
            continue
        if index == 1:
            name = start + struct.unpack_from("<I", data, position + 12)[0]
            if re.match(rb"[\w.+-]{1,64}\.(?:dll|drv|exe|sys|ocx)\0", data[name:name + 72], re.I):
                return True
        elif index == 2:
            flags, _, _, named, numbered = struct.unpack_from("<IIIHH", data, position)
            if flags == 0 and 0 < named + numbered < 256:
                return True
        else:
            page, length = struct.unpack_from("<II", data, position)
            if not page % PAGE and page < info["image_size"] and 8 <= length <= size and not length % 4:
                return True
    return False


def _loaded(data, start, info):
    """Whether the sections sit at their virtual addresses instead of their file offsets."""
    if all(raw == rva or not size for _, rva, size, raw in info["sections"]):
        return False
    sections = sorted(info["sections"], key=lambda item: item[1])
    first = sections[0][1]
    raw = [offset for _, _, size, offset in info["sections"] if size and offset]
    if not raw or first >= len(data) - start:
        return False
    if min(raw) >= first:
        return _tables_moved(data, start, info)
    # A loaded image has padding before and between sections. A file with a zero-filled prefix can pass the first gap.
    end = max(min(raw), info["table"] + 40 * info["count"])
    for virtual, rva, size, _ in sections:
        if end < rva and any(data[start + end:start + rva]):
            return False
        end = max(end, rva + max(virtual, size))
    # A zero-filled prefix is also possible in the file. Check where its entry actually has bytes.
    entry = struct.unpack_from("<I", data, start + info["optional"] + 16)[0]
    if entry and not any(data[start + entry:start + entry + 16]):
        for _, rva, size, offset in info["sections"]:
            if offset and rva <= entry < rva + size:
                at = start + offset + entry - rva
                if any(data[at:min(at + 16, start + offset + size)]):
                    return False
    raw_end = max(offset + size for _, _, size, offset in sections if offset and size)
    return _tables_moved(data, start, info) or any(
        offset and offset != rva and any(data[start + max(rva, raw_end):start + rva + size])
        for _, rva, size, offset in sections)


def _directory(image, optional, index):
    """The RVA and size of one data directory, or zeros when the image leaves it out."""
    first = optional + (112 if struct.unpack_from("<H", image, optional)[0] == 0x20B else 96)
    # A crafted SizeOfImage can end the image before its directories.
    optional_size = struct.unpack_from("<H", image, optional - 4)[0]
    end = first + 8 * index + 8
    if end > min(len(image), optional + optional_size) or index >= struct.unpack_from("<I", image, first - 4)[0]:
        return 0, 0
    return struct.unpack_from("<II", image, first + 8 * index)


def relocations(image, optional):
    """Yield (RVA, size) for each pointer that Windows adjusts when it moves this image. Offsets are RVAs."""
    position, size = _directory(image, optional, 5)
    end = min(position + size, len(image))
    while 0 < position <= end - 8:
        page, length = struct.unpack_from("<II", image, position)
        if length < 8 or length & 1 or position + length > end:
            return
        for entry, in struct.iter_unpack("<H", image[position + 8:position + length]):
            width = {3: 4, 10: 8}.get(entry >> 12)
            if width and page + (entry & 0xFFF) + width <= len(image):
                yield page + (entry & 0xFFF), width
        position += length


def load_image(data, base=None):
    """The memory that Windows gives a mapped image section: a PE file with its sections in place, adjusted to run at base.

    Returns None when data is no PE file.
    """
    info = _headers(data, 0)
    if info is None:
        return None
    image = bytearray(info["image_size"])
    headers = data[:min(info["headers_size"], len(image))]
    image[:len(headers)] = headers
    for virtual, rva, size, raw in info["sections"]:
        if not size or (not raw and info["section_alignment"] >= PAGE):
            continue
        if info["section_alignment"] >= PAGE:
            size += raw & 0x1FF
            raw &= ~0x1FF
        size = min(size, (virtual + PAGE - 1) & -PAGE or size, len(image) - rva)
        piece = data[raw:raw + size]
        image[rva:rva + len(piece)] = piece
    if base is not None:
        _relocate(image, info["optional"], base)
    return bytes(image)


def preferred_base(image):
    optional = struct.unpack_from("<I", image, 0x3C)[0] + 24
    wide = struct.unpack_from("<H", image, optional)[0] == 0x20B
    return struct.unpack_from("<Q" if wide else "<I", image, optional + (24 if wide else 28))[0]


def _relocate(image, optional, base):
    """Adjust the pointers in an image, whose offsets are RVAs, and the address in its header to base."""
    delta = base - preferred_base(image)
    for rva, width in relocations(image, optional) if delta else ():
        value = int.from_bytes(image[rva:rva + width], "little") + delta
        image[rva:rva + width] = (value & (1 << 8 * width) - 1).to_bytes(width, "little")
    wide = struct.unpack_from("<H", image, optional)[0] == 0x20B
    struct.pack_into("<Q" if wide else "<I", image, optional + (24 if wide else 28), base)


def _undo_relocations(image, optional, base):
    """Give an image that was adjusted to run at base the pointers of its own file back.

    Returns False when the image does not say which pointers those are.
    """
    preferred = preferred_base(image)
    pointers = [(rva, width, int.from_bytes(image[rva:rva + width], "little")) for rva, width in relocations(image, optional)]
    adjusted = sum(base <= value <= base + len(image) for _, _, value in pointers)
    if adjusted > sum(preferred <= value <= preferred + len(image) for _, _, value in pointers):
        for rva, width, value in pointers:
            image[rva:rva + width] = (value - base + preferred & (1 << 8 * width) - 1).to_bytes(width, "little")
    return bool(pointers)


def image_to_file(image, info=None, entry_rva=None, image_base=None, runs=False):
    """Rewrite a loaded PE image so its file offsets equal its virtual addresses.

    `image_base` is the address the image was found at. `runs` says that its code was started there.
    """
    info = info or _headers(image, 0)
    out = bytearray(info["image_size"])
    optional, table = info["optional"], info["table"]
    head = min(len(image), len(out), max(info["headers_size"], table + 40 * info["count"]))
    out[:head] = image[:head]
    alignment = info["file_alignment"]
    if not 0 < alignment <= 0x10000 or alignment & (alignment - 1):
        alignment = 512
        struct.pack_into("<I", out, optional + 36, alignment)
    ordered = sorted(rva for _, rva, _, _ in info["sections"])
    for index, (virtual, rva, size, _) in enumerate(info["sections"]):
        following = next((other for other in ordered if other > rva), info["image_size"])
        length = min((max(virtual, size) + alignment - 1) & -alignment, following - rva)
        chunk = image[rva:min(rva + length, len(image))]
        out[rva:rva + len(chunk)] = chunk
        struct.pack_into("<II", out, table + 40 * index + 16, length, rva if length else 0)
    if entry_rva is not None:
        struct.pack_into("<I", out, optional + 16, entry_rva)
    if image_base is not None and not _undo_relocations(out, optional, image_base) and runs:
        wide = struct.unpack_from("<H", out, optional)[0] == 0x20B
        struct.pack_into("<Q" if wide else "<I", out, optional + (24 if wide else 28), image_base)
    # The certificate directory holds a file offset, which no longer points at anything.
    security = optional + (112 if struct.unpack_from("<H", out, optional)[0] == 0x20B else 96) + 4 * 8
    if security + 8 <= table:
        struct.pack_into("<II", out, security, 0, 0)
    return bytes(out)


def program_start(starts, address, blob):
    """Given starts in this allocation, return the launch evidence and observed entry RVA of one PE."""
    info = _headers(blob, 0)
    if not starts or info is None:
        return None, None
    entry = struct.unpack_from("<I", blob, info["optional"] + 16)[0]
    if entry < info["image_size"] and address + entry in starts:
        return True, entry
    for start in starts:
        if address <= start < address + info["image_size"]:
            return True, start - address
    return "uncertain", None


def pe_at(data, start=0, entry_rva=None, image_base=None, mapped=False, complete=False):
    """Return (file bytes, bytes consumed, layout) for the PE at start, or None.

    `mapped` says that the image is known to run where it is, so its sections sit at their virtual addresses.
    """
    info = _headers(data, start)
    if info is None:
        return None
    if mapped or _loaded(data, start, info):
        size = min(info["image_size"], len(data) - start)
        if complete and size < info["image_size"]:
            return None
        runs = mapped or entry_rva is not None
        return image_to_file(data[start:start + size], info, entry_rva, image_base, runs), size, "loaded image"
    size = max([info["headers_size"]] + [raw + length for _, _, length, raw in info["sections"] if raw and length])
    if not info["headers_size"] or size > len(data) - start:
        # Truncated copies are still worth keeping when most of the file is present.
        if complete or size > MAX_IMAGE or len(data) - start < max(0x200, size // 2):
            return None
        size = len(data) - start
    # A signature follows the sections and is part of the file.
    offset, length = _directory(data, start + info["optional"], 4)
    if length and size <= offset <= size + PAGE and offset + length <= len(data) - start:
        size = offset + length
    return bytes(data[start:start + size]), size, "file"


def has_pe(data):
    """Check headers without rebuilding an image just to decide whether to keep a buffer."""
    if b"MZ" not in data or b"PE\0\0" not in data:
        return False
    return any(_headers(data, match.start()) for match in islice(re.finditer(rb"MZ", data), MAX_HEADERS))


def find_pes(data, limit=16, start=0, address=None, budget=None):
    """Yield (offset, file bytes, layout) for every PE in a buffer, skipping those nested in an earlier one.

    `address` is where the buffer was in memory, so that images adjusted to run there can be put back.
    limit is for different programs. Copies of one do not count.
    """
    found, places = set(), 0
    position = data.find(b"MZ", start)
    while position >= 0 and len(found) < limit and places < MAX_PLACES and (budget is None or budget.spend()):
        result = pe_at(data, position, None, None if address is None else address + position)
        if result is None:
            position = data.find(b"MZ", position + 1)
            continue
        found.add(sha256(result[0]).digest())
        places += 1
        if places == MAX_PLACES and budget is not None:
            budget.full = True
        yield position, result[0], result[2]
        position = data.find(b"MZ", position + max(result[1], 2))


def restore_signatures(image):
    """Put back the MZ and PE signatures that a loader wiped, when the rest of the headers survived."""
    if len(image) < 0x400:
        return image
    nt = struct.unpack_from("<I", image, 0x3C)[0]
    if not 0x40 <= nt <= 0x1000 or nt + 0x108 > len(image):
        return image
    magic = struct.unpack_from("<H", image, nt + 24)[0]
    machine = {0x10B: 0x14C, 0x20B: 0x8664}.get(magic)
    if machine is None:
        return image
    fixed = bytearray(image)
    fixed[:2], fixed[nt:nt + 4] = b"MZ", b"PE\0\0"
    if struct.unpack_from("<H", fixed, nt + 4)[0] not in MACHINES:
        struct.pack_into("<H", fixed, nt + 4, machine)
    return bytes(fixed) if _headers(fixed, 0) else image


def wrap_image(memory, base, entry, wide):
    """Build a PE around memory that has no headers, so that every address in it stays the same.

    Returns None when the image base such a file needs would not be valid.
    """
    # A loaded program leaves its first page to the headers. Other code starts right at the beginning.
    offset = 0 if entry - base >= PAGE else 0x10000
    image_base = base - offset
    if image_base <= 0 or image_base & 0xFFFF:
        return None
    start = PAGE if not offset else offset
    body = bytes(memory[PAGE:] if not offset else memory)
    body += bytes(-len(body) % PAGE)
    size = start + len(body)
    optional = struct.pack("<HBBIIIIII", 0x20B if wide else 0x10B, 14, 0, len(body), 0, 0, entry - image_base, start, 0)
    optional = optional[:24] + struct.pack("<Q", image_base) if wide else optional + struct.pack("<I", image_base)
    optional += struct.pack("<IIHHHHHHIIIIHH", PAGE, PAGE, 6, 0, 0, 0, 6, 0, 0, size, PAGE, 0, 2, 0x100)
    optional += struct.pack("<QQQQII" if wide else "<IIIIII", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + bytes(128)
    headers = bytearray(0x80)
    headers[:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers += b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664 if wide else 0x14C, 1, 0, 0, 0, len(optional),
                                       0x22 if wide else 0x102) + optional
    headers += struct.pack("<8sIIIIIIHHI", b".text", len(body), start, len(body), start, 0, 0, 0, 0, 0xE0000020)
    return bytes(headers).ljust(start, b"\0") + body


def is_dll(data):
    info = _headers(data, 0)
    return info is not None and bool(struct.unpack_from("<H", data, info["nt"] + 22)[0] & 0x2000)


def image_identity(data):
    """What stays the same when one program is found as a file and again as a loaded image, or None."""
    info = _headers(data, 0)
    if info is None:
        return None
    timestamp = data[info["nt"] + 8:info["nt"] + 12]
    names = tuple(bytes(data[info["table"] + 40 * i:info["table"] + 40 * i + 16]) for i in range(info["count"]))
    return bytes(timestamp), info["image_size"], names


def is_itself(blob, origin, data):
    """Whether something that a program released is only the program again."""
    if blob == data:
        return True
    identity = image_identity(data) if origin.startswith(LOADED_ORIGINS) else None
    return identity is not None and identity == image_identity(blob) and changes_since_loading(data, blob) is not None


def is_stand_in(blob):
    """Whether a file is a system DLL that Peelback built itself, or a copy of one.

    Loaders take second copies of system DLLs to get rid of hooks. All that such a copy has in its code are the
    stubs of the DLL, so a copy with anything else written into it does not count.
    """
    info = _headers(blob, 0)
    if info is None or struct.unpack_from("<I", blob, info["nt"] + 8)[0] != STAND_IN_STAMP:
        return False
    virtual, start, size, _ = info["sections"][0]
    code = blob[start:start + min(virtual, size)]
    if not all(STUB_SLOT.fullmatch(code, at, at + 16) for at in range(0, len(code) - 15, 16)):
        return False
    exports = _directory(blob, info["optional"], 0)[0]
    if exports + 40 > len(blob):
        return True  # The copy ends before its names.
    names, ordinals = struct.unpack_from("<I", blob, exports + 24)[0], struct.unpack_from("<I", blob, exports + 36)[0]
    end = max(rva + max(virtual, size) for virtual, rva, size, _ in info["sections"])
    # Behind the tables of the exports, only text and zeros.
    return not (blob[info["table"] + 40 * info["count"]:start].strip(b"\0") or blob[end:].strip(b"\0")
                or blob[ordinals + 2 * names:end].translate(None, TEXT_BYTES))


def _import_slots(view, info):
    """Where Windows writes the addresses of the imports, as (RVA, size) pairs."""
    step = 8 if struct.unpack_from("<H", view, info["optional"])[0] == 0x20B else 4
    tables = []  # The IAT directory can cover bytes that no import descriptor writes.
    position, _ = _directory(view, info["optional"], 1)
    left = MAX_IMPORT_SLOTS
    while 0 < position <= len(view) - 20 and len(tables) < 512:
        lookup, _, _, name, thunk = struct.unpack_from("<5I", view, position)
        if not 0 < name < len(view) or not 0 < thunk <= len(view) - step:
            break
        end = lookup = lookup or thunk
        while left and end <= len(view) - step and any(view[end:end + step]):
            end += step
            left -= 1
        tables.append((thunk, min(end - lookup, len(view) - thunk)))
        position += 20
    return tables


def _without(view, tables):
    for rva, size in tables:
        view[rva:rva + size] = bytes(len(view[rva:rva + size]))
    return view


def _data_can_drift(flags, start, end, entry):
    # Mixed code and data sections have no reliable byte boundary for this comparison.
    return flags & 0xA0000020 == 0x80000000 and flags & 0xC0 and not start <= entry < end


def _changed_bytes(before, after):
    if before == after:
        return 0
    size = max(len(before), len(after))
    bits = int.from_bytes(before, "little") ^ int.from_bytes(after, "little")
    return size - bits.to_bytes(size, "little").count(0)


def loaded_from(file, wrapped):
    """Whether a program that started without headers, and that wrap_image put into a file, was loaded from this file."""
    info, other = _headers(file, 0), _headers(wrapped, 0)
    if info is None or other is None or info["image_size"] <= PAGE or wrapped[info["image_size"]:].strip(b"\0"):
        return False
    magic, entry = struct.unpack_from("<H14xI", file, info["optional"])
    if (magic, entry) != struct.unpack_from("<H14xI", wrapped, other["optional"]):
        return False
    # The body of the wrapped file starts at the second page, so that offsets in it equal RVAs.
    view = bytearray(load_image(file))
    slots = _import_slots(view, info)
    _relocate(view, info["optional"], preferred_base(wrapped))
    _without(view, slots)
    body = _without(bytearray(wrapped[:info["image_size"]]), slots)
    compared = False
    for index, (virtual, rva, size, _) in enumerate(info["sections"]):
        end = min(rva + max(virtual, size), len(view))
        flags = struct.unpack_from("<I", file, info["table"] + 40 * index + 36)[0]
        allowance = (end - rva) * MAX_DRIFT if _data_can_drift(flags, rva, end, entry) else 0
        if _changed_bytes(view[rva:end], body[rva:end]) > allowance:
            return False
        compared = compared or rva <= entry < min(end, len(body))
    return compared


def same_program(one, other):
    """Whether two files with equal identities match after relocation and import normalization."""
    return _file_changes(one, other, allow_drift=False) == 0


def changes_since_loading(file, image, *, ignore_bss=False):
    """How many bytes a program changed in its own data, or None when the image cannot come from this file."""
    return _file_changes(file, image, allow_drift=True, ignore_bss=ignore_bss)


def runs_the_same(program, rebuilt):
    """Whether a program that was unpacked again only came out with other data, so that a third run would repeat the second."""
    identity = image_identity(program)
    return identity is not None and identity == image_identity(rebuilt) and (
        _file_changes(program, rebuilt, allow_drift=True, mixed=True) is not None)


def _file_changes(one, other, *, allow_drift, ignore_bss=False, mixed=False):
    first, second = (_headers(data, 0) for data in (one, other))
    magic, entry = struct.unpack_from("<H14xI", one, first["optional"])
    if (magic, entry) != struct.unpack_from("<H14xI", other, second["optional"]):
        return None
    tails = []
    for data, info in ((one, first), (other, second)):
        end = max([info["headers_size"]] + [raw + size for _, _, size, raw in info["sections"] if raw and size])
        tail = data[end:]
        tails.append(tail if tail.strip(b"\0") else b"")
    if tails[0] != tails[1] and (tails[1] or not allow_drift):
        return None  # A loaded copy can omit the overlay, but it cannot introduce a different one.
    before, after = (bytearray(load_image(data)) for data in (one, other))
    slots = _import_slots(before, first)
    _relocate(before, first["optional"], preferred_base(other))
    _without(before, slots)
    _without(after, slots)
    total = 0
    for index, ((virtual, rva, size, raw), (_, _, second_size, _)) in enumerate(zip(first["sections"], second["sections"])):
        flags, other_flags = (struct.unpack_from("<I", data, info["table"] + 40 * index + 36)[0]
                              for data, info in ((one, first), (other, second)))
        if flags != other_flags:
            return None
        end = min(rva + max(virtual, size, second_size), len(before))
        drift = allow_drift and (_data_can_drift(flags, rva, end, entry) or
                                 mixed and flags & 0x80000000 and not rva <= entry < end)
        if ignore_bss and drift and flags & 0xE0 == 0x80 and not (raw and size):
            continue
        changed = _changed_bytes(before[rva:end], after[rva:end])
        if changed > ((end - rva) * MAX_DRIFT if drift else 0):
            return None
        total += changed
    return total


def repeats_loaded_image(data, pe, mapped):
    """Compare the observed sections before the rebuilder can change their file layout or imports."""
    info = _headers(data, 0)
    if info is None or len(mapped) < pe.image_size:
        return False
    mapped_info = _headers(mapped, 0)
    if mapped_info is not None:
        if image_identity(data) != image_identity(mapped):
            return False
        for index, section in enumerate(pe.sections):
            if section.flags != struct.unpack_from("<I", mapped, mapped_info["table"] + 40 * index + 36)[0]:
                return False
    try:
        base = preferred_base(mapped) if mapped_info is not None else pe.image_base
        loaded = bytearray(load_image(data, base))
        slots = _import_slots(loaded, info)
    except struct.error:
        return False
    before, after = (_without(view, slots) for view in (loaded, bytearray(mapped)))
    for section in pe.sections:
        start = section.rva
        end = min(start + max(section.virtual_size, section.raw_size), pe.image_size)
        allowance = (end - start) * MAX_DRIFT if _data_can_drift(section.flags, start, end, pe.entry_rva) else 0
        if _changed_bytes(before[start:end], after[start:end]) > allowance:
            return False
    return True
