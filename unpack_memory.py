"""Memory from VirtualAlloc, shared by both emulators.

Reserved, committed and free pages differ for a program: it can ask for their state, and only committed ones can be used.
A host class provides mu, base, end, vm_cursor, win32 and

    _protect(address, size, protect)    apply a PAGE_* value to whole pages
    _mapped_region(page, reach)         (allocation, first protection, end, protection, type) of the equal pages from
                                        one on, or None. It may stop after reach.
    _watch_block(base, size)            notice when the program runs code there, with a Unicorn hook
    _forget_block(base, size)           drop what is known about pages that are gone
"""

import ctypes
import mmap
import struct
from weakref import WeakValueDictionary

from unpack_carve import has_pe

COMMIT, RESERVE, DECOMMIT, RELEASE, RESET = 0x1000, 0x2000, 0x4000, 0x8000, 0x1080000
FREE, PRIVATE = 0x10000, 0x20000
WRITE_WATCH = 0x200000
NO_ACCESS, GUARD = 0x01, 0x100
READ_ONLY = frozenset((0x02, 0x10, 0x20))
PAGE, GRANULARITY = 0x1000, 0x10000
DWORD = 0xFFFFFFFF
MAX_BLOCKS = 4096
MAX_GUEST_MEMORY = 512 << 20
MAX_KEPT_BLOCK, MAX_KEPT = 8 << 20, 64 << 20
# Where the models keep what the program gave them or made them create, on the object itself, the window model and crypto.
STORES = ("objects", "registry", "reg_handles", "key_names", "named_objects", "pipes", "pipe_reads", "more_tls", "services",
          "threads", "main_thread", "windows", "classes", "once_contexts", "timer_calls", "tls_cleanup", "handle_flags",
          "write_watch")
WINDOW_STORES = ("classes", "atoms", "atom_names", "windows", "queue", "timers")
ENTRY_SIZE = 64  # What one entry costs the host besides its text or bytes.
MEASURE_AFTER = 16 << 20


def _up(value, step=PAGE):
    return value + step - 1 & -step


class Block:
    """One allocation. When the program frees it, its last contents stay here because they may be a payload."""
    __slots__ = "base", "size", "protect", "contents", "program", "start"

    def __init__(self, base, size, protect=0x40, contents=None, program=False, start=None):
        self.base, self.size, self.protect, self.contents = base, size, protect, contents
        self.program, self.start = program, start


class SectionPages:
    """Host pages shared by every view of a section, including views in a recorded child."""

    def __init__(self, data):
        self.data, self.parts, self.size = data, [], 0

    def extend(self, size):
        end = _up(size, GRANULARITY)
        if end > self.size:
            memory = mmap.mmap(-1, end - self.size)
            contents = self.data[self.size:end]
            memory[:len(contents)] = contents
            self.parts.append((self.size, end, memory, ctypes.addressof(ctypes.c_char.from_buffer(memory))))
            self.size = end

    def spans(self, offset, size):
        for base, end, memory, pointer in self.parts:
            first, last = max(offset, base), min(offset + size, end)
            if first < last:
                yield first - offset, first - base, last - first, memory, pointer

    def read(self, offset, size):
        return b"".join(memory[at:at + length] for _, at, length, memory, _ in self.spans(offset, size))

    def write(self, offset, data):
        for start, at, length, memory, _ in self.spans(offset, len(data)):
            memory[at:at + length] = data[start:start + length]

    def sync(self):
        if not isinstance(self.data, bytearray):
            return  # A file that cannot be written never changes.
        for start, at, length, memory, _ in self.spans(0, len(self.data)):
            self.data[start:start + length] = memory[at:at + length]


class VirtualMemory:
    MAX_COMMIT, MAX_RESERVE = 0x10000000, 1 << 30
    USER_END = 0x7FFF0000  # Addresses from here on belong to Windows.
    held = unmeasured = next_measure = 0  # Bytes in the stores when last measured, and added since.

    def _init_memory(self):
        self.allocations, self.reserved, self.watched_blocks = [], [], {}
        self.aligned_heap, self.free_heap = {}, {}
        self.write_watch = {}
        self.section_pages = WeakValueDictionary()
        self.mu._peelback_views = self.views = {}  # Keep host pages alive as long as Unicorn can address them.
        self._map_unchecked, self.mu.mem_map = self.mu.mem_map, self._guest_map

    def sync_sections(self):
        """Bring the files up to date with what the program wrote through its views of them."""
        for pages in list(self.section_pages.values()):
            pages.sync()

    def _memory_available(self, size):
        return self._memory_usage() + size <= MAX_GUEST_MEMORY

    def _memory_usage(self):
        regions = sum(end + 1 - base for base, end, _ in self.mu.mem_regions())
        sections = sum(item.size for item in self.section_pages.values())
        io = getattr(self, "win32", None)
        files = {id(data): len(data) for mapping, *_ in self.views.values() if (data := mapping.get("data"))}
        if io is not None:
            for items in io.files.values(), io.disk.values(), getattr(self, "named_maps", {}).values(), io.deleted_files:
                files.update((id(item["data"]), len(item["data"])) for item in items if "data" in item)
        modules = sum(len(item.get("raw_bytes", b"")) for item in getattr(self, "dll_modules", {}).values())
        children = sum(len(data) for child in getattr(self, "children", {}).values() for data in child.regions.values())
        initial = len(getattr(self, "initial", b""))
        return regions + sections + sum(files.values()) + modules + children + initial + self.held + self.unmeasured

    def _measure_stores(self):
        """Count what the models hold for the program. Files, sections and processes are counted by themselves."""
        ui, crypto = getattr(self, "ui", None), getattr(self, "crypto", None)
        pending = [getattr(self, name, None) for name in STORES]
        pending += [getattr(ui, name, None) for name in WINDOW_STORES]
        pending.append(getattr(crypto, "objects", None))
        seen, total, entries = set(), 0, len(getattr(getattr(self, "win32", None), "files", ()))
        while pending:
            value = pending.pop()
            if isinstance(value, (bytes, bytearray, str)):
                total += len(value)
            elif isinstance(value, (dict, list, tuple, set)):
                if id(value) not in seen:
                    seen.add(id(value))
                    entries += len(value)
                    pending.extend(value)
                    if isinstance(value, dict):
                        pending.extend(value.values())
            elif hasattr(value, "text"):  # A window.
                pending.append(value.text)
        self.held, self.unmeasured = total + ENTRY_SIZE * entries, 0
        return entries

    def _hold(self, count):
        """Ask before keeping this many more bytes of the program on the host. The one limit for every store."""
        if self.unmeasured + count >= MEASURE_AFTER:
            self._measure_stores()
        if not self._memory_available(count):
            return False
        self.unmeasured += count
        return True

    def _guest_map(self, address, size, *args):
        if any(start < address + size and address < end for start, end in self.reserved):
            raise self.uc.UcError(self.uc.UC_ERR_MAP)
        if not self._memory_available(size):
            raise self.uc.UcError(self.uc.UC_ERR_NOMEM)
        self._map_unchecked(address, size, *args)

    def _free_heap(self, address):
        original = self.aligned_heap.pop(address, address)
        if original != address:
            self.blocks.pop(address, None)
        block = self.blocks.pop(original, None)
        if block is None:
            return False
        allocation = self._block(original)
        if allocation is not None and allocation.base == original:
            self.api_VirtualFree((original, 0, RELEASE))
        else:
            self._last_contents(original, block[1])
            if len(self.free_heap) < MAX_BLOCKS:
                self.free_heap[original] = block[1]
        return True

    def _reuse_heap(self, size):
        for address, room in self.free_heap.items():
            if room >= size:
                del self.free_heap[address]
                self._write_guest_memory(address, bytes(size), save=False)
                return address
        return 0

    def api_HeapFree(self, a):
        return int(self._free_heap(a[2])) if a[2] else 1

    api_RtlFreeHeap = api_HeapFree

    def _write_guest_memory(self, address, data, save=True):
        if data:
            if save:
                self._last_contents(address, len(data))
            self.mu.mem_write(address, data)
            # Host writes bypass Unicorn's automatic invalidation for guest stores.
            self.mu.ctl_remove_cache(address, address + len(data))
            for base, (_, size, pages, offset) in self.views.items():
                first, end = max(base, address), min(base + size, address + len(data))
                if pages is not None and first < end:
                    self._invalidate_section(pages, offset + first - base, end - first)

    def _invalidate_section(self, pages, offset, size):
        for base, (_, length, other, start) in self.views.items():
            first, end = max(start, offset), min(start + length, offset + size)
            if other is pages and first < end:
                self.mu.ctl_remove_cache(base + first - start, base + end - start)

    def nt_FlushInstructionCache(self, a):
        if self._child(a[0]) is None:
            if not a[1]:
                self.mu.ctl_flush_tb()
            elif a[2]:
                self.mu.ctl_remove_cache(a[1], min(a[1] + a[2], 1 << (8 * self.PTR)))
        return 0

    def api_FlushInstructionCache(self, a):
        return int(self.nt_FlushInstructionCache(a) == 0)

    def _live_blocks(self):
        return [block for block in self.allocations if block.contents is None]

    def _block(self, address):
        return next((block for block in self.allocations if block.contents is None and block.base <= address < block.base + block.size), None)

    def _clear_reserved(self, start, end):
        """Take pages out of the reserved ranges."""
        self.reserved = [(first, last) for begin, stop in self.reserved
                         for first, last in ((begin, min(stop, start)), (max(begin, end), stop)) if first < last]

    def _reserve(self, start, end):
        adjacent = [(first, last) for first, last in self.reserved if first <= end and start <= last]
        start = min([start, *(first for first, _ in adjacent)])
        end = max([end, *(last for _, last in adjacent)])
        self._clear_reserved(start, end)
        self.reserved.append((start, end))

    def _committed(self, start, end):
        for first, last in sorted(self.reserved):
            if last <= start or first >= end:
                continue
            if start < first:
                yield start, first
            start = last
        if start < end:
            yield start, end

    def _execution_span(self, base, address):
        block = self._block(base)
        first, last = next((first, last) for first, last in self._committed(base, base + block.size) if first <= address < last)
        self._last_contents(first, last - first, block.protect, address)
        return first, last - first

    def _payload_blocks(self):
        for block in self.allocations:
            if block.contents is not None:
                yield block
            else:
                for first, last in self._committed(block.base, block.base + block.size):
                    yield Block(first, last - first, block.protect)

    def _commit(self, start, end, protect):
        fresh = [(max(start, first), min(end, last)) for first, last in self.reserved if first < end and start < last]
        if not self._memory_available(sum(last - first for first, last in fresh)):
            return self.win32.fail(8)
        mapped = []
        try:
            for first, last in fresh:
                self._map_unchecked(first, last - first)
                mapped.append((first, last))
        except self.uc.UcError as exc:
            for first, last in mapped:
                self.mu.mem_unmap(first, last - first)
            return self.win32.fail(8 if exc.errno == self.uc.UC_ERR_NOMEM else 487)
        self._clear_reserved(start, end)
        self._protect(start, end - start, protect)
        block = self._block(start)
        if fresh and block is not None and block.base not in self.watched_blocks:
            self.watched_blocks[block.base] = self._watch_block(block.base, block.size)
        return start

    def _address_ranges(self):
        return [*self.reserved, *((base, end + 1) for base, end, _ in self.mu.mem_regions())]

    def _allocate(self, size, address=0, protect=0x40, kind=COMMIT, pages=None, offset=0):
        """Map new memory, at an address if that is set. The first address, or 0."""
        base = address & -GRANULARITY
        size = _up(max(size, 1) + address - base)
        blocks = self._live_blocks()
        if (size > (self.MAX_COMMIT if kind & COMMIT else self.MAX_RESERVE) or len(blocks) >= MAX_BLOCKS
                or size + sum(block.size for block in blocks) > self.MAX_RESERVE
                or kind & COMMIT and not self._memory_available(size)):
            return self.win32.fail(8)
        if not address:
            base = self._room(size)
            if not base:
                return self.win32.fail(8)
        mapped = self._map_block(base, size, protect, kind, pages, offset)
        if mapped and not address:
            self.vm_cursor = _up(base + size, GRANULARITY)
        return mapped

    def _room(self, size):
        """The next free place for this many bytes."""
        regions = sorted(self._address_ranges())
        for cursor in (self.vm_cursor, GRANULARITY):
            base = self._free_range(size, cursor)
            for start, end in regions:
                if start < base + size and base < end:
                    base = self._free_range(size, _up(end, GRANULARITY))
            if base + size <= self.USER_END:
                return base
        return 0

    def _map_block(self, base, size, protect, kind=COMMIT, pages=None, offset=0):
        if base < GRANULARITY or base + size > self.USER_END or any(
                start < base + size and base < end for start, end in self._address_ranges()):
            return self.win32.fail(487)
        if not kind & COMMIT:
            # Unicorn may copy the entire backing store when a protection splits a mapping.
            self._reserve(base, base + size)
            self.allocations.append(Block(base, size, protect))
            self.watched_blocks[base] = self._watch_block(base, size)
            return base
        mapped = 0
        try:
            if pages is None:
                self._guest_map(base, size)
            else:
                for start, at, length, _, pointer in pages.spans(offset, size):
                    self.mu.mem_map_ptr(base + start, length, self.uc.UC_PROT_ALL, pointer + at)
                    mapped += length
        except self.uc.UcError as exc:
            if mapped:
                self.mu.mem_unmap(base, mapped)
            return self.win32.fail(8 if exc.errno == self.uc.UC_ERR_NOMEM else 487)
        self.allocations.append(Block(base, size, protect))
        self._protect(base, size, protect)
        self.watched_blocks[base] = self._watch_block(base, size)
        return base

    def api_VirtualAlloc(self, a):
        address, size, kind, protect = a[0], a[1], a[2] & DWORD, a[3] & DWORD
        if not size or not protect or not kind & (COMMIT | RESERVE | RESET) or kind & WRITE_WATCH and not kind & RESERVE:
            return self.win32.fail(87)
        start, end = address & -PAGE, _up(address + size)
        if self.image_released and self.base <= address < self.end:
            if end > self.end and not self._map_block(self.end, end - self.end, protect):
                return 0
            end = min(end, self.end)
            self.mu.mem_write(start, bytes(end - start))
            self._protect(start, end - start, protect)
            return start
        if kind & RESET:
            return start
        block = self._block(address)
        if block is None and (kind & RESERVE or not address):
            result = self._allocate(size, address, protect, kind)
            if result and kind & WRITE_WATCH:
                self._watch_writes(self._block(result))
            return result
        if block is None or kind & RESERVE or end > block.base + block.size or block.base in self.views:
            return self.win32.fail(487)
        return self._commit(start, end, protect)

    def api_VirtualFree(self, a):
        return self._free_memory(a)

    def _free_memory(self, a, view=False):
        address, size, kind = a[0], a[1], a[2] & DWORD
        if kind not in (DECOMMIT, RELEASE) or kind == RELEASE and size:
            return self.win32.fail(87)
        block, start = self._block(address), address & -PAGE
        if (block is None or not size and start != block.base or address + size > block.base + block.size
                or not view and block.base in self.views):
            return self.win32.fail(487)
        end = _up(address + size) if size else block.base + block.size
        for first, last in self._committed(start, end):
            self._last_contents(first, last - first, block.protect)
            self.mu.mem_unmap(first, last - first)
            self._forget_block(first, last - first)
        if kind == RELEASE:
            watched = self.write_watch.pop(block.base, None)
            if watched is not None:
                self.mu.hook_del(watched[2])
                if not self.write_watch:
                    self.mu.mem_write = self._write_unchecked
            self._unwatch_block(start)
            self._clear_reserved(start, end)
            self.allocations.remove(block)
        else:
            watched = self.write_watch.get(block.base)
            if watched is not None:
                watched[1].difference_update(range(start, end, PAGE))
            self._reserve(start, end)
        return 1

    def _watch_writes(self, block):
        end, dirty = block.base + block.size, set()

        def written(mu, access, address, size, value, user):
            for page in range(max(block.base, address & -PAGE), min(end, _up(address + size)), PAGE):
                if page not in dirty and self._usable(page, 1, write=True):
                    dirty.add(page)

        if not self.write_watch:
            self._write_unchecked = self.mu.mem_write
            self.mu.mem_write = self._write_with_watch
        hook = self.mu.hook_add(self.uc.UC_HOOK_MEM_WRITE, written, begin=block.base - 63, end=end - 1)
        self.write_watch[block.base] = end, dirty, hook

    def _write_with_watch(self, address, data):
        self._write_unchecked(address, data)
        if not data:
            return
        for base, (end, dirty, _) in self.write_watch.items():
            dirty.update(range(max(base, address & -PAGE), min(end, _up(address + len(data))), PAGE))

    def _watch_range(self, address, size):
        block = self._block(address)
        if block is None or not size:
            return None
        watch = self.write_watch.get(block.base)
        return watch[1] if watch is not None and address + size <= watch[0] else None

    def api_GetWriteWatch(self, a):
        flags, address, size, pages, count, granularity = a[:6]
        dirty = self._watch_range(address, size)
        if flags & DWORD & ~1 or dirty is None or not (pages and count and granularity):
            return 87
        available = self._rp(count)
        if not available:
            return 87
        start, end = address & -PAGE, _up(address + size)
        hits = sorted(page for page in dirty if start <= page < end)
        reported = hits[:available]
        if reported:
            self._wp(pages, *reported)
        self._wp(count, len(reported))
        self._w32(granularity, PAGE)
        if flags & 1:
            dirty.difference_update(hits)
        return 0

    def api_ResetWriteWatch(self, a):
        dirty = self._watch_range(a[0], a[1])
        if dirty is None:
            return 87
        dirty.difference_update(range(a[0] & -PAGE, _up(a[0] + a[1]), PAGE))
        return 0

    def nt_GetWriteWatch(self, a):
        if a[0] != self.CURRENT_PROCESS:
            return 0xC0000008
        return 0xC000000D if self.api_GetWriteWatch(a[1:]) else 0

    def nt_ResetWriteWatch(self, a):
        if a[0] != self.CURRENT_PROCESS:
            return 0xC0000008
        return 0xC000000D if self.api_ResetWriteWatch(a[1:]) else 0

    def _unwatch_block(self, base):
        """The first visit is enough. Watching every instruction slows long unpacking loops down."""
        hook = self.watched_blocks.pop(base, None)
        if hook is not None:
            self.mu.hook_del(hook)

    def _last_contents(self, start, size, protect=None, executed=None):
        """Keep programs before reuse. Released pages may also hold shellcode or damaged headers."""
        if protect is None and size < 0x100:
            return
        contents = self.mu.mem_read(start, min(size, MAX_KEPT_BLOCK))
        program = has_pe(contents)
        if not program:
            if protect is None:
                return
            contents = contents.rstrip(b"\0")
        if not contents:
            return
        self.allocations.append(Block(start, size, protect or 4, bytes(contents), program, executed))
        freed = [block for block in self.allocations if block.contents]
        kept = sum(len(block.contents) for block in freed)
        for index, block in enumerate(sorted(freed, key=lambda block: (block.start is not None, block.program))):
            if kept <= MAX_KEPT and len(freed) - index <= MAX_BLOCKS:
                break
            kept -= len(block.contents)
            self.allocations.remove(block)

    def api_VirtualProtect(self, a):
        address, size, protect, old = a[0], a[1], a[2] & DWORD, a[3]
        if not size or not protect:
            return self.win32.fail(87)
        if not old:
            return self.win32.fail(998)
        allocation, _, length, state, previous, _ = self._region(address, address + size)
        if state != COMMIT:
            return self.win32.fail(487)
        place, end = (address & -PAGE) + length, address + size
        while place < end:
            base, _, length, state, _, _ = self._region(place, end)
            if state != COMMIT:
                return self.win32.fail(487)
            if base != allocation:
                return self.win32.fail(87)
            place += length
        self._watch_module(address)
        self._protect(address, size, protect)
        self._w32(old, previous)
        return 1

    # Questions about memory

    def _region(self, address, reach=1 << 64):
        """(allocation, first protection, size, state, protection, type) of the equal pages from an address on."""
        page = address & -PAGE
        block = self._block(page)
        span = next((end for start, end in self.reserved if start <= page < end), 0)
        if span:
            return block.base, block.protect, min(span, block.base + block.size) - page, RESERVE, 0, PRIVATE
        mapped = self._mapped_region(page, reach)
        if mapped is None:
            following = min((start for start, _ in self._address_ranges() if start > page), default=self.USER_END)
            return 0, 0, min(following, self.USER_END) - page, FREE, NO_ACCESS, 0
        base, first, end, protect, kind = mapped
        if block is not None:
            base, first, end = block.base, block.protect, min(end, block.base + block.size)
            view = self.views.get(base)
            if view is not None:
                kind = 0x1000000 if view[0].get("image") else 0x40000
        end = min([end, *(start for start, _ in self.reserved if start > page)])
        return base, first, end - page, COMMIT, protect, kind

    def _child_region(self, child, address):
        """_region for another process, of which only what the sample allocated or wrote is known."""
        page = address & -PAGE
        base = child._find(page)
        if base is None:
            following = min((start for start in child.regions if start > page), default=self.USER_END)
            return 0, 0, min(following, self.USER_END) - page, FREE, NO_ACCESS, 0
        size = _up(base + len(child.regions[base])) - page
        return base, 0x40, size, COMMIT, 0x40, 0x1000000 if base == child.base else PRIVATE

    def _memory_information(self, address, child=None):
        """MEMORY_BASIC_INFORMATION."""
        base, first, size, state, protect, kind = self._region(address) if child is None else self._child_region(child, address)
        return struct.pack("<7I" if self.PTR == 4 else "<QQIIQIIII", address & -PAGE, base, first,
                           *((size, state, protect, kind) if self.PTR == 4 else (0, size, state, protect, kind, 0)))

    def api_VirtualQuery(self, a, child=None):
        size = 28 if self.PTR == 4 else 48
        if a[0] >= self.USER_END:
            return self.win32.fail(87)
        if a[2] < size:
            return self.win32.fail(24)
        self.mu.mem_write(a[1], self._memory_information(a[0], child))
        return size

    def nt_QueryVirtualMemory(self, a):
        if a[2] & DWORD:
            return None
        size = self.api_VirtualQueryEx([a[0], a[1], a[3], a[4]])
        if size and a[5]:
            self._wp(a[5], size)
        return 0 if size else 0xC000000D if a[1] >= self.USER_END else 0xC0000004

    def api_VirtualQueryEx(self, a):
        return self.api_VirtualQuery(a[1:], self._child(a[0]))

    def _working_set(self, handle, buffer, size):
        if handle != self.CURRENT_PROCESS and self._child(handle) is None:
            return 6
        entry = 2 * self.PTR
        count, remainder = divmod(size, entry)
        if not count or remainder or count > MAX_BLOCKS or not self._usable(buffer, size, write=True):
            return 87
        child = self._child(handle)
        for offset in range(buffer, buffer + size, entry):
            address = self._rp(offset)
            _, _, _, state, protect, kind = self._region(address) if child is None else self._child_region(child, address)
            # The model keeps committed pages resident.
            shared = ((1 << 15) | 2) if kind in (0x1000000, 0x40000) else 0
            self._wp(offset + self.PTR, (1 | (protect & 0x7FF) << 4 | shared) if state == COMMIT else 0)
        return 0

    def api_QueryWorkingSetEx(self, a):
        error = self._working_set(a[0], a[1], a[2] & DWORD)
        return self.win32.fail(error) if error else 1

    api_K32QueryWorkingSetEx = api_QueryWorkingSetEx

    def _usable(self, address, size, write=False, patch_code=False):
        """Whether every page of a range has the needed access."""
        end = address + max(size, 1)
        while address < end:
            _, _, length, state, protect, _ = self._region(address, end)
            kind = protect & 0xFF
            if state != COMMIT or protect & GUARD or kind == NO_ACCESS:
                return False
            if write and kind in READ_ONLY and not (patch_code and kind in (0x10, 0x20)):
                return False
            address = (address & -PAGE) + length
        return True

    def api_IsBadReadPtr(self, a):
        return 0 if not a[1] or self._usable(a[0], a[1]) else 1

    def api_IsBadWritePtr(self, a):
        return 0 if not a[1] or self._usable(a[0], a[1], write=True) else 1

    def api_IsBadCodePtr(self, a):
        return 0 if self._usable(a[0], 1) else 1

    def api_IsBadStringPtr(self, a, wide):
        return 0 if self._usable(a[0], 1) else 1
