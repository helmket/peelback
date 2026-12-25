"""Memory from VirtualAlloc, shared by both emulators.

Reserved, committed and free pages differ for a program: it can ask for their state, and only committed ones can be used.
A host class provides mu, base, end, vm_cursor, win32 and

    _protect(address, size, protect)    apply a PAGE_* value to whole pages
    _mapped_region(page, reach)         (allocation, first protection, end, protection, type) of the equal pages from
                                        one on, or None. It may stop after reach.
    _watch_block(base, size)            notice when the program runs code there, with a Unicorn hook
    _forget_block(base, size)           drop what is known about pages that are gone
"""

import struct

COMMIT, RESERVE, DECOMMIT, RELEASE, RESET = 0x1000, 0x2000, 0x4000, 0x8000, 0x1080000
FREE, PRIVATE = 0x10000, 0x20000
NO_ACCESS, GUARD = 0x01, 0x100
READ_ONLY = frozenset((0x02, 0x10, 0x20))
PAGE, GRANULARITY = 0x1000, 0x10000
DWORD = 0xFFFFFFFF
MAX_BLOCKS = 4096
MAX_KEPT_BLOCK, MAX_KEPT = 8 << 20, 64 << 20
ZEROS = bytes(1 << 20)


def _up(value, step=PAGE):
    return value + step - 1 & -step


class Block:
    """One allocation. When the program frees it, its last contents stay here because they may be a payload."""
    __slots__ = "base", "size", "protect", "contents"

    def __init__(self, base, size, protect=0x40, contents=None):
        self.base, self.size, self.protect, self.contents = base, size, protect, contents


class VirtualMemory:
    MAX_COMMIT = MAX_RESERVE = 0x10000000
    USER_END = 0x7FFF0000  # Addresses from here on belong to Windows.

    def _init_memory(self):
        self.allocations, self.reserved, self.watched_blocks = [], [], {}

    def _write_guest_memory(self, address, data):
        if data:
            self.mu.mem_write(address, data)
            # Host writes bypass Unicorn's automatic invalidation for guest stores.
            self.mu.ctl_remove_cache(address, address + len(data))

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

    def _commit(self, start, end):
        """Take pages out of the reserved ranges."""
        self.reserved = [(first, last) for begin, stop in self.reserved
                         for first, last in ((begin, min(stop, start)), (max(begin, end), stop)) if first < last]

    def _allocate(self, size, address=0, protect=0x40, kind=COMMIT):
        """Map new memory, at an address if that is set. The first address, or 0."""
        base = address & -GRANULARITY
        size = _up(max(size, 1) + address - base)
        if size > (self.MAX_COMMIT if kind & COMMIT else self.MAX_RESERVE) or len(self._live_blocks()) >= MAX_BLOCKS:
            return self.win32.fail(8)
        if not address:
            base = self._room(size)
            if not base:
                return self.win32.fail(8)
            self.vm_cursor = _up(base + size, GRANULARITY)
        return self._map_block(base, size, protect, kind)

    def _room(self, size):
        """The next free place for this many bytes."""
        base = self._free_range(size, self.vm_cursor)
        for start, end, _ in sorted(self.mu.mem_regions()):
            if start < base + size and base <= end:
                base = self._free_range(size, _up(end + 1, GRANULARITY))
        return base if base + size <= self.USER_END else 0

    def _map_block(self, base, size, protect, kind=COMMIT):
        try:
            self.mu.mem_map(base, size)
        except self.uc.UcError:
            return self.win32.fail(487)
        self.allocations.append(Block(base, size, protect))
        if not kind & COMMIT:
            self.reserved.append((base, base + size))
            protect = NO_ACCESS
        self._protect(base, size, protect)
        self.watched_blocks[base] = self._watch_block(base, size)
        return base

    def api_VirtualAlloc(self, a):
        address, size, kind, protect = a[0], a[1], a[2] & DWORD, a[3] & DWORD
        if not size or not protect or not kind & (COMMIT | RESERVE | RESET):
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
            return self._allocate(size, address, protect, kind)
        if block is None or kind & RESERVE or end > block.base + block.size:
            return self.win32.fail(487)
        self._commit(start, end)
        self._protect(start, end - start, protect)
        return start

    def api_VirtualFree(self, a):
        address, size, kind = a[0], a[1], a[2] & DWORD
        if kind not in (DECOMMIT, RELEASE) or kind == RELEASE and size:
            return self.win32.fail(87)
        block, start = self._block(address), address & -PAGE
        if block is None or not size and start != block.base or address + size > block.base + block.size:
            return self.win32.fail(487)
        end = _up(address + size) if size else block.base + block.size
        if kind == DECOMMIT and any(first <= start and end <= last for first, last in self.reserved):
            return 1
        contents = self._last_contents(start, end - start)
        self._commit(start, end)
        if kind == RELEASE:
            block.contents = contents
            self._unwatch_block(start)
            self.mu.mem_unmap(start, end - start)
            self._forget_block(start, end - start)
            if not contents:
                self.allocations.remove(block)
            return 1
        if contents:
            self.allocations.append(Block(start, end - start, block.protect, contents))
        for place in range(start, end, len(ZEROS)):
            self.mu.mem_write(place, ZEROS[:end - place])
        self.reserved.append((start, end))
        self._protect(start, end - start, NO_ACCESS)
        return 1

    def _unwatch_block(self, base):
        """The first visit is enough. Watching every instruction slows long unpacking loops down."""
        hook = self.watched_blocks.pop(base, None)
        if hook is not None:
            self.mu.hook_del(hook)

    def _last_contents(self, start, size):
        """What a program gives back. When that gets too much, programs stay longest."""
        contents = bytes(self.mu.mem_read(start, min(size, MAX_KEPT_BLOCK))).rstrip(b"\0")
        freed = [block for block in self.allocations if block.contents]
        kept = sum(len(block.contents) for block in freed) + len(contents)
        for block in sorted(freed, key=lambda block: block.contents[:2] == b"MZ"):
            if kept <= MAX_KEPT:
                break
            kept -= len(block.contents)
            self.allocations.remove(block)
        return contents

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
            following = min((start for start, _, _ in self.mu.mem_regions() if start > page), default=self.USER_END)
            return 0, 0, min(following, self.USER_END) - page, FREE, NO_ACCESS, 0
        base, first, end, protect, kind = mapped
        if block is not None:
            base, first, end = block.base, block.protect, min(end, block.base + block.size)
        end = min([end, *(start for start, _ in self.reserved if start > page)])
        return base, first, end - page, COMMIT, protect, kind

    def _memory_information(self, address):
        """MEMORY_BASIC_INFORMATION."""
        base, first, size, state, protect, kind = self._region(address)
        return struct.pack("<7I" if self.PTR == 4 else "<QQIIQIIII", address & -PAGE, base, first,
                           *((size, state, protect, kind) if self.PTR == 4 else (0, size, state, protect, kind, 0)))

    def api_VirtualQuery(self, a):
        size = 28 if self.PTR == 4 else 48
        if a[0] >= self.USER_END:
            return self.win32.fail(87)
        if a[2] < size:
            return self.win32.fail(24)
        self.mu.mem_write(a[1], self._memory_information(a[0]))
        return size

    def nt_QueryVirtualMemory(self, a):
        if a[2] & DWORD:
            return None
        size = self.api_VirtualQuery([a[1], a[3], a[4]])
        if size and a[5]:
            self._wp(a[5], size)
        return 0 if size else 0xC000000D if a[1] >= self.USER_END else 0xC0000004

    def api_VirtualQueryEx(self, a):
        return self.api_VirtualQuery(a[1:])

    def _usable(self, address, size, write=False):
        """Whether every page of a range has the needed access."""
        end = address + max(size, 1)
        while address < end:
            if address >= self.USER_END:
                return False
            _, _, length, state, protect, _ = self._region(address, end)
            if state != COMMIT or protect & GUARD or protect & 0xFF == NO_ACCESS or write and protect & 0xFF in READ_ONLY:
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
