"""The resources of the sample, and bitmaps, because loaders also hide payloads in pixels."""

import re
import struct

DWORD = 0xFFFFFFFF
RT_BITMAP, RT_STRING = 2, 6
MAX_PIXELS = 16 * 1024 * 1024
LR_CREATEDIBSECTION = 0x2000
FIRST_BITMAP = 0x11  # The handle of the empty bitmap that a new device context has.
BLACK_AND_WHITE = bytes(4) + b"\xff\xff\xff\0"


def _stride(width, depth, align):
    """The size of a row of pixels, which ends on a multiple of align bits."""
    return (width * depth + align - 1) // align * align // 8


def _mix(blue, green, red, rest=None):
    """Rows of 32-bit pixels from one row for each color."""
    row = bytearray(4 * len(blue))
    row[0::4], row[1::4], row[2::4] = blue, green, red
    if rest is not None:
        row[3::4] = rest
    return bytes(row)


def picture_size(data):
    """Width and height of a JPEG, GIF or icon, whose pixels no model decodes."""
    if data[:4] == b"GIF8" and len(data) >= 10:
        return struct.unpack_from("<HH", data, 6)
    if data[:4] in (b"\0\0\1\0", b"\0\0\2\0") and len(data) >= 22:
        return data[6] or 256, data[7] or 256
    at = 2
    while data[:2] == b"\xff\xd8" and at + 9 <= len(data) and data[at] == 0xFF:
        kind, size = data[at + 1], struct.unpack_from(">H", data, at + 2)[0]
        if 0xC0 <= kind <= 0xCF and kind not in (0xC4, 0xC8, 0xCC):
            return struct.unpack_from(">HH", data, at + 5)[::-1]
        at += 1 if kind == 0xFF else size + 2
    return 0, 0


class Bitmap:
    """A bitmap as rows of pixels from the top. A DIB section keeps its pixels in guest memory instead."""

    def __init__(self, width, height, depth, rows, palette=b"", address=0, bottom_up=False):
        self.width, self.height, self.depth, self.rows, self.palette = width, height, depth, rows, palette
        self.address, self.bottom_up = address, bottom_up

    def in_color(self):
        """The same picture with 32 bits for each pixel, as a screen has them."""
        width, rows = self.width, self.rows
        if self.depth == 32:
            return Bitmap(width, self.height, 32, rows)
        if self.depth == 24:
            rows = [_mix(row[0:3 * width:3], row[1:3 * width:3], row[2:3 * width:3]) for row in rows]
        elif self.depth == 16:
            pixels = [struct.unpack(f"<{width}H", row[:2 * width]) for row in rows]
            five = bytes(value << 3 | value >> 2 for value in range(32))
            rows = [_mix(*(bytes(five[pixel >> shift & 31] for pixel in row) for shift in (0, 5, 10))) for row in pixels]
        else:
            size = self.depth
            parts = [bytes(value >> shift & (1 << size) - 1 for shift in range(8 - size, -1, -size)) for value in range(256)]
            colors = (self.palette or BLACK_AND_WHITE).ljust(1024, b"\0")
            planes = [colors[plane:1024:4] for plane in range(3)]
            rows = [b"".join(map(parts.__getitem__, row))[:width] for row in rows]
            rows = [_mix(*map(row.translate, planes)) for row in rows]
        return Bitmap(width, self.height, 32, rows)


class Resources:
    """Resource lookups in the sample's own image, read from memory because a stub may have decoded it."""

    def _init_resources(self):
        self.bitmaps, self.selected = {}, {}  # Bitmaps by handle, and the handles that device contexts draw on.

    def _resource_directory(self):
        optional = self.base + self._u32(self.base + 0x3C) + 24
        rva = self._u32(optional + (112 if self.PTR == 8 else 96) + 16)
        return self.base + rva if 0 < rva < self.size else 0

    def _resource_child(self, root, directory, wanted):
        """Offset of the entry named or numbered wanted, or of the first entry when wanted is None."""
        named, numbered = struct.unpack("<HH", self.mu.mem_read(directory + 12, 4))
        for index in range(min(named + numbered, 4096)):
            label, target = struct.unpack("<II", self.mu.mem_read(directory + 16 + 8 * index, 8))
            if label >> 31:
                at = root + (label & 0x7FFFFFFF)
                size = struct.unpack("<H", self.mu.mem_read(at, 2))[0]
                label = self._bytes(at + 2, 2 * size).decode("utf-16le", "replace").casefold()
            if wanted is None or label == wanted:
                return root + (target & 0x7FFFFFFF)
        return 0

    def _find_resource_entry(self, module, kind, name, wide, language=0):
        def key(value):
            if value < 0x10000:
                return value
            text = self._text(value, wide, 256)
            return int(text[1:]) if re.fullmatch(r"#\d{1,5}", text) else text.casefold()

        root = self._resource_directory() if module in (0, self.base) else 0
        if not root:
            return self.win32.fail(1812)
        types = self._resource_child(root, root, key(kind))
        if not types:
            return self.win32.fail(1813)
        names = self._resource_child(root, types, key(name))
        if not names:
            return self.win32.fail(1814)
        return self._resource_child(root, names, language or None) or self.win32.fail(1815)

    def api_FindResource(self, a, wide):
        return self._find_resource_entry(a[0], a[2], a[1], wide)

    def api_FindResourceEx(self, a, wide):
        return self._find_resource_entry(a[0], a[1], a[2], wide, a[3] & 0xFFFF)

    def api_LoadResource(self, a):
        return self.base + self._u32(a[1]) if a[0] in (0, self.base) and a[1] else 0

    def api_LockResource(self, a):
        return a[0]

    def api_SizeofResource(self, a):
        return self._u32(a[1] + 4) if a[1] else 0

    def api_LoadString(self, a, wide):
        """Strings come in groups of 16. Each has its length in front and no zero at the end."""
        entry = self._find_resource_entry(a[0], RT_STRING, (a[1] >> 4 & 0xFFF) + 1, wide)
        if not entry:
            return 0
        at = self.base + self._u32(entry)
        for _ in range(a[1] & 15):
            at += 2 + 2 * struct.unpack("<H", self.mu.mem_read(at, 2))[0]
        size = struct.unpack("<H", self.mu.mem_read(at, 2))[0]
        room = a[3] & DWORD
        if not room:
            if wide:
                self._wp(a[2], at + 2)
            return size if wide else 0
        text = self._bytes(at + 2, 2 * size).decode("utf-16le", "replace")[:room - 1]
        self._store_text(a[2], text, wide)
        return len(text)

    # Bitmaps

    def _new_bitmap(self, bitmap):
        handle = self._handle()
        self.bitmaps[handle] = bitmap
        return handle

    def _header(self, address):
        """Width, height, depth, whether the last row comes first, and where the palette starts and how large it is."""
        size, width, height, _, depth, packing = struct.unpack("<IiiHHI", self.mu.mem_read(address, 20))
        used = self._u32(address + 32)
        if size < 40 or packing not in (0, 3) or depth not in (1, 4, 8, 16, 24, 32) or not 0 < width * abs(height) <= MAX_PIXELS:
            return None
        colors = min(used or 1 << depth, 1 << depth) if depth <= 8 else 3 if packing == 3 and size == 40 else 0
        return width, abs(height), depth, height > 0, address + size, 4 * colors

    def _read_bitmap(self, address):
        """The bitmap whose header, palette and pixels start at address."""
        header = self._header(address)
        if header is None:
            return None
        width, height, depth, bottom_up, palette, colors = header
        stride = _stride(width, depth, 32)
        pixels = self._bytes(palette + colors, stride * height)
        rows = [pixels[start:start + stride] for start in range(0, stride * height, stride)]
        return Bitmap(width, height, depth, rows[::-1] if bottom_up else rows, self._bytes(palette, colors) if depth <= 8 else b"")

    def _stored_picture(self, data):
        """The PICTYPE and the bitmap of a picture file, with empty pixels when it is compressed."""
        if data[:2] == b"BM" and len(data) > 54:
            block = self._heap(len(data))
            if not block:
                return None
            self.mu.mem_write(block, data)
            bitmap = self._read_bitmap(block + 14)
            return bitmap and (1, bitmap)
        width, height = picture_size(data)
        if not 0 < width * height <= MAX_PIXELS:
            return None
        return 3 if data[:2] == b"\0\0" else 1, Bitmap(width, height, 32, [bytes(4 * width)] * height)

    def _section(self, bitmap):
        """Turn a bitmap into a DIB section, whose pixels the program can reach in memory."""
        stride = _stride(bitmap.width, bitmap.depth, 32)
        rows = [row[:stride].ljust(stride, b"\0") for row in bitmap.rows]
        bitmap.address, bitmap.rows = self._allocate(stride * bitmap.height), ()
        if not bitmap.address:
            return self.win32.fail(8)
        self.mu.mem_write(bitmap.address, b"".join(reversed(rows) if bitmap.bottom_up else rows))
        return self._new_bitmap(bitmap)

    def _picture(self, handle):
        """The bitmap of a handle with its pixels as they are now, or None."""
        bitmap = self.bitmaps.get(handle)
        if bitmap is None or not bitmap.address:
            return bitmap
        stride = _stride(bitmap.width, bitmap.depth, 32)
        rows = [self._bytes(bitmap.address + stride * row, stride) for row in range(bitmap.height)]
        return Bitmap(bitmap.width, bitmap.height, bitmap.depth, rows[::-1] if bitmap.bottom_up else rows, bitmap.palette)

    def api_LoadBitmap(self, a, wide):
        return self.api_LoadImage([a[0], a[1], 0, 0, 0, 0], wide)

    def api_LoadImage(self, a, wide):
        if a[2] & DWORD:
            return self._handle()  # An icon or a cursor
        entry = self._find_resource_entry(a[0], RT_BITMAP, a[1], wide)
        bitmap = self._read_bitmap(self.base + self._u32(entry)) if entry else None
        if bitmap is None:
            return self.win32.fail(1814)
        if a[5] & LR_CREATEDIBSECTION:
            bitmap.bottom_up = True
            return self._section(bitmap)
        return self._new_bitmap(bitmap.in_color())

    def api_CreateBitmap(self, a):
        width, height, depth = a[0] & DWORD, a[1] & DWORD, (a[2] & 0xFF) * (a[3] & 0xFF)
        if depth not in (1, 4, 8, 16, 24, 32) or not 0 < width * height <= MAX_PIXELS:
            return self.win32.fail(87)
        stride = _stride(width, depth, 16)
        pixels = self._bytes(a[4], stride * height) if a[4] else bytes(stride * height)
        return self._new_bitmap(Bitmap(width, height, depth, [pixels[start:start + stride] for start in range(0, len(pixels), stride)]))

    def api_CreateDIBSection(self, a):
        header = self._header(a[1])
        if header is None:
            return self.win32.fail(87)
        width, height, depth, bottom_up, palette, colors = header
        handle = self._section(Bitmap(width, height, depth, [b""] * height, self._bytes(palette, colors), bottom_up=bottom_up))
        if a[3]:
            self._wp(a[3], self.bitmaps[handle].address if handle else 0)
        return handle

    def api_GetObject(self, a, wide):
        """The BITMAP structure. Other objects are described by zeros."""
        bitmap = self.bitmaps.get(a[0])
        size = 24 if self.PTR == 4 else 32
        if bitmap is None:
            size = min(a[1] & DWORD, 92)
            if a[2]:
                self.mu.mem_write(a[2], bytes(size))
        elif a[2]:
            if a[1] & DWORD < size:
                return 0
            stride = _stride(bitmap.width, bitmap.depth, 32 if bitmap.address else 16)
            self.mu.mem_write(a[2], struct.pack("<iiiiHH", 0, bitmap.width, bitmap.height, stride, 1, bitmap.depth).ljust(size, b"\0"))
            self._wp(a[2] + size - self.PTR, bitmap.address)
        return size

    def api_GetBitmapBits(self, a):
        bitmap = self._picture(a[0])
        if bitmap is None:
            return self.win32.fail(6)
        stride = _stride(bitmap.width, bitmap.depth, 16)
        size = stride * bitmap.height
        if a[2]:
            size = min(size, a[1] & DWORD)
            self.mu.mem_write(a[2], b"".join(row[:stride] for row in bitmap.rows)[:size])
        return size

    def api_GetDIBits(self, a):
        bitmap, info = self._picture(a[1]), a[5]
        if bitmap is None or self._u32(info) < 40:
            return self.win32.fail(87)
        if not a[4]:
            size = _stride(bitmap.width, bitmap.depth, 32) * bitmap.height
            self.mu.mem_write(info + 4, struct.pack("<iiHHII", bitmap.width, bitmap.height, 1, bitmap.depth, 0, size) + bytes(16))
            return bitmap.height
        header = self._header(info)
        if header is None or header[2] < 24 and header[2] != bitmap.depth:
            return self.win32.fail(87)
        width, _, depth, bottom_up, _, _ = header
        stride, rows = _stride(width, depth, 32), bitmap.rows
        if depth != bitmap.depth:
            rows = bitmap.in_color().rows
            if depth == 24:
                rows = [bytes(value for index, value in enumerate(row) if index % 4 < 3) for row in rows]
        rows = (rows[::-1] if bottom_up else rows)[a[2] & DWORD:][:a[3] & DWORD]
        self.mu.mem_write(a[4], b"".join(row[:stride].ljust(stride, b"\0") for row in rows))
        return len(rows)

    def api_GetDC(self, a):
        return self._handle()

    api_GetWindowDC = api_CreateCompatibleDC = api_GetDC

    def api_DeleteDC(self, a):
        self.selected.pop(a[0], None)
        return 1

    def api_ReleaseDC(self, a):
        return self.api_DeleteDC(a[1:])

    def api_SelectObject(self, a):
        if a[1] not in self.bitmaps and a[1] != FIRST_BITMAP:
            return 1  # A pen, a brush or a font
        before = self.selected.get(a[0], FIRST_BITMAP)
        self.selected[a[0]] = a[1]
        return before

    def api_GetPixel(self, a):
        bitmap, x, y = self.bitmaps.get(self.selected.get(a[0])), a[1] & DWORD, a[2] & DWORD
        if bitmap is None or x >= bitmap.width or y >= bitmap.height:
            return DWORD
        if bitmap.address:
            stride = _stride(bitmap.width, bitmap.depth, 32)
            row = self._bytes(bitmap.address + stride * (bitmap.height - 1 - y if bitmap.bottom_up else y), stride)
        else:
            row = bitmap.rows[y]
        if bitmap.depth >= 24:
            blue, green, red = row[x * bitmap.depth // 8:][:3]
        else:
            blue, green, red = Bitmap(bitmap.width, 1, bitmap.depth, [row], bitmap.palette).in_color().rows[0][4 * x:][:3]
        return red | green << 8 | blue << 16

    def api_DeleteObject(self, a):
        self.bitmaps.pop(a[0], None)
        return 1
