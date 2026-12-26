"""Find executables hidden behind the simple encodings that home-made packers use.

Every PE has runs of zero bytes in its DOS header, so a repeating key shows itself there. That finds
the key without guessing and without running the sample.
"""

import base64
from hashlib import sha256
import lzma
import math
import re
import struct
import time
import zlib

from unpack_carve import PAGE, pe_at
from unpack_unicorn_ext import check_deadline

MAX_KEY = 32
MAX_SCAN = 64 * 1024 * 1024  # The keys are searched in windows of this size.
OVERLAP = 0x2000  # So that a header across the end of a window is still seen whole.
MAX_FOUND = 8  # Different programs. Copies of one do not count.
SEARCH_SECONDS = 10
# Offsets 0x1C to 0x3B of a DOS header are reserved and zero.
ZERO_START, ZERO_END = 0x1C, 0x3C
HEADER = 0x40
COUNTER_RUN = re.compile(rb"\0{30,}")
MAX_TEXT = 2 * MAX_SCAN
TEXT_STEP = 0x10000
NOT_BASE64 = re.compile(rb"[^A-Za-z0-9+/\r\n]")
NOT_HEX = re.compile(rb"[^A-Fa-f0-9\r\n]")


class Budget:
    """Time and bytes that the searches of one file share, so that a crafted file cannot keep them busy."""

    def __init__(self, size=4 * MAX_SCAN, seconds=SEARCH_SECONDS):
        self.left, self.seconds, self.exhausted = size, seconds, False
        self.full = False  # Whether a search stopped because it had found enough.
        self.deadline = math.inf  # Set while a search runs.

    def spend(self, size=0):
        """Take size bytes. Returns False once the budget is used up."""
        self.left -= size
        self.exhausted = self.exhausted or self.left < 0 or time.monotonic() > self.deadline
        return not self.exhausted

    def timed(self, search):
        """Run a search. Its own time counts against the budget, and the time its caller takes between results does not."""
        while True:
            started = time.monotonic()
            self.deadline = started + self.seconds
            try:
                item = next(search, None)
            finally:
                self.seconds -= time.monotonic() - started
                self.deadline = math.inf
            if item is None:
                return
            yield item


def once(found):
    """What a search found, without further copies of one program."""
    seen = set()
    for item in found:
        digest = sha256(item[1]).digest()
        if digest not in seen:
            seen.add(digest)
            yield item


def _distances():
    """Distances inside the zero run that cover every key length, longest keys included."""
    covered, distances = set(), []
    wanted = set(range(1, MAX_KEY + 1))
    while wanted - covered:
        best = max(range(ZERO_START, ZERO_END - 1),
                   key=lambda d: (len({k for k in wanted - covered if d % k == 0}), -d))
        covered |= {k for k in wanted if best % k == 0}
        distances.append(best)
    return distances


DISTANCES = _distances()


def _integers(data):
    size = len(data)
    high = int.from_bytes(b"\x80" * size, "little")
    return int.from_bytes(data, "little"), high


def _subtract(x, y, high):
    """Subtract every byte of y from the same byte of x without borrowing between bytes."""
    return ((x | high) - (y & ~high)) ^ ((x ^ ~y) & high)


def apply_key(data, key, operation):
    """Undo a repeating key. The operation is how the packer encoded the data."""
    size = len(data)
    stream = (key * (size // len(key) + 1))[:size]
    if operation == "xor":
        return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(size, "little")
    value, high = _integers(data)
    return _subtract(value, int.from_bytes(stream, "little"), high).to_bytes(size, "little")


def _valid_header(data, position, stream, operation):
    head = apply_key(data[position:position + HEADER], stream[:HEADER], operation)
    if head[:2] != b"MZ":
        return False
    nt = struct.unpack_from("<I", head, 0x3C)[0]
    if not HEADER <= nt <= 0x1000 or position + nt + 4 > len(data):
        return False
    key = stream[nt:nt + 4]
    return apply_key(data[position + nt:position + nt + 4], key, operation) == b"PE\0\0"


def _repeating(data, position, distance):
    """Keys that explain the zero run at this header, shortest first."""
    run = data[position + ZERO_START:position + ZERO_END]
    for length in range(1, MAX_KEY + 1):
        if distance % length or run[length:] != run[:-length]:
            continue
        shift = -ZERO_START % length
        key = run[shift:shift + length]
        if len(key) < length:
            key = (run[:length] * 2)[shift:shift + length]
        if any(key):
            yield key


def find_encoded(data, limit=MAX_FOUND, budget=None):
    """Yield (offset, file bytes, method, key) for each PE hidden behind a repeating or counting key."""
    budget = budget or Budget()
    return budget.timed(_find_encoded(data, limit, budget))


def _find_encoded(data, limit, budget):
    size = len(data)
    found, programs = set(), set()

    def attempt(position, stream, operation, method, key):
        repeated = stream * (0x1100 // len(stream) + 1)
        if position in found or not _valid_header(data, position, repeated, operation):
            return None
        if not budget.spend(min(size - position, MAX_SCAN)):
            return None
        result = pe_at(apply_key(data[position:position + MAX_SCAN], stream, operation))
        if result is None:
            return None
        found.add(position)
        programs.add(sha256(result[0]).digest())
        return position, result[0], method, key

    def search(base):
        """Look for the headers that start in the window at base."""
        window = data[base:base + MAX_SCAN + OVERLAP]
        length = len(window)
        value, high = _integers(window)
        for distance in DISTANCES:
            shifted = value >> (8 * distance)
            for operation in ("xor", "add"):
                mixed = value ^ shifted if operation == "xor" else _subtract(value, shifted, high)
                mixed = mixed.to_bytes(length + 1, "little")[:length]
                position = mixed.find(b"MZ")
                while position >= 0 and base + position <= size - 0x200 and budget.spend():
                    for key in _repeating(data, base + position, distance):
                        result = attempt(base + position, key, operation, f"repeating {operation.upper()} key", key)
                        if result:
                            yield result
                            if len(programs) >= limit:
                                return
                            break
                    position = mixed.find(b"MZ", position + 1)

        # A key that counts up or down leaves a run whose steps are all equal.
        steps = _subtract(value >> 8, value, high) & ((1 << 8 * (length - 1)) - 1)
        flat = _subtract(steps >> 8, steps, high).to_bytes(length + 1, "little")[:length]
        for match in COUNTER_RUN.finditer(flat):
            step = (window[match.start() + 1] - window[match.start()]) & 0xFF
            # The run can start early when the byte before the reserved field happens to be zero as well.
            for start in range(match.start(), match.end() - 29) if step else ():
                if not budget.spend():
                    return
                position = base + start - ZERO_START
                if position < 0 or position > size - 0x200:
                    continue
                first = window[start] - ZERO_START * step
                stream = bytes((first + i * step) & 0xFF for i in range(256))
                for operation in ("xor", "add"):
                    result = attempt(position, stream, operation, f"{operation.upper()} with a counting key",
                                     bytes((stream[0], step)))
                    if result:
                        yield result
                        if len(programs) >= limit:
                            return

    for base in range(0, size if size >= 0x200 else 0, MAX_SCAN):
        if len(programs) >= limit or not budget.spend():
            break
        yield from search(base)
    budget.full = budget.full or len(programs) >= limit


def _starts_pe(head):
    """Whether the first bytes of decoded data can be a PE, before all of it is decoded."""
    if head[:2] != b"MZ" or len(head) < HEADER:
        return False
    nt = struct.unpack_from("<I", head, 0x3C)[0]
    return 4 <= nt <= 0x1000 and (nt + 4 > len(head) or head[nt:nt + 4] == b"PE\0\0")


def _compressed(data, position, budget, factory):
    head = factory().decompress(data[position:position + 0x2000], 0x1100)
    if not _starts_pe(head):
        return b""
    decoder = factory()
    limit = min(budget.left, MAX_SCAN)
    source = memoryview(data)[position:position + budget.left]
    plain = decoder.decompress(source, limit + 1)
    return plain if decoder.eof and len(plain) <= limit else b""


def _inflated(data, position, budget):
    return _compressed(data, position, budget, lambda: zlib.decompressobj(zlib.MAX_WBITS | 32))


def _unlzma(data, position, budget):
    return _compressed(data, position, budget, lambda: lzma.LZMADecompressor(memlimit=128 * 1024 * 1024))


def _expanded(data, position, budget):
    first = 2 + (struct.unpack_from("<H", data, position)[0] & 0xFFF) + 1
    if not _starts_pe(lznt1(data[position:position + first], PAGE)):
        return b""
    limit = min(MAX_SCAN, budget.left)
    plain = lznt1(memoryview(data)[position:position + budget.left], limit + 1, budget.deadline, first_stream=True)
    return plain if len(plain) <= limit else b""


def _text_run(data, start, wide, letters):
    """The bytes of encoded text from start on, without line breaks. wide text has a zero after each letter."""
    step = 2 if wide else 1
    out, position, last = bytearray(), start, min(len(data), start + step * MAX_TEXT)
    while position < last:
        piece = data[position:min(position + TEXT_STEP, last)]
        if wide:
            if any(piece[1::2]):
                piece = piece[:2 * next(i for i, value in enumerate(piece[1::2]) if value)]
            piece = piece[::2]
        stop = letters.search(piece)
        out += piece[:stop.start()] if stop else piece
        if stop or step * len(piece) < TEXT_STEP:
            break
        position += TEXT_STEP
    return bytes(out).translate(None, b"\r\n")


def _text_bytes(data, match, budget, base):
    wide = data[match.start() + 1] == 0
    letters = NOT_HEX if base == 16 else NOT_BASE64
    head = _text_run(data[match.start():match.start() + 0x400], 0, wide, letters)
    if not _starts_pe(bytes.fromhex(head[:len(head) & ~1].decode("ascii")) if base == 16 else
                      base64.b64decode(head[:len(head) & ~3])):
        return b""
    text = _text_run(data, match.start(), wide, letters)
    budget.spend(len(text))
    if base == 16:
        return bytes.fromhex(text[:len(text) & ~1].decode("ascii"))
    text = text[:-1] if len(text) % 4 == 1 else text
    return base64.b64decode(text + b"=" * (-len(text) % 4))


LZMA_DICTIONARIES = b"|".join(re.escape(struct.pack("<I", n * 1024)) for n in sorted({
    size for power in range(6, 18) for size in (1 << power, 3 << (power - 1)) if size <= 128 * 1024
}))
PACKED_FORMS = (
    # A raw LZNT1 chunk, or a compressed chunk whose first two bytes are literals.
    ("LZNT1", re.compile(rb".(?:[\x30-\x3f]|[\xb0-\xbf][" +
                         b"".join(b"\\x%02x" % flags for flags in range(0, 256, 4)) + rb"])MZ", re.S),
     lambda data, match, budget: _expanded(data, match.start(), budget)),
    ("zlib", re.compile(rb"\x78[\x01\x5e\x9c\xda]"), lambda data, match, budget: _inflated(data, match.start(), budget)),
    ("gzip", re.compile(rb"\x1f\x8b\x08[\0-\x1f]"), lambda data, match, budget: _inflated(data, match.start(), budget)),
    ("XZ", re.compile(rb"\xfd7zXZ\0"), lambda data, match, budget: _unlzma(data, match.start(), budget)),
    ("LZMA", re.compile(rb"\x5d(?:" + LZMA_DICTIONARIES + rb")(?:\xff{8}|.{4}\0{4})\0", re.S),
     lambda data, match, budget: _unlzma(data, match.start(), budget)),
    ("Base64 text", re.compile(rb"TV[o-r][A-Za-z0-9+/]|T\0V\0[o-r]\0[A-Za-z0-9+/]\0"),
     lambda data, match, budget: _text_bytes(data, match, budget, 64)),
    ("hexadecimal text", re.compile(rb"4[dD]5[aA]|4\0[dD]\0005\0[aA]\0"),
     lambda data, match, budget: _text_bytes(data, match, budget, 16)),
)


def find_packed(data, limit=MAX_FOUND, budget=None):
    """Yield (offset, file bytes, method) for each PE stored compressed or as text."""
    budget = budget or Budget()
    return budget.timed(_find_packed(data, limit, budget))


def _find_packed(data, limit, budget):
    programs = set()
    for method, pattern, decode in PACKED_FORMS:
        for match in pattern.finditer(data):
            if not budget.spend():
                return
            try:
                plain = decode(data, match, budget)
                if not budget.spend(len(plain)):
                    return
                result = pe_at(plain)
            except (ValueError, zlib.error, lzma.LZMAError):  # Most matches are coincidences.
                continue
            if result is not None:
                program = plain if result[2] == "file" else result[0]
                yield match.start(), program, method
                programs.add(sha256(program).digest())
                if len(programs) >= limit:
                    budget.full = True
                    return


def lznt1(data, limit, deadline=None, first_stream=False):
    """Decompress LZNT1, the format of RtlDecompressBuffer. Stops after limit bytes and does not look at what follows.

    Raises ValueError when the data is damaged before that.
    """
    out = bytearray()
    position = 0
    while position + 2 <= len(data) and len(out) < limit:
        header = struct.unpack_from("<H", data, position)[0]
        if not header:
            break
        check_deadline()
        if deadline is not None and time.monotonic() > deadline:
            raise ValueError("LZNT1 decompression ran out of time")
        if header >> 12 & 7 != 3:
            raise ValueError("Invalid LZNT1 chunk")
        position += 2
        end = position + (header & 0xFFF) + 1
        if end > len(data):
            raise ValueError("Truncated LZNT1 chunk")
        base = len(out)
        if not header & 0x8000:
            out += data[position:end]
            position = end
        while position < end and len(out) < limit:
            flags = data[position]
            position += 1
            if not flags and position + 8 <= end:
                out += data[position:position + 8]
                position += 8
                continue
            for bit in range(8):
                if position >= end or len(out) >= limit:
                    break
                if not flags >> bit & 1:
                    out.append(data[position])
                    position += 1
                    continue
                if position + 2 > end:
                    raise ValueError("Truncated LZNT1 match")
                token = struct.unpack_from("<H", data, position)[0]
                position += 2
                written = len(out) - base
                if not 0 < written < PAGE:  # A chunk holds one page, and its first byte has nothing to refer to.
                    raise ValueError("Invalid LZNT1 match")
                shift = 12
                while written - 1 >> 16 - shift:
                    shift -= 1
                length, distance = (token & (1 << shift) - 1) + 3, (token >> shift) + 1
                if distance > written:
                    raise ValueError("Invalid LZNT1 match")
                _repeat(out, distance, length)
        if len(out) - base > PAGE:
            raise ValueError("LZNT1 chunk exceeds one page")
        if first_stream and len(out) - base < PAGE:
            break
    return bytes(out[:limit])


def _repeat(out, distance, length):
    """Append length bytes that start distance bytes before the end, and that may run into themselves."""
    start = len(out) - distance
    if start < 0:
        raise ValueError("A match refers to data before the start")
    piece = out[start:start + length]
    out += (piece * (length // distance + 1))[:length] if distance < length else piece


class _Input:
    """Little-endian numbers from data, with ValueError at its end."""

    def __init__(self, data):
        self.data, self.position = data, 0

    def take(self, size):
        self.position += size
        if self.position > len(self.data):
            raise ValueError("Truncated compressed data")
        return int.from_bytes(self.data[self.position - size:self.position], "little")

    def rest_of_length(self, known):
        """What follows when the length of a match does not fit the bits it has. known is the part they hold."""
        length = self.take(1)
        if length < 255:
            return known + length
        length = self.take(2) or self.take(4)
        if length < known:
            raise ValueError("Invalid length of a match")
        return length


def xpress(data, limit):
    """Decompress plain LZ77 of MS-XCA, format 3 of RtlDecompressBuffer. Stops after limit bytes."""
    source, out = _Input(data), bytearray()
    flags = count = 0
    shared = None  # The byte whose upper half holds the length of the next long match.
    while len(out) < limit:
        if not count:
            check_deadline()
            flags, count = source.take(4), 32
        count -= 1
        if source.position == len(data):
            break
        if not flags >> count & 1:
            out.append(source.take(1))
            continue
        token = source.take(2)
        length = token & 7
        if length == 7:
            if shared is None:
                shared = source.take(1)
                length += shared & 15
            else:
                length += shared >> 4
                shared = None
            if length == 22:
                length = source.rest_of_length(22)
        _repeat(out, (token >> 3) + 1, min(length + 3, limit - len(out)))
    return bytes(out[:limit])


def xpress_huffman(data, limit):
    """Decompress LZ77 with Huffman codes of MS-XCA, format 4 of RtlDecompressBufferEx. Stops after limit bytes."""
    source, out = _Input(data), bytearray()
    bits = extra = 0

    def drop(count):
        nonlocal bits, extra
        bits, extra = bits << count & 0xFFFFFFFF, extra - count
        if extra < 0:
            bits, extra = bits | source.take(2) << -extra, extra + 16

    while len(out) < limit and source.position < len(data):
        check_deadline()
        # Each block of 64 KiB starts with the code lengths of its 512 symbols.
        sizes = [size for pair in source.take(256).to_bytes(256, "little") for size in (pair & 15, pair >> 4)]
        codes = sorted((size, symbol) for symbol, size in enumerate(sizes) if size)
        table = [code for code in codes for _ in range(1 << 15 - code[0])]
        if len(table) != 1 << 15:
            raise ValueError("Invalid Huffman codes")
        bits, extra = source.take(2) << 16 | source.take(2), 16
        end = min(len(out) + 0x10000, limit)
        while len(out) < end:
            size, symbol = table[bits >> 17]
            drop(size)
            if symbol < 256:
                out.append(symbol)
                continue
            if symbol == 256 and source.position >= len(data):
                return bytes(out)
            length, size = symbol & 15, symbol - 256 >> 4
            if length == 15:
                length = source.rest_of_length(15)
            distance = (1 << size) + (bits >> 32 - size)
            drop(size)
            _repeat(out, distance, min(length + 3, limit - len(out)))
    return bytes(out[:limit])
