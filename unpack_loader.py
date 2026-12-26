"""What home-made loaders rely on, shared by the 32-bit and 64-bit emulators.

A loader decodes its payload, then maps it, writes it to disk or moves it into another process. The
mixins below model the C runtime, the decoders and those last steps closely enough to see the payload.
A host class provides guest memory (mu, _rp, _wp, _u32, _w32), _heap, _allocate, _handle, _text,
_store_text, _parameter, _quit, _module_address, win32, log and objects.
"""

import base64
from fnmatch import fnmatchcase
import hashlib
import ipaddress
import json
import ntpath
import re
import struct
import uuid

from unpack_carve import changes_since_loading, find_pes, image_identity, load_image, pe_at, preferred_base, program_start
from unpack_decode import lznt1, xpress, xpress_huffman
from unpack_desktop import FIRST_THREAD, MAX_VALUES, REGISTRY, SYSTEM_PROGRAMS, VM_NAMES, WINDOWS_FILES
from unpack_formats import FormatError
from unpack_memory import Block, GRANULARITY, PAGE, RELEASE, SectionPages
from unpack_oep import dll_export_rva
from unpack_pipes import Pipes, PREFIX
from unpack_start import RUN_RANK, split_command_line, with_program, WRITTEN_TO
from unpack_system import character_type
from unpack_triage import parse_tls_callbacks
from unpack_unicorn_ext import _read_text, check_deadline, guest_chunks
from unpack_waits import MAX_MUTEXES_LISTED
import unpack_win32io
from unpack_wincrypt import Aes, Rc4, crypt_guest, hash_guest

DWORD = 0xFFFFFFFF
STUB_BASE = 0x400000
SCRIPT_BYTES = {"assembly-bytes": ("assembly that a script loads", "assembly.dll"),
                "hosted-assembly": (".NET assembly that the program loads itself", "assembly.exe"),
                "marshal-copy-bytes": ("code that a script puts into memory", "script-memory.bin")}
MAX_CHILD_MEMORY = 96 * 1024 * 1024
MIN_WRITTEN_CODE = 32  # Changed bytes of a program image.
SAME_START = 16  # Bytes at the start of new code that may equal the code it replaces.
MAX_CAPTURED = 24
MAX_LOCAL_DLLS, MAX_LOCAL_IMAGES = 8, 64 << 20
MAX_REGISTRY_STATE = 1 << 20
MAX_NAMED_MAPS, MAX_NAMED_MAP_BYTES = 16, 32 << 20
MAX_MAPPING_STATE = 256 << 10
MAX_SUSPENDED_STATE = 4 << 20
KNOWN_DLLS = {"ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll", "advapi32.dll",
              "combase.dll", "ole32.dll", "oleaut32.dll", "rpcrt4.dll", "msvcrt.dll", "sechost.dll"}
SEC_IMAGE = 0x1000000
MAX_DECOMPRESSED = 64 * 1024 * 1024
MAX_COMMANDS = 32
MAX_FILES_LISTED = MAX_UNFOLLOWED_LISTED = 64
MAX_LINES_LISTED = 40
HOSTS_FILE = unpack_win32io.SYSTEM_DIR.casefold() + "\\drivers\\etc\\hosts"
HOSTS = (b"# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# localhost name resolution is handled within DNS itself.\r\n"
         b"#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n")
MAX_WORDS = 64  # On one command line.
PROCESS_PARAMETERS = {4: 0x38, 8: 0x60}  # Where ImagePathName is, with CommandLine behind it.
CURRENT_DIRECTORY = {4: 0x24, 8: 0x38}
PROCESS_STATUS = {2: 0xC0000034, 193: 0xC000007B, 267: 0xC000003A, 8: 0xC0000017}
MAX_TEXT = 1 << 20
RUNTIME_DLLS = ("msvcr", "ucrtbase", "vcruntime", "api-ms-win-crt", "msvcp", "crtdll", "ntdll")
UUID_TEXT = re.compile(r"\{?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}?")
IPV4_TEXT = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
IPV6_TEXT = re.compile(r"[0-9a-fA-F:.]+")
MAC_TEXT = re.compile(r"[0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5}")
# _spawnl, _wexecvp and the rest: whether it comes back, and how it takes the arguments.
RUN_PROGRAM = re.compile(r"_?(w?)(spawn|exec)([lv])(p?)(e?)")
CHARACTER_TEST = re.compile(r"_?isw?(upper|lower|digit|space|punct|cntrl|xdigit|alpha|alnum|graph|print)(?:_l)?")
CHARACTER_KINDS = {"upper": 1, "lower": 2, "digit": 4, "space": 8, "punct": 16, "cntrl": 32, "xdigit": 128, "alpha": 0x100,
                   "alnum": 0x104, "graph": 0x114, "print": 0x114}
SCAN = re.compile(r"%(\*?)(\d*)(hh|h|ll|l|I64|I32|w|j|z|t)?([a-zA-Z%]|\[\^?\]?[^\]]*\])|(\s+)|([^%\s])")
SCANNED = {"d": r"[-+]?\d+", "u": r"[-+]?\d+", "i": r"[-+]?(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9]\d*)", "x": r"[-+]?(?:0[xX])?[0-9a-fA-F]+",
           "o": r"[-+]?[0-7]+", "f": r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?", "s": r"\S+", "c": r"(?s:.)"}
FORMAT = re.compile(r"%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d+))?(hh|h|ll|l|I64|I32|I|j|z|t|w)?([a-zA-Z%])")


def _scanset(kind):
    """The regular expression for a %[...] conversion. The Microsoft runtime reads a reversed range such as a-Z as Z-a."""
    negated = kind.startswith("[^")
    members, parts, index = kind[1 + negated:-1], [], 0
    while index < len(members):
        if index + 2 < len(members) and members[index + 1] == "-":
            low, high = sorted(members[index:index + 3:2])
            parts.append(f"{re.escape(low)}-{re.escape(high)}")
            index += 3
        else:
            parts.append(re.escape(members[index]))
            index += 1
    return f"[{'^' * negated}{''.join(parts)}]+"


class CRuntime:
    """C runtime functions as exported by msvcrt.dll, ucrtbase.dll and the api-ms-win-crt sets."""

    crt_statics = None

    # Startup and locale calls whose only visible effect is a zero result.
    CRT_ZERO = frozenset((
        "_cexit", "_c_exit", "__set_app_type", "_set_app_type", "_amsg_exit",
        "signal", "__setusermatherr", "_controlfp", "_controlfp_s", "_control87", "_fpreset", "_lock", "_unlock",
        "_lock_file", "_unlock_file", "_lock_locales", "_unlock_locales",
        "_configthreadlocale", "_configure_narrow_argv", "_configure_wide_argv", "_initialize_narrow_environment",
        "_initialize_wide_environment", "_crt_atexit", "_crt_at_quick_exit", "atexit", "_register_onexit_function",
        "_initialize_onexit_table", "_execute_onexit_table", "_register_thread_local_exe_atexit_callback",
        "_set_new_mode", "_set_fmode", "_set_invalid_parameter_handler", "_set_thread_local_invalid_parameter_handler",
        "___lc_codepage_func", "_seh_filter_exe", "_seh_filter_dll", "_XcptFilter",
        "setvbuf", "setbuf", "fflush", "setlocale", "_setmode", "_flushall",
        "_invalid_parameter_noinfo", "_purecall", "??3@YAXPAX@Z", "??3@YAXPEAX@Z", "??_V@YAXPAX@Z",
        "??_V@YAXPEAX@Z", "??3@YAXPAXI@Z", "??3@YAXPEAX_K@Z", "_set_error_mode", "clock"))

    def _init_runtime(self):
        self.streams = {}
        self.random = 1
        self.crt_statics = {}
        self.token = 0

    def crt(self, dll, name, a):
        """Return a C runtime result, or None when the function is not modeled."""
        if not dll.lower().startswith(RUNTIME_DLLS) and not name.startswith(("wsprintf", "wvsprintf")):
            return None
        if name.startswith(("??2@", "??_U@")):  # operator new and new[]
            return self.crt_malloc(a)
        if name in self.CRT_ZERO:
            return 0
        method = getattr(self, "crt_" + name.lstrip("_"), None)
        if method is not None:
            return method(a)
        runs = RUN_PROGRAM.fullmatch(name)
        if runs:
            return self._run_program(a, name, runs)
        tested = CHARACTER_TEST.fullmatch(name)
        if tested:
            char = chr(a[0] & 0xFFFF)
            return character_type(char) & CHARACTER_KINDS[tested[1]] or int(tested[1] == "print" and char == " ")
        wide = name.startswith(("wcs", "_wcs", "tow", "_wto"))
        generic = getattr(self, "text_" + re.sub(r"^_?(str|wcs|wto|mbs|tow|ato|to)", "", name), None)
        if generic is not None and name.lstrip("_").startswith(("str", "wcs", "mbs")):
            return generic(a, wide)
        return None

    # Memory

    def crt_malloc(self, a):
        return self._heap(a[0])

    def crt_calloc(self, a):
        return self._heap(a[0] * a[1])

    def crt_realloc(self, a):
        if not a[0]:
            return self._heap(a[1])
        if 0 < a[1] < self._block_size(a[0], 0):
            self._last_contents(a[0], self._block_size(a[0], 0))
        moved = self._grow(a[0], a[1]) if a[1] else 0
        if moved and moved != a[0] or not a[1]:
            self._free_heap(a[0])
        return moved

    def crt_free(self, a):
        self._free_heap(a[0])
        return 0

    crt_free_base = crt_free

    def crt_aligned_malloc(self, a):
        block = self._heap(a[0] + a[1])
        if not block:
            return 0
        aligned = block + -block % max(a[1], 1)
        if aligned != block:
            self.aligned_heap[aligned] = block
            self.blocks[aligned] = a[0], a[0]
        return aligned

    def crt_aligned_realloc(self, a):
        moved = self.crt_aligned_malloc(a[1:])
        if moved and a[0]:
            self.crt_memcpy([moved, a[0], min(self._block_size(a[0], 0), a[1])])
            self.crt_free(a)
        return moved

    crt_aligned_free = crt_free
    def crt_msize(self, a):
        return self._block_size(a[0], 0)

    def crt_memcpy(self, a):
        if a[2]:
            self._write_guest_memory(a[0], bytes(self.mu.mem_read(a[1], a[2])))
        return a[0]

    crt_memmove = crt_memcpy

    def crt_memcpy_s(self, a):
        self.crt_memcpy((a[0], a[2], a[3]))
        return 0

    crt_memmove_s = crt_memcpy_s

    def _fill(self, address, value, size):
        """Fill guest memory piece by piece. A size far past the end faults there and costs the host nothing."""
        self._last_contents(address, size)
        piece = bytes([value & 0xFF]) * min(size, 1 << 20)
        for offset in range(0, size, 1 << 20):
            self._write_guest_memory(address + offset, piece[:size - offset], save=False)

    def crt_memset(self, a):
        self._fill(a[0], a[1], a[2])
        return a[0]

    def crt_memcmp(self, a):
        left, right = (bytes(self.mu.mem_read(p, a[2])) if a[2] else b"" for p in a[:2])
        return (left > right) - (left < right)

    def crt_memchr(self, a):
        position = bytes(self.mu.mem_read(a[0], a[2])).find(bytes([a[1] & 0xFF])) if a[2] else -1
        return a[0] + position if position >= 0 else 0

    # Strings. Methods named text_* serve the str and wcs forms of one function.

    def text_len(self, a, wide):
        return len(self._text(a[0], wide, 1 << 20))

    def text_nlen(self, a, wide):
        return min(self.text_len(a, wide), a[1])

    def text_cpy(self, a, wide):
        return self._store_text(a[0], self._text(a[1], wide, 1 << 20), wide)

    def text_cat(self, a, wide):
        return self._store_text(a[0], self._text(a[0], wide, 1 << 20) + self._text(a[1], wide, 1 << 20), wide)

    def text_ncpy(self, a, wide):
        text = self._text(a[1], wide, 1 << 20)[:a[2]].encode("utf-16le" if wide else "latin1", "replace")
        if text:
            self.mu.mem_write(a[0], text)
        self._fill(a[0] + len(text), 0, a[2] * (2 if wide else 1) - len(text))
        return a[0]

    def text_ncat(self, a, wide):
        return self._store_text(a[0], self._text(a[0], wide, 1 << 20) + self._text(a[1], wide, 1 << 20)[:a[2]], wide)

    def text_cpy_s(self, a, wide):
        self.text_cpy((a[0], a[2]), wide)
        return 0

    def text_cat_s(self, a, wide):
        self.text_cat((a[0], a[2]), wide)
        return 0

    def text_ncpy_s(self, a, wide):
        self._store_text(a[0], self._text(a[2], wide, 1 << 20)[:a[3]], wide)
        return 0

    def _compare_text(self, a, wide, fold=False, limit=None):
        left, right = (self._text(p, wide, 1 << 20)[:limit] for p in a[:2])
        if fold:
            left, right = left.casefold(), right.casefold()
        return (left > right) - (left < right)

    def text_cmp(self, a, wide):
        return self._compare_text(a, wide)

    def text_ncmp(self, a, wide):
        return self._compare_text(a, wide, limit=a[2])

    def text_icmp(self, a, wide):
        return self._compare_text(a, wide, True)

    def text_nicmp(self, a, wide):
        return self._compare_text(a, wide, True, a[2])

    text_cmpi = text_icmp

    def _found(self, address, position, wide):
        return address + position * (2 if wide else 1) if position >= 0 else 0

    def text_chr(self, a, wide):
        text = self._text(a[0], wide, 1 << 20) + "\0"
        return self._found(a[0], text.find(chr(a[1] & (0xFFFF if wide else 0xFF))), wide)

    def text_rchr(self, a, wide):
        text = self._text(a[0], wide, 1 << 20) + "\0"
        return self._found(a[0], text.rfind(chr(a[1] & (0xFFFF if wide else 0xFF))), wide)

    def text_str(self, a, wide):
        return self._found(a[0], self._text(a[0], wide, 1 << 20).find(self._text(a[1], wide, 1 << 20)), wide)

    def text_dup(self, a, wide):
        text = self._text(a[0], wide, 1 << 20)
        return self._store_text(self.crt_malloc([(len(text) + 1) * (2 if wide else 1)]), text, wide)

    def _change_case(self, a, wide, change):
        self._store_text(a[0], change(self._text(a[0], wide, 1 << 20)), wide)
        return a[0]

    def text_lwr(self, a, wide):
        return self._change_case(a, wide, str.lower)

    def text_upr(self, a, wide):
        return self._change_case(a, wide, str.upper)

    def text_rev(self, a, wide):
        return self._change_case(a, wide, lambda text: text[::-1])

    def _next_token(self, position, marks, wide):
        """Cut the next word out of the text at position. Returns its address, or 0, and where to go on."""
        width, marks = 2 if wide else 1, self._text(marks, wide, 256)
        text = self._text(position, wide, 1 << 20) if position else ""
        skipped = len(text) - len(text.lstrip(marks)) if marks else 0
        if skipped == len(text):
            return 0, position + skipped * width
        end = next((i for i in range(skipped, len(text)) if text[i] in marks), len(text))
        self.mu.mem_write(position + end * width, bytes(width))
        return position + skipped * width, position + min(end + 1, len(text)) * width

    def text_tok(self, a, wide):
        found, self.token = self._next_token(a[0] or self.token, a[1], wide)
        return found

    def text_tok_s(self, a, wide):
        found, following = self._next_token(a[0] or self._rp(a[2]), a[1], wide)
        self._wp(a[2], following)
        return found

    def _span(self, a, wide, wanted):
        """The number of characters before the first one that is, or is not, in the given set."""
        text, letters = self._text(a[0], wide, 1 << 20), self._text(a[1], wide, 1 << 16)
        return next((i for i, char in enumerate(text) if (char in letters) == wanted), len(text))

    def text_spn(self, a, wide):
        return self._span(a, wide, False)

    def text_cspn(self, a, wide):
        return self._span(a, wide, True)

    def text_pbrk(self, a, wide):
        found = a[0] + self._span(a, wide, True) * (2 if wide else 1)
        return found if self._text(found, wide, 1) else 0

    def crt_mbstowcs(self, a):
        text = self._text(a[1], False, 1 << 20)
        if a[0]:
            self.mu.mem_write(a[0], (text + "\0").encode("utf-16le")[:a[2] * 2])
        return min(len(text), a[2]) if a[0] else len(text)

    def crt_mbrtowc(self, a):
        if not a[1] or not a[2]:
            return -2 if a[1] else 0
        char = self._bytes(a[1], 1)
        if a[0]:
            self.mu.mem_write(a[0], char + b"\0")
        return 1 if char[0] else 0

    def crt_mb_cur_max_func(self, a):
        return 1

    def crt_wcstombs(self, a):
        text = self._text(a[1], True, 1 << 20)
        if a[0]:
            self.mu.mem_write(a[0], (text + "\0").encode("latin1", "replace")[:a[2]])
        return min(len(text), a[2]) if a[0] else len(text)

    def _number_text(self, a, wide):
        value, base = a[0] & DWORD, min(max(a[2] & 0xFF, 2), 36)
        negative = base == 10 and value >> 31
        value = (1 << 32) - value if negative else value
        digits = ""
        while value or not digits:
            value, digit = divmod(value, base)
            digits = "0123456789abcdefghijklmnopqrstuvwxyz"[digit] + digits
        return self._store_text(a[1], "-" * negative + digits, wide)

    def crt_itoa(self, a):
        return self._number_text(a, False)

    crt_ltoa = crt_itoa

    def crt_itow(self, a):
        return self._number_text(a, True)

    crt_ltow = crt_itow

    def _number(self, a, wide, base):
        text = self._text(a[0], wide, 128)
        digits = {16: r"\s*([-+]?)(?:0[xX])?([0-9a-fA-F]+)", 8: r"\s*([-+]?)([0-7]+)"}.get(base, r"\s*([-+]?)(\d+)")
        found = re.match(digits, text)
        if len(a) > 2 and a[1]:
            self._wp(a[1], a[0] + (found.end() if found else 0) * (2 if wide else 1))
        return int(found[1] + found[2], base) if found else 0

    def text_tol(self, a, wide):
        base = a[2] & 0xFF
        if not base:
            start = re.match(r"\s*[-+]?(0[xX]?)?", self._text(a[0], wide, 128))[1] or ""
            base = {0: 10, 1: 8, 2: 16}[len(start)]
        return self._number(a, wide, base)

    text_toul = text_toll = text_toull = text_toi64 = text_toui64 = text_tol

    def crt_atoi(self, a):
        return self._number(a[:1], False, 10)

    crt_atol = crt_atoi

    def crt_wtoi(self, a):
        return self._number(a[:1], True, 10)

    def crt_tolower(self, a):
        return a[0] | 0x20 if 65 <= a[0] <= 90 else a[0]

    def crt_toupper(self, a):
        return a[0] & ~0x20 if 97 <= a[0] <= 122 else a[0]

    def crt_isalnum(self, a):
        return 1 if chr(a[0] & 0xFF).isalnum() else 0

    # Formatted text

    def _format(self, address, wide, fetch):
        """Expand a printf format. fetch(size) returns the next argument, size bytes long."""
        room = MAX_TEXT

        def expand(match):
            nonlocal room
            if room <= 0:
                return ""
            flags, width, precision, size, kind = match.groups()
            if kind == "%":
                return "%"
            if width == "*":
                width = fetch(4)
                if width >> 31:  # A negative width asks for left alignment.
                    flags, width = flags + "-", (1 << 32) - width
            if precision == "*":
                precision = fetch(4)
                precision = None if precision >> 31 else precision
            width = min(int(width or 0), room)
            precision = None if precision is None else min(int(precision), room)
            if kind in "sS":
                pointer = fetch(self.PTR)
                is_wide = (kind == "S") != wide if size not in ("l", "w", "h") else size != "h"
                text = self._text(pointer, is_wide, 1 << 16) if pointer else "(null)"
                text = text[:precision]
            elif kind in "cC":
                # A narrow %c takes the low byte of the int, whatever the rest of it holds.
                is_wide = (kind == "C") != wide if size not in ("l", "w", "h") else size != "h"
                text = chr(fetch(4) & (0xFFFF if is_wide else 0xFF))
            elif kind in "feEgGaA":
                value = struct.unpack("<d", struct.pack("<Q", fetch(8)))[0]
                if kind in "aA":
                    text = value.hex().upper() if kind == "A" else value.hex()
                else:
                    text = format(value, f"{'#' if '#' in flags else ''}.{6 if precision is None else precision}{kind}")
            elif kind in "diuxXop":
                bits = 64 if size in ("ll", "I64", "j") or kind == "p" and self.PTR == 8 or (
                    size in ("z", "t", "I") and self.PTR == 8) else {"h": 16, "hh": 8}.get(size, 32)
                value = fetch(8 if bits == 64 else 4) & (1 << bits) - 1
                if kind in "di":
                    value -= (value >> bits - 1) << bits
                digits = {"x": "x", "X": "X", "o": "o", "p": "X"}.get(kind, "d")
                text = format(value, digits)
                if kind == "p":
                    text = text.zfill(self.PTR * 2)
                if precision == 0 and not value:
                    text = ""
                elif precision:
                    text = text.zfill(precision + text.startswith("-"))
                if "#" in flags and kind == "o" and not text.startswith("0"):
                    text = "0" + text
                if "#" in flags and kind in "xX" and value:
                    text = "0" + kind + (text.zfill(width - 2) if "0" in flags and "-" not in flags else text)
            else:
                text = ""
            if kind in "difeEgGaA" and not text.startswith("-"):
                text = ("+" if "+" in flags else " " if " " in flags else "") + text
            if "-" in flags:
                text = text.ljust(width)
            else:
                zeros = "0" in flags and kind not in "sScC" and (precision is None or kind not in "diuxXo")
                text = text.zfill(width) if zeros else text.rjust(width)
            room -= len(text)
            return text
        return FORMAT.sub(expand, self._text(address, wide, 1 << 16))

    def _inline_arguments(self, index):
        """Variable arguments passed directly, starting at an argument index."""
        position = [index]

        def fetch(size):
            value = self._parameter(position[0])
            position[0] += 1
            if size == 8 and self.PTR == 4:
                value |= self._parameter(position[0]) << 32
                position[0] += 1
            return value
        return fetch

    def _listed_arguments(self, address):
        """Variable arguments behind a va_list."""
        position = [address]

        def fetch(size):
            size = max(size, self.PTR)
            value = int.from_bytes(self.mu.mem_read(position[0], size), "little")
            position[0] += size
            return value
        return fetch

    def _print(self, target, room, text, wide):
        if target and (room is None or room):
            self._store_text(target, text if room is None else text[:room - 1], wide)
        return len(text)

    def crt_sprintf(self, a):
        return self._print(a[0], None, self._format(a[1], False, self._inline_arguments(2)), False)

    crt_wsprintfA = crt_sprintf

    def crt_wsprintfW(self, a):
        return self._print(a[0], None, self._format(a[1], True, self._inline_arguments(2)), True)

    crt_swprintf = crt_wsprintfW  # msvcrt's own swprintf takes no room.

    def crt_snprintf(self, a):
        return self._print(a[0], a[1], self._format(a[2], False, self._inline_arguments(3)), False)

    crt_sprintf_s = crt_snprintf

    def crt_snwprintf(self, a):
        return self._print(a[0], a[1], self._format(a[2], True, self._inline_arguments(3)), True)

    crt_swprintf_s = crt_snwprintf

    def crt_vsprintf(self, a):
        return self._print(a[0], None, self._format(a[1], False, self._listed_arguments(a[2])), False)

    crt_wvsprintfA = crt_vsprintf

    def crt_wvsprintfW(self, a):
        return self._print(a[0], None, self._format(a[1], True, self._listed_arguments(a[2])), True)

    crt_vswprintf = crt_wvsprintfW

    def crt_vsnwprintf(self, a):
        return self._print(a[0], a[1], self._format(a[2], True, self._listed_arguments(a[3])), True)

    def crt_vsnprintf(self, a):
        return self._print(a[0], a[1], self._format(a[2], False, self._listed_arguments(a[3])), False)

    crt_vsprintf_s, crt_vswprintf_s = crt_vsnprintf, crt_vsnwprintf

    def _common_print(self, wide):
        # The options argument is 64 bits wide and takes two stack slots in 32-bit code.
        first = 2 if self.PTR == 4 else 1
        target, room, text, _, arguments = (self._parameter(first + i) for i in range(5))
        return self._print(target, room, self._format(text, wide, self._listed_arguments(arguments)), wide)

    def crt_stdio_common_vsprintf(self, a):
        return self._common_print(False)

    crt_stdio_common_vsprintf_s = crt_stdio_common_vsnprintf_s = crt_stdio_common_vsprintf

    def crt_stdio_common_vswprintf(self, a):
        return self._common_print(True)

    crt_stdio_common_vswprintf_s = crt_stdio_common_vswprintf

    # Text taken apart by a format

    def _scan(self, text, picture, wide, fetch, sized=False):
        """sscanf. fetch(size) returns the next argument, and sized means that a room follows each text buffer."""
        position = stored = 0
        for match in SCAN.finditer(picture):
            skipped, width, size, kind, space, literal = match.groups()
            if space or literal or kind[0] not in "c[n":
                position += len(text) - position - len(text[position:].lstrip()) if not literal else 0
            if space:
                continue
            if literal or kind == "%":
                if text[position:position + 1] != (literal or "%"):
                    break
                position += 1
                continue
            if kind == "n":
                self._w32(fetch(self.PTR), position)
                continue
            if position >= len(text):
                return stored or DWORD
            letter = {"X": "x", "p": "x", "e": "f", "g": "f", "E": "f", "G": "f", "S": "s", "C": "c"}.get(kind, kind)
            pattern = _scanset(kind) if letter[0] == "[" else SCANNED.get(letter, "(?!)")
            if letter == "c":
                pattern += "{%d}" % int(width or 1)
            found = re.match(pattern, text[position:position + int(width) if width else None])
            if not found:
                break
            position += found.end()
            if skipped:
                continue
            target = fetch(self.PTR)
            if letter in "sc" or letter[0] == "[":
                is_wide = size in ("l", "w") or size != "h" and (kind in "SC") != wide
                if sized:
                    fetch(4)
                if letter == "c":
                    self.mu.mem_write(target, unpack_win32io._encoded(found[0], is_wide))
                else:
                    self._store_text(target, found[0], is_wide)
            elif letter == "f":
                self.mu.mem_write(target, struct.pack("<d" if size in ("l", "ll") else "<f", float(found[0])))
            else:
                digits = found[0].lower()
                base = {"x": 16, "o": 8, "i": 16 if "x" in digits else 8 if digits.lstrip("+-")[:1] == "0" else 10}.get(letter, 10)
                room = {"hh": 1, "h": 2, "ll": 8, "I64": 8, "j": 8, "z": self.PTR, "t": self.PTR}.get(
                    size, self.PTR if kind == "p" else 4)
                self.mu.mem_write(target, (int(digits, base) & (1 << 8 * room) - 1).to_bytes(room, "little"))
            stored += 1
        return stored

    def crt_sscanf(self, a):
        return self._scan(self._text(a[0], False, 1 << 20), self._text(a[1], False), False, self._inline_arguments(2))

    def crt_swscanf(self, a):
        return self._scan(self._text(a[0], True, 1 << 20), self._text(a[1], True), True, self._inline_arguments(2))

    def crt_sscanf_s(self, a):
        return self._scan(self._text(a[0], False, 1 << 20), self._text(a[1], False), False, self._inline_arguments(2), True)

    def crt_swscanf_s(self, a):
        return self._scan(self._text(a[0], True, 1 << 20), self._text(a[1], True), True, self._inline_arguments(2), True)

    def _common_scan(self, wide):
        first = 2 if self.PTR == 4 else 1
        text, room, picture, _, arguments = (self._parameter(first + i) for i in range(5))
        return self._scan(self._text(text, wide, min(room, 1 << 20)), self._text(picture, wide), wide,
                          self._listed_arguments(arguments), bool(self._parameter(0) & 1))

    def crt_stdio_common_vsscanf(self, a):
        return self._common_scan(False)

    def crt_stdio_common_vswscanf(self, a):
        return self._common_scan(True)

    # Text for the console or an opened file

    def _write_text(self, stream, text):
        file = self.win32.files.get(self.streams.get(stream))
        if file is None:
            self.win32.print(text)
        else:
            text = text.replace("\n", "\r\n") if file.get("text") else text
            self.win32.write(file, text.encode("cp1252", "replace"))
        return len(text)

    def crt_printf(self, a):
        return self._write_text(0, self._format(a[0], False, self._inline_arguments(1)))

    def crt_wprintf(self, a):
        return self._write_text(0, self._format(a[0], True, self._inline_arguments(1)))

    def crt_fprintf(self, a):
        return self._write_text(a[0], self._format(a[1], False, self._inline_arguments(2)))

    def crt_fwprintf(self, a):
        return self._write_text(a[0], self._format(a[1], True, self._inline_arguments(2)))

    def crt_vfprintf(self, a):
        return self._write_text(a[0], self._format(a[1], False, self._listed_arguments(a[2])))

    def crt_vfwprintf(self, a):
        return self._write_text(a[0], self._format(a[1], True, self._listed_arguments(a[2])))

    def crt_vprintf(self, a):
        return self.crt_vfprintf([0, *a])

    def crt_vwprintf(self, a):
        return self.crt_vfwprintf([0, *a])

    crt_printf_s, crt_wprintf_s, crt_fprintf_s, crt_fwprintf_s = crt_printf, crt_wprintf, crt_fprintf, crt_fwprintf

    def _common_write(self, wide):
        stream, text, _, arguments = (self._parameter((2 if self.PTR == 4 else 1) + i) for i in range(4))
        return self._write_text(stream, self._format(text, wide, self._listed_arguments(arguments)))

    def crt_stdio_common_vfprintf(self, a):
        return self._common_write(False)

    def crt_stdio_common_vfwprintf(self, a):
        return self._common_write(True)

    crt_stdio_common_vfprintf_s, crt_stdio_common_vfwprintf_s = crt_stdio_common_vfprintf, crt_stdio_common_vfwprintf

    def crt_fputs(self, a):
        return self._write_text(a[1], self._text(a[0], False, 1 << 16))

    def crt_fputws(self, a):
        return self._write_text(a[1], self._text(a[0], True, 1 << 16))

    def crt_puts(self, a):
        return self._write_text(0, self._text(a[0], False, 1 << 16) + "\n")

    def crt_putws(self, a):
        return self._write_text(0, self._text(a[0], True, 1 << 16) + "\n")

    def crt_fputc(self, a):
        self._write_text(a[1], chr(a[0] & 0xFF))
        return a[0] & 0xFF

    crt_putc = crt_fputc

    def crt_putchar(self, a):
        return self.crt_fputc([a[0], 0])

    def crt_perror(self, a):
        return self._write_text(0, self._text(a[0], False, 1 << 16) + ": error\n") and 0

    # Input: a person who reads what is printed and presses Enter

    def crt_getch(self, a):
        self.key_at = None
        return self._after_reading(13)

    crt_getwch = crt_getche = crt_getwche = crt_getch

    def crt_kbhit(self, a):
        return int(self._key_waits())

    def crt_getchar(self, a):
        return self._after_reading(10 if self._typed_line() else DWORD)

    crt_getwchar = crt_getchar

    def crt_fgetc(self, a):
        file = self.win32.files.get(self.streams.get(a[0]))
        if file is None:
            return self.crt_getchar(a)
        chunk = bytes(file["data"][file["pos"]:file["pos"] + 1])
        file["pos"] += len(chunk)
        return chunk[0] if chunk else DWORD

    crt_getc = crt_fgetc

    def _get_line(self, buffer, room, stream, wide, keep_end):
        """fgets and gets: a line from a file, or else what the person types."""
        file = self.win32.files.get(self.streams.get(stream))
        if file is None:
            line = "\n" if self._typed_line() else ""
        else:
            width = 2 if wide and not file.get("text") else 1
            rest = bytes(file["data"][file["pos"]:file["pos"] + 2 * MAX_TEXT])
            end = rest.find(b"\n\0" if width == 2 else b"\n")
            piece = rest[:end + width if end >= 0 else len(rest)][:(room - 1) * width]
            file["pos"] += len(piece)
            line = piece.decode("utf-16le" if width == 2 else "latin1", "replace").replace("\r\n", "\n")
        if not line or not room:
            return 0
        self._store_text(buffer, (line if keep_end else line.rstrip("\r\n"))[:room - 1], wide)
        return self._after_reading(buffer) if file is None else buffer

    def crt_fgets(self, a):
        return self._get_line(a[0], a[1] & DWORD, a[2], False, True)

    def crt_fgetws(self, a):
        return self._get_line(a[0], a[1] & DWORD, a[2], True, True)

    def crt_gets(self, a):
        return self._get_line(a[0], MAX_TEXT, 0, False, False)

    def crt_gets_s(self, a):
        return self._get_line(a[0], a[1], 0, False, False)

    def _scan_typed(self, picture, wide, fetch, sized=False):
        line = "\n" if self._typed_line() else ""
        return self._after_reading(self._scan(line, self._text(picture, wide), wide, fetch, sized))

    def crt_scanf(self, a):
        return self._scan_typed(a[0], False, self._inline_arguments(1))

    def crt_wscanf(self, a):
        return self._scan_typed(a[0], True, self._inline_arguments(1))

    def crt_scanf_s(self, a):
        return self._scan_typed(a[0], False, self._inline_arguments(1), True)

    def crt_wscanf_s(self, a):
        return self._scan_typed(a[0], True, self._inline_arguments(1), True)

    def crt_stdio_common_vfscanf(self, a):
        first = 2 if self.PTR == 4 else 1
        _, picture, _, arguments = (self._parameter(first + i) for i in range(4))
        return self._scan_typed(picture, False, self._listed_arguments(arguments), bool(self._parameter(0) & 1))

    def crt_stdio_common_vfwscanf(self, a):
        first = 2 if self.PTR == 4 else 1
        _, picture, _, arguments = (self._parameter(first + i) for i in range(4))
        return self._scan_typed(picture, True, self._listed_arguments(arguments), bool(self._parameter(0) & 1))

    # Lengths of what a format would give

    def crt_scprintf(self, a):
        return len(self._format(a[0], False, self._inline_arguments(1)))

    def crt_scwprintf(self, a):
        return len(self._format(a[0], True, self._inline_arguments(1)))

    def crt_vscprintf(self, a):
        return len(self._format(a[0], False, self._listed_arguments(a[1])))

    def crt_vscwprintf(self, a):
        return len(self._format(a[0], True, self._listed_arguments(a[1])))

    def crt_system(self, a):
        if a[0]:
            self._launch("cmd /c " + self._text(a[0], False, 1024), how="system")
            return 0
        return 1

    def crt_wsystem(self, a):
        if a[0]:
            self._launch("cmd /c " + self._text(a[0], True, 1024), how="_wsystem")
            return 0
        return 1

    def _run_program(self, a, name, variant):
        """The _spawn and _exec functions. The arguments follow each other in the call, or a pointer leads to them."""
        wide, replaces, listed = bool(variant[1]), variant[2] == "exec", variant[3] == "l"
        first = 0 if replaces else 1
        mode = 2 if replaces else a[0] & DWORD
        if not 0 <= mode <= 4 or not a[first] or not a[first + 1]:
            return -1
        fetch = self._inline_arguments(first + 1) if listed else self._listed_arguments(a[first + 1])
        words = []
        while len(words) < MAX_WORDS:
            pointer = fetch(self.PTR)
            if not pointer:
                break
            words.append(self._text(pointer, wide))
        program = self._text(a[first], wide)
        if variant[4]:
            item, _ = self.win32.resolve_process(f'"{program}"', fallback=self._system_process_file)
            if item is None:
                return -1
            program = item["path"]
        elif not ntpath.splitext(program)[1]:
            program += ".exe"
        environment = None
        if variant[5]:
            address = fetch(self.PTR) if listed and len(words) < MAX_WORDS else a[first + 2] if not listed else 0
            if address:
                environment, entry = {}, self._listed_arguments(address)
                for _ in range(MAX_WORDS):
                    if not (pointer := entry(self.PTR)):
                        break
                    key, sep, value = self._text(pointer, wide, 1024).partition("=")
                    if key and sep:
                        environment[key] = value
        # The CRT callers can include quotes in the argument strings they supply.
        command = " ".join(words)
        process, thread, _ = self._start_child(command, program, False, environment=environment, how=name)
        if not process:
            return -1
        del self.objects[thread]
        if mode == 2:  # _P_OVERLAY
            return self._quit(0)
        if mode in (0, 4):  # _P_WAIT, _P_DETACH
            del self.objects[process]
            return 0
        return process

    def crt_popen(self, a):
        return self._command_stream(a, False)

    def crt_wpopen(self, a):
        return self._command_stream(a, True)

    def _command_stream(self, a, wide):
        mode = self._text(a[1], wide, 8) if a[1] else ""
        if not a[0] or mode not in ("r", "rt", "rb", "w", "wt", "wb"):
            return 0
        self._launch("cmd /c " + self._text(a[0], wide, 1024), how="_wpopen" if wide else "_popen")
        return self._open_stream("NUL", mode)

    # Startup

    def _static(self, key, *values):
        """Address of a C runtime variable, created on first use."""
        if key not in self.crt_statics:
            self.crt_statics[key] = self._heap(self.PTR * max(len(values), 2))
            self._wp(self.crt_statics[key], *values)
        return self.crt_statics[key]

    def _argv(self, wide=False):
        if ("argv", wide) not in self.crt_statics:
            self._static(("argv", wide), *self._new_texts(split_command_line(self.start.command), wide), 0)
        return self.crt_statics["argv", wide]

    def _new_texts(self, texts, wide):
        return [self._store_text(self._heap(2 * len(text) + 2), text, wide) for text in texts]

    def _envp(self, wide=False):
        if ("environment", wide) not in self.crt_statics:
            values = [f"{name}={value}" for name, value in self.environment.items()]
            self._static(("environment", wide), *self._new_texts(values, wide), 0)
        return self.crt_statics["environment", wide]

    def crt_p___argc(self, a):
        return self._static("argc", len(split_command_line(self.start.command)))

    def crt_p___argv(self, a):
        return self._static("argv pointer", self._argv())

    def crt_p___wargv(self, a):
        return self._static("wargv pointer", self._argv(True))

    def crt_p__acmdln(self, a):
        return self._static("acmdln", self._command_line(False))

    def crt_p__wcmdln(self, a):
        return self._static("wcmdln", self._command_line(True))

    def crt_get_narrow_winmain_command_line(self, a, wide=False):
        """The command line without the name of the program."""
        text = self._text(self._command_line(wide), wide, 32768)
        return self._command_line(wide) + re.match(r'(?:"[^"]*"?|[^ \t]*)[ \t]*', text).end() * (2 if wide else 1)

    def crt_get_wide_winmain_command_line(self, a):
        return self.crt_get_narrow_winmain_command_line(a, True)

    def crt_p__fmode(self, a):
        return self._static("fmode", 0)

    crt_p__commode = crt_p__fmode

    def crt_get_initial_narrow_environment(self, a):
        return self._envp()

    def crt_get_initial_wide_environment(self, a):
        return self._envp(True)

    def crt_p__environ(self, a):
        return self._static("environment pointer", self._envp())

    def crt_p__wenviron(self, a):
        return self._static("wide environment pointer", self._envp(True))

    crt_p___initenv, crt_p___winitenv = crt_p__environ, crt_p__wenviron

    def _main_arguments(self, a, wide):
        self._w32(a[0], len(split_command_line(self.start.command)))
        self._wp(a[1], self._argv(wide))
        self._wp(a[2], self._envp(wide))
        return 0

    def crt_getmainargs(self, a):
        return self._main_arguments(a, False)

    def crt_wgetmainargs(self, a):
        return self._main_arguments(a, True)

    def crt_acrt_iob_func(self, a):
        return self._static("streams", *([0] * 32)) + (a[0] & 3) * 8 * self.PTR

    def crt_iob_func(self, a):
        return self.crt_acrt_iob_func([0])

    crt_p__iob = crt_iob_func

    def crt_p___mb_cur_max(self, a):
        return self._static("mb_cur_max", 1)

    def crt_pctype_func(self, a):
        """The character table of the C locale. Its first entry is for EOF, and the pointer leads to the second."""
        if "ctype" not in self.crt_statics:
            table = struct.pack("<257H", 0, *(character_type(chr(char)) & 0x1FF for char in range(128)), *([0] * 128))
            self.crt_statics["ctype"] = self._heap(len(table))
            self.mu.mem_write(self.crt_statics["ctype"], table)
        return self.crt_statics["ctype"] + 2

    crt_pwctype_func = crt_pctype_func

    def crt_isctype(self, a):
        return character_type(chr(a[0])) & a[1] & DWORD if a[0] < 128 else 0

    def crt_p__pctype(self, a):
        return self._static("ctype pointer", self.crt_pctype_func(a))

    crt_p__pwctype = crt_p__pctype

    def crt_onexit(self, a):
        return a[0]

    def crt_errno(self, a):
        return self._static("errno", 0)

    crt_doserrno = crt_errno

    def crt_localeconv(self, a):
        """struct lconv of the C locale: a point, empty texts, and CHAR_MAX for the numbers that it does not set."""
        if "locale" not in self.crt_statics:
            point, wide = self._new_texts([".", ""], False), self._new_texts([".", ""], True)
            self._static("locale", point[0], *point[1:] * 9, *([0x7F7F7F7F7F7F7F7F >> 64 - 8 * self.PTR] * (8 // self.PTR)),
                         wide[0], *wide[1:] * 7)
        return self.crt_statics["locale"]

    def crt_exit(self, a):
        return self._quit(a[0] & DWORD)

    crt_quick_exit = crt_abort = crt_Exit = crt_exit

    def _environment_text(self, name, wide):
        value = self._environment_value(name)
        return self._store_text(self._heap(2 * len(value) + 2), value, wide) if value is not None else 0

    def crt_putenv(self, a, wide=False):
        name, _, value = self._text(a[0], wide, 4096).partition("=")
        self._set_environment(name, value or None)
        return 0

    def crt_wputenv(self, a):
        return self.crt_putenv(a, True)

    def crt_putenv_s(self, a, wide=False):
        self._set_environment(self._text(a[0], wide, 256), self._text(a[1], wide, 4096) or None)
        return 0

    def crt_wputenv_s(self, a):
        return self.crt_putenv_s(a, True)

    def crt_getenv(self, a):
        return self._environment_text(self._text(a[0], False, 256), False)

    def crt_wgetenv(self, a):
        return self._environment_text(self._text(a[0], True, 256), True)

    def crt_rand(self, a):
        self.random = self.random * 214013 + 2531011 & DWORD
        return self.random >> 16 & 0x7FFF

    def crt_srand(self, a):
        self.random = a[0] & DWORD
        return 0

    def crt_time(self, a):
        value = (unpack_win32io.FILETIME_BASE // 10_000_000 - 11644473600) + self.win32.clock() // 1000
        if a[0]:
            self.mu.mem_write(a[0], struct.pack("<Q", value)[:self.PTR])
        return value

    crt_time32 = crt_time

    def crt_time64(self, a):
        value = self.crt_time((0,))
        if a[0]:
            self.mu.mem_write(a[0], struct.pack("<Q", value))
        return value

    # Buffered files on top of the Win32 ones

    def _open_stream(self, path, mode):
        write = "w" in mode or "a" in mode or "+" in mode
        disposition = 2 if "w" in mode else 4 if "a" in mode else 3
        handle = self._open_path(path, 0x40000000 if write else 0x80000000, disposition)
        if not handle:
            return 0
        file = self.win32.files[handle]
        file["pos"] = len(file["data"]) if "a" in mode else 0
        file["text"] = "b" not in mode
        stream = self._heap(0x40)
        self.streams[stream] = handle
        return stream

    def crt_fopen(self, a):
        return self._open_stream(self._text(a[0], False), self._text(a[1], False))

    def crt_wfopen(self, a):
        return self._open_stream(self._text(a[0], True), self._text(a[1], True))

    def crt_fopen_s(self, a):
        self._wp(a[0], self.crt_fopen(a[1:]))
        return 0 if self._rp(a[0]) else 2

    def crt_wfopen_s(self, a):
        self._wp(a[0], self.crt_wfopen(a[1:]))
        return 0 if self._rp(a[0]) else 2

    def crt_remove(self, a):
        return 0 if self.api_DeleteFile((a[0],), False) else DWORD

    def crt_wremove(self, a):
        return 0 if self.api_DeleteFile((a[0],), True) else DWORD

    crt_unlink, crt_wunlink = crt_remove, crt_wremove

    def crt_rename(self, a):
        return 0 if self.api_MoveFile((a[0], a[1]), False) else DWORD

    def crt_wrename(self, a):
        return 0 if self.api_MoveFile((a[0], a[1]), True) else DWORD

    def crt_fread(self, a):
        file = self.win32.files.get(self.streams.get(a[3]))
        if file is None or not a[1]:
            return 0
        chunk = bytes(file["data"][file["pos"]:file["pos"] + a[1] * a[2]])
        if chunk:
            self.mu.mem_write(a[0], chunk)
        file["pos"] += len(chunk)
        return len(chunk) // a[1]

    def crt_fwrite(self, a):
        handle = self.streams.get(a[3])
        data = self._bytes(a[0], a[1] * a[2])
        if handle is None:
            self.win32.print(data[:unpack_win32io.MAX_PRINTED].decode("utf-8", "replace"))
            return a[2]
        return a[2] if self.win32.write(self.win32.files[handle], data) else 0

    def crt_fseek(self, a):
        file = self.win32.files.get(self.streams.get(a[0]))
        if file is None:
            return DWORD
        offset = a[1] & DWORD
        offset -= (offset >> 31) << 32
        file["pos"] = max(0, (0, file["pos"], len(file["data"]))[a[2] % 3] + offset)
        return 0

    def crt_ftell(self, a):
        file = self.win32.files.get(self.streams.get(a[0]))
        return file["pos"] if file else DWORD

    def crt_rewind(self, a):
        return self.crt_fseek((a[0], 0, 0))

    def crt_feof(self, a):
        file = self.win32.files.get(self.streams.get(a[0]))
        return 0 if file and file["pos"] < len(file["data"]) else 1

    def crt_fclose(self, a):
        self.win32.files.pop(self.streams.pop(a[0], None), None)
        return 0

    crt_pclose = crt_fclose


class SystemText:
    """kernel32 string functions and the ntdll memory functions behind CopyMemory and friends."""

    def api_lstrlen(self, a, wide):
        return len(self._text(a[0], wide, 65536)) if a[0] else 0

    def api_lstrcpy(self, a, wide):
        return self._store_text(a[0], self._text(a[1], wide, 65536), wide)

    def api_lstrcpyn(self, a, wide):
        return self._store_text(a[0], self._text(a[1], wide, 65536)[:max(a[2] - 1, 0)], wide) if a[2] else a[0]

    def api_lstrcat(self, a, wide):
        return self._store_text(a[0], self._text(a[0], wide, 65536) + self._text(a[1], wide, 65536), wide)

    def _order(self, a, wide, fold):
        left, right = (self._text(p, wide, 65536) for p in a[:2])
        if fold:
            left, right = left.casefold(), right.casefold()
        return (left > right) - (left < right)

    def api_lstrcmp(self, a, wide):
        return self._order(a, wide, False)

    def api_lstrcmpi(self, a, wide):
        return self._order(a, wide, True)

    def api_RtlMoveMemory(self, a):
        self.crt_memcpy(a)
        return 0

    def api_RtlZeroMemory(self, a):
        self._fill(a[0], 0, a[1])
        return 0

    def api_RtlFillMemory(self, a):
        self._fill(a[0], a[2], a[1])
        return 0

    def api_RtlCompareMemory(self, a):
        left, right = self._bytes(a[0], a[2]), self._bytes(a[1], a[2])
        return next((i for i, (x, y) in enumerate(zip(left, right)) if x != y), len(left))


class Decoders:
    """System functions that decrypt or decompress a payload."""

    def _init_decoders(self):
        self.bcrypt = {}

    def api_RtlDecompressBuffer(self, a):
        decompress = {2: lznt1, 3: xpress, 4: xpress_huffman}.get(a[0] & 0xFF)  # The high byte is the effort.
        if decompress is None:
            return 0xC000025F
        packed = b"".join(guest_chunks(self.mu, a[3], min(a[4] & DWORD, MAX_DECOMPRESSED)))
        try:
            plain = decompress(packed, min(a[2] & DWORD, MAX_DECOMPRESSED))
        except ValueError:
            return 0xC0000242
        self.mu.mem_write(a[1], plain)
        if a[5]:
            self._w32(a[5], len(plain))
        return 0

    api_RtlDecompressBufferEx = api_RtlDecompressBufferEx2 = api_RtlDecompressBuffer

    def api_RtlGetCompressionWorkSpaceSize(self, a):
        self._w32(a[1], 0x10000)
        self._w32(a[2], 0x1000)
        return 0

    def api_SystemFunction032(self, a):
        """RC4 in advapi32. Both arguments lead to a length, the room there is and a pointer."""
        text, key = ((self._rp(item + 8), self._u32(item)) for item in a[:2])
        if not 0 < key[1] <= 256 or text[1] > MAX_DECOMPRESSED:
            return 0xC000000D
        self.mu.mem_write(text[0], crypt_guest(Rc4(self._bytes(*key)), self.mu, *text))
        return 0

    api_SystemFunction033 = api_SystemFunction032

    # Text that stands for bytes. Loaders keep shellcode as identifiers and addresses, which look harmless.

    def _uuid(self, pointer, wide, out, error):
        text = self._text(pointer, wide, 64)
        if not UUID_TEXT.fullmatch(text):
            return error
        self.mu.mem_write(out, uuid.UUID(text).bytes_le)
        return 0

    def api_UuidFromString(self, a, wide):
        return self._uuid(a[0], wide, a[1], 1705)

    def api_CLSIDFromString(self, a):
        return self._uuid(a[0], True, a[1], 0x800401F3)

    api_IIDFromString = api_CLSIDFromString

    def _address_text(self, pointer, wide, pattern, parse, terminator, out):
        """Parse the address a string starts with, and tell where it ends."""
        match = pattern.match(self._text(pointer, wide, 64))
        try:
            data = parse(match[0]) if match else None
        except ValueError:
            data = None
        if terminator:
            self._wp(terminator, pointer + (len(match[0]) if match else 0) * (2 if wide else 1))
        if data is None:
            return 0xC000000D
        self.mu.mem_write(out, data)
        return 0

    def api_RtlIpv4StringToAddress(self, a, wide):
        return self._address_text(a[0], wide, IPV4_TEXT, lambda text: bytes(map(int, text.split("."))), a[2], a[3])

    def api_RtlIpv4StringToAddressEx(self, a, wide):
        return self._address_text(a[0], wide, IPV4_TEXT, lambda text: bytes(map(int, text.split("."))), 0, a[2])

    def api_RtlIpv6StringToAddress(self, a, wide):
        return self._address_text(a[0], wide, IPV6_TEXT, lambda text: ipaddress.IPv6Address(text).packed, a[1], a[2])

    def api_RtlIpv6StringToAddressEx(self, a, wide):
        return self._address_text(a[0], wide, IPV6_TEXT, lambda text: ipaddress.IPv6Address(text).packed, 0, a[1])

    def api_RtlEthernetStringToAddress(self, a, wide):
        return self._address_text(a[0], wide, MAC_TEXT, lambda text: bytes.fromhex(re.sub("[-:]", "", text)), a[1], a[2])

    def api_CryptStringToBinary(self, a, wide):
        count, kind = a[1] & DWORD, a[2] & 0xFF
        text = self._text(a[0], wide, min(count, MAX_DECOMPRESSED) or MAX_DECOMPRESSED)
        check_deadline()
        if kind in (0, 3, 6, 7):
            text = re.sub(r"-----(?:BEGIN|END)[^-\r\n]*-----", "", text)
            check_deadline()
        text = re.sub(r"\s", "", text)
        check_deadline()
        try:
            if kind in (4, 8, 12):
                data = bytes.fromhex(text)
            elif kind in (0, 1, 3, 6, 7):
                data = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
            else:
                raise ValueError
        except ValueError:
            return self.win32.fail(13)
        room = self._u32(a[4])
        self._w32(a[4], len(data))
        if a[3] and room < len(data):
            return self.win32.fail(234)
        if a[3]:
            self.mu.mem_write(a[3], data)
        for pointer, value in ((a[5], 0), (a[6], kind)):
            if pointer:
                self._w32(pointer, value)
        return 1

    def _bytes(self, address, size):
        size &= DWORD
        return bytes(self.mu.mem_read(address, size)) if address and size else b""

    # Cryptography API: Next Generation

    def _bcrypt_object(self, pointer, value):
        handle = 0x005C0000 + 0x10 * (len(self.bcrypt) + 1)
        self.bcrypt[handle] = value
        self._wp(pointer, handle)
        return 0

    def api_BCryptOpenAlgorithmProvider(self, a):
        return self._bcrypt_object(a[0], {"name": self._text(a[1], True, 64).upper(), "mode": "ChainingModeCBC",
                                          "hmac": bool(a[3] & 8)})

    def api_BCryptSetProperty(self, a):
        item = self.bcrypt.get(a[0])
        if item is None:
            return 0xC0000008
        name = self._text(a[1], True, 64)
        if name == "ChainingMode":
            item["mode"] = self._text(a[2], True, 64)
        elif name == "IV":
            item["iv"] = self._bytes(a[2], min(a[3] & DWORD, 16))
        return 0

    def api_BCryptGetProperty(self, a):
        item = self.bcrypt.get(a[0], {})
        name = self._text(a[1], True, 64)
        digest = {"MD5": 16, "SHA1": 20, "SHA256": 32, "SHA384": 48, "SHA512": 64}.get(item.get("name"), 0)
        value = {"ObjectLength": 0x200, "BlockLength": 16, "HashDigestLength": digest, "KeyLength": 256}.get(name)
        if value is None:
            return 0xC00000BB
        if a[4]:
            self._w32(a[4], 4)
        if a[2]:
            self._w32(a[2], value)
        return 0

    def _bcrypt_key(self, algorithm, pointer, secret):
        item = self.bcrypt.get(algorithm)
        if item is None:
            return 0xC0000008
        if item["name"] == "RC4" and secret:
            cipher = Rc4(secret)
        elif item["name"] == "AES" and len(secret) in (16, 24, 32):
            cipher = Aes(secret)
        else:
            self.log.append(f"{item['name']} keys of {len(secret)} bytes are not supported")
            return 0xC00000BB
        return self._bcrypt_object(pointer, {"name": item["name"], "mode": item["mode"], "cipher": cipher})

    def api_BCryptGenerateSymmetricKey(self, a):
        return self._bcrypt_key(a[0], a[1], self._bytes(a[4], a[5])) if a[5] & DWORD <= 256 else 0xC000000D

    def api_BCryptImportKey(self, a):
        blob = self._bytes(a[6], min(a[7] & DWORD, 4096))  # BCRYPT_KEY_DATA_BLOB_HEADER: magic, version, key size.
        size = struct.unpack_from("<I", blob, 8)[0] if len(blob) >= 12 else 0
        if not 0 < size <= min(256, len(blob) - 12):
            return 0xC000000D
        return self._bcrypt_key(a[0], a[3], blob[12:12 + size])

    def _bcrypt_crypt(self, a, encrypt):
        key = self.bcrypt.get(a[0], {})
        cipher = key.get("cipher")
        if cipher is None:
            return 0xC0000008
        length = a[2] & DWORD if a[1] else 0
        iv = self._bytes(a[4], min(a[5] & DWORD, 16)) or key.get("iv", b"")
        padded = bool(a[9] & 1)
        padding = cipher.block - length % cipher.block if encrypt and padded and cipher.block > 1 else 0
        if a[8]:
            self._w32(a[8], length + padding)
        if not a[6]:
            return 0
        if cipher.block > 1:
            cipher.mode = 2 if key["mode"].endswith("ECB") else 1
            cipher.iv = iv.ljust(16, b"\0")[:16]
            cipher.reset()
            if key["mode"][-3:] not in ("CBC", "ECB"):
                self.log.append(f"{key['mode']} is not supported")
                return 0xC00000BB
        out = crypt_guest(cipher, self.mu, a[1], length, encrypt, padding)
        if padded and not encrypt and cipher.block > 1 and out:
            if not 1 <= out[-1] <= 16 or out[-out[-1]:] != bytes([out[-1]]) * out[-1]:
                return 0xC000003E
            out = out[:-out[-1]]
        if (a[7] & DWORD) < len(out):
            return 0xC0000023
        if out:
            self.mu.mem_write(a[6], out)
        if iv and a[4] and cipher.block > 1 and cipher.mode == 1:
            self.mu.mem_write(a[4], cipher.chain)
        if a[8]:
            self._w32(a[8], len(out))
        return 0

    def api_BCryptDecrypt(self, a):
        return self._bcrypt_crypt(a, False)

    def api_BCryptEncrypt(self, a):
        return self._bcrypt_crypt(a, True)

    def _digest(self, name):
        kind = {"MD5": "md5", "SHA1": "sha1", "SHA256": "sha256", "SHA384": "sha384", "SHA512": "sha512"}.get(name)
        return hashlib.new(kind) if kind else None

    def api_BCryptCreateHash(self, a):
        item = self.bcrypt.get(a[0], {})
        digest = self._digest(item.get("name"))
        if digest is None or item.get("hmac"):
            return 0xC00000BB
        return self._bcrypt_object(a[1], {"name": item["name"], "mode": "", "hash": digest})

    def api_BCryptHashData(self, a):
        hash_guest(self.bcrypt[a[0]]["hash"], self.mu, a[1], a[2] if a[1] else 0)
        return 0

    def api_BCryptFinishHash(self, a):
        self.mu.mem_write(a[1], self.bcrypt[a[0]]["hash"].digest()[:a[2] & DWORD])
        return 0

    def api_BCryptHash(self, a):
        digest = self._digest(self.bcrypt.get(a[0], {}).get("name"))
        if digest is None or a[1]:
            return 0xC00000BB
        hash_guest(digest, self.mu, a[3], a[4] if a[3] else 0)
        self.mu.mem_write(a[5], digest.digest()[:a[6] & DWORD])
        return 0

    def api_BCryptDestroyKey(self, a):
        return 0

    api_BCryptDestroyHash = api_BCryptCloseAlgorithmProvider = api_BCryptDestroyKey


CONSOLE_DEVICES = {"conin$": unpack_win32io.STANDARD_HANDLES[0], "conout$": unpack_win32io.STANDARD_HANDLES[1]}


class DroppedFiles(Pipes):
    """Files the sample writes. They exist only in memory and are saved with the results."""

    INVALID_HANDLE = DWORD

    def _init_files(self):
        self.delete_on_close = {}
        self.win32.local_dlls = self.local_dlls = {}
        self.named_maps = {}
        if self.start.launch.context:
            _, self.registry = self.start.windows_state(self.ENVIRONMENT, REGISTRY)
            context = json.loads(self.start.launch.context)
            for name, item in context.get("objects", {}).items():
                if item["kind"] == "mutex":
                    owned = item.pop("owned", False)
                    item.update(owner="parent" if owned else None, depth=item.get("depth", int(owned)))
                elif item["kind"] == "timer" and item.get("due") is not None:
                    item["due"] += self.win32.clock()
                # A parent handle keeps this name alive between opens in the child.
                item["inherited"] = True
                self.named_objects[name] = item
            for name, state in context.get("mappings", {}).items():
                if isinstance(state, str):
                    state = {"data": state, "size": len(state) // 2, "image": False, "path": "", "mutable": True}
                data = bytes.fromhex(state["data"])
                file = self.win32.disk.get(state.get("backing"), {})
                if isinstance(file.get("data"), bytearray) and file["data"] == data and state["mutable"]:
                    data = file["data"]
                elif state["mutable"]:
                    data = bytearray(data)
                self.named_maps[name] = {"data": data, "kind": "section", "mapping": True, "size": state["size"],
                                         "image": state["image"], "path": state["path"], "name": name, "inherited": True}
        self.launch_environment = dict(self.environment)
        self.launch_registry = {key: dict(values) for key, values in self.registry.items()}
        self.launch_objects = self._object_state()
        self.launch_mappings = self._mapping_state()
        self.win32.launch_state = self._launch_state
        self.win32.system_programs = frozenset(f"{unpack_win32io.SYSTEM_DIR}\\{name}".casefold() for name in SYSTEM_PROGRAMS)
        self._init_pipes()

    def _launch_state(self, environment, registry_only=False, *, inherited=False, passed=()):
        """Save only changes to the guest defaults and identify changes made by this process. passed holds the variables
        that a script set for what it starts."""
        def delta(before, after):
            return {key: after.get(key) for key in before.keys() | after.keys() if before.get(key) != after.get(key)}

        def registry_delta(before):
            saved, size = {}, 0
            for key, values in sorted(delta(before, self.registry).items()):
                if len(saved) >= 128:
                    break
                if values is None:
                    saved[key] = None
                    continue
                size += len(key) + sum(len(name) + (len(value) if isinstance(value, (bytes, str)) else 8)
                                       for name, (_, value) in values.items())
                if size > MAX_REGISTRY_STATE:
                    break
                saved[key] = [(name, kind, value.hex() if isinstance(value, bytes) else value, isinstance(value, bytes))
                              for name, (kind, value) in sorted(values.items())]
            return saved

        if getattr(self, "section_pages", None):
            self.sync_sections()
        explicit = environment is not None and not registry_only and not inherited
        values = self.ENVIRONMENT if registry_only else self.environment if environment is None else environment
        if passed:
            names = {name.casefold(): name for name in values}
            values = {**values, **{names.get(name, name.upper()): value[:1024] for name, value in dict(passed).items()}}
        objects = {} if registry_only else self._object_state()
        mappings = {} if registry_only else self._mapping_state()
        changed_env = {} if registry_only else {key: (self.launch_environment.get(key), value) for key, value in
                                                delta(self.launch_environment, values).items()}
        changes = changed_env, registry_delta(self.launch_registry), explicit
        named_changes = (delta(self.launch_objects, objects), delta(self.launch_mappings, mappings)) if not registry_only else ()
        snapshot = {}
        if explicit:
            snapshot["replace_environment"] = True
        env = delta({} if explicit else self.ENVIRONMENT, values)
        if env:
            snapshot["environment"] = env
        registry = registry_delta(REGISTRY)
        if registry:
            snapshot["registry"] = registry
        if objects:
            snapshot["objects"] = objects
        if mappings:
            snapshot["mappings"] = mappings
        def digest(values):
            return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest() if any(values) else ""

        return (json.dumps(snapshot, sort_keys=True, separators=(",", ":")) if snapshot else "",
                digest(changes), digest(named_changes))

    def _object_state(self):
        saved = {}
        for name, item in self.named_objects.items():
            state = {field: value for field, value in item.items() if field != "inherited"}
            if state["kind"] == "mutex":
                abandoned = self._mutex_abandoned(item)
                state.update(owned=state.pop("owner") is not None and not abandoned, abandoned=abandoned)
            elif state["kind"] == "timer":
                state.pop("timer", None)
                # A separate emulator starts with its own clock.
                if state.get("due") is not None:
                    state["due"] -= self.win32.clock()
            saved[name] = state
        return saved

    def _mapping_state(self):
        saved, total = {}, 0
        backing = {id(item["data"]): path for path, item in self.win32.disk.items()} if self.named_maps else {}
        for name, item in self.named_maps.items():
            data = item["data"]
            if total + len(data) > MAX_MAPPING_STATE:
                continue
            saved[name] = {"data": data.hex(), "size": item["size"], "image": item["image"], "path": item["path"],
                           "mutable": isinstance(data, bytearray), "backing": backing.get(id(data))}
            total += len(data)
        return saved

    def _local_file(self, path):
        path = path.replace("/", "\\")
        name = ntpath.basename(path)
        if not name:
            return None
        if "." not in name:
            path += ".dll"
            name += ".dll"
        if ntpath.dirname(path):
            return self.win32.created(path)
        if name.casefold() not in KNOWN_DLLS:
            return self.win32.created(ntpath.join(ntpath.dirname(self.win32.program), path)) or self.win32.created(path)
        return None

    def _local_export(self, base, name):
        module = next((item for item in self.local_dlls.values() if item["base"] == base), None)
        if module is None:
            return None
        result = dll_export_rva(module["data"], module["pe"], name, code=False)
        return base + result[1] if result else 0

    def _load_local_dll(self, file, how="DLL dependency"):
        """Map a guest DLL, bind its imports, and return its process-attach calls once."""
        path = file["path"].casefold()
        known = self.local_dlls.get(path)
        if known:
            return known["base"], []
        self._sync_file(file["data"])
        data = bytes(file["data"])
        try:
            pe = type(self.pe).parse(data)
        except FormatError:
            return self.win32.fail(193), []
        if pe.machine != self.pe.machine or not pe.is_dll or pe.cli_rva or pe.image_size <= 0:
            return self.win32.fail(193), []
        size = (pe.image_size + PAGE - 1) & -PAGE
        if len(self.local_dlls) >= MAX_LOCAL_DLLS or sum(item["size"] for item in self.local_dlls.values()) + size > MAX_LOCAL_IMAGES:
            return self.win32.fail(8), []
        base = pe.image_base
        if base < GRANULARITY or base & (GRANULARITY - 1) or base + size > self.USER_END or any(
                first < base + size and base < end for first, end in self._address_ranges()):
            base = self._room(size)
        if not base:
            return self.win32.fail(8), []
        image = load_image(data, base)
        if image is None:
            return self.win32.fail(193), []
        try:
            self._guest_map(base, size)
            self.mu.mem_write(base, image)
        except self.uc.UcError:
            return self.win32.fail(193), []
        self.local_dlls[path] = {"path": file["path"], "base": base, "data": data, "pe": pe, "size": size}
        calls = self._bind_local_imports(base, size, self._dll_imports(data, pe), local_only=False)
        dependencies = len(calls)
        attach = (base, 1, 0)
        calls.extend((base + rva, attach) for rva in parse_tls_callbacks(data, pe)[:8] if 0 < rva < size)
        if pe.entry_rva and 0 < pe.entry_rva < size:
            calls.append((base + pe.entry_rva, attach))
        if len(calls) > dependencies:
            self.win32.note_started("", application=file["path"], mapped_dll=True, how=how)
        self.log.append(f"Loaded guest DLL {file['path']} at {base:#x}")
        return base, calls

    def _bind_local_imports(self, address, size, imports, local_only=True):
        """Replace this image's guest DLL imports with addresses from their mapped files."""
        calls = []
        for dll, info in imports.items():
            dependency = self._local_file(info["name"])
            if dependency:
                base, callbacks = self._load_local_dll(dependency)
                calls.extend(callbacks)
            elif local_only:
                continue
            else:
                base = 0
            for rva, name in info["iat_rvas"]:
                if 0 <= rva <= size - self.PTR:
                    system_name = ntpath.basename(dll)
                    function = self._local_export(base, name) if base else (
                        self._dll_import_address(system_name, name) if system_name not in ("", ".", "..") else 0)
                    self._wp(address + rva, function or 0)
        return calls

    def _local_library_call(self, name, a):
        """Handle guest and system DLL loads before the generic model can infer a launch from the name alone."""
        native = name == "LdrLoadDll"
        if native:
            path = self._counted_text(a[2], True) if a[2] else ""
        elif name in ("LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW") and a[0]:
            path = self._text(a[0], name.endswith("W"))
        else:
            return None
        file = self._local_file(path)
        if file:
            if name.startswith("LoadLibraryEx") and a[2] & 0x63:
                return self.win32.fail(50), []
            base, calls = self._load_local_dll(file, name)
        else:
            dll = ntpath.basename(path)
            dll = dll.rstrip(".") if dll.endswith(".") else dll if "." in dll else dll + ".dll"
            base, calls = 0, []
            if any(part in dll.lower() for part in VM_NAMES):
                self._check(f"LoadLibrary({dll})")
            elif len(dll) >= 5 and dll.isascii():
                base = self._open_module(dll, True)
            if not base:
                self.win32.fail(126)
        if native:
            self._wp(a[3], base)
            return 0 if base else 0xC0000135, calls
        return base, calls

    def _open_path(self, path, access, disposition, share=7, delete=False):
        """Open a file the sample created, or create one. Returns a handle, or 0 with the last error set."""
        if path.casefold().startswith(PREFIX):
            return self._join_pipe(path)
        device = path.casefold().removeprefix("\\\\.\\")
        if device in CONSOLE_DEVICES and self.win32.console:
            return CONSOLE_DEVICES[device]
        if device == "nul":
            file = {"data": bytearray(), "pos": 0, "name": "NUL", "writes": True, "discards": True}
        else:
            path = self.win32.full_path(path)
            modes = self._file_modes(access)
            if path.casefold() == HOSTS_FILE and not self.win32.path_removed(path):
                self.win32.disk.setdefault(HOSTS_FILE, {"path": path, "data": bytearray(HOSTS), "known": HOSTS})
            existing = self.win32.disk.get(path.casefold())
            if existing and any(modes & ~other.get("share", 7) or other.get("modes", 0) & ~share
                                for other in self._file_handles(existing["data"])):
                return self.win32.fail(32)
            if delete and not modes & 4:
                return self.win32.fail(5)
            file = self.win32.open_created(path, access, disposition)
            if file is None and self.win32.path_removed(path):
                return 0
        if file is None:
            return self._open_existing(path) if disposition in (3, 4, 5) else 0
        if device != "nul":
            file.update(share=share, modes=modes)
            if access & 4 and not access & 0x50000002:  # FILE_APPEND_DATA alone writes at the end.
                file["pos"] = len(file["data"])
            if delete:
                self.delete_on_close[id(file["data"])] = path
        handle = self._handle()
        self.win32.files[handle] = file
        return handle

    @staticmethod
    def _file_modes(access):
        if access & 0x10000000:  # GENERIC_ALL
            return 7
        return (int(bool(access & 0xA0000021)) | int(bool(access & 0x40000006)) << 1 |
                int(bool(access & 0x00010000)) << 2)

    def _object_name(self, attributes):
        """The path in an OBJECT_ATTRIBUTES structure."""
        name = self._rp(attributes + 2 * self.PTR) if attributes else 0
        return self._path_text(name) if name else ""

    def _path_text(self, address):
        """The text of a UNICODE_STRING, without the prefix that system calls want in front of a path."""
        text = self._counted_text(address, True)
        return text[4:] if text.startswith("\\??\\") else text

    def _section_name(self, attributes):
        return self._object_name(attributes).removeprefix("\\BaseNamedObjects\\")

    def nt_CreateFile(self, a):
        # NtCreateFile dispositions: supersede 0, open 1, create 2, open or create 3, overwrite 4, overwrite or create 5.
        path = self._object_name(a[2])
        disposition = {0: 2, 1: 3, 2: 1, 3: 4, 4: 5, 5: 2}.get(a[7] & 7, 3)
        handle = self._open_path(path, a[1], disposition, a[6] & 7, bool(a[8] & 0x1000)) if path else 0
        if not handle:
            return {5: 0xC0000022, 32: 0xC0000043}.get(self.win32.last_error, 0xC0000034)
        self._wp(a[0], handle)
        self._wp(a[3], 0, 2 if a[7] & 7 != 1 else 1)
        return 0

    def nt_WriteFile(self, a):
        file = self.win32.files.get(a[0])
        if file is None or file.get("mapping"):
            return 0xC0000008
        if a[7]:
            file["pos"] = struct.unpack("<Q", self.mu.mem_read(a[7], 8))[0] & 0x7FFFFFFF
        self._sync_file(file["data"])
        start = file["pos"]
        if not self.win32.write(file, self._bytes(a[5], a[6])):
            return 0xC0000022
        self._publish_file_write(file["data"], start, file["pos"])
        self._wp(a[4], 0, a[6] & DWORD)
        return 0

    def api_CreateFile(self, a, wide):
        path = self._text(a[0], wide)
        existed = path and self.win32.created(path)
        handle = self._open_path(path, a[1] & DWORD, a[4] & DWORD, a[2] & 7, bool(a[5] & 0x04000000)) if path else 0
        if handle and a[5] & 6 and not existed and self.win32.created(path):  # A new file that is hidden from the start.
            self.win32.set_attributes(self.win32.full_path(path), a[5] & 0x27)
        return handle or self.INVALID_HANDLE

    api_CreateFileTransacted = api_CreateFile

    def api_CreateTransaction(self, a):
        return self._object("transaction")

    def nt_CreateTransaction(self, a):
        self._wp(a[0], self._object("transaction"))
        return 0

    def api_CommitTransaction(self, a):
        return self._end_file_transaction(a[0], True)

    def api_RollbackTransaction(self, a):
        return self._end_file_transaction(a[0], False)

    def _end_file_transaction(self, handle, commit):
        item = self.objects.get(handle, {})
        if item.get("kind") != "transaction":
            return self.win32.fail(6)
        if item.get("ended"):
            return self.win32.fail(6701)
        if commit and (move := item.get("move")) and not self._move_file(*move):
            return 0
        item.pop("move", None)
        item["ended"] = True
        return 1

    def api_CreateFileMapping(self, a, wide):
        name = self._text(a[5], wide, 260) if len(a) > 5 and a[5] else ""
        if name in self.named_objects:
            return self.win32.fail(6)
        if name in self.named_maps:
            handle = self._mapping_handle(self.named_maps[name])
            self.win32.last_error = 183
            return handle
        file, size = self.win32.files.get(a[0]), (a[3] & DWORD) << 32 | a[4] & DWORD
        if file is None and a[0] != self.INVALID_HANDLE:
            return self.win32.fail(6)
        if name and (len(self.named_maps) >= MAX_NAMED_MAPS or max(size, len(file["data"]) if file else 0) +
                     sum(len(item["data"]) for item in self.named_maps.values()) > MAX_NAMED_MAP_BYTES):
            return self.win32.fail(8)
        mapping = self._new_section(file, size, bool(a[2] & SEC_IMAGE), name)
        if mapping is None:
            return 0
        self.win32.last_error = 0
        return self._mapping_handle(mapping)

    def _new_section(self, file, size, image, name=""):
        data = file["data"] if file else None
        if image:
            if data is not None:
                self._sync_file(data)
            data = bytes(data) if data else b""
            loaded = load_image(data)
            if loaded is None:
                self.win32.fail(193)
                return None
            size = len(loaded)
        else:
            size = size or (len(data) if data is not None else 0)
            if not 0 < size <= self.MAX_COMMIT or not self._memory_available(size):
                self.win32.fail(8 if size else 87)
                return None
            if file is None:
                data = bytearray(size)
            elif size > len(data) and not self.win32.write({**file, "pos": size}, b""):
                return None
        section = {"kind": "section", "mapping": True, "data": data, "size": size, "image": image,
                   "path": file.get("name", "") if file else "", "name": name}
        if name:
            self.named_maps[name] = section
        return section

    def _mapping_handle(self, mapping):
        handle = self._handle()
        self.win32.files[handle] = mapping
        return handle

    def _file_handles(self, data):
        return (item for item in self.win32.files.values() if item.get("data") is data and not item.get("mapping"))

    def _close_file(self, handle):
        file = self.win32.files.pop(handle, None)
        if file and file.get("mapping"):
            self._close_mapping(file)
        elif file:
            data = file["data"]
            path = self.delete_on_close.get(id(data))
            if path and next(self._file_handles(data), None) is None:
                del self.delete_on_close[id(data)]
                item = self.win32.disk.get(path.casefold())
                if item is not None and item["data"] is data:
                    self._unlink_file(path.casefold())
        return file is not None

    def _close_mapping(self, mapping):
        name = mapping.get("name")
        if (name and not mapping.get("inherited") and self.named_maps.get(name) is mapping
                and not any(item is mapping for item in self.win32.files.values())
                and not any(view[0] is mapping for view in self.views.values())
                and not any(view["mapping"] is mapping for child in self.children.values() for view in child.shared.values())):
            del self.named_maps[name]

    def api_OpenFileMapping(self, a, wide):
        name = self._text(a[2], wide, 260) if a[2] else ""
        if name in self.named_objects:
            return self.win32.fail(6)
        mapping = self.named_maps.get(name)
        return self._mapping_handle(mapping) if mapping is not None else self.win32.fail(2)

    def api_MapViewOfFile(self, a, place=0):
        mapping = self.win32.files.get(a[0], {})
        if not mapping.get("mapping"):
            return self.win32.fail(6)
        start = (a[2] & DWORD) << 32 | a[3] & DWORD
        if (place | start) & (GRANULARITY - 1):
            return self.win32.fail(1132)
        access = a[1] & DWORD
        protect = 0x04 if access & 2 else 0x08 if access & 1 else 0x02
        if access & 0x20:
            protect <<= 4
        return self._section_view(mapping, place, start, a[4], protect)

    def _section_view(self, mapping, place, offset, size, protect, child=None):
        """Map one view. File-backed sections over the same file share the same host pages."""
        if mapping["image"]:
            size, offset, protect = mapping["size"], 0, 0x40
        extent = mapping["size"]
        size = size or extent - offset
        if not 0 < size <= extent - offset:
            return self.win32.fail(87)
        rounded = (size + PAGE - 1) & -PAGE
        if child and place and any(base < place + rounded and place < base + len(region) for base, region in child.regions.items()):
            return self.win32.fail(487)
        data = mapping["data"]
        pages = None
        if not mapping["image"]:
            pages = self.section_pages.get(id(data))
            if pages is None:
                self.section_pages[id(data)] = pages = SectionPages(data)
            growth = max(0, ((offset + rounded + GRANULARITY - 1) & -GRANULARITY) - pages.size)
            if not self._memory_available(growth + rounded):
                return self.win32.fail(8)
            try:
                pages.extend(offset + rounded)
            except (OSError, MemoryError, OverflowError):
                return self.win32.fail(8)

        private = mapping["image"] or bool(protect & 0x88)
        if child:
            address = child.allocate(place, rounded)
            if not address:
                return self.win32.fail(8)
            if private:
                child.write(address, load_image(data, address) if mapping["image"] else pages.read(offset, size))
            else:
                child.shared[address] = {"mapping": mapping, "pages": pages, "offset": offset, "size": rounded}
        else:
            address = self._allocate(rounded, place, protect=protect, pages=None if private else pages, offset=offset)
            if not address:
                return 0
            if private:
                self.mu.mem_write(address, load_image(data, address) if mapping["image"] else pages.read(offset, size))
            self.views[address] = (mapping, rounded, pages if not private else None, offset)
        return address

    def api_MapViewOfFileEx(self, a):
        return self.api_MapViewOfFile(a, a[5])

    def _sync_file(self, data):
        pages = getattr(self, "section_pages", {}).get(id(data))
        if pages is not None:
            pages.sync()

    def _publish_file_write(self, data, start, end):
        pages = self.section_pages.get(id(data))
        if pages is not None and start < end:
            pages.write(start, data[start:end])
            self._invalidate_section(pages, start, end - start)

    def _file_transfer(self, name, a):
        file = self.win32.files.get(a[0])
        if file is None:
            return super()._file_transfer(name, a)
        if file.get("mapping"):
            return self.win32.fail(6)
        data = file["data"]
        pages = self.section_pages.get(id(data))
        if pages is not None:
            pages.sync()
        before = file["pos"]
        if a[4]:
            before = self._u32(a[4] + 2 * self.PTR) | self._u32(a[4] + 2 * self.PTR + 4) << 32
            if before == (1 << 64) - 1:
                before = len(data)
        done = super()._file_transfer(name, a)
        if done and name == "WriteFile":
            self._publish_file_write(data, before, file["pos"])
        return done

    def api_FlushViewOfFile(self, a):
        view = next((view for base, view in self.views.items() if base <= a[0] < base + view[1]), None)
        if view is None:
            return self.win32.fail(487)
        if view[2] is not None:
            view[2].sync()
        return 1

    def api_MapViewOfFileFromApp(self, a):
        offset, (size, *_) = (a[2], a[3:]) if self.PTR == 8 else (a[2] | a[3] << 32, a[4:])
        return self.api_MapViewOfFile((*a[:2], offset >> 32, offset, size))

    def api_CreateFileMappingFromApp(self, a):
        size = a[3] if self.PTR == 8 else a[3] | a[4] << 32
        return self.api_CreateFileMapping((*a[:3], size >> 32, size), True)

    def api_UnmapViewOfFile(self, a):
        view = self.views.get(a[0])
        if view is None:
            return self.win32.fail(487)
        mapping, _, pages, _ = view
        if pages is not None:
            pages.sync()
        if not self._free_memory((a[0], 0, RELEASE), view=True):
            return 0
        del self.views[a[0]]
        self._close_mapping(mapping)
        return 1

    api_UnmapViewOfFileEx = api_UnmapViewOfFile

    def api_DeleteFile(self, a, wide):
        path = self._text(a[0], wide)
        self.log.append(f"DeleteFile {path!r}")
        key = self.win32.full_path(path).casefold()
        if key.endswith(":zone.identifier") and key not in self.win32.disk:
            # Windows keeps this stream beside a downloaded file and warns before it starts one.
            owner = key.rpartition(":")[0]
            if self.win32.is_program(owner) or owner in self.win32.disk:
                self.win32.note_change("Removed the mark of a downloaded file", self.win32.full_path(path).rpartition(":")[0])
                return 1
        if not self._can_remove_file(key):
            return 0
        self._unlink_file(key)
        return 1

    def _can_remove_file(self, key, forced=False):
        """forced is for a move or a shell operation, which a read-only attribute does not stop."""
        item = self.win32.disk.get(key)
        if item is None:
            return self.win32.fail(5 if self.win32.is_program(key) else 2)
        if item.get("readonly") or not forced and self.win32.file_attributes.get(key, 0) & 1:
            return self.win32.fail(5)
        if any(not handle.get("share", 7) & 4 for handle in self._file_handles(item["data"])):
            return self.win32.fail(32)
        return 1

    def _unlink_file(self, key, replaced=False):
        item = self.win32.remove_path(key)
        self._sync_file(item["data"])
        if "known" in item and not replaced:
            self.win32.note_change("Deleted a file", item["path"])
        if not item["data"] and not item.get("launches"):
            return
        deleted = self.win32.deleted_files
        deleted.append(item)
        while len(deleted) > unpack_win32io.MAX_SNAPSHOT_FILES or sum(len(file["data"]) for file in deleted) > unpack_win32io.MAX_DISK:
            deleted.pop(0)

    def _copy(self, source, target):
        if self.win32.path_removed(source):
            return self.win32.fail(2)
        file = self.win32.created(source)
        data = file["data"] if file else self.data if self.win32.is_program(source) else self._system_file(source)
        if data is None:
            return self.win32.fail(2)
        existing = self.win32.created(target)
        if self.win32.full_path(source).casefold() == self.win32.full_path(target).casefold() or existing and data is existing["data"]:
            return self.win32.fail(32)
        self._sync_file(data)
        replaced = existing["data"] if existing else b""
        if self.win32._disk_bytes() + len(data) - (len(replaced) if isinstance(replaced, bytearray) else 0) > unpack_win32io.MAX_DISK:
            return self.win32.fail(112)
        copy = self.win32.open_created(target, 0x40000000, 2)
        if not copy or not self.win32.write(copy, bytes(data)):
            return 0
        self.win32.carry_attributes(self.win32.file_attributes.get(self.win32.full_path(source).casefold()),
                                    self.win32.full_path(target))
        return 1

    def api_CopyFile(self, a, wide):
        source, target = (self._text(pointer, wide) for pointer in a[:2])
        key = self.win32.full_path(target).casefold()
        if a[2] and key in self._file_names():
            return self.win32.fail(80)
        if key in self.win32.directories:
            return self.win32.fail(5)
        return self._copy(source, target)

    def api_CopyFileEx(self, a, wide):
        return self.api_CopyFile((*a[:2], a[5] & 1), wide)

    def api_MoveFile(self, a, wide):
        return self._move_file(self._text(a[0], wide), self._text(a[1], wide)) if a[1] else self.win32.fail(87)

    def api_MoveFileEx(self, a, wide):
        source, target = self._text(a[0], wide), self._text(a[1], wide) if a[1] else ""
        if a[2] & 4:  # MOVEFILE_DELAY_UNTIL_REBOOT
            if not source or source.startswith("\\\\") or target.startswith("\\\\"):
                return self.win32.fail(87)
            self.win32.note_reboot_move(self.win32.full_path(source), self.win32.full_path(target) if target else "")
            return 1
        return self._move_file(source, target, bool(a[2] & 1)) if target else self.win32.fail(87)

    def api_MoveFileWithProgress(self, a, wide):
        return self.api_MoveFileEx((*a[:2], a[4]), wide)

    def api_MoveFileTransacted(self, a, wide):
        item = self.objects.get(a[5], {})
        if item.get("kind") != "transaction":
            return self.win32.fail(6)
        if item.get("ended"):
            return self.win32.fail(6701)
        if "move" in item or a[4] & ~1:  # ponytail: one rename per transaction, with no cross-volume copy.
            return self.win32.fail(50)
        if not a[0] or not a[1]:
            return self.win32.fail(87)
        source, target = (self.win32.full_path(self._text(pointer, wide)) for pointer in a[:2])
        if not self._can_remove_file(source.casefold(), True):
            return 0
        if ntpath.splitdrive(source)[0].casefold() != ntpath.splitdrive(target)[0].casefold():
            return self.win32.fail(17)
        item["move"] = source, target, bool(a[4] & 1)
        return 1

    def _move_file(self, source, target, replace=False):
        key = self.win32.full_path(source).casefold()
        target = self.win32.full_path(target)
        destination = target.casefold()
        if key in self.win32.directories and key not in self.win32.disk:
            return self._move_folder(key, target, replace)
        own = self.win32.is_program(key) and destination != key  # Windows lets a running program rename its file.
        if not own and not self._can_remove_file(key, True):
            return 0
        old = None
        if destination != key and destination in self.win32.disk:
            if not replace:
                return self.win32.fail(183)
            if not self._can_remove_file(destination):
                return 0
            old = self.win32.disk[destination]
            self._unlink_file(destination, replaced=True)
        elif self.win32.is_program(target) or destination in self.win32.directories:
            return self.win32.fail(5)
        if own:
            self.win32.move_program(target)
            return 1
        attributes = self.win32.file_attributes.get(key)
        item = self.win32.remove_path(key)
        self.win32.carry_attributes(attributes, target)
        if "known" in item and key != destination:
            self.win32.note_change("Moved a file", f"{item['path']} to {target}")
        item["path"] = target
        item.pop("version", None)
        if old and "known" in old:
            item["known"] = old["known"]
        self.win32.disk[destination] = item
        for handle in self._file_handles(item["data"]):
            if handle["name"].casefold() == key:
                handle["name"] = target
        if self.delete_on_close.get(id(item["data"]), "").casefold() == key:
            self.delete_on_close[id(item["data"])] = target
        return 1

    def _move_folder(self, key, target, replace):
        destination, inside = target.casefold(), key + "\\"
        if destination != key and (destination in self.win32.directories or destination in self._file_names()):
            return self.win32.fail(5 if replace else 183)
        if destination.startswith(inside):
            return self.win32.fail(32)
        if ntpath.splitdrive(key)[0] != ntpath.splitdrive(destination)[0]:
            return self.win32.fail(17)
        files = [name for name in self.win32.disk if name.startswith(inside)]
        # Windows does not rename a folder while something in it is open or running.
        if self.win32.own_file["path"].casefold().startswith(inside) or any(
                next(self._file_handles(self.win32.disk[name]["data"]), None) is not None for name in files):
            return self.win32.fail(5)
        listed = [name for name in self._file_names() if name.startswith(inside) and name not in self.win32.disk]
        if destination != key and (key in self.win32.folders_at_start or listed
                                   or any("known" in self.win32.disk[name] for name in files)):
            self.win32.note_change("Moved a folder", f"{self.win32.directories[key]} to {target}")
        for name in [name for name in self.win32.directories if name == key or name.startswith(inside)]:
            path = target + self.win32.directories.pop(name)[len(key):]
            attributes = self.win32.file_attributes.pop(name, None)
            self.win32.directories[path.casefold()] = path
            self.win32.carry_attributes(attributes, path)
        for name in files:
            path = target + self.win32.disk[name]["path"][len(key):]
            attributes = self.win32.file_attributes.get(name)
            item = self.win32.remove_path(name)
            item["path"] = path
            self.win32.disk[path.casefold()] = item
            self.win32.carry_attributes(attributes, path)
        for name in listed:
            self.win32.remove_path(name)
        return 1

    def api_CopyFile2(self, a):
        flags = self._u32(a[2] + 4) if a[2] else 0  # COPYFILE2_EXTENDED_PARAMETERS
        return 0 if self.api_CopyFile((a[0], a[1], flags & 1), True) else 0x80070000 | self.win32.last_error

    def api_CreateHardLink(self, a, wide):
        target, source = (self.win32.full_path(self._text(pointer, wide)) for pointer in a[:2])
        if ntpath.splitdrive(target)[0].casefold() != ntpath.splitdrive(source)[0].casefold():
            return self.win32.fail(17)
        if self.win32.created(target) or self.win32.is_program(target) or target.casefold() in self.win32.directories:
            return self.win32.fail(183)
        item = self.win32.process_file(source)
        if item is None:
            return self.win32.fail(2)
        if len(self.win32.disk) >= unpack_win32io.MAX_REMOVED_PATHS:
            return self.win32.fail(112)
        read_only = item.get("readonly") or not isinstance(item["data"], bytearray)
        self.win32.disk[target.casefold()] = {"path": target, "data": item["data"], "readonly": read_only}
        return 1

    def api_ReplaceFile(self, a, wide):
        target, source, backup = (self._text(pointer, wide) if pointer else "" for pointer in a[:3])
        if not all(self.win32.created(path) or self.win32.is_program(path) for path in (target, source)):
            return self.win32.fail(2)
        if backup and not self._move_file(target, backup, True):
            return 0
        return self._move_file(source, target, True)

    def api_SHFileOperation(self, a, wide):
        """Copy, move or rename files. The names are in lists."""
        def names(pointer):
            text = self._bytes(pointer, 4096).decode("utf-16le" if wide else "cp1252", "replace")
            return [name for name in text.split("\0\0")[0].split("\0") if name]

        sources = names(self._rp(a[0] + 2 * self.PTR))
        target = self._rp(a[0] + 3 * self.PTR)
        operation = self._u32(a[0] + self.PTR)
        if operation == 3:  # FO_DELETE
            for source in sources:
                if not self._delete_listed(self.win32.full_path(source).casefold().rstrip("\\")):
                    return self.win32.last_error
        elif operation in (1, 2, 4) and target:
            flags = self._u32(a[0] + 4 * self.PTR) & 0xFFFF
            if not self._transfer_listed(sources, names(target), operation == 2, flags):
                return self.win32.last_error
        return 0

    def _folder_entries(self, path):
        """The files and folders that are right inside a folder."""
        key = path.casefold()
        found = [item for name, item in self.win32.directories.items() if ntpath.dirname(name) == key and name != key]
        return found + [item for name, (item, _) in self._file_names().items() if ntpath.dirname(name) == key]

    def _transfer_listed(self, sources, targets, copy, flags):
        """Copy or move for SHFileOperation: files, folders and patterns."""
        if not sources or not targets:
            return self.win32.fail(87)
        targets = [self.win32.full_path(target) for target in targets]
        found, pattern_used = [], False
        for source in sources:
            path = self.win32.full_path(source).rstrip("\\")
            folder, mask = ntpath.split(path)
            if "*" not in mask and "?" not in mask:
                found.append((path, False))
                continue
            mask = "*" if mask == "*.*" else mask.casefold().replace("[", "[[]")
            matches = [(entry, True) for entry in self._folder_entries(folder)
                       if fnmatchcase(ntpath.basename(entry).casefold(), mask)
                       and not (flags & 0x80 and entry.casefold() in self.win32.directories)]  # FOF_FILESONLY
            if not matches:
                return self.win32.fail(2)
            found, pattern_used = found + matches, True
        pairs = bool(flags & 1) and len(targets) == len(found) > 1  # FOF_MULTIDESTFILES
        target = targets[0]
        folder_named = target.endswith(("\\", "\\*.*", "\\*"))
        target = target.removesuffix("*.*").removesuffix("*").rstrip("\\")
        into = not pairs and (folder_named or pattern_used or len(found) > 1 or target.casefold() in self.win32.directories)
        if into:
            self._make_folders(target)
        for index, (path, matched) in enumerate(found):
            end = targets[index] if pairs else ntpath.join(target, ntpath.basename(path)) if into else target
            if not self._transfer(path, end, copy, matched):
                return 0
        return 1

    def _transfer(self, source, target, copy, matched, depth=0):
        key = source.casefold()
        if key not in self.win32.directories or key in self.win32.disk:
            # A file that only has a name cannot be copied here. Among many, it does not stop the others.
            if (matched or depth) and self.win32.created(source) is None and not self.win32.is_program(source):
                return 1
            return self._copy(source, target) if copy else self._move_file(source, target, True)
        if target.casefold() == key or target.casefold().startswith(key + "\\") or depth > 16:
            return self.win32.fail(32)
        if not copy and target.casefold() not in self.win32.directories:
            return self._move_file(source, target)
        self._make_folders(target)
        for entry in self._folder_entries(source):
            if not self._transfer(entry, ntpath.join(target, ntpath.basename(entry)), copy, matched, depth + 1):
                return 0
        if not copy and not self._folder_entries(source):
            self.win32.directories.pop(key, None)
        return 1

    def _delete_listed(self, key):
        """Delete what a name in a list of SHFileOperation stands for: a file, a folder with all in it, or a pattern."""
        if key in self.win32.directories:
            found = [name for name in self.win32.disk if name.startswith(key + "\\")]
            for name in [name for name in self.win32.directories if name == key or name.startswith(key + "\\")]:
                del self.win32.directories[name]
        elif "*" in key or "?" in key:
            folder, pattern = ntpath.split(key)
            pattern = "*" if pattern == "*.*" else pattern.replace("[", "[[]")
            found = [name for name in self.win32.disk
                     if ntpath.dirname(name) == folder and fnmatchcase(ntpath.basename(name), pattern)]
        else:
            found = [key]
        for name in found:
            if not self._can_remove_file(name, True):
                return False
            self._unlink_file(name)
        return True

    def api_GetTempFileName(self, a, wide):
        unique = a[2] & 0xFFFF or 0x3A7C
        folder = self._text(a[0], wide).rstrip("\\")
        path = f"{folder}\\{self._text(a[1], wide)[:3] if a[1] else ''}{unique:X}.tmp"
        self._store_text(a[3], path, wide)
        if not a[2] & 0xFFFF:
            self.win32.open_created(path, 0x40000000, 2)
        return unique

    def api_CreateDirectory(self, a, wide):
        path = self.win32.full_path(self._text(a[0], wide)).rstrip("\\")
        if path.casefold() in self.win32.directories:
            return self.win32.fail(183)
        self.win32.directories[path.casefold()] = path
        return 1

    def api_SHCreateDirectoryEx(self, a, wide):
        """Create a folder with all the folders above it."""
        path = self.win32.full_path(self._text(a[1], wide)).rstrip("\\")
        if path.casefold() in self.win32.directories:
            return 183
        self._make_folders(path)
        return 0

    def _make_folders(self, path):
        while path.casefold() not in self.win32.directories and len(path) > 3:
            self.win32.directories[path.casefold()] = path
            path = ntpath.dirname(path)

    def api_SHCreateDirectory(self, a):
        return self.api_SHCreateDirectoryEx(a, True)

    def api_RemoveDirectory(self, a, wide):
        path = self.win32.full_path(self._text(a[0], wide)).rstrip("\\").casefold()
        if path not in self.win32.directories:
            return self.win32.fail(267 if path in self._file_names() else 2)
        if self._folder_entries(path):
            return self.win32.fail(145)
        del self.win32.directories[path]
        self.win32.file_attributes.pop(path, None)
        return 1

    def _note_command(self, command):
        if len(self.commands) < MAX_COMMANDS and command[:1024] not in self.commands:
            self.commands.append(command[:1024])

    def _launch(self, command, service=False, application="", suspended=False, cwd="", environment=None, child_pid=0,
                *, how="", shell=False):
        """Record the start of a program. application is its file when the call named it apart from the command line."""
        command = command.strip()
        shown = with_program(application, command)
        self.log.append(f"Process {shown[:200]!r}{' (suspended)' if suspended else ''}")
        if not suspended:
            self._note_command(shown)
            self.win32.note_started(command, service, application, cwd, environment=environment, child_pid=child_pid,
                                    how=how, shell=shell)

    def api_WinExec(self, a):
        command = self._text(a[0], False, 1024)
        file, command = self.win32.resolve_process(command, fallback=self._system_process_file)
        if file is None:
            self.win32.note_unfollowed(command, self.win32.cwd)
            return 2
        if file["data"] is not None:
            self._sync_file(file["data"])
        if self.win32.bad_executable(file) or self.win32.needs_association(file):
            return 11
        self._launch(command, application=file["path"], how="WinExec")
        return 33

    def _shell_execute(self, file, parameters, directory, wide, process_out=0, *, verb=0, api="ShellExecute", mask=0):
        file, parameters, cwd = (self._text(p, wide, 1024) if p else "" for p in (file, parameters, directory))
        action = self._text(verb, wide, 128).casefold() if verb else "open"
        if not file:
            return self.win32.fail(2)
        if action not in ("open", "runas", "explore") or mask & 0x3:  # SEE_MASK_CLASSNAME / CLASSKEY
            self.win32.note_unfollowed(f"{api} {action} {file}", cwd)
            return self.win32.fail(1155)
        if mask & 0x200:  # SEE_MASK_DOENVSUBST
            file, parameters, cwd = (self.win32.expand(text) for text in (file, parameters, cwd))
        application = file.strip('"')
        folder = self.win32.full_path(cwd) if cwd else self.win32.cwd
        normalized = self.win32.full_path(application, folder).rstrip("\\")
        if normalized.casefold() in self.win32.directories:
            return 1
        if action == "explore":
            return self.win32.fail(2)
        known, _ = self.win32.resolve_process(f'"{application}"', cwd=folder, fallback=self._system_process_file)
        if known is not None and known["data"] is not None:
            self._sync_file(known["data"])
        if self.win32.bad_executable(known):
            return self.win32.fail(193)
        application = known["path"] if known else application
        command = f'"{application}" {parameters}'.rstrip()
        how = f"{api} ({action})"
        if known is None and re.match(r"(?:https?|ftps?)://|www\.", file.strip('"'), re.IGNORECASE):
            self.win32.note_change("Opened a web address", file.strip('"'))
            return 1
        if known is None and (self.win32.removed_program(application, folder) or
                              ntpath.splitext(application)[1].casefold() in (".exe", ".com", ".scr")):
            self.win32.note_unfollowed(command, folder)
            return self.win32.fail(2)
        if process_out and known and ntpath.splitext(application)[1].casefold() in (".exe", ".com", ".scr", ".bat", ".cmd"):
            process, thread, _ = self._start_child(command, application, False, cwd, how=how)
            if not process:
                return 0
            del self.objects[thread]
            self._wp(process_out, process)
        else:
            if known and not application.casefold().endswith(unpack_win32io.PROGRAMS + unpack_win32io.ASSOCIATED):
                self.win32.note_unfollowed(command, folder)
            else:
                self._launch(command, application=application, cwd=cwd, how=how, shell=True)
        return 1

    def api_ShellExecute(self, a, wide):
        if self._shell_execute(a[2], a[3], a[4], wide, verb=a[1]):
            return 42
        return {193: 11, 1155: 31}.get(self.win32.last_error, 2)

    def api_ShellExecuteEx(self, a, wide):
        info = a[0]
        process = info + (0x68 if self.PTR == 8 else 0x38)
        if not info or self._u32(info) < process + self.PTR - info:
            return self.win32.fail(87)
        self._wp(process, 0)
        mask = self._u32(info + 4)
        base = info + (0x18 if self.PTR == 8 else 0x10)
        instance = info + (0x38 if self.PTR == 8 else 0x20)
        if mask & 0x4 and self._rp(instance + self.PTR):
            self.win32.note_unfollowed("ShellExecuteEx with an item ID list", self.win32.cwd)
            self._wp(instance, 2)
            return self.win32.fail(2)
        done = self._shell_execute(self._rp(base), self._rp(base + self.PTR), self._rp(base + 2 * self.PTR), wide,
                                   process if mask & 0x40 else 0, verb=self._rp(base - self.PTR), api="ShellExecuteEx", mask=mask)
        self._wp(instance, 42 if done else {193: 11, 1155: 31}.get(self.win32.last_error, 2))
        return done


class Child:
    """The memory of another process, as far as the sample writes to it."""

    def __init__(self, name, pid, image=None, base=STUB_BASE, entry=0, peb=0, pointer_size=4, available=None):
        self.name, self.pid, self.entry, self.peb, self.base = name, pid, entry, peb, base
        self.path = None
        self.regions = {}
        self.shared = {}
        self.available = available
        self.written = False
        self.starts = []  # Used to bound early checkpoints.
        self.code_started = False
        self.exit_code = None
        self.first_thread = {"entry": entry, "suspend_count": 0, "started": True, "apcs": []}
        self.launch = None  # The command line and the program that run once a suspended process is resumed.
        self.waited = False
        self.original = bytes(image or b"")  # What is at the base before the sample writes there.
        if image:
            self.regions[base] = bytearray(image)
        if peb:
            page = bytearray(0x1000)
            page[2 * pointer_size:3 * pointer_size] = base.to_bytes(pointer_size, "little")
            self.regions[peb] = page

    def allocate(self, address, size):
        size = max(size + 0xFFF & ~0xFFF, 0x1000)
        if size + sum(map(len, self.regions.values())) > MAX_CHILD_MEMORY or self.available and not self.available(size):
            return 0
        if not address:
            address = 0x02000000
            for base in sorted(self.regions):
                if base < address + size and address < base + len(self.regions[base]):
                    address = base + len(self.regions[base]) + 0xFFFF & ~0xFFFF
        address &= ~0xFFF
        if self._find(address) is None:
            self.regions[address] = bytearray(size)
        return address

    def _find(self, address):
        return next((base for base, data in self.regions.items() if base <= address < base + len(data)), None)

    def read(self, address, size):
        base = self._find(address)
        if base in self.shared:
            item = self.shared[base]
            offset = address - base
            return item["pages"].read(item["offset"] + offset, min(size, item["size"] - offset))
        return bytes(self.regions[base][address - base:address - base + size]) if base is not None else b""

    def write(self, address, data):
        base = self._find(address)
        if base is None:
            base = self.allocate(address, (address & 0xFFF) + len(data))
            if not base:
                return False
        offset, region = address - base, self.regions[base]
        if base in self.shared:
            item = self.shared[base]
            if offset + len(data) > item["size"]:
                return False
            item["pages"].write(item["offset"] + offset, data)
            self.written = True
            return True
        if offset + len(data) > len(region):
            growth = offset + len(data) - len(region)
            if growth + sum(map(len, self.regions.values())) > MAX_CHILD_MEMORY or self.available and not self.available(growth):
                return False
            region += bytes(growth)
        region[offset:offset + len(data)] = data
        self.written = self.written or base != self.peb
        return True


APC_QUEUED = "APC queued"


class ChildProcesses:
    """Processes the sample starts or opens. Their memory is recorded and never executed."""

    # Offsets in CONTEXT: size, flags, first argument register (the entry point), PEB register, IP, SP, flags register.
    CONTEXTS = {4: (0xCC, 0x00, 0xB0, 0xA4, 0xB8, 0xC4, 0xC0), 8: (0x4D0, 0x30, 0x80, 0x88, 0xF8, 0x98, 0x44)}
    CURRENT_PROCESS = DWORD

    def _init_children(self):
        self.children = {}
        self.commands = []
        self.image_released = False
        self.captured = []
        self.suspended_state_bytes = 0

    def _child(self, handle):
        """The process behind a handle, or None for the sample itself."""
        return self.objects.get(handle, {}).get("child")

    def _child_ended(self, child):
        """A program that the sample started is over at once, since only its start is recorded. Others keep running."""
        return child is None or child.exit_code is not None or child.pid not in self.INJECTABLE and child.launch is None

    def _child_exit_code(self, child):
        return (child.exit_code or 0) if child is not None and self._child_ended(child) else 259

    def _child_thread(self, handle):
        return self.objects.get(handle, {}).get("remote")

    def _child_thread_exit_code(self, handle):
        child = self._child(handle)
        return child.exit_code if child.exit_code is not None else 0 if self._child_thread(handle)["started"] else 259

    def _child_thread_handle(self, child, thread):
        return self._object("process thread", child=child, remote=thread)

    def _add_child(self, child):
        child.available = self._memory_available
        self.children[child.pid] = child
        return self._object("process", child=child), self._child_thread_handle(child, child.first_thread)

    def _child_start(self, child, address, how="remote thread"):
        """Keep what is at an address where code starts. A call queued to a running thread may never start."""
        certain = how != APC_QUEUED
        self.log.append(f"{child.name}: {how} at {address:#x}")
        if certain:
            child.code_started = True
            child.starts.append(address)
        base = child._find(address)
        if base is None or not (child.written or child.shared or any(
                isinstance(target, tuple) and target[0] is child for *_, target in self.captured)):
            return
        size = len(child.regions[base])
        snapshot = Block(base, size, contents=child.read(base, size), start=address)
        for origin, place, blob, run in self._child_payloads(child, snapshot):
            run = run if certain or not run else "uncertain"
            index = self._child_copy(child, place, blob, origin)
            if index is not None:
                old_origin, old_place, old_blob, target = self.captured[index]
                if target[2] is True or target[2] == run:
                    continue
                self.captured.pop(index)
                self.captured.append((old_origin, old_place, old_blob, (child, place, run)))
            else:
                self._keep_child_payloads(((origin, place, blob, (child, place, run)),))

    def _new_child_thread(self, child, entry, suspended):
        if child.exit_code is not None:
            return self.win32.fail(5)
        if not suspended:
            self._child_start(child, entry)
        return self._child_thread_handle(child, {"entry": entry, "suspend_count": int(suspended),
                                                 "started": not suspended, "apcs": []})

    def _create_process(self, a, wide, how):
        application = self._text(a[0], wide, 1024) if a[0] else ""
        command = self._text(a[1], wide, 1024) if a[1] else ""
        cwd = self._text(a[7], wide, 1024) if a[7] else ""
        environment = self._process_environment(a[6], bool(a[5] & 0x400)) if a[6] else None
        process, thread, child = self._start_child(command, application, bool(a[5] & 4), cwd, environment, how=how)
        if child is None:
            return 0
        flags, stdin = (0x3C, 0x50) if self.PTR == 8 else (0x2C, 0x38)
        if a[8] and self._u32(a[8] + flags) & 0x100:  # STARTF_USESTDHANDLES
            self._give_input(self._rp(a[8] + stdin), child.name)
        if a[9]:
            self._wp(a[9], process, thread)
            self._w32(a[9] + 2 * self.PTR, child.pid, child.pid + 4)
        return 1

    def _process_environment(self, address, wide):
        values, width = {}, 2 if wide else 1
        end = address + (64 << 10)
        while address < end and len(values) < 128:
            raw = _read_text(self.mu, address, width, (end - address) // width)
            if not raw:
                break
            text = raw.decode("utf-16le" if wide else "cp1252", "replace")
            first = text.startswith("=")
            key, sep, value = text[first:].partition("=")
            key = text[:first] + key
            if sep and key:
                values[key] = value
            address += len(raw) + width
        return values

    def _start_child(self, command, application, suspended, cwd="", environment=None, *, how="CreateProcess"):
        """Start a program. Returns the handles of its process and its thread, and its record."""
        file, command = self.win32.resolve_process(command, application, fallback=self._system_process_file)
        if file is None:
            self.win32.fail(2)
            self.win32.note_unfollowed(with_program(application, command), cwd or self.win32.cwd)
            return 0, 0, None
        folder = self.win32.full_path(cwd) if cwd else self.win32.cwd
        if cwd and ntpath.normpath(folder).casefold() not in self.win32.directories and not folder.casefold().startswith(unpack_win32io.SYSTEM_TREES):
            self.win32.fail(267)
            return 0, 0, None
        self._sync_file(file["data"])
        if self.win32.bad_executable(file) or self.win32.needs_association(file):
            self.win32.fail(193)
            self.win32.note_unfollowed(with_program(application, command), folder)
            return 0, 0, None
        name = ntpath.basename(file["path"])
        if file["data"] is not None:
            application = file["path"]
        pid = self._new_id()
        if file["data"] is not None and self.win32.is_sample(file["data"]):
            image, base, entry = self.initial, self.base, self.entry
        else:
            image, base = self._placeholder_image(), STUB_BASE
            entry = base + 0x1000
        if not self._memory_available(len(image) + PAGE):
            self.win32.fail(8)
            return 0, 0, None
        self._launch(command, application=application, suspended=suspended, cwd=folder, environment=environment, child_pid=pid, how=how)
        child = Child(name, pid, image, base, entry, self.PEB, self.PTR)
        child.path = file["path"]
        if suspended:
            inherited = environment is None
            environment = dict(self.environment) if inherited else environment
            size = sum(len(name) + len(value) for name, value in environment.items())
            if self.suspended_state_bytes + size > MAX_SUSPENDED_STATE:
                environment, size = None, 0
            self.suspended_state_bytes += size
            frozen = None
            if file is self.win32.own_file:
                frozen = {**file, "launch_owner": file}
            elif file["data"] is not None and (digest := self.win32._remember_file(file)):
                data = self.win32.file_versions[file["path"].casefold(), digest]
                frozen = {"path": file["path"], "data": data, "version": file["version"], "launch_owner": file}
            child.launch = command, application, folder, environment, inherited, size, how, frozen, file["data"] is not None
        child.first_thread.update(suspend_count=int(suspended), started=not suspended)
        return (*self._add_child(child), child)

    def _system_process_file(self, path, cwd, default_extension):
        path = path.rstrip(" ")
        if default_extension and not ntpath.splitext(path)[1]:
            path += ".exe"
        full = self.win32.full_path(path, cwd).casefold()
        for folder, names in ((unpack_win32io.SYSTEM_DIR, SYSTEM_PROGRAMS), (unpack_win32io.WINDOWS_DIR, WINDOWS_FILES)):
            for name in names:
                candidate = ntpath.join(folder, name)
                # A bare name is also found in the folder of PowerShell, which is on the PATH.
                if name.endswith(".exe") and (full == candidate.casefold() or
                                              path.casefold() == ntpath.basename(name).casefold()):
                    if not self.win32.path_removed(candidate):
                        return {"path": candidate, "data": None}
        return None

    def api_InitializeProcThreadAttributeList(self, a):
        # The first call has no list and asks for the size.
        self._wp(a[3], self.PTR * 3 * (1 + (a[1] & DWORD)))
        return 1 if a[0] else self.win32.fail(122)

    def api_CreateProcess(self, a, wide):
        return self._create_process(a, wide, "CreateProcess" + ("W" if wide else "A"))

    def api_CreateProcessInternal(self, a, wide):
        return self._create_process(a[1:], wide, "CreateProcessInternal" + ("W" if wide else "A"))

    def api_CreateProcessAsUser(self, a, wide):
        return self._create_process(a[1:], wide, "CreateProcessAsUser" + ("W" if wide else "A"))

    def api_CreateProcessWithTokenW(self, a):
        return self._create_process((a[2], a[3], 0, 0, 0, *a[4:9]), True, "CreateProcessWithTokenW")

    def api_CreateProcessWithLogonW(self, a):
        return self._create_process((a[4], a[5], 0, 0, 0, *a[6:11]), True, "CreateProcessWithLogonW")

    def api_RtlCreateProcessParametersEx(self, a):
        """Put the program and its command line where NtCreateUserProcess looks for them."""
        block, place = self._heap(0x440), PROCESS_PARAMETERS[self.PTR]
        self._w32(block, 0x440, 0x440, 1)
        for offset, text in ((CURRENT_DIRECTORY[self.PTR], a[3]), (place, a[1]), (place + 2 * self.PTR, a[4] or a[1])):
            if text:
                self.mu.mem_write(block + offset, self._bytes(text, 2 * self.PTR))
        self._wp(block + place + 4 * self.PTR, a[5])
        self._wp(a[0], block)
        return 0

    api_RtlCreateProcessParameters = api_RtlCreateProcessParametersEx

    def _native_child(self, parameters, suspended, how, image=""):
        if not parameters:
            self.win32.fail(87)
            return 0, 0, None
        place = parameters + PROCESS_PARAMETERS[self.PTR]
        application = image or self._path_text(place)
        command = self._counted_text(place + 2 * self.PTR, True)
        cwd = self._path_text(parameters + CURRENT_DIRECTORY[self.PTR])
        env = self._rp(place + 4 * self.PTR)
        return self._start_child(command, application, suspended, cwd, self._process_environment(env, True) if env else None,
                                 how=how)

    def nt_CreateUserProcess(self, a):
        process, thread, _ = self._native_child(a[8], bool(a[7] & 1), "NtCreateUserProcess")
        if not process:
            return PROCESS_STATUS.get(self.win32.last_error, 0xC000000D)
        self._wp(a[0], process)
        self._wp(a[1], thread)
        return 0

    def api_RtlCreateUserProcess(self, a):
        if not a[0] or not a[2] or not a[9]:
            return 0xC000000D
        process, thread, child = self._native_child(a[2], True, "RtlCreateUserProcess", self._path_text(a[0]))
        if child is None:
            return PROCESS_STATUS.get(self.win32.last_error, 0xC000000D)
        self._wp(a[9] + self.PTR, process, thread, child.pid, child.pid + 4)
        return 0

    def nt_OpenProcess(self, a):
        handle = self.api_OpenProcess((a[1], 0, self._rp(a[3]) if a[3] else 0))
        self._wp(a[0], handle)
        return 0 if handle else 0xC000000B

    def nt_OpenThread(self, a):
        handle = self.api_OpenThread((a[1], 0, self._rp(a[3] + self.PTR) if a[3] else 0))
        self._wp(a[0], handle)
        return 0 if handle else 0xC000000B

    def _placeholder_image(self):
        """A small PE that stands for the host executable, whose real contents are not available."""
        image = bytearray(self._system_header())
        optional = struct.unpack_from("<I", image, 0x3C)[0] + 24
        image += bytes(0x8000 - len(image))
        struct.pack_into("<I", image, optional + 16, 0x1000)
        if self.PTR == 8:
            struct.pack_into("<Q", image, optional + 24, STUB_BASE)
        else:
            struct.pack_into("<I", image, optional + 28, STUB_BASE)
        struct.pack_into("<I", image, optional + 56, 0x8000)
        struct.pack_into("<Q", image, optional + (112 if self.PTR == 8 else 96), 0)
        return image

    def api_OpenProcess(self, a):
        identity = a[2] & DWORD
        if identity == unpack_win32io.PROCESS_ID:
            return self.CURRENT_PROCESS
        child = self._running_child(identity)
        return self._add_child(child)[0] if child else self.win32.fail(5 if identity else 87)

    def _running_child(self, identity):
        """A process that the sample started, or one that ran before and that it may open."""
        if identity in self.INJECTABLE and identity not in self.children:
            child = Child(self.INJECTABLE[identity], identity, pointer_size=self.PTR)
            if child.name == "explorer.exe":  # The shell is not in the system folder, and programs check where it is.
                child.path = unpack_win32io.WINDOWS_DIR + "\\explorer.exe"
            return child
        return self.children.get(identity)

    def _open_child_thread(self, identity):
        child = self.children.get(identity - 4) or self._running_child(identity - FIRST_THREAD)
        if child is None:
            return self.win32.fail(87)
        child.available = self._memory_available
        self.children[child.pid] = child
        return self._child_thread_handle(child, child.first_thread)

    def api_TerminateProcess(self, a):
        handle, code = a[0], a[1] & DWORD
        if handle == self.CURRENT_PROCESS:
            return self._quit(code)
        item = self.objects.get(handle, {})
        if item.get("kind") != "process":
            return self.win32.fail(6)
        child = item["child"]
        if child.exit_code is not None:
            return self.win32.fail(5)
        if child.launch:
            self.suspended_state_bytes -= child.launch[5]
            child.launch = None
        child.exit_code = code
        self.win32.note_change("Ended a program", child.name)
        return 1

    def _note_shutdown(self, restart, how):
        self.win32.note_change(f"Told Windows to {'restart' if restart else 'shut down'}", how)
        return 1

    def api_ExitWindowsEx(self, a):
        if not a[0] & 0xB:  # Without EWX_SHUTDOWN, EWX_REBOOT or EWX_POWEROFF, the user is only signed out.
            self.win32.note_change("Signed the user out", "ExitWindowsEx")
            return 1
        return self._note_shutdown(a[0] & 2, "ExitWindowsEx")

    def api_InitiateSystemShutdown(self, a, wide):
        return self._note_shutdown(a[4], "InitiateSystemShutdown")

    api_InitiateSystemShutdownEx = api_InitiateSystemShutdown

    def api_InitiateShutdown(self, a, wide):
        self._note_shutdown(a[3] & 0x4, "InitiateShutdown")  # SHUTDOWN_RESTART
        return 0  # ERROR_SUCCESS

    def nt_ShutdownSystem(self, a):
        self._note_shutdown(a[0] & DWORD == 1, "NtShutdownSystem")
        return 0

    def api_GetExitCodeProcess(self, a):
        if a[0] != self.CURRENT_PROCESS and self.objects.get(a[0], {}).get("kind") != "process":
            return self.win32.fail(6)
        self._w32(a[1], self._child_exit_code(self._child(a[0])))
        return 1

    def _capture(self, child, address, data):
        """Keep only complete programs in successful writes, tied to their destination."""
        if len(self.captured) >= MAX_CAPTURED:
            return
        found = pe_at(data, image_base=address, complete=True)
        if found and self._child_copy(child, address, found[0], "") is None:
            self._keep_child_payloads(((f"written to {child.name}", address, found[0], (child, address, None)),))

    def _write_child(self, handle, address, source, size, written, patch_code=False):
        child = self._child(handle)
        if size and (not self._usable(source, size)
                     or child is None and not self._usable(address, size, write=True, patch_code=patch_code)):
            return False
        data = self._bytes(source, size)
        if child is None:
            self._write_guest_memory(address, data)
        else:
            if data and not child.write(address, data):
                return False
            if data[:2] == b"MZ":
                self._capture(child, address, data)
            base = child._find(address)
            view = child.shared.get(base)
            if data and view is not None:
                self._invalidate_section(view["pages"], view["offset"] + address - base, len(data))
        if written:
            self._wp(written, len(data))
        return True

    def api_WriteProcessMemory(self, a):
        if a[0] != self.CURRENT_PROCESS and self._child(a[0]) is None:
            return self.win32.fail(6)
        return 1 if self._write_child(*a[:5], patch_code=True) else self.win32.fail(998)

    def nt_WriteVirtualMemory(self, a):
        if a[0] != self.CURRENT_PROCESS and self._child(a[0]) is None:
            return 0xC0000008
        return 0 if self._write_child(*a[:5]) else 0xC0000005

    def _read_child(self, handle, address, buffer, size, read):
        child = self._child(handle)
        # System DLLs have the same place in every process.
        shared = child and child._find(address) is None and any(
            base <= address < base + length for base, length in self.system_modules())
        if size and (not self._usable(buffer, size, write=True)
                     or (child is None or shared) and not self._usable(address, size)):
            if read:
                self._wp(read, 0)
            return False
        data = child.read(address, size) if child and not shared else self._bytes(address, size)
        if len(data) < size:
            return False
        if data:
            self._write_guest_memory(buffer, data)
        if read:
            self._wp(read, size)
        return True

    def api_ReadProcessMemory(self, a):
        if a[0] != self.CURRENT_PROCESS and self._child(a[0]) is None:
            return self.win32.fail(6)
        return 1 if self._read_child(*a[:5]) else self.win32.fail(299)

    def nt_ReadVirtualMemory(self, a):
        if a[0] != self.CURRENT_PROCESS and self._child(a[0]) is None:
            return 0xC0000008
        return 0 if self._read_child(*a[:5]) else 0x8000000D

    def api_VirtualAllocEx(self, a):
        child = self._child(a[0])
        if child is None:
            return self.api_VirtualAlloc(a[1:])
        return child.allocate(a[1], a[2]) or self.win32.fail(8)

    api_VirtualAllocExNuma = api_VirtualAlloc2 = api_VirtualAlloc2FromApp = api_VirtualAllocEx

    def api_VirtualAllocFromApp(self, a):
        return self.api_VirtualAlloc(a)

    def api_VirtualProtectFromApp(self, a):
        return self.api_VirtualProtect(a)

    def nt_AllocateVirtualMemory(self, a):
        child = self._child(a[0])
        base, size = self._rp(a[1]), self._rp(a[3])
        address = child.allocate(base, size) if child else self.api_VirtualAlloc([base, size, a[4], a[5]])
        if address is None:
            return None
        if not address:
            return {87: 0xC000000D, 487: 0xC0000018}.get(self.win32.last_error, 0xC0000017)
        self._wp(a[1], address)
        self._wp(a[3], size + 0xFFF & ~0xFFF)
        return 0

    def nt_AllocateVirtualMemoryEx(self, a):
        return self.nt_AllocateVirtualMemory((*a[:2], 0, *a[2:5]))

    def api_VirtualFreeEx(self, a):
        child = self._child(a[0])
        if child is None:
            return self.api_VirtualFree(a[1:])
        address, size, kind = a[1], a[2], a[3] & DWORD
        region = child.regions.get(address)
        if kind != RELEASE or size:
            return self.win32.fail(87)
        if region is None or address in child.shared:
            return self.win32.fail(487)
        self._unmap_child(child, address)
        return 1

    def nt_FreeVirtualMemory(self, a):
        size = self._rp(a[2]) if a[2] else 0
        done = self.api_VirtualFreeEx([a[0], self._rp(a[1]), 0 if a[3] & DWORD == RELEASE else size, a[3]])
        return None if done is None else 0 if done else 0xC0000045

    def api_VirtualProtectEx(self, a):
        if self._child(a[0]):
            if a[4]:
                self._w32(a[4], 0x40)
            return 1
        return self.api_VirtualProtect(a[1:])

    def nt_ProtectVirtualMemory(self, a):
        address, size = self._rp(a[1]), self._rp(a[2])
        done = self.api_VirtualProtectEx([a[0], address, size, a[3], a[4]])
        if done:
            base = address & -PAGE
            self._wp(a[1], base)
            self._wp(a[2], ((address + size + PAGE - 1) & -PAGE) - base)
            return 0
        return None if done is None else 0xC0000045

    def _get_context(self, handle, address):
        child = self._child(handle)
        if child is None:
            return self._own_context(handle, address)
        thread = self._child_thread(handle)
        if thread is None:
            return False
        size, _, start, peb, ip, sp, flags = self.CONTEXTS[self.PTR]
        context = bytearray(self.mu.mem_read(address, size))
        stack = 0x0019FFF0 if self.PTR == 4 else 0x0014FFF0
        for offset, value in ((start, thread["entry"]), (peb, child.peb), (ip, self._module_address("ntdll.dll", "RtlUserThreadStart")),
                              (sp, stack)):
            context[offset:offset + self.PTR] = value.to_bytes(self.PTR, "little")
        struct.pack_into("<I", context, flags, 0x202)
        self.mu.mem_write(address, bytes(context))
        return True

    def _set_context(self, handle, address):
        child = self._child(handle)
        if child is None:
            return self._set_own_context(handle, address)
        thread = self._child_thread(handle)
        if thread is None:
            return False
        size, flags, start, _, ip, _, _ = self.CONTEXTS[self.PTR]
        context = bytes(self.mu.mem_read(address, size))
        if struct.unpack_from("<I", context, flags)[0] & 3:
            first, address = (int.from_bytes(context[at:at + self.PTR], "little") for at in (start, ip))
            started = address == self._module_address("ntdll.dll", "RtlUserThreadStart")
            thread["entry"] = first if started else address
            thread["entry_pending"] = True
            if thread is child.first_thread:
                child.entry = thread["entry"]
            self.log.append(f"{child.name}: entry point set to {thread['entry']:#x}")
        return True

    def api_GetThreadContext(self, a):
        return 1 if self._get_context(a[0], a[1]) else self.win32.fail(6)

    def api_SetThreadContext(self, a):
        return 1 if self._set_context(a[0], a[1]) else self.win32.fail(6)

    api_Wow64GetThreadContext, api_Wow64SetThreadContext = api_GetThreadContext, api_SetThreadContext

    def nt_GetContextThread(self, a):
        return 0 if self._get_context(a[0], a[1]) else 0xC0000008

    def nt_SetContextThread(self, a):
        return 0 if self._set_context(a[0], a[1]) else 0xC0000008

    # Ways to start code in another process. The own_ methods act on the sample's own threads.

    def api_CreateRemoteThread(self, a):
        child = self._child(a[0])
        return self._new_child_thread(child, a[3], bool(a[5] & 4)) if child else self.api_CreateThread(a[1:])

    api_CreateRemoteThreadEx = api_CreateRemoteThread

    def nt_CreateThreadEx(self, a):
        child = self._child(a[3])
        suspended = bool(a[6] & 1)
        handle = self._new_child_thread(child, a[4], suspended) if child else self._new_thread(a[4], [a[5]], suspended)
        self._wp(a[0], handle)
        return 0 if handle else 0xC0000017

    def api_RtlCreateUserThread(self, a):
        child = self._child(a[0])
        suspended = bool(a[2] & 0xFF)
        handle = self._new_child_thread(child, a[6], suspended) if child else self._new_thread(a[6], [a[7]], suspended)
        if a[8]:
            self._wp(a[8], handle)
        return 0 if handle else 0xC0000017

    def api_ResumeThread(self, a):
        child = self._child(a[0])
        if child is None:
            return self.own_ResumeThread(a[0])
        thread = self._child_thread(a[0])
        return self._resume_child_thread(child, thread) if thread is not None else self.win32.fail(6)

    def _resume_child_thread(self, child, thread):
        if child.exit_code is not None:
            self.win32.fail(5)
            return DWORD
        count = thread["suspend_count"]
        thread["suspend_count"] = max(0, count - 1)
        if count != 1:
            return count
        first_run = not thread["started"]
        if first_run:
            for routine in thread["apcs"]:
                self._child_start(child, routine, "APC")
            thread["apcs"].clear()
            thread["started"] = True
        if thread.pop("entry_pending", False) or first_run:
            self._child_start(child, thread["entry"], "resumed")
        if thread is child.first_thread and child.launch:
            command, application, cwd, environment, inherited, size, how, image, had_image = child.launch
            self.suspended_state_bytes -= size
            child.launch = None
            self._note_command(with_program(application, command))
            if not child.written and not child.shared:  # Otherwise the process runs what the sample wrote into it.
                if had_image and image is None:
                    self.win32.note_unfollowed(with_program(application, command), cwd)
                    return 1
                context = self._launch_state(environment, inherited=inherited)
                self.win32.note_started(command, application=application, cwd=cwd, environment=environment,
                                        context=context, child_pid=child.pid, how=f"{how} (resumed)", image=image)
        return 1

    def _suspend_child_thread(self, thread):
        count = thread["suspend_count"]
        thread["suspend_count"] += 1
        return count

    def nt_ResumeThread(self, a):
        count = self.api_ResumeThread(a)
        if count is None:
            return None
        if count == DWORD:
            return 0xC000004B  # STATUS_THREAD_IS_TERMINATING
        if a[1]:
            self._w32(a[1], count)
        return 0

    nt_AlertResumeThread = nt_ResumeThread

    def nt_ResumeProcess(self, a):
        child = self._child(a[0])
        if child:
            self._resume_child_thread(child, child.first_thread)
        return 0

    def _queue_child_apc(self, handle, routine):
        thread = self._child_thread(handle)
        if thread is None or self._child(handle).exit_code is not None:
            return False
        if not thread["started"]:
            thread["apcs"].append(routine)
        else:  # A thread that runs takes the call only when it waits alertably.
            self._child_start(self._child(handle), routine, APC_QUEUED)
        return True

    def api_QueueUserAPC(self, a):
        if self._child(a[1]):
            return int(self._queue_child_apc(a[1], a[0]))
        return int(self.own_QueueApc(a[1], a[0], [a[2]]))

    api_QueueUserAPC2 = api_QueueUserAPC

    def nt_QueueApcThread(self, a):
        queued = self._queue_child_apc(a[0], a[1]) if self._child(a[0]) else self.own_QueueApc(a[0], a[1], list(a[2:5]))
        return 0 if queued else 0xC0000008

    def nt_QueueApcThreadEx(self, a):
        return self.nt_QueueApcThread((a[0], *a[2:]))

    # Sections shared between processes

    def nt_CreateSection(self, a):
        file = self.win32.files.get(a[6])
        if a[6] and file is None:
            return 0xC0000008
        size = struct.unpack("<Q", self.mu.mem_read(a[3], 8))[0] if a[3] else 0
        name = self._section_name(a[2])
        if name in self.named_objects:
            return 0xC0000024  # STATUS_OBJECT_TYPE_MISMATCH
        if name and name in self.named_maps:
            return 0xC0000035
        item = self._new_section(file, size, bool(a[5] & SEC_IMAGE), name)
        if item is None:
            return {8: 0xC0000017, 193: 0xC000007B}.get(self.win32.last_error, 0xC000000D)
        self._wp(a[0], self._mapping_handle(item))
        return 0

    def nt_CreateProcessEx(self, a):
        """Starts a process from an image section. The file behind it may be gone or changed by now."""
        item = self.win32.files.get(a[5], {})
        if not item.get("image"):
            return 0xC00000BB
        if not self._memory_available(item["size"] + PAGE):
            return 0xC0000017
        base = preferred_base(item["data"])
        name = ntpath.basename(item["path"]) or "section"
        entry = struct.unpack_from("<I", item["data"], struct.unpack_from("<I", item["data"], 0x3C)[0] + 40)[0]
        child = Child(name, self._new_id(), load_image(item["data"]), base, base + entry, self.PEB, self.PTR)
        if len(self.captured) < MAX_CAPTURED:
            self._keep_child_payloads((("behind a new process", name, item["data"], (child, base, None)),))
        self.log.append(f"Process {name!r} made from a section")
        self._wp(a[0], self._add_child(child)[0])
        return 0

    nt_CreateProcess = nt_CreateProcessEx

    def nt_MapViewOfSection(self, a):
        item = self.win32.files.get(a[0], {})
        if item.get("kind") != "section":
            return self._map_other_section(a)
        offset = struct.unpack("<Q", self.mu.mem_read(a[5], 8))[0] & -GRANULARITY if a[5] and not item["image"] else 0
        size = self._rp(a[6]) if a[6] and not item["image"] else 0
        place = self._rp(a[2]) & -GRANULARITY
        address = self._section_view(item, place, offset, size, a[9] & DWORD, self._child(a[1]))
        if not address:
            return {87: 0xC000001F, 487: 0xC0000018}.get(self.win32.last_error, 0xC0000017)
        self._wp(a[2], address)
        if a[5] and not item["image"]:
            self.mu.mem_write(a[5], struct.pack("<Q", offset))
        if a[6]:
            self._wp(a[6], ((size or item["size"] - offset) + PAGE - 1) & -PAGE)
        return 0x40000003 if item["image"] and address != preferred_base(item["data"]) else 0  # STATUS_IMAGE_NOT_AT_BASE

    def nt_MapViewOfSectionEx(self, a):
        return self.nt_MapViewOfSection((*a[:3], 0, 0, a[3], a[4], 2, a[5], a[6]))

    def _map_view(self, handle, process, place, offset, size, protect):
        """Map a file mapping here or into another process."""
        item = self.win32.files.get(handle, {})
        if not item.get("mapping"):
            return self.win32.fail(6)
        if (place | offset) & (GRANULARITY - 1):
            return self.win32.fail(1132)
        return self._section_view(item, place, offset, size, protect, self._child(process))

    def _after_long(self, a, index):
        """The 64-bit argument at an index, and the arguments behind it."""
        return (a[index], a[index + 1:]) if self.PTR == 8 else (a[index] | a[index + 1] << 32, a[index + 2:])

    def api_MapViewOfFile3(self, a):
        offset, (size, _, protect, *_) = self._after_long(a, 3)
        return self._map_view(*a[:3], offset, size, protect)

    api_MapViewOfFile3FromApp = api_MapViewOfFile3

    def api_MapViewOfFileNuma2(self, a):
        offset, (place, size, _, protect, *_) = self._after_long(a, 2)
        return self._map_view(*a[:2], place, offset, size, protect)

    def api_UnmapViewOfFile2(self, a):
        child = self._child(a[0])
        if child is None:
            return self.api_UnmapViewOfFile(a[1:])
        return int(self._unmap_child(child, a[1]))

    def _unmap_child(self, child, address):
        base = child._find(address)
        if base is None:
            return False
        if child.written or base in child.shared:
            self._keep_child_payloads(self._live_child_payloads(child, base))
        # Freeze evidence before another allocation can take the same addresses.
        end = base + len(child.regions[base])
        for index, item in enumerate(self.captured):
            target = item[3]
            if isinstance(target, tuple) and target[0] is child and base <= target[1] < end:
                self.captured[index] = self._resolve_copy(item)
        view = child.shared.pop(base, None)
        if view is not None:
            view["pages"].sync()
            self._close_mapping(view["mapping"])
        del child.regions[base]
        if base == child.base:
            child.original = b""  # What the sample puts there now is all its own.
        return True

    def nt_UnmapViewOfSection(self, a):
        child = self._child(a[0])
        if child:
            self._unmap_child(child, a[1])
        elif a[1] == self.base:
            self.image_released = True  # The sample is about to load another program over itself.
        else:
            base = next((base for base, view in self.views.items() if base <= a[1] < base + view[1]), None)
            if base is not None:
                self.api_UnmapViewOfFile((base,))
        return 0

    nt_UnmapViewOfSectionEx = nt_UnmapViewOfSection

    def _changed_files(self):
        """The files the sample wrote, and those that it found and started."""
        files, current_files, earlier_launches = [], {}, {}
        for file in (*self.win32.deleted_files, *self.win32.disk.values()):
            data, launches = file["data"], file.get("launches", ())
            DroppedFiles._sync_file(self, data)
            path = file["path"].casefold()
            current_files.setdefault(path, []).append(data)
            current = hashlib.sha256(data).hexdigest() if launches else None
            attached = []
            for recorded in launches:
                launch = self.win32.reported_launch(recorded)
                if launch is None:
                    continue
                version = launch.path.casefold(), launch.program_digest
                if version == (path, current):
                    attached.append(launch)
                else:
                    earlier_launches.setdefault(version, []).append(launch)
            if attached or data and data != file.get("known"):
                files.append({**file, "launches": attached})
        for version, data in self.win32.file_versions.items():
            launches = earlier_launches.get(version, [])
            if launches or data not in current_files.get(version[0], ()):
                files.append({"path": self.win32.version_paths[version], "data": data, "known": data, "launches": launches})
        return files

    def started_files(self):
        """The launches of dropped files in execution order, ready for JSON."""
        launches = (launch for file in (*self.win32.deleted_files, *self.win32.disk.values())
                    for recorded in file.get("launches", ()) if (launch := self.win32.reported_launch(recorded)) is not None)
        return [vars(launch) for launch in sorted(launches, key=lambda launch: launch.order)]

    def behavior(self):
        """What the sample did to other processes and to the disk, for the report."""
        unfollowed = self.win32.starts_not_followed()
        for file in (*self.win32.deleted_files, *self.win32.disk.values()):
            for launch in file.get("launches", ()):
                if (launch.run == "scheduled" and self.win32.registration_live(launch.registration)
                        and not self.win32.scheduled_version(launch)):
                    unfollowed.setdefault(launch.command, None)
        written, printed = self._written_files(), self.win32.printed.splitlines()
        full = [f"the first {limit} {what}" for what, limit, reached in (
            ("programs started", MAX_COMMANDS, len(self.commands) >= MAX_COMMANDS),
            ("starts that it could not follow", MAX_UNFOLLOWED_LISTED, len(unfollowed) > MAX_UNFOLLOWED_LISTED),
            ("files written", MAX_FILES_LISTED, len(written) > MAX_FILES_LISTED),
            ("registry values written", MAX_VALUES, len(self.registry_written) >= MAX_VALUES),
            ("named locks (mutexes)", MAX_MUTEXES_LISTED, len(self.win32.mutexes) > MAX_MUTEXES_LISTED),
            ("things ended, stopped or deleted", unpack_win32io.MAX_NOTES, len(self.win32.changes) >= unpack_win32io.MAX_NOTES),
            ("things that scripts do", unpack_win32io.MAX_NOTES, len(self.win32.script_actions) >= unpack_win32io.MAX_NOTES),
            ("registry values that scripts write", unpack_win32io.MAX_SCRIPT_STARTS,
             len(self.win32.registry_imports) >= unpack_win32io.MAX_SCRIPT_STARTS),
            ("lines of printed text", MAX_LINES_LISTED,
             len(printed) > MAX_LINES_LISTED or len(self.win32.printed) >= unpack_win32io.MAX_PRINTED))
            if reached]
        found = {
            "commands": self.commands,
            "starts_not_followed": list(unfollowed)[:MAX_UNFOLLOWED_LISTED],
            "processes": [{"name": child.name, "memory_written": child.written, "code_started": child.code_started}
                          for child in self.children.values()],
            "files_written": written[:MAX_FILES_LISTED],
            "left_out": full,
            "registry_written": [*self.registry_written, *self.win32.registry_imports],
            "potential_launch_values": [{"key": key, "name": name, "value": value}
                                        for (key, name), value in self.win32.potential_starts.items()],
            "script_actions": [{"kind": kind, "value": value, "doubtful": doubtful}
                               for (kind, value), doubtful in self.win32.script_actions.items()],
            "changes": [{"what": what, "detail": detail} for what, detail in self.win32.changes],
            "mutexes": list(self.win32.mutexes)[:MAX_MUTEXES_LISTED],
            "reboot_file_moves": [{"source": source, "target": target or None} for source, target in self.win32.reboot_moves],
            "printed": printed[:MAX_LINES_LISTED],
        }
        return {name: items for name, items in found.items() if items}

    def _written_files(self):
        """The files that the sample wrote or emptied, and whether it deleted them again."""
        deleted = {id(item["data"]) for item in self.win32.deleted_files}
        emptied = [item for item in self.win32.disk.values() if item.get("known") and not item["data"]]
        return [{"path": file["path"], "size": len(file["data"]),
                 **({"deleted": True} if id(file["data"]) in deleted and file["path"].casefold() not in self.win32.disk else {})}
                for file in (*self._changed_files(), *emptied) if file["data"] != file.get("known")]

    def _resolve_copy(self, item):
        origin, address, blob, target = item
        return (origin, address, blob, target[2]) if isinstance(target, tuple) else item

    def _child_copy(self, child, address, blob, origin):
        """Find the same program in this mapping, allowing the changes made by loading it."""
        identity = image_identity(blob) if origin.startswith("process image in ") else None
        matches = []
        for index, (_, _, prior, target) in enumerate(self.captured):
            if not isinstance(target, tuple) or target[:2] != (child, address):
                continue
            if prior == blob:
                return index
            if identity is not None and identity == image_identity(prior):
                changed = changes_since_loading(prior, blob, ignore_bss=True)
                if changed is not None:
                    matches.append((changed, index))
        matches.sort()
        if matches and (len(matches) == 1 or matches[0][0] < matches[1][0]):
            return matches[0][1]

    def collect_children(self):
        """Payloads that left the process, as (origin, address or file name, bytes, whether it was started or scheduled)."""
        self.sync_sections()
        payloads = [self._resolve_copy(item) for item in self.captured]
        for child in self.children.values():
            child.written |= bool(child.shared)
            if not child.written:
                continue
            for base in child.regions:
                payloads.extend(self._live_child_payloads(child, base))
        payloads += [(f"piped into {program}", f"{program}.stdin", data, None) for program, data in self.piped_inputs()]
        payloads += [(*SCRIPT_BYTES[kind], data, "uncertain" if doubtful else True)
                     for (kind, data), doubtful in self.win32.script_bytes.items()]
        return payloads + [(WRITTEN_TO + file["path"], ntpath.basename(file["path"]), bytes(file["data"]),
                            max((launch.run for launch in file.get("launches", ())), key=RUN_RANK.get, default=None))
                           for file in self._changed_files()]

    def _live_child_payloads(self, child, base):
        if base != child.peb:
            size = len(child.regions[base])
            block = Block(base, size, contents=child.read(base, size))
            for origin, address, blob, run in self._child_payloads(child, block):
                if self._child_copy(child, address, blob, origin) is None:
                    yield origin, address, blob, run

    def _child_payloads(self, child, block):
        base, data = block.base, block.contents
        if base == child.peb or not data.rstrip(b"\0"):
            return
        starts = () if block.start is None else (block.start,)
        found = False
        for offset, blob, layout in find_pes(data, address=base):
            found = True
            address = base + offset
            run, entry = program_start(starts, address, blob)
            if layout == "loaded image":
                if address == child.base and data == self.initial:
                    continue
                if entry is not None:
                    blob = pe_at(data, offset, entry, address, mapped=True)[0]
                yield f"process image in {child.name}", address, blob, run
            else:
                yield f"memory of {child.name}", address, blob, run
        if found:
            return
        if base == child.base:
            yield from self._written_over_image(child, data, starts)
        elif starts or base <= child.entry < base + len(data):
            yield f"code injected into {child.name}", starts[0] if starts else child.entry, data.rstrip(b"\0"), True if starts else None

    def _written_over_image(self, child, data, starts):
        """Code written into the program of a process, from the first changed byte to the last."""
        original = child.original[:len(data)].ljust(len(data), b"\0")
        changes = (int.from_bytes(data, "little") ^ int.from_bytes(original, "little")).to_bytes(len(data), "little")
        first, end = len(data) - len(changes.lstrip(b"\0")), len(changes.rstrip(b"\0"))
        if end - first - changes.count(0, first, end) < MIN_WRITTEN_CODE:
            return  # A hook or a changed value is no program.
        # New code can begin with the same bytes as the old one.
        first = min([first, *(start - child.base for start in (*starts, *child.starts, child.entry)
                              if 0 < child.base + first - start < SAME_START and start >= child.base)])
        address = child.base + first
        started = next((start for start in (*starts, *child.starts) if address <= start < child.base + end), None)
        run = None if started is None else True if started == address else "uncertain"
        yield f"code injected into {child.name}", address, data[first:end], run

    def _keep_child_payloads(self, payloads):
        used = sum(len(item[2]) for item in self.captured)
        for item in payloads:
            size = len(item[2])
            if size > MAX_DECOMPRESSED:
                continue
            run = self._resolve_copy(item)[3]
            if run is True:
                for prior in reversed(self.captured[:]):
                    if len(self.captured) < MAX_CAPTURED and used + size <= MAX_DECOMPRESSED:
                        break
                    if not self._resolve_copy(prior)[3]:
                        self.captured.remove(prior)
                        used -= len(prior[2])
            if len(self.captured) < MAX_CAPTURED and used + size <= MAX_DECOMPRESSED:
                self.captured.append(item)
                used += size
