"""Open the code that PyArmor 8 and 9 protect. Everything here only reads and decrypts bytes; nothing is loaded or run.

Format facts come from the write-ups and projects credited in THIRD_PARTY.md. Keys come from the runtime library next to the script.
"""

import re
import struct
import time
from types import SimpleNamespace

from unpack_pyc import (CONST_OPS, CLOSURE_OPS, LOCAL_OPS, MAGICS, NAME_OPS, OPS, PAIRED_OPS, Unsupported, instructions)
from unpack_python import Compiled, Cut, Marshal
from unpack_wincrypt import MIX, SBOX, Aes


MAX_PAYLOAD = 8 << 20
MAX_WRITTEN = 16 << 20
OBFUSCATED = 0x20000000
# What the runtime does to the first bytes of code that it moved away, so that they do nothing.
FILLER = {13: 30, 14: 27}
TIMES_2, TIMES_3 = (bytes(MIX[factor][value] for value in SBOX) for factor in (2, 3))
BCC_NOTE = "PyArmor compiled some functions to machine code (BCC mode), and Peelback does not read those."
MIX_NOTE = ("Some bytes in this script start like constants that PyArmor encrypts (--mix-str). Nothing shows that this option was used, "
            "so Peelback left them as they are.")
# What may go with the wrapper, next to its marker calls. None of it is a step of the script.
BOOKKEEPING = {"NOP", "PUSH_NULL", "LOAD_CONST", "POP_BLOCK", "SETUP_FINALLY", "BEGIN_FINALLY", "CALL_FINALLY", "END_FINALLY", "PUSH_EXC_INFO",
               "COPY", "POP_EXCEPT", "RERAISE", "RETURN_VALUE", "RETURN_CONST", "JUMP_FORWARD", "JUMP_ABSOLUTE", "JUMP_BACKWARD"}
JUMP_SETUP = ("SETUP_FINALLY", "SETUP_WITH", "SETUP_ASYNC_WITH")
ENDS = ("RETURN_VALUE", "RETURN_CONST", "RAISE_VARARGS", "RERAISE", "JUMP_FORWARD", "JUMP_ABSOLUTE", "JUMP_BACKWARD",
        "JUMP_BACKWARD_NO_INTERRUPT")


def _long(data, at):
    return struct.unpack_from("<I", data, at)[0]


def ctr(key, nonce, data):
    """AES in counter mode, counting from 2. Each of the 16 byte positions of all blocks is one long column."""
    count = (len(data) + 15) // 16
    if not count:
        return b""
    keys = Aes(key).keys
    ones = int.from_bytes(b"\1" * count, "little")
    counters = struct.pack(f">{count}I", *range(2, count + 2))

    def add(columns, round_key):
        return [(int.from_bytes(column, "little") ^ ones * value).to_bytes(count, "little")
                for column, value in zip(columns, round_key)]

    state = add([bytes([nonce[i]]) * count for i in range(12)] + [counters[i::4] for i in range(4)], keys[0])
    for round_key in keys[1:-1]:
        shifted = [state[(i + 4 * (i % 4)) % 16] for i in range(16)]
        mixed = []
        for c in range(0, 16, 4):
            for row in range(4):
                a, b, d, e = (shifted[c + (row + i) % 4] for i in range(4))
                total = (int.from_bytes(a.translate(TIMES_2), "little") ^ int.from_bytes(b.translate(TIMES_3), "little")
                         ^ int.from_bytes(d.translate(SBOX), "little") ^ int.from_bytes(e.translate(SBOX), "little"))
                mixed.append(total.to_bytes(count, "little"))
        state = add(mixed, round_key)
    state = add([state[(i + 4 * (i % 4)) % 16].translate(SBOX) for i in range(16)], keys[-1])
    out = bytearray(16 * count)
    for i in range(16):
        out[i::16] = state[i]
    size = len(data)
    return (int.from_bytes(data, "little") ^ int.from_bytes(out[:size], "little")).to_bytes(size, "little")


def nonce_mask(program):
    """A short arithmetic program that stands in front of the code. Its 12 byte result changes the nonce of every function."""
    registers, out, at = [0] * 8, bytearray(12), 16
    for _ in range(len(program)):
        if at >= len(program):
            break
        op = program[at]
        if op == 1:
            at += 1
            continue
        if op in (8, 10):
            at += 2 if op == 8 else 6
            continue
        second = program[at + 1]
        if op == 9:
            out[:4] = (registers[second & 7] & 0xFFFFFFFF).to_bytes(4, "little")
            at += 2
            continue
        if op == 11:
            where = program[at + 2]
            if where > 8:
                raise ValueError("nonce program")
            out[where:where + 4] = (registers[second & 7] & 0xFFFFFFFF).to_bytes(4, "little")
            at += 3
            continue
        if not 2 <= op <= 7:
            raise ValueError("nonce program")
        source = second & 15
        if source < 6 or source == 7:
            value, at = registers[source], at + 2
        else:
            size = {1: 1, 2: 2}.get(second & 7, 4)
            value = int.from_bytes(program[at + 2:at + 2 + size], "little", signed=True)
            at += 2 + size
        target = second >> 4 & 7
        old = registers[target]
        if op == 5:
            if not value:
                raise ValueError("nonce program")
            new = abs(old) // abs(value) * (1 if (old < 0) == (value < 0) else -1)
        else:
            new = {2: old + value, 3: old - value, 4: old * value, 6: old ^ value, 7: value}[op]
        registers[target] = (new + 0x80000000 & 0xFFFFFFFF) - 0x80000000
        if op == 5:
            registers[0] = registers[target]
    return bytes(out)


class Armored(Marshal):
    """Marshal records with the extra bytes that PyArmor puts behind a protected code record."""

    def extra(self, code):
        if code["flags"] & OBFUSCATED:
            code["armor"] = self.take(self.take(1)[0])


def _open_body(code, key, mask, minor):
    extra = code.pop("armor", None)
    if not extra:
        return
    at = 4
    for _ in range(extra[0] & 3):
        at += (extra[at] >> 6) + 2
    for _ in range(extra[0] >> 2 & 3):
        size = (extra[at] >> 6) + 2
        index = int.from_bytes(extra[at + 1:at + size], "big")
        at += size
        note = code["consts"][index]
        if not isinstance(note, bytes) or len(note) < 16:
            raise ValueError("code descriptor")
        flags, place, begin, length = note[8], note[9], note[11], _long(note, 12)
        body = bytearray(code["code"])
        if not flags & 2:
            place += begin + length
        nonce = body[place:place + 12]
        if len(nonce) != 12 or begin + length > len(body) or flags & 4 and mask is None:
            raise ValueError("code descriptor")
        if flags & 4:
            nonce = bytes(a ^ b for a, b in zip(nonce, mask))
        body[begin:begin + length] = ctr(key, bytes(nonce), bytes(body[begin:begin + length]))
        if flags & 8:
            if length + begin > len(body):
                raise ValueError("code descriptor")
            body[:begin] = body[length:length + begin]
            body[length:length + begin] = bytes([FILLER.get(minor, 9)]) * begin
        code["code"] = bytes(body)


def _marked(value, seen):
    """The bytes among constants that start with the marker of a constant that the mix-str option encrypted: 0x81 to 0x84."""
    if isinstance(value, bytes) and len(value) > 1 and 0x81 <= value[0] <= 0x84:
        yield value
    elif type(value) is tuple and id(value) not in seen:
        seen.add(id(value))
        for item in value:
            yield from _marked(item, seen)


def _plain(value, key, nonce):
    """What a marked constant holds. The low bit of the marker means text. None when it is no text."""
    plain = ctr(key, nonce, value[1:])
    try:
        return plain.decode("utf-8", "surrogatepass") if value[0] & 1 else plain
    except UnicodeDecodeError:
        return None


def _mixed(codes, key, nonce):
    """Whether the script was made with mix-str. Nothing else says so, and an ordinary constant can start with the same byte.

    The proof is that 8 bytes become readable text, in one constant or in all of them together: other bytes become noise.
    """
    marked = {value for code in codes for value in _marked(code["consts"], set()) if value[0] & 1}
    readable = {value for value in marked if (text := _plain(value, key, nonce)) and all(char.isprintable() or char in "\t\r\n" for char in text)}
    return any(len(value) > 8 for value in readable) or readable == marked and sum(len(value) - 1 for value in marked) >= 8


def _strings(value, key, nonce, seen):
    """The constants of a script that was made with mix-str, decrypted."""
    if isinstance(value, bytes) and any(_marked(value, seen)):
        plain = _plain(value, key, nonce)
        return value if plain is None else plain
    if type(value) is tuple and id(value) not in seen:
        seen.add(id(value))
        return tuple(_strings(item, key, nonce, seen) for item in value)
    return value


def unprotect(payload, keys, deadline):
    """Decrypt one payload. Raises ValueError with a sentence.

    Returns the module code, all code records, the Python version, whether constants were encrypted by themselves, and notes.
    """
    notes = []
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("The protected data is larger than Peelback opens.")
    if len(payload) < 64 or payload[:2] != b"PY" or payload[9] != 3:
        raise ValueError("The protected data is damaged or has a layout that Peelback does not know.")
    minor = payload[10]
    if minor not in OPS:
        raise ValueError(f"This script was protected for Python 3.{minor}, which Peelback does not read.")
    if payload[20] == 9:
        notes.append(BCC_NOTE)
        payload = payload[_long(payload, 56):]
        if len(payload) < 64 or payload[:2] != b"PY":
            raise ValueError("The protected data is damaged or has a layout that Peelback does not know.")
    start, size = _long(payload, 28), _long(payload, 32)
    body = payload[start:start + size]
    if start < 64 or len(body) != size or size < 64:
        raise ValueError("The protected data is cut off.")
    nonce = payload[36:40] + payload[44:52]
    for item in keys:
        if time.monotonic() > deadline:
            break
        key, mix = bytes.fromhex(item["key"]), bytes.fromhex(item["mix"])
        plain = ctr(key, nonce, body[:64]) if payload[37] & 7 else body[:64]
        first, program = _long(plain, 0), _long(plain, 4)
        # The right key gives small offsets. A wrong key gives noise.
        if not 8 <= first <= 4096 or program > 4096 or first + program >= size:
            continue
        if payload[37] & 7:
            plain = ctr(key, nonce, body)
        else:
            plain = body
        try:
            mask = nonce_mask(plain[first:first + program]) if program else None
            parser = Armored(plain[first + program:], minor, deadline)
            root = parser.read()
            if not isinstance(root, Compiled):
                continue
            for code in parser.codes:
                _open_body(code, key, mask, minor)
            if mixed := _mixed(parser.codes, key, mix):
                for code in parser.codes:
                    code["consts"] = tuple(_strings(value, key, mix, set()) for value in code["consts"])
        except (ValueError, IndexError, KeyError, TypeError, struct.error, RecursionError):
            continue
        return root, parser.codes, minor, mixed, notes
    raise ValueError("The key in the runtime library does not open this script: it is from another build, "
                     "or the script needs an outer key or a certain machine.")


class Row:
    __slots__ = ("op", "arg", "detail", "target", "catch", "gone")

    def __init__(self, op, arg, detail=None):
        self.op, self.arg, self.detail, self.target, self.catch, self.gone = op, arg, detail, None, None, False


MARKER = re.compile(r"__pyarmor_(enter|exit|assert)_\d+__")


def _marker(row):
    """Which of PyArmor's own names an instruction loads."""
    found = MARKER.fullmatch(row.detail) if row.op == "LOAD_CONST" and isinstance(row.detail, str) else None
    return found and found[1]


def restore(code, minor, reader):
    """Take the wrapper out of a protected function: the enter and leave calls and the try block around the body.

    Leaves the record as it is when it has no wrapper. Raises Unsupported for a shape that it does not know.
    """
    code["flags"] &= ~OBFUSCATED
    if not any(isinstance(value, str) and MARKER.fullmatch(value) for value in code["consts"]):
        return
    found, handlers = instructions({**code, "code": _filled(code["code"], minor)}, minor, reader)
    starts = sorted(found)
    place = {start: index for index, start in enumerate(starts)}
    rows = [Row(*found[start][:3]) for start in starts]
    for row, start in zip(rows, starts):
        if (target := found[start][4]) is not None:
            row.target = rows[place[target]]
    for first, end, target, depth, lasti in handlers:
        for start in starts:
            if first <= start < end:
                rows[place[start]].catch = rows[place[target]], depth, lasti

    def after(index):
        while index < len(rows) and (rows[index].gone or rows[index].op == "NOP"):
            index += 1
        return index

    def calls(kind):
        """The stretches of code that call one of PyArmor's marker names, from the first load to the dropped result."""
        for index, row in enumerate(rows):
            if _marker(row) == kind:
                first = index - 1 if index and rows[index - 1].op == "PUSH_NULL" else index
                end = next((at for at in range(index + 1, min(index + 12, len(rows))) if rows[at].op == "POP_TOP"), index)
                shape = [item.op for item in rows[index + 1:end] if item.op not in ("NOP", "PUSH_NULL", "PRECALL")]
                given = [item.detail for item in rows[index + 1:end] if item.op == "LOAD_CONST"]
                # It takes one constant, which is bytes. Anything else in its place is a step of the script.
                if shape not in (["LOAD_CONST", "CALL"], ["LOAD_CONST", "CALL_FUNCTION"],
                                 ["LOAD_CONST", "BUILD_TUPLE", "CALL_FUNCTION_EX"]) or not isinstance(given[0], bytes):
                    raise Unsupported("marker call")
                yield first, end

    entered, wrapper = list(calls("enter")), None
    leaves = list(calls("exit"))
    if not entered and not leaves:  # The options --no-wrap and --obf-code 0 leave only the checks of --assert-call.
        _drop_asserts(rows, minor)
        _finish(code, rows, minor, None, False)
        return
    if len(entered) != 1:
        raise Unsupported("wrapper")
    first, end = entered[0]
    outer = None
    for row in rows[first:end + 1]:
        row.gone = True
    # What PyArmor stores for its own checks at the start of a body
    for row, following in zip(rows, rows[1:]):
        if _marker(row) == "assert" and following.op.startswith("STORE_") and following.detail == "__assert_armored__":
            if any(item.op.startswith("LOAD_") and item.op.partition("_")[2] == following.op.partition("_")[2] and item.arg == following.arg
                   for item in rows):
                raise Unsupported("assert name")  # The script itself uses it.
            row.gone = following.gone = True
    _drop_asserts(rows, minor)
    if not leaves:  # The option --no-wrap: only the enter call stands in front of the body.
        _finish(code, rows, minor, None, False)
        return
    index_of = {row: index for index, row in enumerate(rows)}
    own = {row for first, last in leaves for row in rows[first:last + 1]}
    steps = [index for index in _reached(rows, index_of) if not (rows[index].gone or rows[index] in own)]
    index = after(end + 1)
    if minor < 11:
        if rows[index].op != "SETUP_FINALLY":
            raise Unsupported("wrapper block")
        rows[index].gone, wrapper = True, rows[index].target

    # The exits: one stretch passes an exception on, every other one leads to a return.
    returns = set()
    for first, end in leaves:
        index = after(end + 1)
        handled = rows[index].op in ("RERAISE", "END_FINALLY")
        if not handled:
            if rows[index].op in ("RETURN_VALUE", "RETURN_CONST"):
                returns.add(rows[first])
            for row in rows[first:end + 1]:
                row.gone = True
        elif minor == 8:
            # The body falls into the wrapper's block and runs on behind it.
            if first and rows[first - 1].op == "BEGIN_FINALLY":
                first -= 1
            for row in rows[first:index + 1]:
                row.gone = True
        elif minor >= 11:
            start = first - 1
            while start >= 0 and rows[start].op in ("NOP", "PUSH_NULL"):
                start -= 1
            if start < 0 or rows[start].op != "PUSH_EXC_INFO":
                raise Unsupported("wrapper handler")
            wrapper = rows[start]

    patched = []
    # 3.8 calls a finally block as a routine. All returns of the body jump to one call of the wrapper's block.
    stubs = [index for index, row in enumerate(rows) if row.op == "CALL_FINALLY" and row.target is wrapper]
    returns.update(rows[index] for index in stubs)
    for row in rows:
        if row.op in ("JUMP_FORWARD", "JUMP_ABSOLUTE", "JUMP_BACKWARD") and row.target is not None:
            start = index_of[row.target]
            if any(candidate in returns for candidate in rows[start:after(start) + 1]):
                row.op, row.arg, row.target = "RETURN_VALUE", 0, None
                patched.append(row)
    for index in stubs:
        rows[index].gone = rows[index + 1].gone = True

    if wrapper is None:
        raise Unsupported("wrapper handler")
    if minor >= 11:
        # What the wrapper caught goes where its own cleanup was caught: nowhere, or the generator's handler.
        cleanup = wrapper.catch[0] if wrapper.catch else None
        outer = cleanup.catch if cleanup is not None else None
        for row in rows:
            if row.catch and row.catch[0] is wrapper:
                row.catch = outer
    else:
        _drop_pops(rows, index_of)
    if minor != 8:
        index = index_of[wrapper]
        while index < len(rows):
            rows[index].gone = True
            if rows[index].op == "RERAISE":
                break
            index += 1
    # Before 3.10 CPython keeps code that never runs, so only what the patched returns left behind goes.
    _sweep(rows, index_of, None if minor >= 10 else patched)
    # A step that could run before and cannot any more is not the wrapper's own.
    left = _reached(rows, index_of)
    if any((rows[index].gone or index not in left) and rows[index].op not in BOOKKEEPING for index in steps):
        raise Unsupported("step in the wrapper")
    if minor < 10:
        _drop_end(rows)
    _finish(code, rows, minor, outer, True)


def _finish(code, rows, minor, outer, wrapped):
    """Write the function again from the instructions that are left."""
    body = [row for row in rows if not row.gone and row.op != "NOP"]
    if not body:
        raise Unsupported("empty body")
    guarded = {row.catch[0] for row in body if row.catch}
    if any(row.gone and row.catch and not row.catch[0].gone and row.catch[0] not in guarded for row in rows):
        raise Unsupported("marker in a try block")  # The script's own block held nothing else, so its handler would never be reached.
    forward = {}
    pending = []
    for row in rows:
        if row.gone or row.op == "NOP":
            pending.append(row)
        else:
            forward.update(dict.fromkeys(pending, row))
            forward[row] = row
            pending = []
    for row in body:
        if row.target is not None:
            row.target = forward.get(row.target)
            if row.target is None:
                raise Unsupported("jump")
        if row.catch:
            target = forward.get(row.catch[0])
            row.catch = (target, *row.catch[1:]) if target is not None else None
    # A jump to the next instruction is what is left of the gap that the wrapper stood in.
    for index in range(len(body) - 2, -1, -1):
        row = body[index]
        if row.op == "JUMP_FORWARD" and row.target is body[index + 1]:
            for other in body:
                if other.target is row:
                    other.target = row.target
                if other.catch and other.catch[0] is row:
                    other.catch = (row.target, *other.catch[1:])
            del body[index]
    if minor >= 11:
        if not wrapped:  # What catches the start of the body stays as it is.
            outer = next((row.catch for row in body if row.op == "RESUME" and row.arg == 0), None)
        _move_resume(body, outer)
    if minor in (12, 13) and wrapped:
        body = _constant_returns(body, code["consts"])
    if minor >= 10 and wrapped:
        body = _copied_returns(body, code["consts"], minor)
        _sweep(body, {row: index for index, row in enumerate(body)})
        body = [row for row in body if not row.gone]
    if minor >= 12 and wrapped:
        # A yield counts the except blocks around it, and the wrapper was one.
        for row, following in zip(body, body[1:]):
            if minor == 12 and row.op == "YIELD_VALUE" and row.arg > 1:
                row.arg -= 1
            # 3.13 marks a resume that no try block of the function itself covers.
            elif minor >= 13 and following.op == "RESUME" and following.arg & 3 == 1 and following.catch == outer:
                following.arg |= 4
    wrapper_only = {row.arg for row in rows if row.gone and row.op in CONST_OPS}
    _reindex(code, body, minor, wrapper_only)
    _assemble(code, body, minor)


# What the instructions of an expression without a branch take from the stack and put on it.
CALLS = {"CALL": 1, "CALL_FUNCTION": 0, "CALL_METHOD": 1, "CALL_KW": 2, "CALL_FUNCTION_KW": 1}


def _stack_change(row, minor):
    op, arg = row.op, row.arg
    if op in CALLS:
        return -arg - CALLS[op]
    if op in ("NOP", "PRECALL", "KW_NAMES", "CONVERT_VALUE", "FORMAT_SIMPLE", "EXTENDED_ARG", "CACHE") or op.startswith("UNARY_"):
        return 0
    if op == "LOAD_GLOBAL":
        return 1 + (arg & 1 if minor >= 11 else 0)
    if op == "LOAD_ATTR":
        return arg & 1 if minor >= 12 else 0
    if op == "LOAD_FAST_LOAD_FAST":
        return 2
    if op in ("LOAD_CONST", "LOAD_SMALL_INT", "LOAD_NAME", "LOAD_FAST", "LOAD_FAST_CHECK", "LOAD_FAST_BORROW", "LOAD_DEREF", "LOAD_CLASSDEREF",
              "LOAD_CLOSURE", "LOAD_METHOD", "PUSH_NULL"):
        return 1
    if op in ("COMPARE_OP", "CONTAINS_OP", "IS_OP", "LIST_EXTEND", "SET_UPDATE", "DICT_UPDATE", "DICT_MERGE", "FORMAT_WITH_SPEC") or op.startswith("BINARY_") and (
            op != "BINARY_SLICE"):
        return -1
    if op in ("BUILD_LIST", "BUILD_TUPLE", "BUILD_SET", "BUILD_STRING"):
        return 1 - arg
    if op == "BUILD_MAP":
        return 1 - 2 * arg
    if op == "FORMAT_VALUE":
        return -(arg >> 2 & 1)
    raise Unsupported("assert call")


def _drop_asserts(rows, minor):
    """The option --assert-call puts a check around the name of each function that is called: check(name)(...) for name(...)."""
    for index in range(len(rows) - 1, -1, -1):  # The innermost first: what is called can be the result of a call.
        row = rows[index]
        if row.gone or _marker(row) != "assert":
            continue
        inside, depth = [], 0
        for item in rows[index + 1:]:
            if item.gone:
                continue
            if minor >= 13 and not inside and item.op == "PUSH_NULL" and not row.gone:  # It belongs to the check.
                row.gone = item.gone = True
                continue
            if item.op in ("CALL", "CALL_FUNCTION") and item.arg == 1 and depth == 1:
                break
            depth += _stack_change(item, minor)
            if depth < 1 and item.op not in ("PRECALL", "NOP", "EXTENDED_ARG", "CACHE"):
                raise Unsupported("assert call")
            inside.append(item)
        else:
            raise Unsupported("assert call")
        end = rows.index(item, index)
        row.gone = item.gone = True
        if inside and inside[-1].op == "PRECALL":
            inside.pop().gone = True
        if minor in (11, 12):  # The null for the check stands in front of it, and the one for the function before that.
            if not index or rows[index - 1].op != "PUSH_NULL":
                raise Unsupported("assert call")
            rows[index - 1].gone = True
        # The compiler writes the name of a function that is called and the null with it as one instruction.
        null = rows[index - 2] if minor in (11, 12) and index > 1 else rows[end + 1] if minor >= 13 and end + 1 < len(rows) else None
        names = [item for item in inside if item.op != "NOP"]
        if null is not None and null.op == "PUSH_NULL" and not null.gone and len(names) == 1 and names[0].op == "LOAD_GLOBAL":
            null.gone, names[0].arg = True, names[0].arg | 1


def _filled(raw, minor):
    """The patched exits leave empty words behind, which are no instructions. Make them ones that do nothing."""
    ops = OPS[minor]
    nop = next(number for number, (name, _) in ops.items() if name == "NOP")
    out, at = bytearray(raw), 0
    while at < len(out):
        if not out[at]:
            out[at] = nop
        at += 2 + 2 * ops.get(out[at], ("", 0))[1]
    return bytes(out)


def _drop_end(rows):
    """The wrapper made the compiler end the function with another return None. A body that ends with a return has none."""
    kept = [row for row in rows if not row.gone and row.op != "NOP"]
    if (len(kept) > 2 and kept[-1].op == kept[-3].op == "RETURN_VALUE" and kept[-2].op == "LOAD_CONST" and kept[-2].detail is None
            and not any(row.target is kept[-2] or row.catch and row.catch[0] is kept[-2] for row in kept)):
        kept[-1].gone = kept[-2].gone = True


def _drop_pops(rows, index_of):
    """Before 3.11 the body ends its blocks with POP_BLOCK. The one that would end the wrapper's block goes."""
    seen, todo = set(), [(0, 1)]
    while todo:
        index, depth = todo.pop()
        while index < len(rows) and index not in seen:
            seen.add(index)
            row = rows[index]
            if not row.gone:
                if row.op == "POP_BLOCK":
                    depth -= 1
                    if not depth:
                        row.gone, depth = True, 0
                if row.target is not None:
                    todo.append((index_of[row.target], depth))
                if row.op in JUMP_SETUP:
                    depth += 1
                if row.op in ENDS:
                    break
            index += 1


def _reached(rows, index_of):
    """The places of all instructions that the start of the function leads to."""
    seen, todo = set(), [0]
    while todo:
        index = todo.pop()
        while index < len(rows) and index not in seen:
            seen.add(index)
            row = rows[index]
            if not row.gone:
                if row.target is not None:
                    todo.append(index_of[row.target])
                if row.catch:
                    todo.append(index_of[row.catch[0]])
                if row.op in ENDS:
                    break
            index += 1
    return seen


def _sweep(rows, index_of, patched=None):
    """Keep only what can be reached. The patched exits leave some instructions behind that never run.

    With patched returns named, only the unreachable instructions that follow one of them go.
    """
    seen = _reached(rows, index_of)
    if patched is None:
        dead = (index for index in range(len(rows)) if index not in seen)
    else:
        dead = []
        for row in patched:
            index = index_of[row] + 1
            while index < len(rows) and index not in seen:
                dead.append(index)
                if rows[index].op == "RETURN_VALUE":
                    break
                index += 1
    for index in dead:
        rows[index].gone = True


def _move_resume(body, outer):
    """The wrapper stands before RESUME. CPython puts RESUME first, behind the instructions that set up the frame."""
    index = next((i for i, row in enumerate(body) if row.op == "RESUME" and row.arg == 0), None)
    if index is None:
        return
    front = 0
    while body[front].op in ("COPY_FREE_VARS", "MAKE_CELL", "RETURN_GENERATOR", "POP_TOP") and front < index:
        front += 1
    row = body.pop(index)
    row.catch = outer
    for other in body:
        if other.target is row:
            other.target = body[index]
    body.insert(front, row)


def _constant_returns(body, consts):
    """3.12 and 3.13 return a constant with one instruction. The wrapper made the compiler use two."""
    targets = {row.target for row in body} | {row.catch[0] for row in body if row.catch}
    out = []
    for row in body:
        if row.op == "RETURN_VALUE" and out and out[-1].op == "LOAD_CONST" and row not in targets:
            out[-1].op = "RETURN_CONST"
            continue
        out.append(row)
    return out


def _return_at(body, at):
    """The instructions of a short return that starts here, or none."""
    end = at
    for op in ("POP_BLOCK", "LOAD_CONST"):
        if end < len(body) and body[end].op == op:
            end += 1
    if end < len(body) and body[end].op in ("RETURN_CONST", "RETURN_VALUE"):
        return body[at:end + 1]
    return []


def _copied_returns(body, consts, minor):
    """Since 3.10 CPython copies a short return to each place that would jump to it. The wrapper had one shared exit instead.

    3.11 does that only for the return that no line of the source wrote, which returns None.
    """
    # From the end, so that a jump to a jump finds the return behind both.
    index = len(body) - 1
    while index >= 0:
        row = body[index]
        if row.target is not None and row.op not in JUMP_SETUP and row.op not in ("FOR_ITER", "SEND"):
            at = body.index(row.target)
            tail = _return_at(body, at)
            written = tail and not any(item.op == "LOAD_CONST" and consts[item.arg] is None for item in tail)
            if tail and not (minor == 11 and written):
                copies = []
                for item in tail:
                    copy = Row(item.op, item.arg, item.detail)
                    copy.catch = item.catch
                    copies.append(copy)
                if row.op in ("JUMP_FORWARD", "JUMP_ABSOLUTE", "JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT"):
                    for other in body:
                        if other.target is row:
                            other.target = copies[0]
                        if other.catch and other.catch[0] is row:
                            other.catch = (copies[0], *other.catch[1:])
                    body[index:index + 1] = copies
                elif at and body[at - 1].op not in ENDS or any(other.target is row.target for other in body[index + 1:]):
                    row.target = copies[0]
                    body[at + len(tail):at + len(tail)] = copies
        index -= 1
    return body


def _reindex(code, body, minor, wrapper_only):
    """Drop the table entries that only the wrapper used."""
    def shift(value):
        return (1 if value == "LOAD_GLOBAL" and minor >= 11 or value == "LOAD_ATTR" and minor >= 12
                else 2 if value == "LOAD_SUPER_ATTR" else 0)

    used = {row.arg for row in body if row.op in CONST_OPS}
    consts = code["consts"]

    def lambda_name(value):
        return isinstance(value, str) and value.endswith("<lambda>") or isinstance(value, Compiled) and value["name"] == "<lambda>"

    # The first entry is where a docstring stands. Constants that the source left unused stay. The wrapper's own go, and the parts
    # of a function that it added and that the compiler threw away again.
    leftover = any(i not in used and lambda_name(value) for i, value in enumerate(consts))
    drop = [i for i, value in enumerate(consts) if i not in used and (
        isinstance(value, str) and value.startswith("__pyarmor_")
        or i and (i in wrapper_only or lambda_name(value) or leftover and value is None
                  or isinstance(value, bytes) and len(value) >= 16 and not any(value[:8])))]
    moved = _mapping(len(consts), drop)
    for row in body:
        if row.op in CONST_OPS:
            row.arg = moved[row.arg]
    code["consts"] = tuple(value for i, value in enumerate(consts) if i in moved)

    used = {row.arg >> shift(row.op) for row in body if row.op in NAME_OPS}
    drop = [i for i, name in enumerate(code["names"]) if name == "__assert_armored__" and i not in used]
    moved = _mapping(len(code["names"]), drop)
    for row in body:
        if row.op in NAME_OPS:
            bits = shift(row.op)
            row.arg = moved[row.arg >> bits] << bits | row.arg & (1 << bits) - 1
    code["names"] = tuple(name for i, name in enumerate(code["names"]) if i in moved)

    pairs = {index for row in body if row.op in PAIRED_OPS for index in (row.arg >> 4, row.arg & 15)}
    local_ops = LOCAL_OPS | (CLOSURE_OPS if minor >= 11 else set())
    used = pairs | {row.arg for row in body if row.op in local_ops}
    fixed = code["args"] + code["kwonly"] + bool(code["flags"] & 4) + bool(code["flags"] & 8)
    drop = [i for i, name in enumerate(code["locals"]) if name == "__assert_armored__" and i not in used and i >= fixed]
    moved = _mapping(len(code["locals"]), drop)
    for row in body:
        if row.op in local_ops:
            row.arg = moved[row.arg]
        elif row.op in PAIRED_OPS:
            row.arg = moved[row.arg >> 4] << 4 | moved[row.arg & 15]
    code["locals"] = tuple(name for i, name in enumerate(code["locals"]) if i in moved)


def _mapping(count, drop):
    drop = set(drop)
    return {old: new for new, old in enumerate(i for i in range(count) if i not in drop)}


def _assemble(code, body, minor):
    """Write the instructions, jumps and the exception table again."""
    numbers = {name: number for number, (name, _) in OPS[minor].items()}
    caches = {name: count for name, count in OPS[minor].values()}
    place = {row: index for index, row in enumerate(body)}
    sizes = [1 + caches[row.op] for row in body]
    for _ in range(8):
        offsets = [0]
        for size in sizes:
            offsets.append(offsets[-1] + size)
        args = []
        for index, row in enumerate(body):
            arg = row.arg
            if row.target is not None:
                goal = offsets[place[row.target]]
                if row.op == "JUMP_ABSOLUTE" or row.op == "JUMP_IF_NOT_EXC_MATCH" or minor < 11 and (
                        row.op.startswith("POP_JUMP") or row.op.endswith("_OR_POP")):
                    arg = goal
                else:
                    end = offsets[index + 1]
                    arg = end - goal if "BACKWARD" in row.op else goal - end
                    if arg < 0:
                        raise Unsupported("jump direction")
                if minor < 10:
                    arg *= 2
            args.append(arg)
        new = [1 + caches[row.op] + (arg > 0xFF) + (arg > 0xFFFF) + (arg > 0xFFFFFF) for row, arg in zip(body, args)]
        if new == sizes:
            break
        sizes = new
    else:
        raise Unsupported("jump sizes")
    raw = bytearray()
    for row, arg in zip(body, args):
        for shift in (24, 16, 8):
            if arg >> shift:
                raw += bytes((numbers["EXTENDED_ARG"], arg >> shift & 255))
        raw += bytes((numbers[row.op], arg & 255)) + bytes(2 * caches[row.op])
    code["code"] = bytes(raw)
    table, index = bytearray(), 0
    while index < len(body):
        catch = body[index].catch
        end = index + 1
        while end < len(body) and body[end].catch == catch:
            end += 1
        if catch:
            target, depth, lasti = catch
            values = offsets[index], offsets[end] - offsets[index], offsets[place[target]], depth << 1 | lasti
            for position, value in enumerate(values):
                chunks = [value & 63]
                while value := value >> 6:
                    chunks.append(value & 63 | 64)
                chunks.reverse()
                chunks = [chunk | (64 if i < len(chunks) - 1 else 0) for i, chunk in enumerate(chunks)]
                if not position:
                    chunks[0] |= 128
                table += bytes(chunks)
        index = end
    code["exceptions"] = bytes(table)
    code["lines"] = b""


def compiled_file(root, minor):
    """A .pyc file of the opened code, for the analysis of it and for other tools."""
    out = bytearray(MAGICS[minor].to_bytes(2, "little") + b"\r\n" + bytes(12))
    visits = 0

    def text(value):
        raw = value.encode("utf-8", "surrogatepass")
        out.extend(b"u" + struct.pack("<I", len(raw)) + raw)

    def put(value, depth=0):
        nonlocal visits
        visits += 1
        if depth > 100 or visits > 400_000 or len(out) > MAX_WRITTEN:
            raise ValueError("The opened code is larger than Peelback writes.")
        if value is None or value is True or value is False or value is Ellipsis:
            out.extend(b"N" if value is None else b"T" if value is True else b"F" if value is False else b".")
        elif type(value) is int:
            if -0x80000000 <= value < 0x80000000:
                out.extend(b"i" + struct.pack("<i", value))
            else:
                size, rest, digits = 0, abs(value), bytearray()
                while rest:
                    digits += struct.pack("<H", rest & 0x7FFF)
                    rest >>= 15
                    size += 1
                out.extend(b"l" + struct.pack("<i", -size if value < 0 else size) + digits)
        elif type(value) is float:
            out.extend(b"g" + struct.pack("<d", value))
        elif type(value) is complex:
            out.extend(b"y" + struct.pack("<dd", value.real, value.imag))
        elif type(value) is str:
            text(value)
        elif type(value) is bytes:
            out.extend(b"s" + struct.pack("<I", len(value)) + value)
        elif type(value) in (tuple, list, set, frozenset):
            out.extend({tuple: b"(", list: b"[", set: b"<", frozenset: b">"}[type(value)] + struct.pack("<I", len(value)))
            for item in value:
                put(item, depth + 1)
        elif isinstance(value, slice):
            out.extend(b":")
            for item in (value.start, value.stop, value.step):
                put(item, depth + 1)
        elif isinstance(value, Compiled):
            modern = minor >= 11
            numbers = [value["args"], value["posonly"], value["kwonly"]]
            if not modern:
                numbers.append(len(value["locals"]))
            out.extend(b"c" + struct.pack(f"<{len(numbers) + 2}i", *numbers, value["stack"], value["flags"]))
            for item in (value["code"], value["consts"], value["names"], value["locals"]):
                put(item, depth + 1)
            if modern:
                fixed = value["args"] + value["kwonly"] + bool(value["flags"] & 4) + bool(value["flags"] & 8)
                free, cells = set(value["free"]), set(value["cells"])
                put(bytes(0x80 if name in free else (0x60 if index < fixed else 0x40) if name in cells else 0x20
                          for index, name in enumerate(value["locals"])), depth + 1)
                for item in (value["file"], value["name"], value["qualname"]):
                    put(item, depth + 1)
            else:
                put(value["free"], depth + 1)
                put(value["cells"][:len(value["cells"]) - len(value["free"])], depth + 1)
                put(value["file"], depth + 1)
                put(value["name"], depth + 1)
            out.extend(struct.pack("<i", value["line"]))
            put(value["lines"], depth + 1)
            if modern:
                put(value["exceptions"], depth + 1)
        else:
            raise ValueError("The opened code holds a value that Peelback cannot write.")

    put(root)
    return bytes(out)


DAMAGED = (ValueError, TypeError, IndexError, KeyError, OverflowError, RecursionError, struct.error)


def open_script(payload, keys, deadline):
    """The compiled file behind one protected payload, and the sentences about what stays closed.

    Raises ValueError with one sentence when nothing of it can be read.
    """
    def step(count=1):
        if time.monotonic() > deadline:
            raise Cut

    reader, partly = SimpleNamespace(step=step), 0
    try:
        root, codes, minor, mixed, notes = unprotect(payload, keys, deadline)
        for code in codes:
            try:
                restore(code, minor, reader)
            except (Unsupported, *DAMAGED):
                partly += 1
        # What PyArmor gives to its own marker calls is not looked at: it is left only where the wrapper is, too.
        if not mixed and any(any(_marked(code["consts"], set())) for code in codes if not any(
                isinstance(value, str) and MARKER.fullmatch(value) for value in code["consts"])):
            notes = [*notes, MIX_NOTE]
        data = compiled_file(root, minor)
    except Cut:
        raise ValueError("Opening the protected code took too long and was stopped.") from None
    except DAMAGED as error:
        sentence = str(error) if isinstance(error, ValueError) and str(error).endswith(".") else ""
        raise ValueError(sentence or "The protected data is damaged or has a layout that Peelback does not know.") from None
    if partly:
        notes = [*notes, f"Peelback could not take all of the protection off {partly} function{'s' * (partly != 1)}."]
    return data, notes
