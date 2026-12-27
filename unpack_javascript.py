"""Reads JavaScript programs for Node, for web pages and for Windows Script Host.

The code runs in jsrun, a QuickJS engine without files, network or other programs. tools/jsrun/prelude.js gives it a
stand-in for everything outside that notes each call. This file prepares the code, answers what the stand-ins cannot
calculate, such as decryption, and writes the readable version.
"""

import base64
import gzip
import hashlib
import hmac
import json
import os
from collections import Counter, deque
from pathlib import Path
import re
import subprocess
import sys
from threading import Timer
import time
from urllib.parse import unquote
import zlib

from unpack_python import _aes, decode
from unpack_wsh_syntax import conditional_compilation, decode_script

HERE = Path(__file__).resolve().parent / "tools" / "jsrun"
MEMORY = 320  # MiB for the engine.
MAX_ANSWER = 3 * 1024 * 1024
MAX_SELF = 5 * 1024 * 1024  # The script's own bytes, which it may read. In base64 they fill one line.
MAX_LINE = 8 * 1024 * 1024  # Match jsrun.c.
MAX_TOTAL = 32 * 1024 * 1024
MAX_LAYERS = 200
MAX_READABLE = 1 * 1024 * 1024
MAX_CALLS = 6000  # Calls of a decoder that the readable version asks for.
# Names that say where a program is meant to run.
HINTS = {
    "node": r"\brequire\s*\(|\bprocess\s*\.\s*\w|\bmodule\s*\.\s*exports|\b__dirname\b|\bBuffer\s*\.\s*\w|^\s*import\b[^(]|^\s*export\b",
    "browser": r"\b(?:document|window|navigator|localStorage|sessionStorage|location)\s*[.[]|\bXMLHttpRequest\b|\bnew\s+Blob\b",
    "wsh": r"\bActiveXObject\b|\bWScript\b|\bWSH\b",
}
MISSING = re.compile(r"ReferenceError: (\w+) is not defined")
OWNERS = {"node": {"require", "process", "module", "exports", "Buffer", "global", "__dirname", "__filename"},
          "browser": {"window", "document", "navigator", "location", "localStorage", "sessionStorage", "XMLHttpRequest", "WebSocket", "self",
                      "top", "parent", "alert", "history", "screen", "Image", "addEventListener", "open", "HTMLElement", "chrome"},
          "wsh": {"WScript", "WSH", "ActiveXObject", "GetObject", "Enumerator"}}


def tool():
    path = HERE / ("jsrun.exe" if os.name == "nt" else "jsrun")
    return path if path.is_file() else None


# The parts of a program

TOKEN = re.compile(r"""
    (?P<space>[^\S\n\r\u2028\u2029]+)|(?P<line>\r\n|[\n\r\u2028\u2029])
    |(?P<comment>//[^\n\r\u2028\u2029]*|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|<!--[^\n\r]*|^\#![^\n]*)
    |(?P<string>"(?:[^"\\\n\r]|\\(?:\r\n|[\s\S]))*"|'(?:[^'\\\n\r]|\\(?:\r\n|[\s\S]))*')
    |(?P<number>0[xX][\da-fA-F_]+n?|0[bB][01_]+n?|0[oO][0-7_]+n?|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?n?)
    |(?P<name>(?:[$\w]|\#(?=[$\w])|\\u(?:\{[\da-fA-F]+\}|[\da-fA-F]{4}))(?:[$\w\u200c\u200d]|\\u(?:\{[\da-fA-F]+\}|[\da-fA-F]{4}))*)
    |(?P<sign>=>|\.\.\.|>>>=|===|!==|\*\*=|<<=|>>=|>>>|&&=|\|\|=|\?\?=|\?\.(?!\d)|==|!=|<=|>=|&&|\|\||\?\?|\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^=|\*\*|<<|>>|[-+*/%&|^!~?:=<>;,.(){}\[\]@\#])
""", re.X)
REGEX = re.compile(r"/(?![*/])(?:[^\\/\[\n\r]|\\[^\n\r]|\[(?:[^\]\\\n\r]|\\[^\n\r])*\])+/[$\w]*")
KEYWORDS = frozenset("""break case catch class const continue debugger default delete do else export extends finally for function if import in
    instanceof let new return static super switch throw try typeof var void while with yield await async of get set""".split())
BEFORE_VALUE = frozenset("return typeof instanceof in of new delete void throw case do else yield await extends default".split())


class Token(tuple):
    """(kind, text, gap). gap says what stood before it: 0 nothing, 1 a space, 2 a new line, 3 an empty line."""

    __slots__ = ()


def token(kind, text, gap=0):
    return Token((kind, text, gap))


def tokens(text):
    """Split a program. Raises ValueError where this is no JavaScript."""
    found, at, before, heads, closed, gap = [], 0, None, [], False, 0
    match, size = TOKEN.match, len(text)
    while at < size:
        char = text[at]
        kind = None
        if char == "/" and text[at + 1:at + 2] not in ("/", "*") and (
                before is None or before[0] == "name" and before[1] in BEFORE_VALUE or
                before[0] == "sign" and (before[1] not in (")", "]", "++", "--") or before[1] == ")" and closed)):
            if hit := REGEX.match(text, at):
                kind, end = "regex", hit.end()
        elif char == "`":
            kind, end = "template", _template(text, at)
        if not kind:
            hit = match(text, at)
            if not hit or hit.end() == at:
                raise ValueError(f"unexpected {char!r} at {at}")
            kind, end = hit.lastgroup, hit.end()
        if kind == "space":
            gap = max(gap, 1)
        elif kind == "line":
            gap = 3 if gap > 1 else 2
        else:
            item = token(kind, text[at:end], gap)
            found.append(item)
            gap = 0
            if kind != "comment":
                if item[1] == "(":
                    heads.append(before is not None and before[1] in ("if", "while", "for", "with"))
                elif item[1] == ")":
                    closed = heads.pop() if heads else False
                before = item
        at = end
    return found


def _template(text, at):
    """The end of a template, whose parts in ${} are code with texts and templates of their own."""
    at += 1
    while at < len(text):
        if text[at] == "\\":
            at += 2
        elif text[at] == "`":
            return at + 1
        elif text.startswith("${", at):
            at, depth = at + 2, 1
            while at < len(text) and depth:
                char = text[at]
                if char == "`":
                    at = _template(text, at)
                    continue
                if char in "'\"":
                    hit = TOKEN.match(text, at)
                    at = hit.end() if hit and hit.lastgroup == "string" else at + 1
                    continue
                depth += (char == "{") - (char == "}")
                at += 1
        else:
            at += 1
    raise ValueError("a template without an end")


ESCAPE = re.compile(r"\\(?:u\{([\da-fA-F]+)\}|u([\da-fA-F]{4})|x([\da-fA-F]{2})|([0-3][0-7]{0,2}|[4-7][0-7]?)|(\r\n|[\s\S]))")
SHORT = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "\n": "", "\r": "", "\r\n": "", "\u2028": "", "\u2029": ""}


def value_of(text):
    """What a string in quotes stands for."""
    if "\\" not in text:
        return text[1:-1]

    def one(hit):
        for number, base in ((1, 16), (2, 16), (3, 16), (4, 8)):
            if hit[number]:
                code = int(hit[number], base)
                return chr(code) if code < 0x110000 else ""
        return SHORT.get(hit[5], hit[5])
    return ESCAPE.sub(one, text[1:-1])


def quoted(value, quote="'"):
    out = []
    for char in value:
        code = ord(char)
        if char in ("\\", quote):
            out.append("\\" + char)
        elif char in "\n\r\t":
            out.append({"\n": "\\n", "\r": "\\r", "\t": "\\t"}[char])
        elif code < 32 or 127 <= code < 160:
            out.append(f"\\x{code:02x}")
        elif 0xD800 <= code < 0xE000 or code in (0x2028, 0x2029, 0xFEFF, 0x200B, 0x200C, 0x200D) or 0x202A <= code <= 0x202E:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    return quote + "".join(out) + quote


# Modules

IMPORT = re.compile(r"""^([ \t]*|.*?;[ \t]*)import\s*(?:([$\w]+)\s*,?\s*)?(?:\*\s*as\s+([$\w]+)\s*|(\{[^}]*\})\s*)?(?:from\s*)?(["'])([^"'\n]+)\5"""
                    r"""(?:\s*(?:with|assert)\s*\{[^}]*\})?[ \t]*;?""", re.M)


def as_script(text):
    """A module as a script: imports become require(), exports become assignments."""
    def one(hit):
        lead, default, whole, parts, _, name = hit.groups()
        made = [f"{lead}{'const ' + (default or whole) + ' = ' if default or whole else ''}require({json.dumps(name)})"]
        if default and whole:
            made.append(f"const {whole} = {default}")
        if parts:
            made.append("const " + re.sub(r"([$\w]+)\s+as\s+", r"\1: ", parts) + f" = require({json.dumps(name)})")
        return "; ".join(made) + ";"
    for _ in range(3):  # Several of them can share a line.
        text, count = IMPORT.subn(one, text)
        if not count:
            break
    text = re.sub(r"^([ \t]*)export\s+default\s+(?=(?:async\s+)?(?:function\b\s*\*?\s*[$\w]|class\s+[$\w]))", r"\1", text, flags=re.M)
    text = re.sub(r"^([ \t]*)export\s+default\b", r"\1exports.default =", text, flags=re.M)
    text = re.sub(r"^([ \t]*)export\s*(?:\*(?:\s*as\s+\w+)?|\{[^}]*\})\s*(?:from\s*([\"'][^\"']+[\"']))?[ \t]*;?",
                  lambda hit: f"{hit[1]}{'require(' + hit[2] + ')' if hit[2] else ''};", text, flags=re.M)
    text = re.sub(r"^([ \t]*)export\s+(?=(?:const|let|var|function|class|async)\b)", r"\1", text, flags=re.M)
    return re.sub(r"\bimport\s*\.\s*meta\b", "({url: 'file:///' + __filename, dirname: __dirname, filename: __filename})", text)


def forms(text):
    """The ways to read a program, best first. The first one without a syntax error runs."""
    text = re.sub(r"\A#![^\n]*", "", text)
    text = re.sub(r"(?<![.$\w])import(?=\s*\()", "import_", text)
    module = as_script(text) if re.search(r"\b(?:import|export)\b", text) else text
    made = [text, "(function () {" + text + "\n}).call(module.exports);", "(async function () {" + module + "\n})();"]
    return made


def source_text(text):
    if re.match(r"\A\s*javascript:", text, re.I):
        return unquote(text.split(":", 1)[1])
    if re.match(r"\A\s*<(?:!doctype\b|html\b|head\b|body\b|script\b)", text, re.I):
        for script in re.finditer(r"<script\b([^>]*)>(.*?)</script\s*>", text, re.I | re.S):
            if script[2].strip() and not re.search(r"\bsrc\s*=", script[1], re.I):
                return script[2]
    return text


def looks_right(text):
    """Whether a text without a name can be JavaScript: it splits into parts and its brackets match."""
    try:
        items = tokens(re.sub(r"\A#![^\n]*", "", text[:MAX_READABLE]))
    except (ValueError, RecursionError):
        return False
    stack = []
    for item in items:
        if item[0] == "sign" and item[1] in OPENING:
            stack.append(OPENING[item[1]])
        elif item[0] == "sign" and item[1] in CLOSING and (not stack or stack.pop() != item[1]):
            return False
    words = sum(a[0] == "name" and b[0] == "name" and is_name(a) and is_name(b) and not b[2] > 1 for a, b in zip(items, items[1:]))
    return not stack and bool(items) and words * 20 <= len(items)  # In normal text, one word follows another.


# The engine

def places(text):
    return {kind: bool(re.search(pattern, text, re.M)) for kind, pattern in HINTS.items()}


# JJEncode, aaencode and JSFuck write a whole program with signs.
ENCODED_STYLE = re.compile(r"\$\$\$\$:\(!\[\]|\(\uff9f\u0414\uff9f\)|\A\s*\[\]\[\(!\[\]\+\[\]\)")


class Run:
    """One run of a program in the engine."""

    def __init__(self, text, name, kinds, events, deadline, data):
        self.text, self.name, self.kinds, self.events, self.data = text, name, kinds, events, data
        self.deadline = deadline
        self.layers, self.missing, self.form, self.syntax = [], set(), None, None
        self.acted = self.slow = False
        self.observed = 0
        self.called = set()
        self.source = text.encode("utf-8", "replace")
        self.room, self.requests, self.omitted = min(events.room, MAX_TOTAL), 0, False
        self.pending, self.values, self.shown = None, [], None

    def go(self):
        # Node puts every file into a function, so a "var" of it does not replace a property of the global object.
        self.order = [1, 0, 2] if self.kinds["node"] and not self.kinds["wsh"] else [0, 1, 2]
        made = forms(self.text)
        sources = [(HERE / "prelude.js").read_bytes()] + [made[index].encode("utf-8", "replace") for index in self.order]
        seconds = self.deadline - time.monotonic()
        if seconds <= 0:
            return False
        process = subprocess.Popen([str(tool()), f"{seconds:.1f}", str(MEMORY)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=None if os.environ.get("PEELBACK_DEBUG") else subprocess.DEVNULL)
        timer = Timer(seconds, process.kill)
        timer.daemon = True
        timer.start()
        try:
            process.stdin.write(" ".join(str(len(item)) for item in sources).encode() + b"\n" + b"".join(sources))
            process.stdin.flush()
            remaining = MAX_TOTAL
            for _ in range(16_000):
                line = process.stdout.readline(min(MAX_LINE + 1, remaining))
                remaining -= len(line)
                if not line.endswith(b"\n") or time.monotonic() >= self.deadline:
                    break
                item = json.loads(line)
                if item["kind"] == "ask":
                    answer = json.dumps(self.answer(item), ensure_ascii=False).encode("utf-8", "backslashreplace")
                    if len(answer) >= MAX_LINE:
                        answer = b'{"error":"The answer exceeds the size limit"}'
                    process.stdin.write(answer + b"\n")
                    process.stdin.flush()
                elif self.take(item):
                    return True
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            pass  # The engine ended early. What it said until then counts.
        finally:
            timer.cancel()
            process.kill()
            try:
                process.stdin.close()
            except BrokenPipeError:
                pass
            process.stdout.close()
            process.wait()
        return False

    def take(self, item):
        """One line from the engine. True for the last one."""
        kind, events = item.pop("kind"), self.events
        if kind == "end":
            return True
        if kind == "action":
            self.acted = True
            self.observed += not item["may"]
            events.action(item["action"], item["detail"], item["may"])
        elif kind == "used":
            events.used(item["name"], item["module"])
        elif kind == "called":
            self.called.add(item["name"])
        elif kind == "layer":
            if self.room <= 0 or len(self.layers) >= MAX_LAYERS or len(item["data"]) > (min(self.room, MAX_ANSWER) + 2) // 3 * 4:
                if not self.omitted:
                    events.note("Peelback left out more pieces of code or files.")
                    self.omitted = True
                return False
            data = base64.b64decode(item["data"], validate=True)
            if len(data) > min(self.room, MAX_ANSWER):
                return False
            self.room -= len(data)
            if item["format"]:
                if item["format"] == "javascript":
                    self.layers.append((item["level"], data.decode("utf-8", "replace"), self.acted, item.get("constructor", 0), self.observed))
            if data not in (self.source, self.data):
                events.layer(item["name"], data, item["what"], item["format"], item["level"], item.get("path"))
        elif kind == "printed":
            self.observed += 1
            events.printed(item["text"])
        elif kind == "command":
            events.command(item["line"], item["may"])
        elif kind == "env":
            events.variable(item["name"], item["value"])
        elif kind == "note":
            events.note(item["text"])
        elif kind == "slow":
            self.slow = True
        elif kind == "syntax":
            self.syntax = item
        elif kind == "form":
            self.form = item["form"] and self.order[item["form"] - 1] + 1
        elif kind == "error":
            if os.environ.get("PEELBACK_DEBUG"):
                print("error:", item, file=sys.stderr)
            if hit := MISSING.match(item["text"]):
                self.missing.add(hit[1])
        elif kind == "value" and len(self.values) < MAX_CALLS // 200:
            self.values.append(item["value"])
        return False

    def answer(self, item):
        operation = item["operation"]
        if operation == "settings":
            context, room, files = getattr(self.events, "context", {}), MAX_ANSWER // 2, {}
            for path, content in context.get("files", {}).items():  # What the script that starts this one left for it.
                if len(content) <= room:
                    files[path] = base64.b64encode(content).decode("ascii")
                    room -= len(content)
            return {"name": self.name, "kinds": self.kinds, "source": self.text[:MAX_READABLE], "files": files,
                    "arguments": context.get("arguments", []), "environment": context.get("environment", {})}
        if operation == "self":
            return {"data": base64.b64encode(self.data).decode("ascii")} if len(self.data) <= MAX_SELF else {}
        if operation == "expression":
            if self.pending is None:
                self.shown = Readable(self.innermost())
                self.pending = deque(self.shown.questions())
            return {"code": self.pending.popleft() if self.pending else None}
        if operation == "rest":
            return {"code": self.rest(item["line"], item["column"])}
        self.requests += 1
        if self.requests > 64:
            return {"error": "Peelback reached the calculation limit"}
        try:
            request = base64.b64decode(item["data"], validate=True)
            if len(request) > MAX_ANSWER:
                raise ValueError("The data exceeds the calculation limit")
            data = compute(operation, request, item)
            if len(data) > MAX_ANSWER:
                raise ValueError("The answer exceeds the size limit")
        except (ValueError, KeyError, TypeError, OverflowError, MemoryError, zlib.error, EOFError, OSError) as exc:
            return {"error": str(exc)[:200] or "Error"}
        return {"data": base64.b64encode(data).decode("ascii")}

    def rest(self, line, column):
        """The statements after the one that failed. They may still say what the program is for."""
        if len(self.text) > MAX_READABLE or self.form not in (1, 2, 3):
            return None
        text = forms(self.text)[self.form - 1]
        lines = text.splitlines(True)
        if not 0 < line <= len(lines) or not 0 < column <= len(lines[line - 1]) + 1:
            return None
        failed = sum(map(len, lines[:line - 1])) + column - 1
        try:
            items = tokens(text)
        except (ValueError, RecursionError):
            return None
        first, last = {1: (0, 0), 2: (5, 10), 3: (6, 5)}[self.form]  # Without the function that forms() puts around it.
        places, start = [], 0
        for item in items:
            start = text.index(item[1], start)
            places.append(start)
            start += len(item[1])
        made, functions, index = [], [], first
        for part in statements(items[first:len(items) - last]):
            index += len(part)
            begin, end = places[index - len(part)], places[index - 1] + len(part[-1][1])
            code = text[begin:end]
            if part[0][1] in ("function", "class") or part[0][1] == "async" and len(part) > 1 and part[1][1] == "function":
                functions.append(code)
            elif begin > failed or self.form > 1 and end <= failed and part[0][1] in ("const", "let", "var"):
                # Each on its own, because more of them can fail.
                made.append("try {" + re.sub(r"\A(?:const|let)\b", "var", code) + "\n} catch (error) {}")
        return "(async function () {" + "\n".join((functions if self.form > 1 else []) + made[:2000]) + "\n})();" if made else None

    def innermost(self):
        """The code to show. A small loader gives way to the code that it holds."""
        if not self.layers:
            return self.text
        if ENCODED_STYLE.search(self.text[:MAX_READABLE]) and \
                (inner := [body for _, body, *_ in self.layers if not re.match(r"\s*return\b", body)]):
            return inner[-1]  # Nothing of the outer code is worth reading.
        text, words = self.text, _names(self.text)
        for _, inner, acted, constructor, observed in sorted(self.layers, key=lambda item: item[0]):
            if constructor and (constructor > 1 or observed == self.observed or not re.search(r"\)\s*\(\s*\)\s*;?\s*\Z", text) or
                                re.match(r"\s*return\b", inner)):
                continue
            count = _names(inner)
            if words <= 150 and not acted or count * 2 >= words:
                text, words = inner, count
        return text


def _names(text):
    return len(re.findall(r"(?<![\w$])[A-Za-z_$][\w$]*", re.sub(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"", "", text[:MAX_READABLE])))


def compute(operation, data, item):
    if operation in ("inflate", "inflateRaw", "gunzip", "unzip"):
        kinds = {"inflate": 15, "inflateRaw": -15, "gunzip": 31, "unzip": 47}
        reader = zlib.decompressobj(kinds[operation])
        answer = reader.decompress(data, MAX_ANSWER + 1)
        if len(answer) > MAX_ANSWER:
            raise ValueError("The answer exceeds the size limit")
        if not reader.eof:
            raise ValueError("Incomplete compressed data")
        return answer
    if operation in ("deflate", "deflateRaw", "gzip"):
        if operation == "gzip":
            return gzip.compress(data, mtime=0)
        made = zlib.compress(data)
        return made if operation == "deflate" else made[2:-4]
    if operation == "hash":
        name = item["algorithm"].replace("-", "")
        key = item.get("key")
        return hashlib.new(name, data).digest() if key is None else hmac.new(base64.b64decode(key), data, name).digest()
    if operation == "pbkdf2":
        rounds, size = int(item["rounds"]), int(item["size"])
        if not 0 < size <= 4096 or not 0 < rounds * ((size + 15) // 16) <= 2_000_000:
            raise ValueError("Unusual key settings")
        return hashlib.pbkdf2_hmac(item["algorithm"].replace("-", ""), data, base64.b64decode(item["salt"]), rounds, size)
    if operation == "scrypt":
        n, r, p, size = (int(item[key]) for key in ("n", "r", "p", "size"))
        if n < 2 or n & (n - 1) or min(r, p) < 1 or n * r * p * 128 > 128 << 20 or not 0 < size <= 4096:
            raise ValueError("Unusual key settings")
        return hashlib.scrypt(data, salt=base64.b64decode(item["salt"]), n=n, r=r, p=p, dklen=size, maxmem=256 << 20)
    if operation in ("decrypt", "encrypt"):
        if len(data) > 512 * 1024:
            raise ValueError("The data exceeds the calculation limit")
        hit = re.fullmatch(r"aes-?(128|192|256)-?(ecb|cbc|ctr|gcm)", item["algorithm"])
        if not hit:
            raise ValueError(f"Peelback does not know the cipher {item['algorithm']}")
        key, iv, mode = base64.b64decode(item["key"]), base64.b64decode(item["iv"]), hit[2]
        if len(key) * 8 != int(hit[1]):
            raise ValueError("Invalid key length")
        if mode == "gcm" and len(iv) == 12:
            iv += b"\0\0\0\2"
        padding = item.get("padding", True) and mode in ("ecb", "cbc")
        if operation == "encrypt":
            if padding:
                data += bytes([16 - len(data) % 16]) * (16 - len(data) % 16)
            return _aes(key, mode, iv, data, True)
        made = _aes(key, mode, iv, data)
        if padding:
            if not made or not 1 <= made[-1] <= 16 or made[-made[-1]:] != bytes([made[-1]]) * made[-1]:
                raise ValueError("bad decrypt")
            made = made[:-made[-1]]
        return made
    raise ValueError(f"Peelback cannot calculate {operation}")


# The readable version

VALID_NAME = re.compile(r"[A-Za-z_$][\w$]*")
MADE_UP = re.compile(r"(?:[a-z]\d+)?_0x[\da-f]+", re.I)  # Names that obfuscators give.
OPENING, CLOSING = {"(": ")", "[": "]", "{": "}"}, frozenset(")]}")
START = frozenset(("", ";", "{", "}"))
NONE = token("", "")
MAX_ROUNDS = 6


def is_name(item):
    return item[0] == "name" and item[1] not in KEYWORDS


def closing(items, at):
    """Where the bracket that opens at this place closes."""
    depth = 0
    for index in range(at, len(items)):
        if items[index][0] == "sign":
            if items[index][1] in OPENING:
                depth += 1
            elif items[index][1] in CLOSING:
                depth -= 1
                if not depth:
                    return index
    return None


def split(items):
    """The parts between commas, without those inside brackets."""
    parts, depth = [[]], 0
    for item in items:
        if item[0] == "sign":
            depth += (item[1] in OPENING) - (item[1] in CLOSING)
            if item[1] == "," and not depth:
                parts.append([])
                continue
        parts[-1].append(item)
    return parts if len(parts) > 1 or parts[0] else []


def joined(items):
    return " ".join(item[1] for item in items)


class Readable:
    """Tidies code: decoded texts, plain names instead of texts in brackets, one statement per line."""

    def __init__(self, text):
        self.changed, self.wanted, self.targets, self.values = 0, [], {}, {}
        try:
            self.items = tokens(text) if len(text) <= MAX_READABLE else None
        except (ValueError, RecursionError):
            self.items = None
        if self.items:
            self._settle()

    def _settle(self):
        for _ in range(MAX_ROUNDS):
            before = self.changed
            self._tidy()
            self._members()
            if self.changed == before:
                break

    # Texts and numbers

    def _tidy(self):
        source, out = self.items, []
        size = len(source)

        def last(count):
            return out[-count] if len(out) >= count else NONE
        for at, item in enumerate(source):
            kind, text, gap = item
            after = source[at + 1] if at + 1 < size else NONE
            if kind == "string":
                if "\\" in text and value_of(text) != "use strict":
                    neat = quoted(value_of(text), text[0])
                    if neat != text:
                        self.changed += "\\x" in text or "\\u" in text
                        item = token(kind, neat, gap)
                if last(1)[1] == "+" and last(2)[0] == "string" and after[1] not in (".", "[", "(", "?.", "*", "**", "/", "%") and \
                        after[0] != "template" and \
                        last(3)[1] in ("(", "[", ",", "=", "+", "return", ":", "?", "", ";", "{", "==", "===", "!=", "!==", "&&", "||", "=>", "+="):
                    first = out[-2]
                    combined = value_of(first[1]) + value_of(item[1])
                    if combined != "use strict":
                        del out[-2:]
                        item = token(kind, quoted(combined, item[1][0]), first[2])
                        self.changed += 1
                elif after[1] == ":" and last(1)[1] in ("{", ",") and VALID_NAME.fullmatch(item[1][1:-1]):
                    item = token("name", item[1][1:-1], gap)
            elif text == "]" and last(1)[0] == "string" and last(2)[1] == "[":
                owner, name = last(3), last(1)[1][1:-1]
                if VALID_NAME.fullmatch(name) and (owner[0] in ("string", "template") or owner[1] in (")", "]") or is_name(owner) or
                                                   owner[1] == "this"):
                    del out[-2:]
                    out.append(token("sign", "."))
                    item = token("name", name)
                    self.changed += 1
            elif text == ")" and last(1)[0] in ("string", "number") and last(2)[1] == "(" and after[1] not in (".", "[") and \
                    (last(1)[0] == "number" or value_of(last(1)[1]) != "use strict") and \
                    (last(3)[0] == "sign" and last(3)[1] not in (")", "]", "}", "?.") or last(3)[1] == "return"):
                inner = out.pop()
                gap = out.pop()[2]
                item = token(inner[0], inner[1], gap)
                self.changed += 1
            elif text == "]" and last(1)[1] == "[" and last(2)[1] == "!" and after[1] not in (".", "[", "(", "?."):
                twice = last(3)[1] == "!"
                gap = out[-3 if twice else -2][2]
                del out[-3 if twice else -2:]
                item = token("name", "true" if twice else "false", gap)
                self.changed += 1
            elif kind == "number":
                if len(text) < 128 and re.fullmatch(r"0[xX][\da-fA-F]+", text):
                    item = token(kind, str(int(text, 16)), gap)
                    self.changed += 1
                if item[1] in ("0", "1") and last(1)[1] == "!" and after[1] not in (".", "[", "(", "?."):
                    gap = out.pop()[2]
                    item = token("name", "true" if item[1] == "0" else "false", gap)
            out.append(item)
        self.items = out

    # Objects that only hold texts, numbers and tiny functions

    def _members(self):
        items = self.items
        homes, uses = {}, {}
        for at, item in enumerate(items):
            if item[0] == "name" and MADE_UP.fullmatch(item[1]):
                before, after = items[at - 1][1] if at else "", items[at + 1][1] if at + 1 < len(items) else ""
                if after == "=" and at + 2 < len(items) and items[at + 2][1] == "{" and before in ("const", "let", "var", ","):
                    homes[item[1]] = None if item[1] in homes else at + 2
                elif after != "." or at + 3 < len(items) and items[at + 3][1] in ("=", "++", "--", "+="):
                    uses[item[1]] = False  # Something else can change it.
        known = {}
        for name, at in homes.items():
            if at is None or name in uses:
                continue
            end = closing(items, at)
            for part in split(items[at + 1:end]) if end else ():
                if len(part) > 2 and part[0][0] in ("name", "string") and part[1][1] == ":":
                    value = part[2:]
                    if len(value) == 1 and value[0][0] in ("string", "number") or len(value) == 2 and value[0][1] == "-" and value[1][0] == "number":
                        known[name, part[0][1]] = value
                    elif small := _small_function(value):
                        known[name, part[0][1]] = small
        if not known:
            return
        out, at = [], 0
        while at < len(items):
            value = known.get((items[at][1], items[at + 2][1])) if items[at][0] == "name" and at + 2 < len(items) and \
                items[at + 1][1] == "." and (at == 0 or items[at - 1][1] not in (".", "?.")) else None
            if isinstance(value, list):
                out += [token(value[0][0], value[0][1], items[at][2]), *value[1:]]
                at += 3
                self.changed += 1
                continue
            if value and at + 3 < len(items) and items[at + 3][1] == "(" and (end := closing(items, at + 3)):
                arguments = split(items[at + 4:end])
                if made := value.put(arguments, at and items[at - 1][1] or "", items[end + 1][1] if end + 1 < len(items) else ""):
                    # The arguments can hold more of these calls, so the next round looks at them.
                    out += [token(made[0][0], made[0][1], items[at][2]), *made[1:]]
                    at = end + 1
                    self.changed += 1
                    continue
            out.append(items[at])
            at += 1
        self.items = out

    # Functions that decode texts

    def questions(self):
        """What to ask the engine: the texts that the calls of a decoder give."""
        if not self.items:
            return []
        items = self.items
        if not any(MADE_UP.fullmatch(item[1]) for item in items if item[0] == "name"):
            return []
        self.aliases, self.passing = self._decoders()
        found = {}
        for at in range(len(items) - 2):
            if call := self._call_at(at):
                target, arguments, _ = call
                found[target, arguments] = None
        for target, arguments in found:
            if (MADE_UP.fullmatch(target) or target in self.passing and MADE_UP.fullmatch(self.passing[target][1])) and len(self.wanted) < MAX_CALLS:
                self.wanted.append((target, arguments))
        made = []
        for start in range(0, len(self.wanted), 200):
            pieces = ",".join(f"((f)=>{{try{{const a=f();return typeof a==='string'&&a===f()?a:null}}catch{{return null}}}})(()=>{self._question(*item)})"
                              for item in self.wanted[start:start + 200])
            made.append(f"[{pieces}]")
        return made

    def _call_at(self, at):
        """(function, arguments, end) when a call with nothing but texts and numbers starts here."""
        items = self.items
        if not is_name(items[at]) or items[at + 1][1] != "(" or at and items[at - 1][1] in ("function", ".", "?.", "new"):
            return None
        end = at + 2
        while end < len(items) and (items[end][0] in ("number", "string") or items[end][1] in (",", "-", "+", "*")):
            end += 1
        if end == at + 2 or end >= len(items) or items[end][1] != ")":
            return None
        arguments = tuple(joined(part) for part in split(items[at + 2:end]))
        return (self.aliases.get(items[at][1], items[at][1]), arguments, end) if all(arguments) and len(arguments) <= 5 else None

    def _decoders(self):
        """Other names of a function (a = b), and small functions that only pass their arguments on."""
        items, aliases, passing, twice = self.items, {}, {}, set()
        for at in range(len(items) - 3):
            if items[at][0] != "name":
                continue
            if items[at + 1][1] == "=" and is_name(items[at]) and is_name(items[at + 2]) and items[at + 3][1] in (",", ";", "}") and \
                    at and items[at - 1][1] in ("const", "let", "var", ",", ";", "{", "}"):
                name, target = items[at][1], items[at + 2][1]
                if aliases.setdefault(name, target) != target:
                    twice.add(name)
            elif items[at][1] == "function" and is_name(items[at + 1]) and items[at + 2][1] == "(":
                head = closing(items, at + 2)
                if head and joined(items[head + 1:head + 3]) == "{ return" and (end := closing(items, head + 1)) and end - head < 60:
                    body = [item for item in items[head + 3:end] if item[1] != ";"]
                    if len(body) > 3 and is_name(body[0]) and body[1][1] == "(" and closing(body, 1) == len(body) - 1 and \
                            all(is_name(item) or item[0] in ("number", "string") or item[1] in "(),+-*" for item in body):
                        name, code = items[at + 1][1], joined(items[at:end + 1])
                        if passing.setdefault(name, (code, body[0][1]))[0] != code:
                            twice.add(name)
        for name in twice:
            aliases.pop(name, None)
            passing.pop(name, None)
        for name in list(aliases):
            seen, target = {name}, aliases[name]
            while target in aliases and target not in seen:
                seen.add(target)
                target = aliases[target]
            aliases[name] = target
        return aliases, passing

    def _question(self, target, arguments):
        code, name, seen = [], target, set()
        while name in self.passing and name not in seen:
            seen.add(name)
            text, inner = self.passing[name]
            code.append(text)
            if inner in self.aliases:
                code.append(f"const {inner}={self.aliases[inner]}")
                inner = self.aliases[inner]
            name = inner
        self.targets[target] = name
        call = f"{target}({','.join(arguments)})"
        return f"(()=>{{{';'.join(code)};return {call}}})()" if code else call

    def write(self, answers):
        """The tidy text, and how many parts of it changed."""
        if not self.items:
            return None, 0
        self.values = {call: value for call, value in zip(self.wanted, answers) if isinstance(value, str)}
        if self.values:
            out, at, items = [], 0, self.items
            while at < len(items):
                call = self._call_at(at) if at + 2 < len(items) else None
                if call and call[:2] in self.values:
                    out.append(token("string", quoted(self.values[call[:2]]), items[at][2]))
                    at = call[2] + 1
                    self.changed += 1
                else:
                    out.append(items[at])
                    at += 1
            self.items = out
            self._settle()
            self._drop_decoders()
        self.items, ordered = _unflatten(self.items)
        self.changed += ordered
        return _print(self.items), self.changed

    def _drop_decoders(self):
        """Leave out the functions that only decoded texts, now that the texts are in place."""
        gone = {self.targets[target] for target, _ in self.values} | {target for target, _ in self.values if target in self.passing}
        parts = statements(self.items)
        homes = {part[1][1]: part for part in parts if part[0][1] == "function" and len(part) > 1}
        for name in list(gone):  # The list of texts is a function that the decoder calls.
            for at, item in enumerate(homes.get(name, ())):
                if item[1] in homes and item[1] != name and homes[name][at + 1][1] == "(":
                    gone.add(item[1])
        kept = []
        for part in parts:
            names = {item[1] for item in part if item[0] == "name"}
            if part[0][1] == "function" and len(part) > 1 and part[1][1] in gone:
                continue
            if names & gone and {"push", "shift", "parseInt"} <= names and part[0][1] in ("(", "!", ";"):
                continue  # Brings the list into its order.
            kept.append(part)
        items = [item for part in kept for item in part]
        for _ in range(MAX_ROUNDS):
            counts = {}
            for item in items:
                if item[0] == "name":
                    counts[item[1]] = counts.get(item[1], 0) + 1
            unused = {name for name, target in self.aliases.items() if counts.get(name) == 1 and MADE_UP.fullmatch(name)}
            unused |= {name for name in self.passing if counts.get(name) == 1}
            shorter = _without(items, unused | {name for name in counts if counts[name] == 1 and MADE_UP.fullmatch(name)}, unused)
            if len(shorter) == len(items):
                break
            items = shorter
        left = {item[1] for item in items if item[0] == "name"}
        if not left & gone:  # Otherwise something still needs them.
            self.items = items


def _unflatten(items):
    """Restore the string-index switch emitted by javascript-obfuscator."""
    counts = Counter(item[1] for item in items if item[0] == "name")
    out, at, changed = [], 0, 0
    while at < len(items):
        if items[at][1] in ("let", "const", "var") and (not at or items[at - 1][1] in START) and \
                at + 28 < len(items) and items[at + 3][0] == "string":
            head = [item[1] for item in items[at:at + 29]]
            order = head[1]
            if head[2] == "=" and head[4:7] == [".", "split", "("] and head[7] in ("'|'", '"|"') and head[8] == ")":
                index = 11 if head[9] == ";" and head[10] in ("let", "var") else 10 if head[9] == "," else None
                if index and head[index + 1:index + 13] == ["=", "0", ";", "while", "(", "true", ")", "{", "switch", "(", order, "["] and \
                        head[index + 13:index + 18] == [head[index], "++", "]", ")", "{"] and \
                        is_name(items[at + index]) and is_name(items[at + 1]) and counts[order] == counts[head[index]] == 2 and \
                        (index == 11 or head[0] != "const"):
                    body = at + index + 17
                    end = closing(items, body)
                    if end and [item[1] for item in items[end + 1:end + 4]] == ["break", ";", "}"]:
                        pieces = _switch_cases(items[body + 1:end])
                        route = value_of(head[3]).split("|")
                        if pieces and len(route) == len(set(route)) and all(label in pieces for label in route) and \
                                all(re.fullmatch(r"\d+", label) for label in route):
                            out.extend(items[at:at + index + 3])
                            advance = [token("name", head[index]), token("sign", "++"), token("sign", ";")]
                            for label in route:
                                out.extend(advance)
                                out.extend(pieces[label])
                            out.extend(advance)
                            at = end + 4
                            changed += 1
                            continue
        out.append(items[at])
        at += 1
    return out, changed


def _switch_cases(items):
    pieces, at = {}, 0
    while at < len(items):
        if at + 3 >= len(items) or items[at][1] != "case" or items[at + 1][0] != "string" or items[at + 2][1] != ":":
            return None
        label = value_of(items[at + 1][1])
        start, at = at + 3, at + 3
        while at < len(items) and not (items[at][0] == "name" and items[at][1] in
                                      ("break", "continue", "case", "default", "let", "const", "class", "function", "eval", "with")):
            at += 1
        if label in pieces or [item[1] for item in items[at:at + 2]] != ["continue", ";"] or at > start and items[at - 1][1] != ";":
            return None
        pieces[label] = items[start:at]
        at += 2
    return pieces


def statements(items):
    """The statements of the outermost level."""
    parts, depth, head = [[]], 0, None
    for at, item in enumerate(items):
        part = parts[-1]
        part.append(item)
        after = items[at + 1] if at + 1 < len(items) else NONE
        if item[0] == "sign":
            depth += (item[1] in OPENING) - (item[1] in CLOSING)
            if not depth and item[1] == ")" and head is None and part[0][1] in ("if", "for", "while", "with"):
                head = item
        if depth or not after[1]:
            continue
        block = item[1] == "}" and part[0][1] in ("function", "async", "if", "for", "while", "try", "class", "do", "switch", "{") and \
            after[1] not in ("else", "catch", "finally", ".", ",", ")", "(") and not (part[0][1] == "do" and after[1] == "while")
        # A new line ends a statement when neither side can go on.
        ends = after[2] > 1 and (after[0] not in ("sign", "comment", "template") or after[1] in ("{", "!")) and \
            after[1] not in ("in", "instanceof", "else", "catch", "finally") and \
            (item[0] != "sign" or item[1] in (")", "]", "}")) and item[1] not in KEYWORDS and (item is not head)
        if item[1] == ";" or block or ends:
            parts.append([])
            head = None
    return [part for part in parts if part]


def _without(items, objects, aliases):
    """The code without variables that nothing uses: other names of a function, functions and objects that only hold values."""
    out, at = [], 0
    while at < len(items):
        item = items[at]
        if item[0] == "name" and at + 2 < len(items):
            before = out[-1][1] if out else ""
            if item[1] == "function" and items[at + 1][1] in aliases and before in START:
                head = closing(items, at + 2)
                end = closing(items, head + 1) if head else None
                if end:
                    at = end + 1
                    continue
            if item[1] in objects and items[at + 1][1] == "=" and before in ("const", "let", "var", ","):
                end = None
                if item[1] in aliases and items[at + 3][1] in (",", ";"):
                    end = at + 3
                elif items[at + 2][1] == "{" and (last := closing(items, at + 2)) and last + 1 < len(items) and items[last + 1][1] in (",", ";") and \
                        all(_small_function(part[2:]) or len(part) <= 4 and part[-1][0] in ("string", "number")
                            for part in split(items[at + 3:last])):
                    end = last + 1
                if end:
                    if before == ",":
                        out.pop()
                        at = end
                    elif items[end][1] == ",":
                        at = end + 1
                    else:
                        out.pop()
                        at = end + 1
                    continue
        out.append(item)
        at += 1
    return out


class Small:
    """A function that only calculates with its arguments or calls the first one, as control flow flattening makes them."""

    def __init__(self, names, body):
        self.names, self.body = names, body

    def put(self, arguments, before, after):
        if len(arguments) < len(self.names) or not all(arguments):
            return None
        values, out = dict(zip(self.names, arguments)), []
        call = self.body[1][1] == "("
        for at, item in enumerate(self.body):
            value = values.get(item[1]) if item[0] == "name" else None
            if value is None:
                out.append(item)
            elif len(value) == 1 or call and at:
                out += value
            else:
                simple = all(part[0] != "sign" or part[1] in (".", "(", ")", "[", "]", ",") for part in value) and value[0][1] != "function"
                out += value if simple else [token("sign", "("), *value, token("sign", ")")]
        alone = call or before in ("(", ",", "=", "return", "[", ";", "{", "}", "?", "") and after in (")", ",", ";", "]", "}", "?", ":", "")
        return out if alone else [token("sign", "("), *out, token("sign", ")")]


def _small_function(value):
    if len(value) < 8 or value[0][1] != "function" or value[1][1] != "(":
        return None
    head = closing(value, 1)
    if not head or joined(value[head + 1:head + 3]) != "{ return" or closing(value, head + 1) != len(value) - 1:
        return None
    names = [item[1] for item in value[2:head] if item[1] != ","]
    body = [item for item in value[head + 3:-1] if item[1] != ";"]
    if len(body) == 3 and body[0][1] in names and body[2][1] in names and body[1][0] == "sign" or \
            len(body) >= 3 and body[0][1] in names and body[1][1] == "(" and body[-1][1] == ")" and \
            all(item[1] in names or item[1] == "," for item in body[2:-1]):
        return Small(names, body)
    return None


SPACED = frozenset("= == === != !== <= >= && || ?? += -= *= /= %= &= |= ^= **= <<= >>= >>>= &&= ||= ??= => ? * / % ** & | ^ << >> >>> < >".split())
STAYS = frozenset(") ] , ; . ?. ( [ ? : = == === != !== && || ?? + - * / % < > <= >= & | ^ =>".split()) | {"in", "instanceof", "from", "as"}


def _print(items):
    """Lay the code out again: a new line per statement and an indent per block."""
    ends, starts, stack = {}, {}, []
    sizes = [0]
    for index, (kind, text, gap) in enumerate(items):
        sizes.append(sizes[-1] + len(text) + (gap > 0))
        if kind == "sign" and text in OPENING:
            stack.append(index)
        elif kind == "sign" and text in CLOSING and stack:
            starts[index] = stack.pop()
            ends[starts[index]] = index
    out, groups, cases, depth = [], [], [], 0
    fresh, before, ended, binary, choices = True, NONE, "", False, [0]

    def line():
        nonlocal fresh
        if not fresh:
            out.append("\n")
            fresh = True

    def declares(index):
        """Whether the block that opens here belongs to a function with a name that stands alone."""
        if index and items[index - 1][1] == ")" and index - 1 in starts:
            at = starts[index - 1] - 1
            if at > 0 and items[at][0] == "name" and items[at - 1][1] == "function":
                return at == 1 or items[at - 2][1] in START or items[at - 2][1] == "async"
        return False
    for index, (kind, text, gap) in enumerate(items):
        after = items[index + 1] if index + 1 < len(items) else NONE
        if kind == "comment":
            if gap > 1:
                line()
            out.append("    " * depth if fresh else " ")
            out.append(text)
            fresh = False
            if text.startswith(("//", "#!", "<!--")) or gap > 1:
                line()
            continue
        inside = groups[-1] if groups else ("block", False)
        operand = before[0] in ("number", "string", "template", "regex") or is_name(before) or before[1] in (")", "]", "}")
        style = None
        if kind == "sign" and text in CLOSING:
            style = groups.pop() if groups else ("flat", False)
            if len(choices) > 1:
                choices.pop()
            if style[1]:
                depth -= 1
                if cases and cases[-1] == len(groups) + 1:
                    cases.pop()
                    depth -= 1
                if before[1] not in OPENING:
                    line()
        elif gap > 1 and not (text in (",", ";") or before[1] in ("(", "[", ".")):
            line()
            if gap > 2 and out and before[1] != "{":
                out.append("\n")
        elif before[1] == "}" and ended and not (ended != "declaration" and kind == "sign" and text in STAYS or text in ("in", "instanceof", ";") or
                                                 text in ("else", "catch", "finally") or text == "while" and ended == "do"):
            line()
        case = text in ("case", "default") and kind == "name" and inside[0] == "block" and before[1] in ("{", ";", "}", ":") and after[1] != "="
        if case:
            line()
            if cases and cases[-1] == len(groups):
                depth -= 1
            else:
                cases.append(len(groups))
        choice = text == ":" and choices[-1] > 0
        word = kind in ("name", "number", "string", "template", "regex")
        space = (gap and before[0] in ("name", "number") and word
                 or kind == "sign" and (text in SPACED or choice)
                 or text in ("+", "-") and operand
                 or before[0] == "sign" and (before[1] in SPACED or before[1] in (",", ";", ":") or binary)
                 or text == "{" and before[1] not in ("(", "[", "!", "...")
                 or before[1] in ("}", ")") and word
                 or before[0] == "name" and before[1] in KEYWORDS and before[1] not in ("get", "set", "of", "static", "async", "this") and (
                     word or text in ("[", "!", "-", "+", "~", "...") or text == "(" and before[1] not in ("function", "super", "import"))
                 or before[1] in ("+", "-") and text == before[1])
        if text in (".", "?.") or before[1] in (".", "?.") or text in (")", "]", ",", ";"):
            space = text == "." and before[0] == "number" and before[1].isdigit()  # 1 .name, where 1.name would be an error.
        if items[index - 1][1] == "function" and index and text == "(":
            space = True
        if fresh:
            out.append("    " * depth)
        elif space:
            out.append(" ")
        out.append(text)
        fresh, ended = False, ""
        binary = text in ("+", "-") and operand and kind == "sign"
        if kind == "sign":
            if text == "?":
                choices[-1] += 1
            elif choice:
                choices[-1] -= 1
            if text in OPENING:
                end = ends.get(index)
                size = sizes[end] - sizes[index] if end is not None else 1000
                name = "list"
                if text == "{":
                    block = before[1] in (")", ";", "}", "{", "", "=>", "else", "do", "try", "finally") or is_name(before) or \
                        before[1] == "catch" or before[1] == ":" and inside[0] == "block" and not choices[-1]
                    name = "declaration" if declares(index) else "do" if before[1] == "do" else "block" if block else "object"
                    wide = after[1] != "}" and (block or size > 80)
                else:
                    wide = text == "[" and size > 110 and any(item[1] == "," for item in items[index:index + 400])
                groups.append(("object" if name == "object" else "list" if name == "list" else "block", wide, name))
                choices.append(0)
                if wide:
                    depth += 1
                    line()
            elif text == "}":
                ended = style[2] if style[0] == "block" and len(style) > 2 else ""
            elif text == ";":
                if inside[0] == "block":
                    line()
            elif text == "," and inside[1] and inside[0] != "block":
                line()
            elif text == ":" and cases and cases[-1] == len(groups) and not choice and inside[0] == "block" and out[-2:-1] != [" "]:
                line()
        if case:
            depth += 1
        before = items[index]
    line()
    return "".join(out)


# What a call does, for calls that did not run because a condition was not met.
CALLS = (
    ("run", re.compile(r"child_process\.(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)|electron\.shell\.openPath")),
    ("write", re.compile(r"fs\.(?:writeFile|writeFileSync|createWriteStream)|fs\.promises\.writeFile")),
    ("delete", re.compile(r"fs\.(?:promises\.)?(?:unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync)")),
    ("send", re.compile(r"(?:axios|request|got|needle|superagent)\.(?:post|put)|navigator\.sendBeacon")),
    ("request", re.compile(r"https?\.(?:get|request)|(?:axios|request|got|needle|superagent)(?:\.get)?|node-fetch|fetch")),
    ("connect", re.compile(r"net\.(?:connect|createConnection)|tls\.connect")),
    ("secrets", re.compile(r"(?:.*\.)?(?:unprotectData|CryptUnprotectData)|electron\.safeStorage\.decryptString")),
)
GLOBALS = frozenset(("fetch",))


def named(items):
    """The functions of modules that the code names, each with the first argument of the call."""
    homes, found = {}, {}

    def module(at):
        if at + 3 < len(items) and items[at][1] == "require" and items[at + 1][1] == "(" and items[at + 2][0] == "string" and items[at + 3][1] == ")":
            return re.sub(r"\Anode:", "", value_of(items[at + 2][1]))
        return None
    for at, item in enumerate(items):
        if item[1] != "require" or not (name := module(at)):
            continue
        found.setdefault(name, None)
        if at > 1 and items[at - 1][1] == "=":
            if is_name(items[at - 2]):
                if at + 6 < len(items) and items[at + 4][1] == ".":
                    if items[at + 6][1] not in ("(", ".", "["):
                        homes[items[at - 2][1]] = f"{name}.{items[at + 5][1]}"
                else:
                    homes[items[at - 2][1]] = name
            elif items[at - 2][1] == "}":
                start = at - 2
                while start and items[start][1] != "{":
                    start -= 1
                for part in split(items[start + 1:at - 2]):
                    if part and part[0][0] == "name":
                        homes[part[-1][1] if part[-1][0] == "name" else part[0][1]] = f"{name}.{part[0][1]}"
    for at, item in enumerate(items):
        name, end = None, at + 1
        if at and items[at - 1][1] in (".", "?."):
            continue
        if item[1] == "require" and (name := module(at)):
            end = at + 4
        elif item[0] == "name" and (item[1] in homes or item[1] in GLOBALS):
            name = homes.get(item[1], item[1])
        if not name:
            continue
        while end + 1 < len(items) and items[end][1] in (".", "?.") and items[end + 1][0] == "name":
            name += "." + items[end + 1][1]
            end += 2
        if end < len(items) and items[end][1] == "(" and (last := closing(items, end)):
            arguments = split(items[end + 1:last])
            first = arguments[0] if arguments else []
            found[name] = found.get(name) or (value_of(first[0][1]) if len(first) == 1 and first[0][0] == "string" else
                                              f"\u2039{_print(first).strip()[:120]}\u203a" if first else "")
    return found


def analyze(data, name, events, deadline):
    # Script Host also takes UTF-16 without a mark.
    wide = data[1:200:2].count(0) > 0.7 * len(data[1:200:2]) and data[:200:2].count(0) < 5
    original = data.decode("utf-16-le", "replace") if wide else decode(data)
    if "#@~^" in original:
        original = decode_script(original)  # A .jse file.
    text = source_text(original)
    if not tool():
        events.note("The JavaScript engine of Peelback is not part of this installation, so the code was only laid out.")
        result, _ = Readable(text).write([])
        if result:
            events.readable("readable.js", result.encode("utf-8", "surrogatepass"))
        return
    events.place("C:\\Users\\User\\Desktop\\" + name)
    kinds = places(text)
    if not any(kinds.values()):
        kinds = dict.fromkeys(kinds, True)
    if kinds["wsh"] and not kinds["node"]:
        text = conditional_compilation(text)
    run = Run(text, name, kinds, events, time.monotonic() + (deadline - time.monotonic()) * 0.6, data)
    ended = run.go()
    if run.form == 0:
        events.note(f"This is not valid JavaScript code: {(run.syntax or {}).get('text', 'it has a syntax error')}.")
        events.failed()
        return
    more = {kind for kind, names in OWNERS.items() if not kinds[kind] and names & run.missing}
    if more and deadline - time.monotonic() > 1:
        again = Run(text, name, {**kinds, **dict.fromkeys(more, True)}, events, deadline, data)
        ended = again.go() or ended
        if again.form:
            run = again
    if not ended or run.slow:
        events.note("The code ran for a long time and was stopped, so this list can be incomplete.")
    inner = run.innermost()
    shown = run.shown or Readable(inner)
    answers = [value for group in run.values for value in (group if isinstance(group, list) else [None])]
    result, changed = shown.write(answers)
    if result and "(((.+)+)+)+$" in result and (".toString(" in result or "['toString']" in result):
        result = inner
        events.note("The program checks its own source, so Peelback kept the original layout.")
    for call, argument in named(shown.items or []).items():
        if argument is not None and call not in run.called and (kind := next((kind for kind, pattern in CALLS if pattern.fullmatch(call)), None)):
            events.action(kind, argument, True)
        events.used(call)
    if result and (run.layers or changed or text != original or _dense(text)):
        events.readable("readable.js", result.encode("utf-8", "surrogatepass"))


def _dense(text):
    lines = text.splitlines() or [""]
    return max(map(len, lines)) > 300 or text.count(";") > 3 * len(lines)
