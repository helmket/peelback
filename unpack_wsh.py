"""VBScript and JScript, run on values that may be unknown, without running anything for real.

A branch whose condition is unknown is run both ways: what it starts is uncertain, and a variable that the ways leave
different becomes unknown. Loops, calls, text and steps are bounded. What a script starts and writes goes to the shell.
"""

import base64
import binascii
from contextlib import contextmanager
from decimal import Decimal
from io import BytesIO
from itertools import islice
import lzma
import math
import ntpath
import re
import signal as alarms
from subprocess import list2cmdline
import threading
import time
import zipfile
import zlib

from unpack_shell import MAX_FILE, MAX_SCRIPT_STARTS, MISSING, READ_METHODS, UTF16_BOM, _method_command
from unpack_start import shell_path, shortcut_data
from unpack_wsh_syntax import ELEMENT, MAX_SOURCE, NULL, decode_script, open_tags, page_parts, parse, wsf_jobs

SCRIPT_KINDS = (".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".sct", ".wsc")
PAGE_KINDS = (".hta", ".htm", ".html", ".sct", ".wsc")
MAX_STEPS = 1_200_000  # Statements and loop turns of all scripts of one launch: a few seconds.
MAX_ITEMS = 1 << 20  # Elements of one array.
MAX_DIMENSIONS = 3
MAX_TEXT = 8 << 20  # One string or byte array.
MAX_BUILT = 64 << 20  # Text, bytes and elements that one script may hold at a time.
MAX_COPIED = 1 << 31  # What its operators may copy while they build them.
MAX_CALLS = 24  # Nested calls.
MAX_EVALS = 12  # Code that code executes.
MAX_LOOP_EXITS = 12  # Possible early exits kept for one loop.
MAX_WARPS = 3
MAX_STARTS = 256  # Commands of one script.
MAX_MATCHING = 3  # Seconds for all regular expressions of one script.
SAME_AGAIN = {"replace", "trim", "ltrim", "rtrim", "ucase", "lcase", "cstr"}  # Twice gives what once gave, or nearly.
START_METHODS = {"run", "exec", "shellexecute", "create"}
CLASSES = {
    "wscript.shell": "wsh", "shell.application": "shellapp", "scripting.filesystemobject": "fso", "adodb.stream": "adodb",
    "msxml2.xmlhttp": "http", "microsoft.xmlhttp": "http", "msxml2.serverxmlhttp": "http", "winhttp.winhttprequest": "http",
    "msxml2.domdocument": "domdoc", "microsoft.xmldom": "domdoc", "msxml.domdocument": "domdoc",
    "scripting.dictionary": "dictionary", "system.collections.arraylist": "arraylist", "system.text.stringbuilder": "builder",
    "system.text.asciiencoding": "encoding", "system.text.utf8encoding": "encoding", "system.text.unicodeencoding": "encoding",
    "system.security.cryptography.frombase64transform": "transform", "schedule.service": "schedule",
    "vbscript.regexp": "regexp", "wscript.network": "network",
    "new:72c24dd5-d70a-438b-8a42-98424b88afb8": "wsh", "new:f935dc22-1cf0-11d0-adb9-00c04fd58a0b": "wsh",
    "new:13709620-c279-11ce-a49e-444553540000": "shellapp", "new:0d43fe01-f093-11cf-8940-00a0c9054228": "fso",
    "new:00000566-0000-0010-8000-00aa006d2ea4": "adodb", "new:9ba05972-f6a8-11cf-a442-00a0c90a8f39": "shellwindows",
}
CHARSETS = {"unicode": "utf-16le", "utf-16": "utf-16le", "utf-16le": "utf-16le", "utf-8": "utf-8", "us-ascii": "ascii",
            "ascii": "ascii", "iso-8859-1": "latin-1", "windows-1252": "cp1252", "437": "cp437", "windows-1251": "cp1251"}
MARKS = {"utf-16le": b"\xff\xfe", "utf-8": b"\xef\xbb\xbf"}
LINE_SEPARATORS = {-1: "\r\n", 10: "\n", 13: "\r"}
TEXT_NEWLINE = re.compile(r"\r\n?|\n")
VBS_CONSTANTS = {"vbcrlf": "\r\n", "vbcr": "\r", "vblf": "\n", "vbtab": "\t", "vbnewline": "\r\n", "vbnullstring": "",
                 "vbnullchar": "\0", "vbformfeed": "\f", "vbback": "\b", "vbhide": 0, "vbnormalfocus": 1,
                 "vbminimizedfocus": 2, "vbmaximizedfocus": 3, "vbnormalnofocus": 4, "vbminimizednofocus": 6,
                 "vbobjecterror": -2147221504, "vbtextcompare": 1, "vbbinarycompare": 0, "vbtrue": -1, "vbfalse": 0,
                 "vbok": 1, "vbcancel": 2, "vbyes": 6, "vbno": 7, "vbokonly": 0, "vbcritical": 16, "vbinformation": 64,
                 "vbexclamation": 48, "vbquestion": 32, "vbyesno": 4, "vbarray": 8192, "vbbyte": 17, "vbstring": 8}
JS_GLOBALS = {"String", "Array", "Object", "Number", "Boolean", "Math", "Date", "RegExp", "Function", "Error", "Enumerator",
              "ActiveXObject", "GetObject", "WScript", "WSH", "eval", "parseInt", "parseFloat", "unescape", "escape",
              "decodeURI", "decodeURIComponent", "encodeURI", "encodeURIComponent", "isNaN", "setTimeout",
              "setInterval", "clearTimeout", "clearInterval", "execScript", "window", "document", "self", "getResource",
              "VBArray", "ScriptEngine"}


class _Unknown(Exception):
    """An operation whose result cannot be told."""


UNREAD = (_Unknown, TypeError, ValueError, ArithmeticError, LookupError, AttributeError)


class _Value:
    def __repr__(self):
        return "UNKNOWN"


UNKNOWN = _Value()
MAY_BREAK = object()


class Signal(Exception):
    """quit, break, continue, return, throw and cut, which leave statements early."""

    def __init__(self, kind, value=None):
        super().__init__(kind)
        self.kind, self.value = kind, value


class Obj:
    """A COM object or a JScript object. One the model does not know has the kind "any"."""

    def __init__(self, kind, name="", **props):
        self.kind, self.name, self.props = kind, name, props
        self.prototype = None

    def member_key(self, name):
        return name if self.kind == "any" and self.name in ("object", "prototype", "global") else name.casefold()


class Func:
    def __init__(self, name, parameters, body, scope, vbs):
        self.name, self.parameters, self.body, self.scope, self.vbs = name, parameters, body, scope, vbs
        self.called = False
        self.prototype = None if vbs else Obj("any", "prototype")


class Scope:
    def __init__(self, vbs, parent=None, names=None, this=None):
        self.vbs, self.parent, self.vars, self.this = vbs, parent, {} if names is None else names, this
        self.state = {"resume": False}


class Builtin:
    def __init__(self, name, owner=None):
        self.name, self.owner = name, owner


def known(value):
    if value is UNKNOWN:
        raise _Unknown
    return value


def number(value, vbs=True):
    if isinstance(value, bool):
        return -int(value) if vbs else int(value)
    if isinstance(value, (int, float)):
        return value
    if value is None or value is NULL:
        return 0
    if isinstance(value, str) and len(value) < 400:
        text = value.strip().casefold()
        if vbs and re.fullmatch(r"&h[0-9a-f]*&?", text):
            found = int(text[2:].rstrip("&") or "0", 16)
            return found - 0x10000 if 0x8000 <= found <= 0xffff and not text.endswith("&") else found - (
                found >= 1 << 31 and 1 << 32)
        if vbs and re.fullmatch(r"&o[0-7]+&?", text):
            return int(text[2:].rstrip("&"), 8)
        if re.fullmatch(r"-?0x[0-9a-f]+", text):
            return int(text, 16)
        if re.fullmatch(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[-+]?\d{1,3})?", text):
            return whole(float(text)) if "." in text or "e" in text else int(text)
        if not text and not vbs:
            return 0
    raise _Unknown


def whole(value):
    """Keep numbers small and integral ones as integers."""
    if isinstance(value, float):
        return int(value) if value.is_integer() and abs(value) < 1 << 62 else value
    return value if abs(value) < 1 << 62 else float(value)


def integer(value, vbs=True):
    value = number(value, vbs)
    if not math.isfinite(value):
        raise _Unknown
    return int(round(value))


def text_of(value, vbs=True, depth=0):
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return ("True" if value else "False") if vbs else ("true" if value else "false")
    if not vbs and isinstance(value, (int, float)) and 1 << 53 < abs(value) < 10 ** 21:
        return str(int(Decimal(repr(float(value)))))  # The shortest digits that give the same double.
    if vbs and isinstance(value, (int, float)) and (isinstance(value, float) or abs(value) >= 10 ** 15):
        return ("%.15g" % value).replace("e", "E") if math.isfinite(value) else "NaN"  # VBScript shows 15 digits.
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return str(whole(value)) if math.isfinite(value) else "NaN"
    if value is None:
        return "" if vbs else "undefined"
    if value is NULL:
        return "null"
    if isinstance(value, list) and not vbs and depth < 4:
        return joined(value, ",", lambda item: text_of(item, vbs, depth + 1))
    if isinstance(value, Obj) and value.kind in ("file", "folder", "element"):
        return known(value.props.get("path" if value.kind != "element" else "text", UNKNOWN))
    raise _Unknown


def joined(items, separator, text):
    """The items as one text, given up as soon as it gets too long."""
    parts, size = [], 0
    for item in items:
        parts.append("" if item is None or item is NULL else text(item))
        size += len(parts[-1]) + len(separator)
        if size > MAX_TEXT:
            raise _Unknown
    return separator.join(parts)


def byte_values(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, list):
        return bytes(integer(item) for item in value)
    raise _Unknown


def decode64(text):
    text = re.sub(r"[^A-Za-z0-9+/=]", "", text)
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, binascii.Error) as error:
        raise _Unknown from error


def held(value):
    return len(value) if isinstance(value, (str, bytes)) and len(value) > 64 else 0


def same(a, b):
    if a is b:
        return True
    return type(a) is type(b) and not isinstance(a, (Obj, Func)) and a == b


def expression_of(pattern, flags):
    """A JScript or VBScript.RegExp pattern. One that could take for ever is not run."""
    if len(pattern) > 500 or re.search(r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d*,)(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{)", pattern):
        raise _Unknown
    pattern = pattern.replace("[^]", r"[\s\S]").replace(r"\/", "/")
    try:
        return re.compile(pattern, (re.I if "i" in flags else 0) | (re.M if "m" in flags else 0))
    except re.error as error:
        raise _Unknown from error


def replacement(match, template):
    def one(found):
        key = found[1]
        if key == "$":
            return "$"
        if key == "&":
            return match[0]
        index = int(key)
        return (match[index] or "") if 0 < index <= match.re.groups else found[0]
    return re.sub(r"\$(\$|&|\d{1,2})", one, template)


class Runner:
    def __init__(self, shell, resources=None, elements=None, page=False):
        self.shell, self.world = shell, shell.world
        self.resources, self.elements = resources or {}, elements or {}
        self.left = self.world.turns = min(MAX_STEPS, getattr(self.world, "turns", MAX_STEPS))
        self.room, self.copies = MAX_BUILT, MAX_COPIED
        self.doubt, self.maybe, self.journals = 0, set(), []
        self.calls = self.evals = 0
        self.activity = 0  # Changes and starts, by which a loop that only waits is told.
        self.sleeps = 0
        self.streams = []  # Text files that are written and not yet on the disk.
        self.registry = {}
        self.page, self.onload, self.timers, self.pending = page, {}, {}, {}
        self.timer_id = self.timer_time = 0
        self.line = ""
        self.scopes = {kind: Scope(kind == "vbs") for kind in ("vbs", "js")}
        self.functions = {"vbs": {}, "js": {}}
        self.declared = {"vbs": set(), "js": set()}
        self.classes = {}
        self.matching_left = MAX_MATCHING

    # State

    def doubtful(self):
        return bool(self.doubt or self.maybe or self.shell.doubtful)

    def charge(self, size):
        """Count what an operator copies."""
        if size > MAX_TEXT:
            raise _Unknown
        self.copies -= size
        if self.copies < 0:
            self.world.within(False)
            raise Signal("cut")

    @contextmanager
    def matching(self):
        """Let a regular expression of the script run. Some would take for ever, and Python only looks at signals meanwhile."""
        def late(*_):
            raise _Unknown

        if self.matching_left <= 0:
            raise _Unknown
        started = time.monotonic()
        timed = hasattr(alarms, "setitimer") and threading.current_thread() is threading.main_thread()
        before = timed and alarms.signal(alarms.SIGALRM, late)
        try:
            if timed:
                alarms.setitimer(alarms.ITIMER_REAL, self.matching_left)
            yield
        finally:
            if timed:
                alarms.setitimer(alarms.ITIMER_REAL, 0)
                alarms.signal(alarms.SIGALRM, before)
            self.matching_left -= time.monotonic() - started

    def hold(self, size):
        self.room -= size
        if self.room < 0:
            self.world.within(False)
            raise Signal("cut")

    def keep(self, value):
        """Text that stays in a list or an object counts whole, so that all of them together stay small."""
        self.hold(held(value))
        return value

    def put(self, names, key, value):
        old = names.get(key, MISSING) if isinstance(names, dict) else names[key]
        if not same(old, value):
            self.activity += 1
            self.hold(held(value) - held(old))
            if self.journals:
                self.journals[-1].setdefault((id(names), key), (names, key, old))
            names[key] = value

    def reshape(self, items):
        """Remember a list before it grows or shrinks."""
        self.activity += 1
        if self.journals and (id(items), None) not in self.journals[-1]:
            self.charge(len(items) * 8)
            self.journals[-1][id(items), None] = items, None, list(items)

    def speculate(self, run):
        """Run what may or may not happen. Returns what it changed, already undone, and how it was left."""
        self.journals.append({})
        self.doubt += 1
        outer, self.maybe = self.maybe, set(self.maybe)
        left = None
        try:
            yield from run
        except Signal as signal:
            if signal.kind == "cut":
                raise
            left = signal.kind
        finally:
            self.maybe = outer | self.maybe
            self.doubt -= 1
            log = self.journals.pop()
        changes = {}
        for key, (names, name, old) in reversed(list(log.items())):
            if name is None:
                changes[key] = names, name, old, list(names)
                names[:] = old
            else:
                changes[key] = names, name, old, names.get(name, MISSING) if isinstance(names, dict) else names[name]
                if old is MISSING:
                    names.pop(name, None)
                else:
                    names[name] = old
        return changes, left

    def join(self, *ways):
        """After ways of which one ran: keep what they agree on."""
        keys = {}
        for changes, _ in ways:
            for key, entry in changes.items():
                keys.setdefault(key, entry)
        for key, (names, name, old, _) in keys.items():
            values = [changes[key][3] if key in changes else old for changes, _ in ways]
            if name is None:
                value = values[0]
                if any(len(other) != len(value) or not all(map(same, other, value)) for other in values[1:]):
                    value = [UNKNOWN] * max(map(len, values))
                self.reshape(names)
                names[:] = value
                continue
            value = values[0] if all(same(values[0], other) for other in values[1:]) else UNKNOWN
            if value is UNKNOWN:  # The answer of a server, or nothing: what is used later is the answer.
                answers = [other for other in values if hasattr(other, "url") or isinstance(other, Obj) and other.kind == "exec"]
                if answers and all(other in answers or other in (None, NULL, UNKNOWN, "", MISSING) for other in values):
                    value = answers[0]
                # A long text on one way and a word on the other: the text is what the script carries, the word is a decoy.
                long = {other for other in values if type(other) is str and len(other) >= 200}
                if len(long) == 1 and all(other in long or other is UNKNOWN or other is MISSING or other is None
                                          or isinstance(other, str) and len(other) < 40 for other in values):
                    value = long.pop()
            if value is MISSING:
                continue
            if old is MISSING:
                if self.journals:
                    self.journals[-1].setdefault((id(names), name), (names, name, MISSING))
                names[name] = value
            else:
                self.put(names, name, value)

    def either(self, scope, *ways):
        results = []
        for way in ways:
            results.append((yield from self.speculate(way)))
        self.join(*results)
        exits = [left for _, left in results]
        if exits[0] and all(left == exits[0] for left in exits) and len(exits) > 1:
            raise Signal(exits[0], UNKNOWN)
        for left in exits:
            if left and not (left == "throw" and scope.vbs and scope.state["resume"] is True):
                self.maybe.add(left)

    def forget(self, node, scope):
        """What a part that was not run through may have changed is unknown."""
        stack, seen = [node], 0
        while stack and seen < 4000:
            item = stack.pop()
            seen += 1
            if isinstance(item, tuple) and item and item[0] in ("assign", "update"):
                target = item[1] if item[0] == "assign" else item[3]
                while target[0] in ("call", "member", "index"):
                    target = target[1]
                if target[0] == "name":
                    self.assign_name(target[1], UNKNOWN, scope)
            if isinstance(item, (tuple, list)):
                stack.extend(part for part in item if isinstance(part, (tuple, list)))

    # Statements

    def step(self, size=1):
        self.left -= size
        if self.left < 0:
            self.world.within(False)
            raise Signal("cut")

    def block(self, statements, scope):
        for statement in statements:
            self.step()
            try:
                yield from self.execute(statement, scope)
            except Signal as signal:
                if signal.kind != "throw" or not scope.vbs or scope.state["resume"] is False:
                    raise
                if scope.state["resume"] is not True:
                    self.maybe.add("throw")

    def execute(self, node, scope):
        kind, self.line = node[0], node[1]
        try:
            if kind == "expr":
                yield from self.value(node[2], scope)
            elif kind == "var":
                variables = scope.state.get("vars", scope.vars)
                for name, value in node[2]:
                    if value is not None:
                        target = scope.vars if name in scope.vars else variables
                        self.put(target, name, (yield from self.value(value, scope)))
                    elif name not in variables:
                        self.put(variables, name, None)
            elif kind == "dim":
                for name, sizes in node[2]:
                    value = None
                    if sizes:
                        value = yield from self.array(sizes, scope)
                    elif sizes is not None:
                        value = []
                    self.put(scope.vars, name, value)
            elif kind == "redim":
                for name, sizes in node[2]:
                    value = yield from self.array(sizes, scope)
                    old = self.lookup(name, scope)
                    if node[3] and isinstance(old, list) and isinstance(value, list):
                        value[:len(old)] = old[:len(value)]
                    self.assign_name(name, value, scope)
            elif kind == "block":
                yield from self.block(node[2], scope)
            elif kind == "function":
                function = Func(node[2], *node[3], scope, False)
                self.put(scope.vars, node[2], function)
                if scope is self.scopes["js"] and not self.doubt:
                    self.functions["js"][node[2]] = function
            elif kind == "if":
                test = self.truth((yield from self.value(node[2], scope)), scope.vbs)
                if test is None:
                    yield from self.either(scope, self.block(node[3], scope), self.block(node[4], scope))
                else:
                    yield from self.block(node[3] if test else node[4], scope)
            elif kind in ("loop", "count", "each"):
                yield from self.repeat(node, scope)
            elif kind == "switch":
                yield from self.switch(node, scope)
            elif kind == "with":
                subject = yield from self.value(node[2], scope)
                outer = scope.state.get("with")
                scope.state["with"] = subject
                try:
                    yield from self.block(node[3], scope)
                finally:
                    scope.state["with"] = outer
            elif kind == "onerror":
                self.put(scope.state, "resume", node[2])
            elif kind == "try":
                yield from self.attempt(node, scope)
            elif kind == "signal":
                value = None if node[3] is None else (yield from self.value(node[3], scope))
                raise Signal(node[2], value)
            elif kind == "bad":
                if re.search(r"\.\s*(?:run|exec|shellexecute|create)\b", node[1], re.I):
                    yield "$unknown " + node[1], True, self.shell.cwd
        except RecursionError:
            self.world.within(False)
            raise Signal("cut") from None
        except UNREAD:
            # A value that an operation does not expect. What the statement would have changed cannot be told.
            self.world.within(False)
            self.forget(node, scope)

    def array(self, sizes, scope):
        dimensions = []
        for size in sizes:
            dimensions.append((yield from self.value(size, scope)))
        try:
            lengths = [integer(known(size)) + 1 for size in dimensions]
        except (_Unknown, ValueError, OverflowError):
            return UNKNOWN
        total = 1
        for length in lengths:
            total *= max(length, 1)  # Each part of an empty array still takes its place.
        if total > MAX_ITEMS or len(lengths) > MAX_DIMENSIONS:
            return UNKNOWN
        self.hold(total * 8)

        def build(at):
            if at == len(lengths) - 1:
                return [None] * max(lengths[at], 0)
            return [build(at + 1) for _ in range(max(lengths[at], 0))]
        return build(0)

    def body(self, statements, scope, repeat=False):
        """One turn of a loop. False when the loop is left."""
        try:
            yield from self.block(statements, scope)
        except Signal as signal:
            if signal.kind == "break":
                return False
            if signal.kind != "continue":
                raise
        finally:
            self.maybe.discard("continue")
        if repeat and "break" in self.maybe:
            self.maybe.discard("break")
            yield MAY_BREAK
        return True

    def repeat(self, node, scope):
        turns = getattr(self, node[0])(node, scope)

        def ways(depth):
            for effect in turns:
                if effect is not MAY_BREAK:
                    yield effect
                    continue
                if self.world.within(depth < MAX_LOOP_EXITS):
                    # Merge stopping here with all later turns that may run.
                    yield from self.either(scope, ways(depth + 1), iter(()))
                else:
                    self.forget(node, scope)
                    if node[0] == "count":
                        self.assign_name(node[2], UNKNOWN, scope)
                    elif node[0] == "each":
                        yield from self.store(node[2], UNKNOWN, scope)
                return

        outer = "break" in self.maybe
        self.maybe.discard("break")
        self.doubt += outer
        try:
            yield from ways(0)
        finally:
            turns.close()
            self.maybe.discard("break")
            self.doubt -= outer
            if outer:
                self.maybe.add("break")

    def too_long(self, node, scope, started):
        if started - self.left < max(3 * self.left, MAX_STEPS // 8):
            return False
        self.world.within(False)
        self.forget(node, scope)
        return True

    def loop(self, node, scope):
        _, _, first, test, step, statements = node[:6]
        last = node[7] if len(node) > 7 else None
        if first:
            yield from self.execute(first, scope)
        endless = (not test or test[0] == "lit" and bool(test[1])) and (not last or last[0] == "lit" and bool(last[1]))
        started, idle, turns = self.left, 0, 0
        while True:
            self.step()
            before, slept = self.activity, self.sleeps
            if test:
                truth = self.truth((yield from self.value(test, scope)), scope.vbs)
                if truth is False:
                    return
                if truth is None:
                    def once():
                        if (yield from self.body(statements, scope)) and step:
                            yield from self.execute(step, scope)
                    yield from self.either(scope, once(), iter(()))
                    return
            if not (yield from self.body(statements, scope, repeat=True)):
                return
            if step:
                yield from self.execute(step, scope)
            if last:
                truth = self.truth((yield from self.value(last, scope)), scope.vbs)
                if truth is not True:
                    if truth is None:
                        self.forget(node, scope)
                    return
            if self.sleeps != slept:
                # A loop that waits, or that repeats its work for ever. One that only its own exits leave
                # does not let the script go on from here for certain.
                idle = idle + 1 if self.activity - before <= 1 else 0
                turns += 1
                if endless and turns > MAX_WARPS:
                    self.maybe.add("quit")
                    return
                if idle > MAX_WARPS:
                    return
            if self.too_long(node, scope, started):
                return

    def count(self, node, scope):
        _, _, name, first, last, step, statements = node
        bounds = []
        for expression in (first, last, step):
            bounds.append((yield from self.value(expression, scope)))
        try:
            value, end, stride = [number(known(bound)) for bound in bounds]
        except _Unknown:
            self.assign_name(name, UNKNOWN, scope)
            yield from self.either(scope, self.body(statements, scope), iter(()))
            return
        started = self.left
        if all(type(bound) is int for bound in (value, end, stride)) and stride:
            turns = max(0, (end - value) // stride + 1)
            if not statements or turns > 10_000 and (yield from self.tally(statements, name, turns, scope)):
                value += turns * stride
        while value <= end if stride >= 0 else value >= end:
            self.step()
            self.assign_name(name, value, scope)
            if not (yield from self.body(statements, scope, repeat=True)):
                return
            current = self.lookup(name, scope)
            if not isinstance(current, (int, float)) or self.too_long(node, scope, started):
                return
            value = whole(current + stride)
        self.assign_name(name, value, scope)

    def tally(self, statements, counter, turns, scope):
        """Take all turns of a long loop at once that only counts: v = v + 2. False when it does anything else.

        Junk that gives the same every turn, such as a = Replace(a, "x", "y") or a = "text", is run once.
        """
        sums, once = [], []
        for statement in statements:
            value = statement[2]
            if statement[0] != "expr" or value[0] != "assign" or value[2] != "=" or value[1][0] != "name":
                return False
            target, made = value[1], value[3]
            if made[0] == "lit" or made[0] == "call" and made[1][0] == "name" and made[1][1] in SAME_AGAIN and all(
                    part == target or part[0] == "lit" for part in made[2]):
                once.append(statement)
                continue
            if made[0] != "chain" or made[1] != target or target[1] == counter or len(made[2]) != 1 or made[2][0][0] not in "+-":
                return False
            sign, by = made[2][0]
            before = self.lookup(target[1], scope) if self.find(target[1], scope) else None  # Unset is zero.
            if by[0] != "lit" or type(by[1]) is not int or before is not None and type(before) is not int:
                return False
            sums.append((target[1], (before or 0) + (turns * by[1] if sign == "+" else -turns * by[1])))
        if not sums:
            return False
        for statement in once:
            yield from self.execute(statement, scope)
        for name, total in sums:
            self.assign_name(name, total, scope)
        return True

    def each(self, node, scope):
        _, _, target, collection, statements, keys = node
        items = yield from self.value(collection, scope)
        if isinstance(items, Obj) and items.kind == "dictionary":
            items = list(items.props["items"])
        elif isinstance(items, Obj) and items.kind in ("any", "arguments") and "list" not in items.props:
            items = list(items.props) if keys else UNKNOWN
        elif isinstance(items, Obj):
            items = items.props.get("list", UNKNOWN)
        elif keys and isinstance(items, (list, str)):
            items = list(range(len(items)))
        if not isinstance(items, (list, bytes)):
            yield from self.store(target, UNKNOWN, scope)
            yield from self.either(scope, self.body(statements, scope), iter(()))
            return
        started = self.left
        for item in list(items[:MAX_STEPS]):
            self.step()
            yield from self.store(target, item, scope)
            if not (yield from self.body(statements, scope, repeat=True)) or self.too_long(node, scope, started):
                return

    def switch(self, node, scope):
        _, _, subject, cases, falls = node
        value = yield from self.value(subject, scope)
        chosen = default = None
        unsure = value is UNKNOWN
        for index, (values, _) in enumerate(cases):
            if unsure or chosen is not None:
                break
            if values is None:
                default = index
                continue
            for expression in values:
                other = yield from self.value(expression, scope)
                result = self.binary("===" if falls else "=", value, other, scope.vbs)
                if result is UNKNOWN:
                    unsure = True
                elif result:
                    chosen = index
                    break
        if unsure:
            ways = [self.body(statements, scope) for _, statements in cases]
            yield from self.either(scope, *ways, iter(()))
            self.maybe.discard("break")
            return
        chosen = default if chosen is None else chosen
        if chosen is None:
            chosen = next((index for index, (values, _) in enumerate(cases) if values is None), None)
        if chosen is None:
            return
        try:
            for _, statements in cases[chosen:] if falls else cases[chosen:chosen + 1]:
                yield from self.block(statements, scope)
        except Signal as signal:
            if signal.kind != "break" or not falls:
                raise
        finally:
            if falls:
                self.maybe.discard("break")

    def attempt(self, node, scope):
        _, _, statements, name, handler, final = node
        caught, error = False, UNKNOWN
        try:
            try:
                yield from self.block(statements, scope)
            except Signal as signal:
                if signal.kind != "throw" or handler is None:
                    raise
                caught, error = True, signal.value
            if handler is not None and (caught or "throw" in self.maybe):
                self.maybe.discard("throw")
                inner = Scope(False, scope, {name: error}) if name else scope
                if name:
                    inner.state["vars"] = scope.state.get("vars", scope.vars)
                if caught:
                    yield from self.block(handler, inner)
                else:
                    yield from self.either(inner, self.block(handler, inner), iter(()))
        except Signal as signal:
            if signal.kind != "cut":
                yield from self.block(final, scope)
            raise
        yield from self.block(final, scope)

    # Names

    def find(self, name, scope):
        while scope:
            if name in scope.vars:
                return scope
            scope = scope.parent
        return None

    def lookup(self, name, scope):
        found = self.find(name, scope)
        return found.vars[name] if found else UNKNOWN

    def assign_name(self, name, value, scope):
        found = self.find(name, scope)
        self.put((found or (scope if scope.vbs else self.scopes["js"])).vars, name, value)

    def function_named(self, name, vbs):
        first = "vbs" if vbs else "js"
        for kind in (first, "js" if vbs else "vbs"):
            found = self.functions[kind].get(name if kind == "js" else name.casefold())
            if found:
                return found
        return None

    def name(self, name, scope):
        """What a bare name stands for. A VBScript function called without parentheses runs."""
        found = self.find(name, scope)
        if found:
            value = found.vars[name]
            if not (scope.vbs and isinstance(value, Func) and value.name == name):
                return value
            return (yield from self.call(value, [], scope))
        function = self.function_named(name, scope.vbs)
        if function:
            return (yield from self.call(function, [], scope)) if scope.vbs else function
        if scope.vbs:
            if name in VBS_CONSTANTS:
                return VBS_CONSTANTS[name]
            if name == "wscript":
                return Obj("wscript")
            if name == "err":
                return Obj("err", state=self.scopes["vbs"].state)
            if name in ("window", "self", "document"):
                return Obj("window", name)
            if name in self.elements:
                return self.elements[name]
            builtin = getattr(self, "vbs_" + name, None)
            if builtin:
                return (yield from self.builtin(name, [], scope))
            return None if name in self.declared["vbs"] else UNKNOWN
        if name in ("window", "self", "document"):
            return Obj("window", name)
        if name in ("WScript", "WSH"):
            return Obj("wscript")
        if name in JS_GLOBALS:
            return Builtin(name)
        if name in self.elements:
            return self.elements[name]
        return None if name in self.declared["js"] else UNKNOWN

    # Expressions

    def value(self, node, scope):
        kind = node[0]
        if kind == "lit":
            return node[1]
        self.step_expression()
        if kind == "name":
            return (yield from self.name(node[1], scope))
        if kind == "chain":
            return (yield from self.chain(node, scope))
        if kind == "call":
            return (yield from self.invoke(node[1], node[2], scope))
        if kind == "member":
            owner = yield from self.value(node[1], scope)
            return (yield from self.get(owner, node[2], scope, node[1]))
        if kind == "assign":
            return (yield from self.assignment(node, scope))
        if kind == "index":
            owner = yield from self.value(node[1], scope)
            key = yield from self.value(node[2], scope)
            return (yield from self.element(owner, key, scope))
        if kind == "unary":
            return self.unary(node[1], (yield from self.value(node[2], scope)), scope.vbs)
        if kind == "cond":
            test = self.truth((yield from self.value(node[1], scope)), scope.vbs)
            if test is None:
                values = []

                def way(part):
                    values.append((yield from self.value(part, scope)))
                yield from self.either(scope, way(node[2]), way(node[3]))
                return next((value for value in values if hasattr(value, "url")), UNKNOWN)  # A server's answer, or else.
            return (yield from self.value(node[2] if test else node[3], scope))
        if kind == "seq":
            yield from self.value(node[1], scope)
            return (yield from self.value(node[2], scope))
        if kind == "update":
            old = yield from self.value(node[3], scope)
            try:
                before = number(known(old), False)
                after = whole(before + (1 if node[1] == "++" else -1))
            except _Unknown:
                before = after = UNKNOWN
            yield from self.store(node[3], after, scope)
            return after if node[2] else before
        if kind == "array":
            items = []
            for item in node[1]:
                items.append(self.keep((yield from self.value(item, scope))))
            self.hold(len(items) * 8)
            return items
        if kind == "object":
            made = Obj("any", "object")
            for key, item in node[1]:
                made.props[key] = self.keep((yield from self.value(item, scope)))
            return made
        if kind == "lambda":
            own = Scope(scope.vbs, scope)
            function = Func(node[1] or "", *node[2], own, False)
            if node[1]:
                own.vars[node[1]] = function
            return function
        if kind == "regex":
            return Obj("regexp", pattern=node[1], flags=node[2])
        if kind == "new":
            return (yield from self.construct(node, scope))
        if kind == "with":
            return scope.state.get("with", UNKNOWN)
        return UNKNOWN

    def step_expression(self):
        self.left -= 0.1
        if self.left < 0:
            self.step(0)

    def truth(self, value, vbs):
        if value is UNKNOWN:
            return None
        if vbs:
            if isinstance(value, str):
                try:
                    return {"true": True, "false": False}.get(value.casefold(), number(value) != 0)
                except _Unknown:
                    return None
            return None if isinstance(value, (Obj, list, bytes)) else bool(value)
        if isinstance(value, (str, int, float, bool)) or value is None or value is NULL:
            return bool(value) and value == value
        return True

    def unary(self, operator, value, vbs):
        try:
            known(value)
            if operator == "not":
                return not value if isinstance(value, bool) else ~integer(value)
            if operator in ("!", "until"):
                truth = self.truth(value, vbs)
                return UNKNOWN if truth is None else not truth
            if operator == "-":
                return whole(-number(value, vbs))
            if operator == "+":
                if value is None and not vbs:
                    raise _Unknown
                return number(value, vbs)
            if operator == "~":
                return ~self.int32(value)
            if operator == "typeof":
                return ("string" if isinstance(value, str) else "boolean" if isinstance(value, bool) else
                        "number" if isinstance(value, (int, float)) else "undefined" if value is None else
                        "function" if isinstance(value, (Func, Builtin)) else "object")
            return None
        except (_Unknown, ValueError, OverflowError, TypeError):
            return UNKNOWN

    @staticmethod
    def int32(value):
        try:
            found = int(number(value, False))
        except (ValueError, OverflowError):
            found = 0
        except _Unknown:
            if isinstance(value, str):
                found = 0
            else:
                raise
        found &= 0xffffffff
        return found - (1 << 32) if found >= 1 << 31 else found

    def chain(self, node, scope):
        value = self.quick(node[1], scope)
        if value is MISSING:
            value = yield from self.value(node[1], scope)
        for operator, operand in node[2]:
            self.step_expression()
            if operator in ("&&", "||"):
                truth = self.truth(value, False)
                if truth is None:
                    yield from self.either(scope, self.value(operand, scope), iter(()))
                    value = UNKNOWN
                elif truth == (operator == "&&"):
                    value = yield from self.value(operand, scope)
                continue
            other = self.quick(operand, scope)
            if other is MISSING:
                other = yield from self.value(operand, scope)
            value = self.binary(operator, value, other, scope.vbs)
        return value

    def binary(self, operator, a, b, vbs):
        try:
            return self.operate(operator, a, b, vbs)
        except (_Unknown, ValueError, OverflowError, TypeError, ZeroDivisionError, IndexError):
            return UNKNOWN

    def operate(self, operator, a, b, vbs):
        if vbs and operator in ("and", "or") and (a is UNKNOWN or b is UNKNOWN):
            other = b if a is UNKNOWN else a
            if other is (operator == "or"):
                return other
        if operator == "is":
            if a is UNKNOWN or b is UNKNOWN:
                raise _Unknown
            return a is b
        known(a), known(b)
        if operator == "&" and vbs:
            return self.concatenate(text_of(a), text_of(b))
        if operator == "+":
            if vbs:
                if isinstance(a, str) and isinstance(b, str):
                    return self.concatenate(a, b)
                return whole(number(a) + number(b))
            if isinstance(a, (str, list, Obj)) or isinstance(b, (str, list, Obj)):
                return self.concatenate(text_of(a, False), text_of(b, False))
            if a is None or b is None:
                raise _Unknown
            return self.double(number(a, False) + number(b, False))
        if operator in ("=", "==", "===", "<>", "!=", "!==", "<", ">", "<=", ">=", "=<", "=>"):
            return self.compare(operator, a, b, vbs)
        if operator in ("and", "or", "xor", "eqv", "imp"):
            if isinstance(a, bool) and isinstance(b, bool):
                return {"and": a and b, "or": a or b, "xor": a != b, "eqv": a == b, "imp": not a or b}[operator]
            x, y = integer(a), integer(b)
            return whole({"and": x & y, "or": x | y, "xor": x ^ y, "eqv": ~(x ^ y), "imp": ~x | y}[operator])
        if operator in ("&", "|", "^", "<<", ">>", ">>>") and not vbs:
            x, y = self.int32(a), self.int32(b)
            if operator == ">>>":
                return (x & 0xffffffff) >> (y & 31)
            found = {"&": x & y, "|": x | y, "^": x ^ y, "<<": x << (y & 31), ">>": x >> (y & 31)}[operator]
            return self.int32(found)
        if not vbs and (a is None or b is None):
            raise _Unknown  # NaN
        x, y = number(a, vbs), number(b, vbs)
        if operator == "-":
            return whole(x - y) if vbs else self.double(x - y)
        if operator == "*":
            return whole(x * y) if vbs else self.double(x * y)
        if operator == "/":
            return whole(x / y)
        if operator == "\\":
            return int(round(x) / round(y))
        if operator in ("mod", "%"):
            if vbs:
                x, y = round(x), round(y)
            return whole(math.fmod(x, y))
        if operator == "^":
            if abs(y) > 64 or abs(x) > 1 << 32:
                raise _Unknown
            return whole(x ** y)
        raise _Unknown

    @staticmethod
    def double(value):
        """A JScript number keeps 53 bits."""
        return int(float(value)) if isinstance(value, int) and abs(value) > 1 << 53 else whole(value)

    def concatenate(self, a, b):
        if len(a) + len(b) > MAX_TEXT:
            raise _Unknown
        self.charge(len(b) + (len(a) >> 6))
        return a + b

    def compare(self, operator, a, b, vbs):
        if isinstance(a, (Obj, list, Func, bytes)) or isinstance(b, (Obj, list, Func, bytes)):
            if operator in ("==", "===", "!=", "!=="):
                return (a is b) == (operator[0] == "=")
            raise _Unknown
        if operator in ("===", "!=="):
            alike = type(a) is type(b) or {type(a), type(b)} <= {int, float}
            return (alike and a == b) == (operator == "===")
        if isinstance(a, str) and isinstance(b, str):
            x, y = a, b
        elif not vbs and (a is None or b is None or a is NULL or b is NULL) and operator in ("==", "!="):
            return ((a is None or a is NULL) and (b is None or b is NULL)) == (operator == "==")
        elif vbs and (a is None and isinstance(b, str) or b is None and isinstance(a, str)):
            x, y = a or "", b or ""
        else:
            x, y = number(a, vbs), number(b, vbs)
        if operator in ("=", "=="):
            return x == y
        if operator in ("<>", "!="):
            return x != y
        return {"<": x < y, ">": x > y, "<=": x <= y, "=<": x <= y, ">=": x >= y, "=>": x >= y}[operator]

    def assignment(self, node, scope):
        _, target, operator, expression = node
        if operator == "=":
            value = yield from self.value(expression, scope)
        else:
            old = yield from self.value(target, scope)
            value = self.binary(operator[:-1], old, (yield from self.value(expression, scope)), scope.vbs)
        yield from self.store(target, value, scope)
        return value

    def store(self, target, value, scope):
        if target[0] == "name":
            function = scope.state.get("function")
            if function == target[1]:
                self.put(scope.vars, target[1], value)
            else:
                self.assign_name(target[1], value, scope)
        elif target[0] == "member":
            owner = yield from self.value(target[1], scope)
            yield from self.set_property(owner, target[2], value, scope)
        elif target[0] == "index":
            owner = yield from self.value(target[1], scope)
            key = yield from self.value(target[2], scope)
            self.set_element(owner, [key], value)
        elif target[0] == "call":
            keys = []
            for argument in target[2]:
                keys.append((yield from self.value(argument, scope)))
            if target[1][0] == "member":
                owner = yield from self.value(target[1][1], scope)
                if isinstance(owner, Obj) and owner.kind == "dictionary" and target[1][2].casefold() == "item":
                    holder = owner
                elif isinstance(owner, Obj) and owner.kind != "any":
                    holder = yield from self.get(owner, target[1][2], scope, target[1][1])
                else:
                    holder = owner.props.get(owner.member_key(target[1][2]), UNKNOWN) if isinstance(owner, Obj) else UNKNOWN
            else:
                holder = yield from self.value(target[1], scope)
            self.set_element(holder, keys, value)

    def set_element(self, owner, keys, value):
        if isinstance(owner, list) and keys:
            try:
                for key in keys[:-1]:
                    owner = owner[integer(known(key))]
                index = integer(known(keys[-1]))
                if not isinstance(owner, list) or not 0 <= index < MAX_ITEMS:
                    return
            except (_Unknown, IndexError, TypeError, ValueError):
                self.reshape(owner)
                owner[:] = [UNKNOWN] * len(owner)
                return
            if index >= len(owner):
                self.reshape(owner)
                self.charge((index - len(owner)) * 8)
                owner.extend([None] * (index + 1 - len(owner)))
            self.put(owner, index, value)
        elif isinstance(owner, Obj) and owner.kind == "dictionary" and keys:
            self.dictionary_put(owner, keys[0], value)
        elif isinstance(owner, Obj) and owner.kind == "environment" and keys:
            if owner.props["own"] and isinstance(keys[0], str):
                self.put(self.shell.names, keys[0].casefold(), value if isinstance(value, str) else UNKNOWN)
        elif isinstance(owner, Obj) and keys and keys[0] is not UNKNOWN:
            try:
                self.put(owner.props, owner.member_key(text_of(keys[0], False)), value)
            except _Unknown:
                pass

    def dictionary_put(self, owner, key, value):
        items, values = owner.props["items"], owner.props["values"]
        if len(items) >= 10000:
            return
        plain = isinstance(key, (str, int, float))
        identity = self.dictionary_key(owner, key)
        if identity is UNKNOWN or not plain or identity not in values:
            self.reshape(items)
            items.append(key if plain and identity is not UNKNOWN else UNKNOWN)
        if plain and identity is not UNKNOWN:
            self.put(values, identity, value)

    @staticmethod
    def dictionary_key(owner, key):
        if not isinstance(key, str):
            return key
        mode = owner.props.get("comparemode", 0)
        if mode is UNKNOWN:
            return UNKNOWN
        return key.casefold() if mode == 1 else key

    def dictionary_get(self, owner, key):
        """The value of a key. MISSING when there is none, UNKNOWN when that cannot be told."""
        items, values = owner.props["items"], owner.props["values"]
        if not isinstance(key, (str, int, float)):
            return UNKNOWN
        key = self.dictionary_key(owner, key)
        return UNKNOWN if key is UNKNOWN else values.get(key, UNKNOWN if UNKNOWN in items or len(items) >= 10000 else MISSING)

    def element(self, owner, key, scope):
        if isinstance(owner, Obj):
            if owner.kind == "dictionary":
                found = self.dictionary_get(owner, key)
                return None if found is MISSING else found
            if owner.kind == "environment":
                return (yield from self.method(owner, "item", [key], scope))
            if owner.kind == "namedarguments":
                return (yield from self.on_namedarguments(owner, "item", [key], scope))
            if isinstance(key, str):
                return (yield from self.get(owner, key, scope, None))
            found = owner.props.get("list")
            return (yield from self.element(found, key, scope)) if found is not None else UNKNOWN
        try:
            if isinstance(key, str) and not key.isdigit():
                return (yield from self.get(owner, key, scope, None))
            index = integer(known(key))
            if isinstance(owner, (list, str, bytes)) and 0 <= index < len(owner):
                return owner[index]
            return None if not scope.vbs and isinstance(owner, (list, str)) else UNKNOWN
        except (_Unknown, ValueError, OverflowError, TypeError):
            return UNKNOWN

    # Calls

    def quick(self, node, scope):
        """A constant or a plain variable, which needs no generator of its own. MISSING for all else."""
        if node[0] == "lit":
            return node[1]
        if node[0] == "name":
            while scope:
                value = scope.vars.get(node[1], MISSING)
                if value is not MISSING:
                    return MISSING if isinstance(value, Func) else value
                scope = scope.parent
        return MISSING

    def arguments(self, nodes, scope):
        values = []
        for node in nodes:
            value = self.quick(node, scope)
            if value is MISSING:
                value = None if node[0] == "missing" else (yield from self.value(node, scope))
            values.append(value)
        return values

    def invoke(self, callee, nodes, scope):
        """callee(arguments): a function, a method, a built-in or an index."""
        if callee[0] == "member":
            owner = yield from self.value(callee[1], scope)
            name = callee[2]
            if isinstance(owner, Obj):
                target = self.property_of(owner, name)
                if isinstance(target, Func):
                    return (yield from self.call(target, nodes, scope, owner))
            values = yield from self.arguments(nodes, scope)
            if isinstance(owner, Obj) and owner.kind == "instance":
                method = owner.props["methods"].get(name)
                if method:
                    return (yield from self.call(method, nodes, scope, owner, values))
                return (yield from self.element(owner.props["fields"].get(name, UNKNOWN), values[0] if values else 0, scope))
            return (yield from self.method(owner, name, values, scope, callee[1]))
        if callee[0] == "name":
            name = callee[1]
            found = self.find(name, scope)
            target = found.vars[name] if found else None
            if scope.vbs and name == scope.state.get("function"):
                found = target = None
            if isinstance(target, Func):
                return (yield from self.call(target, nodes, scope))
            if found and not isinstance(target, Builtin):
                if not scope.vbs:
                    if target is UNKNOWN:
                        return (yield from self.anonymous(nodes, scope))
                    return UNKNOWN
                values = yield from self.arguments(nodes, scope)
                if not values:
                    return target
                for key in values:
                    target = yield from self.element(target, key, scope)
                return target
            if isinstance(target, Builtin):
                values = yield from self.arguments(nodes, scope)
                return (yield from self.method(target.owner, target.name, values, scope))
            me = self.lookup("me", scope) if scope.vbs else None
            if isinstance(me, Obj) and me.kind == "instance" and name in me.props["methods"]:  # A method of its own class.
                return (yield from self.call(me.props["methods"][name], nodes, scope, me))
            function = self.function_named(name, scope.vbs)
            if function:
                return (yield from self.call(function, nodes, scope))
            values = yield from self.arguments(nodes, scope)
            return (yield from self.builtin(name, values, scope))
        if callee[0] == "index":
            owner = yield from self.value(callee[1], scope)
            key = yield from self.value(callee[2], scope)
            if isinstance(key, str) and not key.isdigit():
                return (yield from self.invoke(("member", ("lit", owner), key), nodes, scope))
            target = yield from self.element(owner, key, scope)
        else:
            target = yield from self.value(callee, scope)
        if isinstance(target, Func):
            return (yield from self.call(target, nodes, scope))
        values = yield from self.arguments(nodes, scope)
        if isinstance(target, Builtin):
            return (yield from self.method(target.owner, target.name, values, scope))
        if scope.vbs and values:
            return (yield from self.element(target, values[0], scope))
        return UNKNOWN

    def anonymous(self, nodes, scope):
        yield from self.arguments(nodes, scope)
        return UNKNOWN

    def call(self, function, nodes, scope, this=None, values=None):
        if values is None:
            values = yield from self.arguments(nodes, scope)
        function.called = True
        if self.calls >= MAX_CALLS:
            self.world.within(False)
            return UNKNOWN
        parent = function.scope
        if isinstance(this, Obj) and this.kind == "instance":
            parent = Scope(True, parent, this.props["fields"], this)
        own = Scope(function.vbs, parent, this=this)
        for index, (name, _) in enumerate(function.parameters):
            own.vars[name] = values[index] if index < len(values) else (UNKNOWN if nodes is None else None)
        if function.vbs:
            own.state["function"] = function.name.rpartition(":")[2]
            own.vars[own.state["function"]] = None
            own.vars.setdefault("me", this)
        else:
            own.vars["arguments"] = values
            own.vars["this"] = this if this is not None else Obj("any", "global")
        self.calls += 1
        outer, self.maybe = self.maybe, self.maybe & {"quit", "throw"}
        line = self.line
        result = None
        try:
            yield from self.block(function.body, own)
            if function.vbs:
                result = own.vars.get(own.state["function"])
        except Signal as signal:
            if signal.kind != "return":
                raise
            result = own.vars.get(own.state["function"]) if function.vbs else signal.value
        finally:
            self.calls -= 1
            self.line = line
            returned = "return" in self.maybe
            self.maybe = outer | self.maybe & {"quit", "throw"}
        if function.vbs:
            for index, (name, by_reference) in enumerate(function.parameters):
                if by_reference and index < len(nodes or ()) and nodes[index][0] == "name":
                    self.assign_name(nodes[index][1], own.vars.get(name, UNKNOWN), scope)
        return UNKNOWN if returned else result

    def construct(self, node, scope):
        callee = node[1]
        if scope.vbs:
            found = self.classes.get(callee[1])
            if callee[1] == "regexp":
                return Obj("regexp", pattern="", flags="")
            if not found:
                return UNKNOWN
            methods, fields = found
            made = Obj("instance", callee[1], fields={name: None for name in fields},
                       methods={name: Func(name, *method, self.scopes["vbs"], True) for name, method in methods.items()})
            if start := made.props["methods"].get("class_initialize"):
                yield from self.call(start, [], scope, made)
            return made
        target = yield from self.value(callee, scope)
        if isinstance(target, Func):
            this = Obj("any", "object")
            this.prototype = target.prototype
            result = yield from self.call(target, node[2], scope, this)
            return result if isinstance(result, (Obj, list, Func)) else this
        values = yield from self.arguments(node[2], scope)
        if not isinstance(target, Builtin):
            return UNKNOWN
        name = target.name
        if name == "ActiveXObject":
            return self.create(values[0] if values else UNKNOWN)
        if name == "Array":
            if len(values) == 1 and isinstance(values[0], int):
                count = values[0]
                return [None] * count if 0 <= count <= 65536 else UNKNOWN
            return values
        if name == "Object":
            return Obj("any", "object")
        if name == "String":
            return values[0] if values else ""
        if name == "RegExp" and values and isinstance(values[0], str):
            return Obj("regexp", pattern=values[0], flags=values[1] if len(values) > 1 else "")
        if name == "Function":
            return self.compiled(values)
        if name == "Enumerator" and values:
            source = values[0]
            items = source.props.get("list", UNKNOWN) if isinstance(source, Obj) else source
            return Obj("enumerator", list=items if isinstance(items, list) else UNKNOWN, at=0)
        if name == "Date":
            return Obj("any", "date")
        if name == "Error":
            return Obj("any", "error", message=values[0] if values else "")
        return UNKNOWN

    def compiled(self, values):
        """new Function(parameters..., body)."""
        if not values or not all(isinstance(value, str) for value in values):
            return UNKNOWN
        names = [name.strip() for value in values[:-1] for name in value.split(",") if name.strip()]
        statements = self.parse(values[-1], "js", hoist=False)[0]
        return Func("", [(name, False) for name in names], statements, self.scopes["js"], False)

    def parse(self, code, kind, scope=None, hoist=True):
        self.step(1 + len(code) // 64)
        statements, parser = parse(code, kind)
        self.declared[kind] |= parser.declared
        if parser.tokens.cut:
            self.world.within(False)
        if not hoist:
            declarations = [("function", "", name, function) for name, function in parser.functions.items()]
            return declarations + [statement for statement in statements if statement[0] != "function"], parser
        if scope is None:
            scope = self.scopes[kind]
        for name, function in parser.functions.items():
            made = Func(name, *function, scope, kind == "vbs")
            if scope is self.scopes[kind]:
                self.functions[kind][name] = made
            if kind == "js":
                self.put(scope.state.get("vars", scope.vars), name, made)
        self.classes.update(parser.classes)
        return [statement for statement in statements if statement[0] != "function"], parser

    def evaluate(self, code, kind, scope):
        """Execute, ExecuteGlobal and eval: run text as code."""
        if not isinstance(code, str) or not self.world.within(self.evals < MAX_EVALS):
            yield "$unknown " + self.line, True, self.shell.cwd
            return UNKNOWN
        line = self.line
        self.evals += 1
        try:
            statements, _ = self.parse(code, kind, scope if kind == "js" else None)
            result = None
            if statements and statements[-1][0] == "expr" and kind == "js":
                yield from self.block(statements[:-1], scope)
                result = yield from self.value(statements[-1][2], scope)
            else:
                yield from self.block(statements, scope)
            return result
        finally:
            self.evals -= 1
            self.line = line

    # Built-in functions

    def builtin(self, name, values, scope):
        if scope.vbs:
            if name in ("execute", "executeglobal", "eval"):
                code = values[0] if values else UNKNOWN
                if name == "eval" and isinstance(code, str):
                    statements, _ = self.parse("eval_result = (" + code + ")", "vbs")
                    inner = Scope(True, scope)
                    inner.vars["eval_result"] = UNKNOWN
                    yield from self.block(statements, inner)
                    return inner.vars["eval_result"]
                target = self.scopes["vbs"] if name == "executeglobal" else scope
                yield from self.evaluate(code, "vbs", target)
                return None
            if name == "createobject":
                return self.create(values[0] if values else UNKNOWN)
            if name == "getobject":
                return self.moniker(values[0] if values else UNKNOWN)
            if name == "getref":
                return self.function_named(values[0], True) if values and isinstance(values[0], str) else UNKNOWN
            if name in ("msgbox", "inputbox"):
                return UNKNOWN
            if name in ("settimeout", "setinterval"):
                return (yield from self.method(Obj("window"), name, values, scope))
            if name == "getresource":
                return self.resources.get(values[0], UNKNOWN) if values and isinstance(values[0], str) else UNKNOWN
            function = getattr(self, "vbs_" + name, None)
            if not function:
                return UNKNOWN
            try:
                result = function(*values)
            except (_Unknown, TypeError, ValueError, OverflowError, IndexError, ZeroDivisionError, UnicodeError):
                return UNKNOWN
            if isinstance(result, (str, bytes, list)):
                self.charge(len(result))
            return result
        return (yield from self.method(None, name, values, scope))

    @staticmethod
    def vbs_chr(code):
        code = integer(known(code))
        if not 0 <= code < 256:
            raise _Unknown
        return bytes([code]).decode("cp1252", "replace") if code > 127 else chr(code)

    @staticmethod
    def vbs_chrw(code):
        return chr(integer(known(code)) % 65536)

    vbs_chrb = vbs_chr

    @staticmethod
    def vbs_asc(value):
        return text_of(known(value))[0].encode("cp1252", "replace")[0]

    @staticmethod
    def vbs_ascw(value):
        code = ord(text_of(known(value))[0])
        return code - 65536 if code > 32767 else code

    vbs_ascb = vbs_asc

    @staticmethod
    def vbs_mid(value, start, length=None):
        value, start = text_of(known(value)), integer(known(start))
        if start < 1:
            raise _Unknown
        return value[start - 1:] if length is None else value[start - 1:start - 1 + max(0, integer(known(length)))]

    vbs_midb = vbs_mid

    @staticmethod
    def vbs_left(value, length):
        return text_of(known(value))[:max(0, integer(known(length)))]

    @staticmethod
    def vbs_right(value, length):
        value, length = text_of(known(value)), integer(known(length))
        return value[len(value) - length:] if 0 < length < len(value) else value if length > 0 else ""

    @staticmethod
    def vbs_len(value):
        known(value)
        return len(value) if isinstance(value, (str, bytes)) else len(text_of(value))

    @staticmethod
    def vbs_lenb(value):
        value = known(value)
        return len(value) if isinstance(value, bytes) else len(text_of(value).encode("utf-16le", "surrogatepass"))

    @staticmethod
    def vbs_instr(*values):
        values = [known(value) for value in values]
        start = integer(values.pop(0)) if len(values) > 2 and not isinstance(values[0], str) else 1
        where, what = text_of(values[0]), text_of(values[1])
        if len(values) > 2 and integer(values[2]):
            where, what = where.casefold(), what.casefold()
        return 0 if start > len(where) else where.find(what, start - 1) + 1

    @staticmethod
    def vbs_instrrev(where, what, start=None, compare=None):
        where, what = text_of(known(where)), text_of(known(what))
        if compare is not None and integer(known(compare)):
            where, what = where.casefold(), what.casefold()
        end = len(where) if start is None or integer(known(start)) == -1 else integer(start)
        return 0 if end > len(where) else where.rfind(what, 0, end) + 1

    @staticmethod
    def vbs_strreverse(value):
        return text_of(known(value))[::-1]

    @staticmethod
    def vbs_replace(value, old, new, start=None, count=None, compare=None):
        value, old, new = (text_of(known(item)) for item in (value, old, new))
        value = value[integer(known(start)) - 1:] if start is not None else value
        count = -1 if count is None else integer(known(count))
        if not old:
            return value
        if len(value) // len(old) * len(new) + len(value) > MAX_TEXT:
            raise _Unknown
        if compare is not None and integer(known(compare)):
            return re.sub(re.escape(old), lambda _: new, value, 0 if count < 0 else count or len(value) + 1, re.I)
        return value.replace(old, new, count)

    def vbs_split(self, value, separator=" ", count=None, compare=None):
        value, separator = text_of(known(value)), text_of(known(separator))
        count = -1 if count is None else integer(known(count))
        if not value or count == 0:
            return []
        if not separator:
            return [value]
        flags = re.I if compare is not None and integer(known(compare)) else 0
        if value.count(separator) > MAX_ITEMS:
            raise _Unknown
        parts = re.split(re.escape(separator), value, max(0, count - 1) if count > 0 else 0, flags) if count != 1 else [value]
        self.charge(len(parts) * 8)
        return parts

    @staticmethod
    def vbs_join(items, separator=" "):
        if not isinstance(items, list):
            raise _Unknown
        return joined(items, text_of(known(separator)), lambda item: text_of(known(item)))

    @staticmethod
    def vbs_filter(items, what, include=True, compare=None):
        what = text_of(known(what))
        folded = compare is not None and integer(known(compare))
        include = True if include is None else bool(known(include))
        if folded:
            what = what.casefold()
        texts = ((item, text_of(known(item))) for item in known(items))
        return [item for item, text in texts if (what in (text.casefold() if folded else text)) == include]

    @staticmethod
    def vbs_array(*values):
        return list(values)

    @staticmethod
    def vbs_ubound(items, dimension=1):
        for _ in range(min(integer(known(dimension)), MAX_DIMENSIONS + 1) - 1):
            items = items[0]
        if not isinstance(items, (list, bytes)):
            raise _Unknown
        return len(items) - 1

    @staticmethod
    def vbs_lbound(items, dimension=1):
        if not isinstance(items, (list, bytes)):
            raise _Unknown
        return 0

    @staticmethod
    def vbs_lcase(value):
        return text_of(known(value)).lower()

    @staticmethod
    def vbs_ucase(value):
        return text_of(known(value)).upper()

    @staticmethod
    def vbs_trim(value):
        return text_of(known(value)).strip(" ")

    @staticmethod
    def vbs_ltrim(value):
        return text_of(known(value)).lstrip(" ")

    @staticmethod
    def vbs_rtrim(value):
        return text_of(known(value)).rstrip(" ")

    @staticmethod
    def vbs_space(count):
        return " " * min(max(0, integer(known(count))), MAX_TEXT)

    @staticmethod
    def vbs_string(count, char):
        char = known(char)
        char = char[0] if isinstance(char, str) else chr(integer(char) % 256)
        return char * min(max(0, integer(known(count))), MAX_TEXT)

    @staticmethod
    def vbs_strcomp(a, b, compare=0):
        a, b = text_of(known(a)), text_of(known(b))
        if integer(known(compare)):
            a, b = a.casefold(), b.casefold()
        return (a > b) - (a < b)

    @staticmethod
    def vbs_hex(value):
        found = integer(known(value))
        return "%X" % (found if found >= 0 else found & (0xffff if found >= -32768 else 0xffffffff))

    @staticmethod
    def vbs_oct(value):
        found = integer(known(value))
        return "%o" % (found if found >= 0 else found & 0xffffffff)

    @staticmethod
    def vbs_clng(value):
        return integer(known(value))

    vbs_cint = vbs_clng

    @staticmethod
    def vbs_cbyte(value):
        found = integer(known(value))
        if not 0 <= found <= 255:
            raise _Unknown
        return found

    @staticmethod
    def vbs_cdbl(value):
        return number(known(value))

    vbs_csng = vbs_ccur = vbs_cdbl

    @staticmethod
    def vbs_cstr(value):
        return text_of(known(value))

    @staticmethod
    def vbs_cbool(value):
        value = known(value)
        if isinstance(value, str) and value.casefold() in ("true", "false"):
            return value.casefold() == "true"
        return number(value) != 0

    @staticmethod
    def vbs_int(value):
        return int(math.floor(number(known(value))))

    @staticmethod
    def vbs_fix(value):
        return int(number(known(value)))

    @staticmethod
    def vbs_abs(value):
        return abs(number(known(value)))

    @staticmethod
    def vbs_sgn(value):
        value = number(known(value))
        return (value > 0) - (value < 0)

    @staticmethod
    def vbs_sqr(value):
        return whole(math.sqrt(number(known(value))))

    @staticmethod
    def vbs_round(value, digits=0):
        digits = integer(known(digits))
        if not 0 <= digits <= 22:
            raise _Unknown
        return whole(round(number(known(value)), digits))

    @staticmethod
    def vbs_isnumeric(value):
        try:
            number(known(value))
            return value is not None
        except _Unknown:
            if value is UNKNOWN:
                raise
            return False

    @staticmethod
    def vbs_isarray(value):
        return isinstance(known(value), (list, bytes))

    @staticmethod
    def vbs_isempty(value):
        return known(value) is None

    vbs_isnull = vbs_isempty

    @staticmethod
    def vbs_isobject(value):
        return isinstance(known(value), Obj)

    @staticmethod
    def vbs_vartype(value):
        value = known(value)
        if type(value) is int:
            return 2 if -32768 <= value <= 32767 else 3 if -1 << 31 <= value < 1 << 31 else 5
        return (11 if isinstance(value, bool) else 5 if isinstance(value, float) else
                8 if isinstance(value, str) else 8204 if isinstance(value, list) else 8209 if isinstance(value, bytes)
                else 9 if isinstance(value, Obj) else 0)

    @staticmethod
    def vbs_typename(value):
        value = known(value)
        if type(value) is int:
            return "Integer" if -32768 <= value <= 32767 else "Long" if -1 << 31 <= value < 1 << 31 else "Double"
        return ("Boolean" if isinstance(value, bool) else
                "Double" if isinstance(value, float) else "String" if isinstance(value, str) else
                "Variant()" if isinstance(value, list) else "Byte()" if isinstance(value, bytes) else
                "Object" if isinstance(value, Obj) else "Empty")

    @staticmethod
    def vbs_unescape(value):
        return unescape_text(text_of(known(value)))

    def vbs_rnd(self, *values):
        return UNKNOWN

    vbs_timer = vbs_now = vbs_date = vbs_time = vbs_rnd

    # Objects

    def create(self, name):
        if not isinstance(name, str):
            return UNKNOWN
        key = name.strip().casefold().replace("{", "").replace("}", "")
        kind = CLASSES.get(key) or CLASSES.get(re.sub(r"(\.\d+)+$", "", key))
        made = Obj(kind or "any", key)
        if kind == "dictionary":
            made.props.update(items=[], values={})
        elif kind == "arraylist":
            made.props["list"] = []
        elif kind == "adodb":
            made.props.update(data=b"", position=0, type=2, charset="unicode", lineseparator=-1)
        elif kind == "builder":
            made.props["text"] = ""
        return made

    def moniker(self, name, second=None):
        """GetObject: WMI, new: class ids and script files."""
        if not isinstance(name, str):
            return UNKNOWN
        low = name.casefold().replace("{", "").replace("}", "")
        if "win32_processstartup" in low:
            return Obj("wmiclass", "win32_processstartup")
        if low.startswith("winmgmts:") or low.startswith("\\\\.\\root"):
            if match := re.search(r":\s*(win32_\w+|stdregprov)\s*$", low):
                return Obj("wmiclass", match[1])
            return Obj("wmi")
        if low in CLASSES:
            return self.create(low)
        return Obj("any", low)

    @staticmethod
    def property_of(owner, name):
        for _ in range(MAX_CALLS):
            if not isinstance(owner, Obj):
                break
            key = owner.member_key(name)
            if key in owner.props:
                return owner.props[key]
            owner = owner.prototype
        return MISSING

    def get(self, owner, name, scope, node):
        """A property. Some methods without arguments read like one."""
        low = name.casefold()
        if owner is UNKNOWN:
            return UNKNOWN
        if isinstance(owner, str):
            return len(owner) if low == "length" else Builtin(name, owner) if not scope.vbs else UNKNOWN
        if isinstance(owner, (list, bytes)):
            return len(owner) if low == "length" else Builtin(name, owner)
        if isinstance(owner, (int, float)) or isinstance(owner, Func):
            if isinstance(owner, Func) and name == "prototype":
                return owner.prototype
            return Builtin(name, owner)
        if isinstance(owner, Builtin):
            if owner.name == "Math" and low == "pi":
                return math.pi
            return Builtin(name, owner)
        if not isinstance(owner, Obj):
            return UNKNOWN
        kind, props = owner.kind, owner.props
        if kind == "instance":
            if low in props["fields"]:
                return props["fields"][low]
            method = props["methods"].get(low)
            return (yield from self.call(method, [], scope, owner)) if method else UNKNOWN
        if kind == "any":
            found = self.property_of(owner, name)
            if found is not MISSING:
                return found
            if owner.name in ("object", "prototype", "global"):
                return None
        if kind == "err":
            return props["state"].get({"number": "number", "description": "description"}.get(low, low),
                                      0 if low == "number" else "")
        if kind == "wscript":
            if low == "scriptfullname":
                return self.shell.path or UNKNOWN
            if low == "scriptname":
                return ntpath.basename(self.shell.path) if self.shell.path else UNKNOWN
            if low == "arguments":
                return Obj("arguments", list=list(self.shell.arguments))
            if low in ("fullname", "path"):
                return "C:\\Windows\\System32" + ("\\wscript.exe" if low == "fullname" else "")
            if low == "name":
                return "Windows Script Host"
            if low == "version":
                return "5.812"
        if kind == "wsh" and low == "currentdirectory":
            return self.shell.cwd or UNKNOWN
        if kind in ("file", "folder"):
            path = props.get("path", UNKNOWN)
            if path is UNKNOWN:
                return UNKNOWN
            if low in ("path", "shortpath"):
                return path
            if low in ("name", "shortname"):
                return ntpath.basename(path)
            if low == "parentfolder":
                return Obj("folder", path=ntpath.dirname(path))
            if low == "size" and kind == "file":
                data = self.shell.read_file(path)
                return UNKNOWN if data is None else len(data)
        if kind == "window":
            if low == "onload" and self.page:
                return self.onload.get("callback", None)
            if low in ("location", "href", "pathname"):
                if low == "location":
                    return Obj("window", "location")
                return "file:///" + self.shell.path.replace("\\", "/") if self.shell.path else UNKNOWN
            if low in ("document", "window", "self", "body"):
                return Obj("window", low)
            if low in ("commandline",):
                return f'"{self.shell.path}"' if self.shell.path else UNKNOWN
        if kind == "element":
            if low in ("text", "innertext", "innerhtml", "value"):
                return props.get("text", UNKNOWN)
            if low == "datatype":
                return props.get("datatype", UNKNOWN)
            if low == "nodetypedvalue":
                try:
                    content, datatype = props.get("text", UNKNOWN), text_of(props.get("datatype", ""), False).casefold()
                    if datatype == "bin.base64":
                        data = decode64(known(content))
                    elif datatype == "bin.hex":
                        data = bytes.fromhex(re.sub(r"\s", "", known(content)))
                    else:
                        return content
                except (_Unknown, ValueError, TypeError):
                    return UNKNOWN
                self.charge(len(data))
                return data
        if kind == "adodb":
            if low == "size":
                return UNKNOWN if props["data"] is None else len(props["data"])
            if low in ("position", "type", "charset"):
                return props[low]
            if low == "eos":
                return UNKNOWN if props["data"] is None else props["position"] >= len(props["data"])
            if low == "state":
                return 1
        if kind == "dictionary":
            if low == "count":
                return len(props["items"])
            if low == "keys":
                return list(props["items"])
            if low == "items":
                return [self.dictionary_get(owner, key) for key in props["items"]]
        if kind in ("arraylist", "arguments", "namedarguments") and low in ("count", "length"):
            return len(props["list"])
        if kind == "namespace" and low in ("self", "path", "title"):
            path = props.get("path", UNKNOWN)
            return Obj("folder", path=path) if low == "self" else path
        if kind == "shellwindows" or kind == "shellwindow":
            if low == "document":
                return Obj("shellwindow")
            if low == "application":
                return Obj("shellapp")
        if kind == "schedule" or kind == "task":
            if low in ("registrationinfo", "settings", "principal", "triggers", "actions"):
                made = props.get(low)
                if made is None:
                    made = props[low] = Obj("task", low, list=[]) if low in ("triggers", "actions") else Obj("any", low)
                return made
        if kind == "regexp" and low in ("source",):
            return props.get("pattern", "")
        if low in ("length",) and "list" in props and isinstance(props["list"], list):
            return len(props["list"])
        if kind == "any" and owner.name in ("error",) or kind == "match":
            return props.get(low, UNKNOWN)
        if low in props:
            return props[low]
        if kind in ("any", "task", "regexp", "http", "window"):
            return UNKNOWN
        if kind == "match":
            return UNKNOWN
        return (yield from self.method(owner, name, [], scope, node))

    def set_property(self, owner, name, value, scope):
        low = name.casefold()
        if owner is UNKNOWN:
            if low == "currentdirectory":
                self.shell.location(value if isinstance(value, str) else "$unknown", self.doubtful())
            return
        if isinstance(owner, list) and low == "length" and isinstance(value, int) and 0 <= value <= len(owner):
            self.reshape(owner)
            del owner[value:]
        if isinstance(owner, Func):
            if name == "prototype":
                self.put(vars(owner), name, value)
            return
        if isinstance(owner, Builtin) or not isinstance(owner, Obj):
            return
        kind, props = owner.kind, owner.props
        if kind == "instance":
            setter = props["methods"].get("let:" + low)
            if setter:
                yield from self.call(setter, [("lit", value)], scope, owner, [value])
            else:
                self.put(props["fields"], low, value)
            return
        if low == "currentdirectory" and kind in ("wsh", "any"):
            self.shell.location(value if isinstance(value, str) else "$unknown", self.doubtful())
            return
        if kind == "window" and low == "onload":
            if self.page:
                self.put(self.onload, "callback", value)
            elif isinstance(value, Func):
                yield from self.call(value, [], scope)
            return
        if kind == "adodb":
            if low == "position" and not (isinstance(value, int) and 0 <= value <= MAX_TEXT):
                self.put(props, "data", None)
                value = 0
            elif low == "type":
                value = value if isinstance(value, int) else UNKNOWN
            elif low == "charset":
                value = value.casefold() if isinstance(value, str) else UNKNOWN
        self.put(props, owner.member_key(name), value)

    def start(self, method, values, scope, directory=None):
        """What Run, Exec, ShellExecute and Create start."""
        yield from self.flush()
        values = list(values[:MAX_SCRIPT_STARTS]) or [UNKNOWN]
        if isinstance(values[0], Obj):
            try:
                values[0] = text_of(values[0])
            except _Unknown:
                values[0] = UNKNOWN
        self.activity += 2
        if not isinstance(values[0], str) or not values[0].strip() or len(values[0]) > 1 << 16:
            yield "$unknown " + self.line, True, self.shell.cwd
            return
        folder = self.shell.cwd
        if method == "shellexecute":
            directory = 2
        if directory is not None and len(values) > directory and values[directory] not in ("", None):
            path = self.expand(values[directory])
            folder = shell_path(path, folder) if isinstance(path, str) else None
        command = _method_command(method, [values[0], *(value if isinstance(value, str) else "" for value in values[1:2])])
        command = self.expand(command.strip())
        yield command, self.doubtful() or bool(re.search(r"%[\w()]+%", command)), folder

    def scheduled(self, name, command, arguments=""):
        """A task that a script registers reads like the SCHTASKS command that would register it."""
        yield from self.flush()
        if not isinstance(command, str) or not command:
            yield "$unknown " + self.line, True, self.shell.cwd
            return
        command = command.strip('"')
        run = '"' + command + '"' if " " in command else command
        if isinstance(arguments, str) and arguments:
            run += " " + arguments
        run = self.expand(run[:1 << 16])
        name = name if isinstance(name, str) and name else "script"
        yield (list2cmdline(["schtasks", "/create", "/tn", name, "/f", "/sc", "once", "/tr", run]), self.doubtful(),
               self.shell.cwd)

    def failed(self, success, scope, number=UNKNOWN):
        """An operation on files that Windows would refuse raises an error."""
        if success is False:
            if scope.vbs:
                self.put(self.scopes["vbs"].state, "number", number)
            raise Signal("throw", UNKNOWN)

    def method(self, owner, name, values, scope, node=None):
        low = name.casefold()
        if isinstance(owner, Obj):
            handler = getattr(self, "on_" + owner.kind, None)
            if handler:
                result = yield from handler(owner, low, values, scope)
                if result is not MISSING:
                    return result
            if owner.kind not in ("any", "http", "instance", "task", "window"):
                return UNKNOWN
        elif owner is not None and owner is not UNKNOWN:
            try:
                return (yield from self.intrinsic(owner, name, values, scope))
            except (_Unknown, TypeError, ValueError, OverflowError, IndexError, UnicodeError, ZeroDivisionError):
                return UNKNOWN
        elif owner is None and not scope.vbs:
            try:
                return (yield from self.js_global(name, values, scope))
            except (_Unknown, TypeError, ValueError, OverflowError, IndexError, UnicodeError):
                return UNKNOWN
        # An object the model does not know may still start and change things. These names say what is asked.
        if low in ("fileexists", "folderexists") and values and isinstance(values[0], str):
            found = self.shell.exists(self.expand(values[0]), directory=low == "folderexists")
            return UNKNOWN if found is None else found
        if low in START_METHODS:
            yield from self.unknown_start(low, values, scope)
            return UNKNOWN
        if low in ("copyfile", "movefile", "deletefile", "createfolder", "deletefolder", "copyfolder", "movefolder",
                   "createtextfile", "opentextfile", "savetofile") or low not in READ_METHODS:
            yield from self.flush()
            self.world.doubt_paths([value for value in values if isinstance(value, str)][:8], self.shell.cwd)
        if low in ("send", "open"):
            self.put(self.scopes["vbs"].state, "number", UNKNOWN)
        return UNKNOWN

    def unknown_start(self, low, values, scope):
        if low == "create":
            doubt = not self.shell.wmi
            self.doubt += doubt
            try:
                yield from self.start(low, values, scope)
            finally:
                self.doubt -= doubt
        else:
            yield from self.start(low, values, scope)

    # The global functions and intrinsic objects of JScript

    def js_global(self, name, values, scope):
        first = values[0] if values else None
        if name == "eval":
            if not values or not isinstance(first, str):
                if first is UNKNOWN:
                    yield "$unknown " + self.line, True, self.shell.cwd
                    return UNKNOWN
                return first
            return (yield from self.evaluate(first, "js", scope))
        if self.page and name in ("setTimeout", "setInterval"):
            self.timer_id += 1
            if self.world.within(self.timer_id <= MAX_STARTS):
                delay = values[1] if len(values) > 1 and isinstance(values[1], (int, float)) else 0
                self.timers[self.timer_id] = (self.timer_time + max(0, delay), first, values[2:])
                self.put(self.pending, self.timer_id, True)
            return self.timer_id
        if self.page and name in ("clearTimeout", "clearInterval"):
            if isinstance(first, (int, float)) and first in self.timers:
                self.put(self.pending, first, False)
            return None
        if name in ("setTimeout", "setInterval", "execScript"):
            if isinstance(first, Func):
                yield from self.call(first, [], scope)
            elif isinstance(first, str):
                vbs = len(values) > 1 and isinstance(values[1], str) and "vb" in values[1].casefold()
                yield from self.evaluate(first, "vbs" if vbs else "js", self.scopes["vbs" if vbs else "js"])
            return UNKNOWN
        if name == "Function":
            return self.compiled(values)
        if name == "GetObject":
            return self.moniker(first)
        if name == "ActiveXObject":
            return self.create(first)
        if name == "getResource":
            return self.resources.get(first, UNKNOWN)
        if name == "ScriptEngine":
            return "JScript"
        if name in ("String", "Number", "Boolean", "Array", "Object", "RegExp"):
            if name == "String":
                return text_of(known(first), False) if values else ""
            if name == "Number":
                return number(known(first), False)
            if name == "Boolean":
                return self.truth(known(first), False)
            if name == "Array":
                return values
            return UNKNOWN
        if name == "parseInt":
            text = text_of(known(first), False).strip()
            base = integer(known(values[1]), False) if len(values) > 1 else 0
            sign, text = (-1, text[1:]) if text[:1] == "-" else (1, text.lstrip("+"))
            if base in (0, 16) and text[:2].casefold() == "0x":
                base, text = 16, text[2:]
            base = base or (8 if len(text) > 1 and text[0] == "0" else 10)
            if not 2 <= base <= 36:
                return UNKNOWN
            found = re.match("[" + "0123456789abcdefghijklmnopqrstuvwxyz"[:base] + "]{1,64}", text.casefold())
            return whole(sign * int(found[0], base)) if found else UNKNOWN
        if name == "parseFloat":
            found = re.match(r"\s*[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[-+]?\d{1,3})?", text_of(known(first), False), re.I)
            return whole(float(found[0])) if found else UNKNOWN
        if name == "unescape":
            return unescape_text(text_of(known(first), False))
        if name in ("decodeURI", "decodeURIComponent"):
            data = re.sub(rb"%([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]),
                          text_of(known(first), False).encode("utf-8", "replace"))
            return data.decode("utf-8", "replace")
        if name in ("escape", "encodeURI", "encodeURIComponent"):
            safe = {"escape": "@*_+-./", "encodeURI": "-_.!~*'();,/?:@&=+$#"}.get(name, "-_.!~*'()")
            return "".join(char if char.isascii() and (char.isalnum() or char in safe) else
                           "%%u%04X" % ord(char) if name == "escape" and ord(char) > 255 else
                           "".join("%%%02X" % byte for byte in
                                   ([ord(char)] if name == "escape" else char.encode("utf-8", "replace")))
                           for char in text_of(known(first), False)[:MAX_TEXT // 6])
        if name == "isNaN":
            try:
                number(known(first), False)
                return first is None
            except _Unknown:
                known(first)
                return True
        return UNKNOWN

    def intrinsic(self, owner, name, values, scope):
        """Methods of strings, arrays, numbers, functions, Math and String."""
        first = values[0] if values else None
        if isinstance(owner, Builtin) and name in ("call", "apply") and isinstance(owner.owner, Builtin):
            rest = values[1:] if name == "call" else values[1] if len(values) > 1 else []
            return (yield from self.method(owner.owner, owner.name, list(known(rest)), scope))
        if isinstance(owner, Builtin):
            if owner.name == "String" and name == "fromCharCode":
                return "".join(chr(int(number(known(value), False)) % 65536) for value in values[:MAX_ITEMS])
            if owner.name == "Math":
                if name == "random":
                    return UNKNOWN
                numbers = [number(known(value), False) for value in values]
                if name in ("floor", "ceil"):
                    return int(getattr(math, name)(numbers[0]))
                if name == "round":
                    return int(math.floor(numbers[0] + 0.5))
                if name in ("abs", "max", "min"):
                    return abs(numbers[0]) if name == "abs" else max(numbers) if name == "max" else min(numbers)
                if name == "pow" and abs(numbers[1]) <= 64 and abs(numbers[0]) <= 1 << 32:
                    return whole(numbers[0] ** numbers[1])
                if name == "sqrt":
                    return whole(math.sqrt(numbers[0]))
                return UNKNOWN
            if owner.name == "WScript":
                return UNKNOWN
            return UNKNOWN
        if isinstance(owner, Func):
            if name in ("call", "apply"):
                this = first if isinstance(first, Obj) else None
                rest = values[1:] if name == "call" else values[1] if len(values) > 1 else []
                if not isinstance(rest, list):
                    return UNKNOWN
                return (yield from self.call(owner, None, scope, this, list(rest)))
            return UNKNOWN
        if name == "toString":
            if isinstance(owner, int) and values:
                base, rest, out = integer(known(first), False), abs(owner), ""
                if not 2 <= base <= 36:
                    return UNKNOWN
                while True:
                    rest, digit = divmod(rest, base)
                    out = "0123456789abcdefghijklmnopqrstuvwxyz"[digit] + out
                    if not rest:
                        return ("-" if owner < 0 else "") + out
            return text_of(owner, False)
        if isinstance(owner, str):
            return (yield from self.string_method(owner, name, values, scope))
        if isinstance(owner, list):
            return (yield from self.array_method(owner, name, values, scope))
        return UNKNOWN

    def string_method(self, owner, name, values, scope):
        first = values[0] if values else None

        def index(at, default):
            if at >= len(values) or values[at] is None:
                return default
            value = number(known(values[at]), False)
            return 0 if math.isnan(value) else int(max(-MAX_TEXT, min(MAX_TEXT, value)))

        if name == "charAt":
            at = index(0, 0)
            return owner[at] if 0 <= at < len(owner) else ""
        if name == "charCodeAt":
            at = index(0, 0)
            return ord(owner[at]) if 0 <= at < len(owner) else UNKNOWN
        if name == "substr":
            start = index(0, 0)
            start = max(0, len(owner) + start) if start < 0 else start
            return owner[start:start + max(0, index(1, len(owner)))]
        if name == "substring":
            a, b = (min(max(index(at, default), 0), len(owner)) for at, default in ((0, 0), (1, len(owner))))
            return owner[min(a, b):max(a, b)]
        if name == "slice":
            return owner[slice(index(0, 0), index(1, len(owner)))]
        if name in ("indexOf", "lastIndexOf"):
            what = text_of(known(first), False)
            return (owner.find(what, max(0, index(1, 0))) if name == "indexOf" else
                    owner.rfind(what, 0, index(1, len(owner)) + len(what)))
        if name == "concat":
            return "".join([owner, *(text_of(known(value), False) for value in values)])[:MAX_TEXT]
        if name in ("toUpperCase", "toLowerCase", "toLocaleUpperCase", "toLocaleLowerCase"):
            return owner.upper() if "Upper" in name else owner.lower()
        if name == "trim":
            return owner.strip()
        if name == "localeCompare":
            other = text_of(known(first), False)
            return (owner > other) - (owner < other)
        if name == "split":
            if first is None:
                return [owner]
            limit = index(1, MAX_ITEMS)
            if isinstance(first, Obj) and first.kind == "regexp":
                pattern = expression_of(first.props["pattern"], first.props["flags"])
                if len(owner) > 1 << 16:
                    raise _Unknown
                with self.matching():
                    parts = pattern.split(owner, MAX_ITEMS)
            else:
                separator = text_of(known(first), False)
                if separator and owner.count(separator) > MAX_ITEMS:
                    raise _Unknown
                parts = owner.split(separator) if separator else list(owner[:MAX_ITEMS])
            self.charge(len(parts) * 8)
            return parts[:max(0, limit)]
        if name in ("replace", "match", "search"):
            if isinstance(first, Obj) and first.kind == "regexp":
                flags = first.props["flags"]
                pattern = expression_of(first.props["pattern"], flags)
            else:
                flags, pattern = "", re.compile(re.escape(text_of(known(first), False)))
            if len(owner) > 1 << 20:
                raise _Unknown
            with self.matching():
                matches = list(islice(pattern.finditer(owner), MAX_ITEMS if "g" in flags and name != "search" else 1))
            if name == "search":
                return matches[0].start() if matches else -1
            if name == "match":
                if "g" in flags or not matches:
                    return [match[0] for match in matches] or None
                return [matches[0][0], *matches[0].groups()]
            new = values[1] if len(values) > 1 else None
            known(new)
            out, end, size = [], 0, 0
            for match in matches:
                self.step()
                if isinstance(new, Func):
                    part = yield from self.call(new, None, scope, None,
                                                [match[0], *match.groups(), match.start(), owner])
                    part = text_of(known(part), False)
                else:
                    part = replacement(match, text_of(new, False))
                out += (owner[end:match.start()], part)
                end = match.end()
                size += len(part)
                if size > MAX_TEXT:
                    raise _Unknown
            out.append(owner[end:])
            found = "".join(out)
            self.charge(len(found))
            return found
        return UNKNOWN

    def array_method(self, owner, name, values, scope):
        first = values[0] if values else None
        if name == "join":
            found = joined(owner, "," if first is None else text_of(known(first), False), lambda item: text_of(known(item), False))
            self.charge(len(found))
            return found
        if name in ("reverse", "sort"):
            self.reshape(owner)
            if name == "reverse":
                owner.reverse()
            elif values or any(item is UNKNOWN or isinstance(item, (Obj, Func)) for item in owner):
                owner[:] = [UNKNOWN] * len(owner)
            else:
                owner.sort(key=lambda item: text_of(known(item), False))
            return owner
        if name in ("push", "unshift"):
            if len(owner) + len(values) > MAX_ITEMS:
                raise _Unknown
            self.reshape(owner)
            for value in values:
                self.keep(value)
            self.charge(len(values) * 8)
            if name == "push":
                owner.extend(values)
            else:
                owner[:0] = values
            return len(owner)
        if name in ("pop", "shift"):
            if not owner:
                return None
            self.reshape(owner)
            return owner.pop() if name == "pop" else owner.pop(0)
        if name == "slice":
            start = 0 if first is None else integer(known(first), False)
            end = len(owner) if len(values) < 2 or values[1] is None else integer(known(values[1]), False)
            self.charge(len(owner) * 8)
            return owner[start:end]
        if name == "splice" and values:
            start = integer(known(first), False)
            start = max(0, len(owner) + start) if start < 0 else min(start, len(owner))
            count = len(owner) - start if len(values) < 2 else max(0, integer(known(values[1]), False))
            if len(owner) + len(values) > MAX_ITEMS:
                raise _Unknown
            self.reshape(owner)
            removed = owner[start:start + count]
            owner[start:start + count] = values[2:]
            return removed
        if name == "concat":
            out = list(owner)
            for value in values:
                out.extend(value if isinstance(value, list) else [value])
                if len(out) > MAX_ITEMS:
                    raise _Unknown
            self.charge(len(out) * 8)
            return out
        if name == "indexOf":
            return next((at for at, item in enumerate(owner) if same(item, first)), -1)
        return UNKNOWN
        yield

    # The objects

    def on_wscript(self, owner, name, values, scope):
        if name == "createobject":
            return self.create(values[0] if values else UNKNOWN)
        if name == "getobject":
            return self.moniker(values[0] if values else UNKNOWN)
        if name == "quit":
            raise Signal("quit")
        if name == "sleep":
            self.sleeps += 1
            return None
        if name == "arguments" and values:
            at = values[0]
            return next(iter(self.shell.arguments[at:]), UNKNOWN) if isinstance(at, int) and at >= 0 else UNKNOWN
        return None if name in ("echo", "connectobject", "disconnectobject") else MISSING
        yield

    def on_arguments(self, owner, name, values, scope):
        items = owner.props["list"]
        if name in ("item", "") and values:
            at = values[0]
            return items[at] if isinstance(at, int) and 0 <= at < len(items) else UNKNOWN
        if name == "named":
            named = {}
            for item in items:
                if item.startswith("/") and len(item) > 1:
                    key, marked, value = item[1:].partition(":")
                    named.setdefault(key.casefold(), value if marked else UNKNOWN)
            return Obj("namedarguments", list=named)
        if name == "unnamed":
            return Obj("arguments", list=[item for item in items if item == "/" or not item.startswith("/")])
        if name in ("count", "length"):
            return len(items)
        if name == "exists":
            return UNKNOWN
        return MISSING
        yield

    def on_namedarguments(self, owner, name, values, scope):
        if name in ("count", "length"):
            return len(owner.props["list"])
        if values and isinstance(values[0], str):
            key = values[0].casefold()
            if name == "exists":
                return key in owner.props["list"]
            if name in ("item", ""):
                return owner.props["list"].get(key, UNKNOWN)
        return UNKNOWN
        yield

    def on_network(self, owner, name, values, scope):
        if name == "mapnetworkdrive" and len(values) >= 2 and all(isinstance(item, str) for item in values[:2]):
            self.world.observation("network-drive", list2cmdline(values[:2]), self.doubtful())
            if scope.vbs:
                self.put(self.scopes["vbs"].state, "number", UNKNOWN)
            return None
        return MISSING
        yield

    def on_err(self, owner, name, values, scope):
        state = owner.props["state"]
        if name == "clear":
            self.put(state, "number", 0)
            self.put(state, "description", "")
            self.put(state, "source", "")
        elif name == "raise":
            self.put(state, "number", values[0] if values else UNKNOWN)
            for at, key in enumerate(("source", "description"), 1):
                self.put(state, key, values[at] if at < len(values) and values[at] is not None else UNKNOWN)
            raise Signal("throw", UNKNOWN)
        return None
        yield

    def on_wsh(self, owner, name, values, scope):
        first = values[0] if values else UNKNOWN
        if name in ("run", "exec"):
            yield from self.start(name, values, scope)
            return Obj("exec") if name == "exec" else UNKNOWN
        if name == "expandenvironmentstrings":
            return self.expand(first)
        if name == "environment":
            return Obj("environment", own=not values or isinstance(first, str) and first.casefold() == "process")
        if name == "specialfolders":
            folders = {"desktop": "%USERPROFILE%\\Desktop", "startup": r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
                       "startmenu": r"%APPDATA%\Microsoft\Windows\Start Menu",
                       "programs": r"%APPDATA%\Microsoft\Windows\Start Menu\Programs",
                       "appdata": "%APPDATA%", "mydocuments": "%USERPROFILE%\\Documents", "templates":
                       r"%APPDATA%\Microsoft\Windows\Templates", "allusersdesktop": "C:\\Users\\Public\\Desktop",
                       "allusersstartup": r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
                       "favorites": "%USERPROFILE%\\Favorites", "recent": r"%APPDATA%\Microsoft\Windows\Recent"}
            found = folders.get(first.casefold()) if isinstance(first, str) else None
            return self.expand(found) if found else UNKNOWN
        if name == "createshortcut":
            return Obj("shortcut", path=self.expand(first))
        if name in ("regwrite", "regdelete", "regread") and isinstance(first, str):
            key, _, value_name = first.rpartition("\\")
            if key:
                value = values[1] if len(values) > 1 else UNKNOWN
                kind = values[2] if len(values) > 2 else None
                return (yield from self.registry_method(name, key, value_name, value, kind))
        if name in ("popup", "appactivate", "sendkeys", "logevent"):
            return UNKNOWN
        return MISSING

    def registry_method(self, name, key, value_name, value=UNKNOWN, kind=None):
        root, separator, rest = key.casefold().partition("\\")
        root = {"hkey_current_user": "hkcu", "hkey_local_machine": "hklm", "hkey_classes_root": "hkcr",
                "hkey_users": "hku", "hkey_current_config": "hkcc"}.get(root, root)
        identity = (root + separator + rest, value_name.casefold())
        if name == "regread":
            return self.registry.get(identity, UNKNOWN)
        if name == "regdelete":
            if value_name:
                if identity in self.registry:
                    self.put(self.registry, identity, UNKNOWN)
            else:
                for existing in self.registry:
                    if existing[0] == identity[0] or existing[0].startswith(identity[0] + "\\"):
                        self.put(self.registry, existing, UNKNOWN)
            args = ["reg", "delete", key, *(("/v", value_name) if value_name else ("/f",))]
        else:
            if self.world.within(identity in self.registry or len(self.registry) < 4096):
                self.put(self.registry, identity, value if not self.shell.doubtful else UNKNOWN)
            if not isinstance(value, (str, int)):
                return UNKNOWN
            args = ["reg", "add", key, *(("/v", value_name) if value_name else ("/ve",))]
            if isinstance(kind, str):
                args += ["/t", kind]
            args += ["/d", str(value)]
        yield from self.flush()
        yield list2cmdline(args), self.doubtful(), self.shell.cwd
        return None

    def expand(self, value):
        if not isinstance(value, str):
            return UNKNOWN
        parts = re.split(r"(%[\w()]+%)", value)
        if len(value) > 1 << 16:
            return UNKNOWN
        values = {name: self.variable(name) for name in set(parts[1::2])}
        parts[1::2] = map(values.get, parts[1::2])
        return "".join(parts) if self.shell.world.within(sum(map(len, parts)) <= MAX_TEXT) else UNKNOWN

    def variable(self, reference):
        """The value of %name%, or the reference itself when it has none that the model knows."""
        value = self.shell.variable(reference[1:-1])
        return self.shell.expand(reference) if value is MISSING else reference if value is None else value

    def on_environment(self, owner, name, values, scope):
        if name == "item" and not values:
            return owner
        if name in ("item", "") and values and isinstance(values[0], str):
            found = self.variable(f"%{values[0]}%")
            return UNKNOWN if found == f"%{values[0]}%" else found
        return UNKNOWN
        yield

    def on_exec(self, owner, name, values, scope):
        return Obj("exec") if name in ("stdout", "stderr", "stdin") else UNKNOWN
        yield

    def on_shortcut(self, owner, name, values, scope):
        if name == "save":
            path = owner.props.get("path")
            yield from self.flush()
            if isinstance(path, str):
                fields = [owner.props.get(key, "") for key in ("targetpath", "arguments", "workingdirectory")]
                known = path.casefold().endswith(".lnk") and fields[0] and all(isinstance(item, str) for item in fields)
                self.shell.write_file(path, [shortcut_data(*fields) if known else None], self.doubtful())
            return None
        return MISSING

    def on_shellapp(self, owner, name, values, scope):
        first = values[0] if values else UNKNOWN
        if name == "shellexecute":
            yield from self.start(name, values, scope)
            return None
        if name == "namespace":
            if isinstance(first, int):
                folders = {0: "%USERPROFILE%\\Desktop", 7: r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
                           26: "%APPDATA%", 28: "%LOCALAPPDATA%", 36: "%WINDIR%", 37: "%WINDIR%\\System32"}
                first = self.expand(folders[first]) if first in folders else UNKNOWN
            elif isinstance(first, str):
                first = self.expand(first)
            return Obj("namespace", path=first)
        if name == "open":
            if isinstance(first, str):
                yield from self.start("shellexecute", [first], scope)
            return None
        if name == "windows":
            return Obj("shellwindows")
        return MISSING

    def on_shellwindows(self, owner, name, values, scope):
        return Obj("shellwindow") if name in ("item", "") else MISSING
        yield

    def on_shellwindow(self, owner, name, values, scope):
        if name == "shellexecute":
            yield from self.start(name, values, scope)
            return None
        return Obj("shellapp") if name == "application" else MISSING

    def on_namespace(self, owner, name, values, scope):
        path = owner.props.get("path", UNKNOWN)
        if name == "items":
            return Obj("zipitems", path=path, item=None)
        if name == "parsename" and values and isinstance(values[0], str) and isinstance(path, str):
            return Obj("zipitems", path=path, item=values[0])
        if name == "copyhere" and values:
            yield from self.flush()
            yield from self.copy_here(values[0], path, scope)
            return None
        return MISSING

    def on_zipitems(self, owner, name, values, scope):
        if name == "item" and values:
            return Obj("zipitems", path=owner.props["path"], item=values[0])
        if name == "invokeverb":
            path, item = owner.props["path"], owner.props["item"]
            if isinstance(path, str) and isinstance(item, str):
                yield from self.start("shellexecute", [ntpath.join(path, item)], scope)
            return None
        return UNKNOWN

    def copy_here(self, source, target, scope):
        """Shell.Application's CopyHere: how scripts unpack a ZIP file."""
        if not isinstance(target, str):
            return
        if isinstance(source, Obj) and source.kind in ("file", "folder"):
            source = source.props.get("path")
        if isinstance(source, str):
            source = self.expand(source)
            self.shell.change_files("copy", [source, ntpath.join(target, "")], self.doubtful())
            return
        path = source.props.get("path") if isinstance(source, Obj) and source.kind == "zipitems" else None
        data = self.shell.read_file(path) if isinstance(path, str) else None
        only = source.props.get("item") if path else None
        entries = []
        if data is not None:
            try:
                with zipfile.ZipFile(BytesIO(bytes(data))) as archive:
                    room = MAX_FILE
                    for info in archive.infolist()[:64]:
                        parts = [part for part in info.filename.replace("/", "\\").split("\\") if part not in ("", ".", "..")]
                        if info.is_dir() or not parts or isinstance(only, str) and parts[0].casefold() != only.casefold():
                            continue
                        room -= info.file_size
                        if room < 0:
                            break
                        entries.append((parts, None if info.flag_bits & 1 else archive.read(info)))
            except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, OSError, RuntimeError, NotImplementedError, EOFError, ValueError):
                data = None
        if data is None:
            self.world.affect(shell_path(target, self.shell.cwd), tree=True)
            return
        for parts, content in entries:
            for depth in range(1, len(parts)):
                self.shell.mkdir(ntpath.join(target, *parts[:depth]), self.doubtful(), force=True)
            self.shell.write_file(ntpath.join(target, *parts), [content], self.doubtful())
        return
        yield

    def on_fso(self, owner, name, values, scope):
        first = values[0] if values else UNKNOWN
        if isinstance(first, Obj) and first.kind in ("file", "folder"):
            first = first.props.get("path", UNKNOWN)
        path = self.expand(first) if isinstance(first, str) else UNKNOWN
        verb = re.fullmatch(r"(copy|move|delete)(file|folder)", name)
        if verb or name == "createfolder":
            yield from self.flush()
            if name == "createfolder":
                success = self.shell.mkdir(path, self.doubtful()) if isinstance(path, str) else None
                self.failed(success, scope)
                return Obj("folder", path=path)
            action, folder = verb[1], verb[2] == "folder"
            operands = [path] if action == "delete" else [path, self.expand(values[1] if len(values) > 1 else UNKNOWN)]
            replace = action == "copy" and (len(values) < 3 or values[2] is not False)
            success = self.shell.change_files(action, operands, self.doubtful(), replace=replace, directories=folder,
                                              recurse=folder)
            self.failed(success, scope)
            return None
        if name in ("createtextfile", "opentextfile"):
            return self.text_file(path, name, values, scope)
        if name in ("fileexists", "folderexists", "driveexists"):
            yield from self.flush()
            found = self.shell.exists(path, directory=name == "folderexists") if isinstance(path, str) else None
            return UNKNOWN if found is None else found
        if name in ("getfile", "getfolder"):
            return Obj(name[3:], path=shell_path(path, self.shell.cwd) or path if isinstance(path, str) else UNKNOWN)
        if name == "getspecialfolder":
            special = {0: "%WINDIR%", 1: "%WINDIR%\\System32", 2: "%TEMP%"}
            return Obj("folder", path=self.expand(special[first])) if first in special else UNKNOWN
        if name == "gettempname":
            owner.props["temp"] = count = owner.props.get("temp", 0) + 1
            return f"rad{0x5A3C1 + count:05X}.tmp"
        if name == "buildpath" and len(values) > 1 and isinstance(path, str) and isinstance(values[1], str):
            return path.rstrip("\\") + "\\" + values[1].lstrip("\\")
        if isinstance(path, str):
            if name == "getparentfoldername":
                return ntpath.dirname(path)
            if name == "getfilename":
                return ntpath.basename(path)
            if name == "getbasename":
                return ntpath.splitext(ntpath.basename(path))[0]
            if name == "getextensionname":
                return ntpath.splitext(path)[1][1:]
            if name == "getabsolutepathname":
                return shell_path(path, self.shell.cwd) or UNKNOWN
        return UNKNOWN

    def text_file(self, path, name, values, scope):
        if isinstance(path, str):
            path = shell_path(path, self.shell.cwd)
        opening = name == "opentextfile"
        mode = values[1] if opening and len(values) > 1 and values[1] is not None else 1 if opening else 2
        unicode = values[3 if opening else 2] if len(values) > (3 if opening else 2) else False
        there = self.shell.exists(path) if isinstance(path, str) else None
        create = not opening or len(values) > 2 and values[2] is not None and bool(values[2])
        if there is True and not opening and len(values) > 1 and values[1] in (False, 0):
            self.failed(False, scope, 58)
        if there is False and opening and not create:
            self.failed(False, scope, 53)
        stream = Obj("textstream", path=path, parts=[], reading=None, mode=mode,
                     encoding="utf-16le" if unicode in (True, -1) else "cp1252", at=0, open=True)
        if opening and mode == 1:
            data = self.shell.read_file(path) if isinstance(path, str) else None
            if data is not None:
                encoding = "utf-16" if data[:2] in UTF16_BOM else stream.props["encoding"]
                stream.props["reading"] = bytes(data[:MAX_TEXT]).decode(encoding, "replace")
                self.charge(len(data))
        else:
            if mode == 8 and isinstance(path, str) and self.shell.exists(path) is not False:
                data = self.shell.read_file(path)
                stream.props["parts"] = [None if data is None else bytes(data)]
            elif stream.props["encoding"] == "utf-16le":
                stream.props["parts"] = [b"\xff\xfe"]
            self.streams.append(stream)
            if len(self.streams) > 32:
                self.world.within(False)
                self.streams.pop(0)
        return stream

    def flush(self):
        """Put what was written to open text files on the disk before anything can look at it."""
        for stream in self.streams:
            self.save_stream(stream)
        return
        yield

    def save_stream(self, stream):
        props = stream.props
        if not props.pop("changed", props.get("saved") is None):
            return
        props["saved"] = True
        path = props["path"]
        if isinstance(path, str):
            self.shell.write_file(path, (None if part is UNKNOWN else part for part in props["parts"]), self.doubtful())

    def on_textstream(self, owner, name, values, scope):
        props = owner.props
        if name in ("write", "writeline", "writeblanklines"):
            first = values[0] if values else ""
            try:
                if name == "writeblanklines":
                    text = "\r\n" * min(integer(known(first)), 4096)
                else:
                    text = text_of(known(first)) + ("\r\n" if name == "writeline" else "")
                data = text.encode(props["encoding"], "replace")
            except (_Unknown, ValueError):
                data = None
            if data is not None:
                self.keep(data)
            self.reshape(props["parts"])
            props["parts"].append(None if self.doubt else data)
            self.put(props, "changed", True)
            return None
        if name == "close":
            if owner in self.streams:
                self.save_stream(owner)
                self.streams.remove(owner)
            return None
        text = props["reading"]
        if name in ("readall", "readline", "read", "skip", "skipline", "atendofstream", "atendofline"):
            if text is None:
                return UNKNOWN
            at = props["at"]
            if name == "readall":
                self.put(props, "at", len(text))
                return text[at:]
            if name.startswith("atend"):
                return at >= len(text) or name == "atendofline" and text[at] in "\r\n"
            if name in ("read", "skip"):
                count = values[0] if values and isinstance(values[0], int) else 0
                self.put(props, "at", at + count)
                return text[at:at + count]
            end = TEXT_NEWLINE.search(text, at)
            self.put(props, "at", end.end() if end else len(text))
            return text[at:end.start() if end else len(text)]
        return MISSING
        yield

    def on_file(self, owner, name, values, scope):
        path = owner.props.get("path", UNKNOWN)
        first = values[0] if values else UNKNOWN
        if name in ("copy", "move", "delete"):
            yield from self.flush()
            operands = [path] if name == "delete" else [path, self.expand(first)]
            replace = name == "copy" and (len(values) < 2 or values[1] is not False)
            folder = owner.kind == "folder"
            self.failed(self.shell.change_files(name, operands, self.doubtful(), replace=replace, directories=folder,
                                                recurse=folder), scope)
            return None
        if name == "openastextstream" and isinstance(path, str):
            return self.text_file(path, "opentextfile",
                                  [path, first if isinstance(first, int) else 1, False, *values[1:2]], scope)
        return MISSING

    on_folder = on_file

    def on_http(self, owner, name, values, scope):
        if name == "open" and len(values) > 1 and isinstance(values[1], str):
            get = isinstance(values[0], str) and values[0].casefold() == "get"
            request = "download-url" if get else "request-url", values[1]
            self.put(owner.props, "request", request)
            asked = owner.props.setdefault("asked", [])  # What may have been opened last, also in branches that may not run.
            if not self.doubt:
                asked.clear()
            if request not in asked and len(asked) < 16:
                asked.append(request)
        elif name == "abort":
            self.put(owner.props, "request", None)
            if not self.doubt:
                owner.props.pop("asked", None)
        elif name == "send":
            request = owner.props.get("request")
            certain = isinstance(request, tuple)
            for kind, url in [request] if certain else owner.props.get("asked", ()):
                self.shell.world.observation(kind, url, self.doubtful() or not certain)
        return MISSING
        yield

    def on_adodb(self, owner, name, values, scope):
        props = owner.props
        first = values[0] if values else UNKNOWN
        data, position = props["data"], props["position"]
        encoding = CHARSETS.get(props["charset"]) if isinstance(props["charset"], str) else None
        if name == "open":
            self.put(props, "data", b"")
            self.put(props, "position", 0)
            return None
        if name in ("close", "flush", "cancel"):
            return None
        if name in ("write", "writetext"):
            try:
                if name == "write":
                    new = byte_values(known(first))
                else:
                    if encoding is None:
                        raise _Unknown
                    new = text_of(known(first), scope.vbs).encode(encoding, "replace")
                    if len(values) > 1 and values[1] == 1:
                        new += LINE_SEPARATORS.get(props["lineseparator"], "\r\n").encode(encoding)
                    if not data:
                        new = MARKS.get(encoding, b"") + new
                if data is None or self.doubt or max(position, len(data)) + len(new) > MAX_TEXT:
                    raise _Unknown
                self.charge(len(new))
                whole_data = data[:position].ljust(position, b"\0") + new + data[position + len(new):]
                self.put(props, "data", whole_data)
                self.put(props, "position", position + len(new))
            except (_Unknown, ValueError):
                self.put(props, "data", None)
            return None
        if name == "seteos":
            if data is not None:
                self.put(props, "data", data[:position])
            return None
        if name == "loadfromfile":
            yield from self.flush()
            found = self.shell.read_file(self.expand(first)) if isinstance(first, str) else None
            found = None if found is None or len(found) > MAX_TEXT else bytes(found)
            if found is not None:
                self.charge(len(found))
            self.put(props, "data", found)
            self.put(props, "position", 0)
            return None
        if name in ("read", "readtext"):
            if data is None:
                return UNKNOWN
            count = first if isinstance(first, int) else -1
            if name == "read":
                part = data[position:] if count < 0 else data[position:position + count]
                self.put(props, "position", position + len(part))
                return part
            if encoding is None:
                return UNKNOWN
            mark = MARKS.get(encoding, b"")
            start = len(mark) if not position and mark and data.startswith(mark) else position
            text = data[start:].decode(encoding, "replace")
            if count == -2:
                separator = LINE_SEPARATORS.get(props["lineseparator"], "\r\n")
                text, ended, _ = text.partition(separator)
                consumed = text + ended
            else:
                text = text if count < 0 else text[:count]
                consumed = text
            self.charge(len(text))
            self.put(props, "position", min(len(data), start + len(consumed.encode(encoding, "replace"))))
            return text
        if name == "copyto" and isinstance(first, Obj) and first.kind == "adodb":
            other = first.props
            if data is None or other["data"] is None:
                self.put(other, "data", None)
                return None
            count = values[1] if len(values) > 1 and isinstance(values[1], int) else -1
            part = data[position:] if count else b""
            if props["type"] == 2 and (count >= 0 or other["type"] == 2 and props["charset"] != other["charset"]):
                target = CHARSETS.get(other["charset"]) if other["type"] == 2 else encoding
                if encoding is None or target is None:
                    self.put(other, "data", None)
                    return None
                mark = MARKS.get(encoding, b"")
                marked = bool(mark and position == 0 and part.startswith(mark))
                text = part[len(mark) if marked else 0:].decode(encoding, "replace")
                text = text if count < 0 else text[:count]
                source_end = position + (len(mark) if marked else 0) + len(text.encode(encoding, "replace"))
                part = (MARKS.get(target, b"") if marked and text else b"") + text.encode(target, "replace")
            else:
                part = part if count < 0 else part[:count]
                source_end = position + len(part)
            if not part:
                return None
            at = other["position"]
            if at + len(part) > MAX_TEXT:
                self.put(other, "data", None)
                return None
            self.charge(len(part))
            self.put(other, "data", other["data"][:at].ljust(at, b"\0") + part + other["data"][at + len(part):])
            self.put(other, "position", at + len(part))
            self.put(props, "position", min(source_end, len(data)))
            return None
        if name == "savetofile":
            yield from self.flush()
            path = self.expand(first)
            if isinstance(path, str):
                if (len(values) < 2 or values[1] in (None, 1)) and self.shell.exists(path) is True:
                    self.failed(False, scope)
                success = self.shell.write_file(path, [props["data"]], self.doubtful())
                self.failed(success, scope)
                self.put(props, "position", 0)
            return None
        return MISSING

    def on_domdoc(self, owner, name, values, scope):
        if name in ("createelement", "createnode"):
            return Obj("element", text="")
        if name in ("loadxml", "load"):
            text = values[0] if values else UNKNOWN
            if name == "loadxml" and isinstance(text, str):
                owner.props["xml"] = text
            return UNKNOWN
        if name in ("selectsinglenode", "documentelement", "getelementsbytagname", "selectnodes", "childnodes"):
            xml = owner.props.get("xml", "")
            found = re.search(r"<(?!\?|!)([\w:.-]+)([^<>]*)>([^<]*)</\1\s*>", xml)
            if not found:
                return UNKNOWN
            datatype = re.search(r"""(?:dt:dt|datatype)\s*=\s*["']([\w.]+)""", found[2], re.I)
            made = Obj("element", text=found[3], datatype=datatype[1] if datatype else "")
            return made if name in ("selectsinglenode", "documentelement") else [made]
        return MISSING
        yield

    def on_element(self, owner, name, values, scope):
        if name == "setattribute" and len(values) > 1:
            self.put(owner.props, "datatype" if str(values[0]).casefold().endswith(("dt", "datatype")) else
                     text_of(values[0]).casefold(), values[1])
            return None
        return MISSING
        yield

    def on_dictionary(self, owner, name, values, scope):
        props = owner.props
        first = values[0] if values else UNKNOWN
        if name == "add" and len(values) > 1:
            self.dictionary_put(owner, first, values[1])
            return None
        if name in ("item", ""):
            found = self.dictionary_get(owner, first)
            return None if found is MISSING else found
        if name == "exists":
            found = self.dictionary_get(owner, first)
            key = self.dictionary_key(owner, first)
            return False if found is MISSING else True if found is not UNKNOWN or (
                isinstance(key, (str, int, float)) and key in props["values"]) else UNKNOWN
        if name in ("remove", "removeall"):
            self.reshape(props["items"])
            if name == "removeall":
                del props["items"][:]
                self.put(props, "values", {})
            else:
                key = self.dictionary_key(owner, first)
                if isinstance(key, (str, int, float)) and key in props["values"]:
                    props["items"][:] = [item for item in props["items"] if self.dictionary_key(owner, item) != key]
                    self.put(props, "values", {item: value for item, value in props["values"].items() if item != key})
            return None
        return MISSING
        yield

    def on_arraylist(self, owner, name, values, scope):
        items = owner.props["list"]
        first = values[0] if values else UNKNOWN
        if name == "add":
            if len(items) < MAX_ITEMS:
                self.reshape(items)
                items.append(self.keep(first))
            return len(items) - 1
        if name == "toarray":
            return list(items)
        if name in ("item", ""):
            return (yield from self.element(items, first, scope))
        if name in ("reverse", "sort", "clear"):
            self.reshape(items)
            if name == "reverse":
                items.reverse()
            elif name == "clear":
                del items[:]
            else:
                try:
                    items.sort(key=lambda item: (not isinstance(item, (int, float)), known(item)))
                except (_Unknown, TypeError):
                    items[:] = [UNKNOWN] * len(items)
            return None
        return MISSING

    def on_builder(self, owner, name, values, scope):
        if name in ("append", "append_3"):
            try:
                self.put(owner.props, "text", self.concatenate(known(owner.props["text"]), text_of(known(values[0]))))
            except (_Unknown, IndexError):
                self.put(owner.props, "text", UNKNOWN)
            return owner
        if name == "tostring":
            return owner.props["text"]
        return MISSING
        yield

    def on_encoding(self, owner, name, values, scope):
        encoding = "utf-8" if "utf8" in owner.name else "utf-16le" if "unicode" in owner.name else "ascii"
        try:
            if name.startswith("getbytes"):
                return text_of(known(values[0])).encode(encoding, "replace")
            if name.startswith("getstring"):
                return byte_values(known(values[0])).decode(encoding, "replace")
            if name.startswith("getbytecount"):
                return len(text_of(known(values[0])).encode(encoding, "replace"))
        except (_Unknown, IndexError, ValueError):
            return UNKNOWN
        return MISSING
        yield

    def on_transform(self, owner, name, values, scope):
        if name == "transformfinalblock" and values:
            try:
                return decode64(byte_values(known(values[0])).decode("latin-1"))
            except (_Unknown, ValueError):
                return UNKNOWN
        return UNKNOWN
        yield

    def on_wmi(self, owner, name, values, scope):
        if name == "get" and values and isinstance(values[0], str):
            found = self.moniker("winmgmts:" + values[0])
            return found if found.kind == "wmiclass" else Obj("wmiclass", values[0].casefold().rpartition(":")[2])
        if name == "connectserver":
            return owner
        if name in ("execquery", "instancesof"):
            return UNKNOWN
        return MISSING
        yield

    def on_wmiclass(self, owner, name, values, scope):
        if name == "spawninstance_":
            return Obj("any", "object")
        if name == "create":
            if owner.name == "win32_scheduledjob":
                yield from self.scheduled("wmi-job", values[0] if values else UNKNOWN)
            elif owner.name == "win32_process":
                yield from self.start(name, values, scope, directory=1)
            else:
                yield from self.unknown_start(name, values, scope)
            return UNKNOWN
        if name in ("methods_", "execmethod_", "inparameters"):
            return UNKNOWN
        if owner.name == "stdregprov" and len(values) > 1 and isinstance(values[0], int) and isinstance(values[1], str):
            roots = ("HKCR", "HKCU", "HKLM", "HKU")
            hive = (values[0] & 0xffffffff) - 0x80000000
            root = roots[hive] if 0 <= hive < len(roots) else "HKCC" if hive == 5 else None
            if root:
                key = root + "\\" + values[1].strip("\\")
                kind = {"setstringvalue": "REG_SZ", "setexpandedstringvalue": "REG_EXPAND_SZ",
                        "setdwordvalue": "REG_DWORD", "setqwordvalue": "REG_QWORD"}.get(name)
                if kind and len(values) > 3 and isinstance(values[2], str):
                    yield from self.registry_method("regwrite", key, values[2], values[3], kind)
            return UNKNOWN
        return MISSING

    def on_schedule(self, owner, name, values, scope):
        if name == "connect":
            return None
        if name == "getfolder":
            return Obj("task", "folder")
        if name == "newtask":
            return Obj("task", "definition")
        return MISSING
        yield

    def on_task(self, owner, name, values, scope):
        if name == "create":
            if "list" in owner.props:
                made = Obj("any", "action")
                if len(owner.props["list"]) < 16:
                    owner.props["list"].append(made)
                return made
        if name in ("registertaskdefinition", "registertask") and len(values) > 1:
            definition = values[1]
            actions = definition.props.get("actions") if isinstance(definition, Obj) else None
            for action in (actions.props["list"] if actions else [None]):
                props = action.props if action else {}
                yield from self.scheduled(values[0], props.get("path", UNKNOWN), props.get("arguments", ""))
            return Obj("task", "registered")
        if name in ("item",) and "list" in owner.props:
            items = owner.props["list"]
            return items[0] if items else UNKNOWN
        if name in ("run", "gettask"):
            return UNKNOWN
        return UNKNOWN

    def on_regexp(self, owner, name, values, scope):
        props = owner.props
        first = values[0] if values else UNKNOWN
        try:
            flags = props.get("flags") or ("g" if props.get("global") else "") + ("i" if props.get("ignorecase") else "") + (
                "m" if props.get("multiline") else "")
            pattern = expression_of(known(props.get("pattern", "")), flags)
            subject = text_of(known(first), scope.vbs)
            if len(subject) > 1 << 20:
                raise _Unknown
            if name in ("test", "execute", "exec"):
                with self.matching():
                    found = list(islice(pattern.finditer(subject), MAX_ITEMS if "g" in flags and name == "execute" else 1))
                if name == "test":
                    return bool(found)
                if name == "exec":
                    return [found[0][0], *found[0].groups()] if found else None
                return Obj("any", "object", list=[Obj("match", value=match[0], firstindex=match.start(),
                                                      submatches=list(match.groups())) for match in found],
                           count=len(found))
            if name == "replace" and len(values) > 1:
                new = text_of(known(values[1]))
                expression = Obj("regexp", pattern=props.get("pattern", ""), flags=flags)
                return (yield from self.string_method(subject, "replace", [expression, new], scope))
        except (_Unknown, ValueError, IndexError):
            return UNKNOWN
        return MISSING
        yield

    def on_match(self, owner, name, values, scope):
        return owner.props.get(name, UNKNOWN)
        yield

    def on_enumerator(self, owner, name, values, scope):
        items, at = owner.props["list"], owner.props["at"]
        if not isinstance(items, list):
            return UNKNOWN
        if name == "atend":
            return at >= len(items)
        if name == "item":
            return items[at] if at < len(items) else None
        if name in ("movenext", "movefirst"):
            self.put(owner.props, "at", at + 1 if name == "movenext" else 0)
            return None
        return MISSING
        yield

    def on_window(self, owner, name, values, scope):
        first = values[0] if values else UNKNOWN
        if name in ("close", "resizeto", "moveto", "focus", "blur"):
            return None
        if name == "getelementbyid":
            return self.elements.get(first.casefold(), UNKNOWN) if isinstance(first, str) else UNKNOWN
        if name in ("write", "writeln"):
            if isinstance(first, str) and "<script" in first.casefold() and self.evals < MAX_EVALS:
                for kind, code, _, _ in page_parts(first):
                    yield from self.evaluate(code, kind, self.scopes[kind])
            return None
        if name in ("settimeout", "setinterval", "cleartimeout", "clearinterval", "execscript"):
            spelled = {"settimeout": "setTimeout", "setinterval": "setInterval", "cleartimeout": "clearTimeout",
                       "clearinterval": "clearInterval", "execscript": "execScript"}[name]
            return (yield from self.js_global(spelled, values, self.scopes["js"] if not scope.vbs else scope))
        if name == "open" and isinstance(first, str):
            return UNKNOWN
        return MISSING

    # A whole script

    def run(self, parts):
        """Run parts of (language, code, how), where how says whether the part runs by itself."""
        parsed = []
        for kind, code, runs in parts:
            statements, _ = self.parse(code, kind, hoist=not (self.page and kind == "js"))
            parsed.append((kind, statements, runs))
        try:
            for kind, statements, runs in parsed:
                if runs:
                    yield from self.block(statements, self.scopes[kind])
            onload = self.functions["vbs"].get("window_onload")
            if onload:
                yield from self.call(onload, [], self.scopes["vbs"])
            callback = self.onload.get("callback")
            if isinstance(callback, Func):
                yield from self.call(callback, [], self.scopes["js"], Obj("window"))
            elif callback is UNKNOWN:
                self.world.within(False)
            if self.timers:
                yield from self.run_timers()
        except Signal as signal:
            if signal.kind not in ("quit", "throw", "cut", "return", "break", "continue"):
                raise
            if signal.kind == "cut":
                yield from self.flush()
                return
        yield from self.flush()
        yield from self.unreached(parsed)

    def run_timers(self):
        while self.timers:
            if not self.world.within(self.timer_id <= MAX_STARTS):
                return
            ticket = min(self.timers, key=lambda key: (self.timers[key][0], key))
            self.timer_time, callback, args = self.timers.pop(ticket)
            pending = self.pending.pop(ticket, False)
            if pending is UNKNOWN:
                yield from self.either(self.scopes["js"], self.run_timer(callback, args), iter(()))
            elif pending:
                yield from self.run_timer(callback, args)

    def run_timer(self, callback, args):
        if isinstance(callback, Func):
            yield from self.call(callback, None, self.scopes["js"], Obj("window"), args)
        elif isinstance(callback, str):
            kind = "vbs" if args and isinstance(args[0], str) and args[0].casefold() == "vbscript" else "js"
            yield from self.evaluate(callback, kind, self.scopes[kind])
        elif callback is UNKNOWN:
            self.world.within(False)

    def unreached(self, parsed):
        """What nothing called may still run, through an event or a way that the model does not see."""
        later = [(self.scopes[kind], statements) for kind, statements, runs in parsed if not runs]
        for kind, functions in self.functions.items():
            later.extend((self.scopes[kind], function) for function in functions.values() if not function.called)
        for scope, part in later[:256]:
            if isinstance(part, Func) and part.called:
                continue
            self.maybe = set()
            try:
                run = (self.call(part, None, scope, None, []) if isinstance(part, Func) else self.block(part, scope))
                yield from self.speculate(run)
                yield from self.speculate(self.flush())
            except Signal:
                return


def unescape_text(text):
    return re.sub(r"%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})", lambda m: chr(int(m[1] or m[2], 16)), text)


def script_text(data):
    raw = bytes(data[:MAX_SOURCE])
    if raw[:2] in UTF16_BOM:
        return raw.decode("utf-16", "replace")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def elements_of(text):
    """The elements of a page that have an id, with the text they hold."""
    found = {}
    for tag, given, empty, end in open_tags(text, ELEMENT, skip_comments=True):
        if "id" in given and len(found) < 256:
            follows = text.find("<", end)
            content = given.get("value", "" if empty else text[end:follows if follows >= 0 else len(text)])
            found[given["id"].casefold()] = (Obj("window", "application") if tag[1].casefold() == "hta:application" else
                                             Obj("element", text=content))
    return found


def run_script(extension, text, shell, jobs=()):
    """What a script starts, as (command, doubtful, folder). The extension says what holds it, "vbs" or "js" bare code."""
    text = decode_script(text)
    shell.wmi = shell.wmi or "win32_process" in text.casefold()

    def part(kind, code, source, runs):
        if source:
            data = shell.read_file(source if ntpath.splitdrive(source)[0] else
                                   ntpath.join(ntpath.dirname(shell.path), source)) if "://" not in source else None
            if data is None:
                return ()
            code = decode_script(script_text(data))
        return ((kind, code, runs),)

    if extension == ".wsf":
        # Every job is a script of its own. The host runs the first one, or those that its command line names.
        found = list(islice(wsf_jobs(text), 32))
        chosen = [job for name in jobs for job in found if job[0].casefold() == name] if jobs else found[:1]
        before = shell.names.copy(), shell.cwd
        for _, scripts, resources, objects in chosen:
            parts = [one for kind, code, source, _ in scripts for one in part(kind, code, source, True)]
            yield from _run_parts(shell, parts, resources, {}, objects)
        for _, scripts, resources, objects in () if jobs else found[1:]:
            shell.names, shell.cwd = before[0].copy(), before[1]
            with shell.world.forecasting(True, later=False):
                parts = [one for kind, code, source, _ in scripts for one in part(kind, code, source, False)]
                yield from _run_parts(shell, parts, resources, {}, objects)
    elif extension in PAGE_KINDS:
        first = "vbs" if extension == ".htm" else "js"
        parts = [one for found in page_parts(text, extension in (".sct", ".wsc"), first) for one in part(*found)]
        yield from _run_parts(shell, parts, {}, elements_of(text), {}, page=extension in (".hta", ".htm", ".html"))
    else:
        yield from _run_parts(shell, [("vbs" if extension in ("vbs", ".vbs", ".vbe") else "js", text, True)], {}, {}, {})


def _run_parts(shell, parts, resources, elements, objects, page=False):
    """What the scripts of one page or job start. They share their names."""
    runner = Runner(shell, resources, elements, page)
    for name, progid in objects.items():
        made = runner.create(progid)
        runner.scopes["vbs"].vars[name.casefold()] = runner.scopes["js"].vars[name] = made
    try:
        for index, step in enumerate(runner.run(parts)):
            if not shell.world.within(index < MAX_STARTS):
                break
            yield step
    finally:
        shell.world.turns -= runner.world.turns - runner.left
