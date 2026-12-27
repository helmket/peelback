"""What scripts of every kind share: the files around them, their variables and their expressions."""

import base64
from contextlib import contextmanager
from fnmatch import fnmatchcase
from functools import lru_cache
from hashlib import shake_128
from itertools import chain, count, islice
import ntpath
import re
import unicodedata
from urllib.parse import unquote

from unpack_start import MAX_COMMAND_LINE, MAX_MENTIONS, POWERSHELL_VALUES, PS_COMMON, PS_COMMON_ALIASES, PS_COMMON_SWITCHES, PS_HERE, PS_TOKEN, RUNNERS, SHELLS, _ps_value
from unpack_start import _stem, shell_path, split_command_line

MAX_SCRIPT = 256 * 1024
MAX_STEPS = 100_000_000  # Of one search with a pattern of the script, in the worst case.
MAX_VALUE = 16 * MAX_SCRIPT  # One text that a script builds, such as a payload that it carries.
MAX_SCRIPT_LINES = 5000
MAX_WORK = 4 * 1024 * 1024  # Characters that one launch may read from scripts and build from their variables.
MAX_FILE, MAX_WRITES = 32 << 20, 64 << 20
MAX_EXPANSION = 1 << 20  # Characters that the variables of one text may fill in.
MAX_VARIABLE = 32767  # Windows takes no longer ones into the environment.
MAX_SCRIPT_STARTS = 8  # On one line.
MAX_TOKENS = 2048  # Of one expression.
MAX_NESTING = 16
UTF16_BOM = (b"\xff\xfe", b"\xfe\xff")
# "$( )" in a text of PowerShell holds code, whose own quotes do not end that text.
PS_IN_CODE = PS_CODE = r"""[^()'"\x60]|\x60.|'[^']*'|"(?:[^"\x60]|\x60.)*\""""
for _ in range(3):
    PS_CODE = rf"{PS_IN_CODE}|\((?:{PS_CODE})*\)"


def _ps_inside(quotes):
    """What stands between the double quotes of a text, given the signs that count as one."""
    return rf"[^{quotes}\x60$]*(?:(?:\x60.|[{quotes}]{{2}}|\$\((?:{PS_CODE})*\)|\$(?!\((?:{PS_CODE})*\)))[^{quotes}\x60$]*)*"


PS_VERBATIM = r"(?<=\s)--%(?=\s)[^\n|]*"  # Quotes mean nothing behind this sign.
# A string of each language. One that nothing closes goes on to the end of its line or text, so that no quote is read twice.
SCRIPT_STRINGS = {".ps1": rf"""{PS_HERE}|'[^']*(?:''[^']*)*'?|"{_ps_inside('"')}"?|{PS_VERBATIM}""", ".bat": r'"[^"\n]*"?'}
SCRIPT_LEX = {
    ".ps1": re.compile(r"""(<#.*?(?:#>|\Z)|(?<![^\s;{}()|&])\#[^\n]*)"""
                       r"""|""" + SCRIPT_STRINGS[".ps1"] + "|`.", re.S),
}
# The quotes and dashes that PowerShell takes like the plain ones. Each of the quotes can end what another one of its kind began.
PS_TYPOGRAPHY = re.compile(
    r"(?P<kept>" + PS_HERE + r"""|<#.*?(?:#>|\Z)|(?<![^\s;{}()|&])\#[^\n]*|`.|""" + PS_VERBATIM + ")"
    r"""|['\u2018-\u201b](?P<single>[^'\u2018-\u201b]*(?:['\u2018-\u201b]{2}[^'\u2018-\u201b]*)*)['\u2018-\u201b]"""
    r"""|["\u201c-\u201e](?P<double>""" + _ps_inside('"\\u201c-\\u201e') + r""")["\u201c-\u201e]"""
    r"""|(?<![^\s(|;{])(?P<dash>[\u2013-\u2015])(?=[A-Za-z])""", re.S)
# A list of numbers written out, as shellcode and small programs stand in a script.
PS_NUMBERS = re.compile(r"(?:\s*(?:0[xX][\da-fA-F]{1,2}|\d{1,3})\s*,)+\s*(?:0[xX][\da-fA-F]{1,2}|\d{1,3})(?![\w.,])")
BATCH_DUP = r"[<>]&[0-9]+"
BATCH_ECHO = r"\becho\("
BATCH_ECHO_HEAD = re.compile(r"\s*(?:@\s*)?echo(?:[\s.:=,;\\/]|$)", re.I)
FILE_VERBS = {"copy": "copy", "xcopy": "copy", "move": "move", "ren": "rename", "rename": "rename",
              "del": "delete", "erase": "delete"}
MODELED_TOOLS = {"cmd", "powershell", "pwsh", "certutil", "wmic", "forfiles", "conhost", "explorer", "pcalua", "rundll32"}
# Tools that change Windows itself, which a reader wants to see although they start no program.
WINDOWS_TOOLS = {"at", "attrib", "auditpol", "bcdedit", "bitsadmin", "certutil", "cipher", "curl", "diskpart", "diskshadow", "fsutil",
                 "icacls", "net", "net1", "netsh", "powercfg", "reg", "sc", "schtasks", "setx", "shutdown", "subst", "takeown",
                 "taskkill", "vssadmin", "wbadmin", "wevtutil", "wmic"}
MAX_TOOL_LINES = 48
MISSING = object()
# What leaves the contents of the files it names alone. Droppers use rights, firewall and Defender settings before a start.
READ_COMMANDS = {"echo", "ping", "timeout", "type", "dir", "attrib", "if", "findstr", "gc", "gi", "gci", "ls", "unblock-file",
                 "out-null", "where", "start", "start-process", "saps", "invoke-item", "ii", "import-module", "ipmo", "icacls",
                 "cacls", "takeown", "netsh", "taskkill", "tasklist", "fc", "setx", "net", "net1", "more"}
PS_READS = re.compile(r"(?:get|test|resolve|split|join|select|where|compare|measure|write|format|stop|wait)-\w+"
                      r"|\w+-(?:mppreference|netfirewallrule)", re.I)
READ_METHODS = {"exists", "fileexists", "folderexists", "getfile", "getfolder", "getparentfoldername", "getabsolutepathname", "regread",
                "readallbytes", "readalllines", "readalltext", "getfiles", "getdirectories", "expandenvironmentstrings"}
# The tokens of an expression.
EXPRESSION = {
    ".ps1": re.compile(SCRIPT_STRINGS[".ps1"] + r"""|\$\{[\w:]+\}|\$(?:\w+:)?\w+|::|\.\.|-[A-Za-z]+|0[xX][\da-fA-F]+|\d+|[A-Za-z_]\w*(?:-[A-Za-z_]\w*)*|\S""", re.S),
}


# "$(Set-Item 'variable:ofs' '')" in an expression, as obfuscators change what stands between the items of a list.
PS_SETS_BETWEEN = re.compile(r"""(?i)\s*(?:(?:set-item|si)\s+(?:-(?:path|literalpath)\s+)?['"]?variable:[\\/]?ofs"""
                             r"""|(?:set-variable|sv|set)\s+(?:-name\s+)?['"]?ofs)"""
                             r"""['"]?\s+(?:-value\s+)?('[^']*'|"[^"$\x60]*")\s*\)""")
PS_BLOCK_WORD = re.compile(r"(?i)(?::\w+\s+|(?:\[[\w.\[\]]+\]\s*)?\$\{?[\w:.]+\}?(?:\s*,\s*\$[\w:]+)*\s*\+?=\s*)?(?:if|for|foreach|while|do|switch|try|trap|function|filter|class|enum|begin|process|end|clean)(?![\w-])")


def _statements(text, kind):
    """Split command lists without splitting quotes or grouped statements."""
    batch = kind == ".bat"
    quotes = SCRIPT_STRINGS[kind] + {".bat": r"|\^.|" + BATCH_ECHO + "|" + BATCH_DUP, ".ps1": "|`."}[kind]
    tokens = re.compile(quotes + r"|(&&|\|\||[&|;\n(){}])", re.S | (re.I if batch else 0))
    opens, closes = ("(", ")") if batch else ("({", ")}")
    nesting, before, start = 0, "", 0
    ahead = 0  # Where the next sign after a line break stands.
    for match in tokens.finditer(text):
        token = match[1]
        if not token or token == "\n" and match.start() < ahead:  # Only the first line break of several counts.
            continue
        if token in opens:
            if not (batch and not nesting and BATCH_ECHO_HEAD.match(text, start)):
                nesting += 1
        elif token in closes:
            nesting = max(0, nesting - 1)
            # A block ends its statement without a separator.
            if (token == "}" and not nesting and before != "|" and re.match(r"\s*(?:if|else|for|foreach|while|switch|try"
                                                          r"|function|filter|class|trap|begin|process|end|clean)(?![\w-])",
                             text[start:match.start()], re.I)
                    and not re.compile(r"(?i)\s*(?:else|elseif|catch|finally)\b").match(text, match.end())):
                yield before, text[start:match.end()].strip()
                before, start = "\n", match.end()
        elif not nesting and (not batch or token not in ";{}"):
            part = text[start:match.start()].strip()
            if token == "&" and kind == ".ps1" and (part.endswith("=") or part.casefold() == "return"):
                continue  # "$x = & name" calls what stands behind it.
            if token == "\n" and ahead < match.end():
                ahead = re.compile(r"\s*").match(text, match.end()).end()
            if token == "\n" and not batch and (
                    # An operator at the end of a line takes what the next one begins with.
                    kind == ".ps1" and re.search(r"(?i)(?:(?<!\+)\+|[,=]|(?<!\S)-(?:f|join|replace|split|and|or|bxor|band))$", part[-12:])
                    # The braces of these can stand on the next line.
                    or text[ahead:ahead + 1] == "{" and (part[:2].casefold() == "if" and part.endswith(")")
                                                         or kind == ".ps1" and not part.endswith("}") and PS_BLOCK_WORD.match(part))
                    or kind == ".ps1" and part.endswith("}") and re.match(r"do\b", part, re.I)
                    and re.match(r"\s*(?:while|until)\s*\(", text[ahead:ahead + 20], re.I)
                    or part.endswith("}") and re.match(r"\s*(?:else(?:if)?|catch|finally)\b",
                                                       text[ahead:ahead + 20], re.I)):
                continue
            if part or token != "\n":
                yield before, part
                before = token
            start = match.end()
    if part := text[start:].strip():
        yield before, part


# Texts, comments and the signs of one kind of group, which only count outside of them.
PS_GROUPS = {left: re.compile(SCRIPT_LEX[".ps1"].pattern + rf"|(?P<open>\{left})|(?P<close>\{right})", re.S) for left, right in ("()", "{}", "[]")}


def _unusual(text):
    """Whether a text has quotes, dashes or line breaks that PowerShell takes like the plain ones."""
    return not text.isascii() or "\r" in text and re.search(r"\r(?!\n)", text) is not None


_unusual_long = lru_cache(maxsize=32)(_unusual)


def _group_end(text, left, right, at=0, stop=None):
    """Where the group of PowerShell that begins here ends, or 0. What follows it is not looked at."""
    stop = len(text) if stop is None else stop
    if (_unusual_long if len(text) > 4096 else _unusual)(text):
        text = _script_code(text, ".ps1")
    depth = 0
    for sign in PS_GROUPS[left].finditer(text, at, stop):
        if sign["open"] or sign["close"]:
            depth += 1 if sign["open"] else -1
            if not depth:
                return sign.end()
    return 0


@lru_cache(maxsize=64)
def _group_ends(text, left, right):
    """Where each group of a masked text ends, by the place it begins. One pass finds them all, also those that nothing closes."""
    ends, begun = {}, []
    for sign in re.compile(rf"[{re.escape(left + right)}]").finditer(text):
        if sign[0] == left:
            begun.append(sign.start())
        elif begun:
            ends[begun.pop()] = sign.end()
    return ends


def _group(text, left, right, kind=".ps1"):
    """The inside of the group that a text begins with, and what follows it. Nested groups stay whole."""
    if kind != ".bat":
        end = _group_end(text, left, right)
        return (text[1:end - 1], text[end:]) if end else ("", "")
    masked, depth = re.sub(r'"[^"]*"|\^.|' + BATCH_ECHO, lambda m: " " * len(m[0]), text, flags=re.I), 0
    for sign in re.finditer(re.escape(left) + "|" + re.escape(right), masked):
        depth += 1 if sign[0] == left else -1
        if not depth:
            return text[1:sign.end() - 1], text[sign.end():]
    return "", ""


def _text_parts(body, escapes=r"\x60."):
    """What stands between the double quotes of a text, cut up: plain text and what is filled in take turns, plain text first."""
    signs = re.compile(rf"{escapes}|\$\(|\$\{{[^{{}}]+\}}|\$(?:(?:env|script|global|local|using):)?\w+", re.I | re.S)
    parts, done, at, open_ones = [], 0, 0, 0
    while open_ones < 8 and (found := signs.search(body, at)):
        at = found.end()
        if found[0] == "$(":
            end = _group_end(body, "(", ")", at - 1)
            if not end:
                open_ones += 1  # It has no end, and each look for one goes over all that follows.
                continue
            at = end
        parts += body[done:found.start()], body[found.start():at]
        done = at
    return [*parts, body[done:]]


def _branches(text, left, right, kind=".ps1"):
    """The group that a condition guards and its optional else arm."""
    if not text.startswith(left):
        return text, ""
    inside, rest = _group(text, left, right, ".bat" if left == "(" else kind)
    tail = re.match(r"\s*else\b\s*(.+)|\s*else(if\b.+)", rest, re.I | re.S)
    return inside, (tail[1] or tail[2]).strip() if tail else ""


class _Open(tuple):
    """The arguments of a script that somebody else starts, which are not known."""


class _Drawn(int):
    """A number that a script leaves to chance. A comparison with it stays open."""


class _Guess(_Drawn):
    """A number that rests on the user name or a folder of the stand-in machine, which another computer does not share."""


class _GuessText(str):
    """A text that rests on them and does not show it, such as the user name alone."""


class _MaybeText(_GuessText):
    """A text that a loop, a condition or a function gives, or it gives nothing."""
    maybe = True


class _GuessBytes(bytearray):
    """Bytes that do, such as a hash of the user name."""


class World:
    """What scripts and command lines find around them. Each answer may be None for not known."""

    def __init__(self, expand=str, exists=lambda _: None, glob=lambda _: None, directory=lambda _: None,
                 read=lambda _: None, write=lambda path, data: None, tree=lambda _: (), may_write=lambda _: True,
                 observe=None):
        self.expand_default, self.exists, self.glob, self.directory = expand, exists, glob, directory
        self.shells = ()  # The shells that wait for what they started, the outermost first.
        self.read, self.write, self.may_write = read, write, may_write
        self.tree = tree
        self.files, self.files_known = {}, True
        self.subtrees, self.patterns = {}, {}
        self.readonly = {}
        self.write_room = MAX_WRITES
        self.work = MAX_WORK  # What all scripts of one launch have left together.
        self.cuts = 0
        self.faults = []  # Errors of the reader itself, each of which ended one script.
        self.active = True  # Scheduled commands have not changed the disk.
        self.job_files = None
        self.pending_jobs = []
        self.observe = observe
        self.observations = []
        self.source, self.drawn = count(1), set()  # For what scripts leave to chance, and the texts made from it.
        self.stand_in = ""  # What each path of the user has on the stand-in machine, in lower case.

    @contextmanager
    def started_by(self, shell):
        """What a shell starts gets the environment that the shell has by then."""
        shells = self.shells
        self.shells = (*shells, shell)
        try:
            yield
        finally:
            self.shells = shells

    def expand(self, text):
        """Fill in variables of the environment. A shell passes on what it made of them."""
        found = {}
        for name in set(re.findall(r"%([^%]+)%", text)) if self.shells else ():
            passed = next((value for shell in reversed(self.shells) if (value := shell.variable(name)) is not MISSING), MISSING)
            if passed is not MISSING:
                found[name] = f"%{name}%" if passed is None else passed
        if not found:
            return self.expand_default(text)
        room = MAX_EXPANSION

        def value(match):
            nonlocal room
            result = found.get(match[1])
            result = self.expand_default(match[0]) if result is None else result
            room -= len(result)
            return result if self.within(room >= 0) else match[0]

        return re.sub(r"%([^%]+)%", value, text)

    def waiting_for(self, name):
        """The cmd.exe that waits for this program, None when there is none."""
        name = name.casefold()
        return self.shells[-1] if self.shells and self.shells[-1].waits_for in (name, ntpath.splitext(name)[0]) else None

    def environment(self):
        """The variables that the shells on the way have changed."""
        return {name: value for shell in self.shells for key in shell.names if (name := shell.environment_name(key))
                if isinstance(value := shell.variable(name), str)}

    def draw(self, size):
        """Bytes that look random: others at each call, the same in every run."""
        return shake_128(b"peelback script %d" % next(self.source)).digest(size)

    def chance(self, value):
        """Whether a value is random or only true for the stand-in machine, so that a comparison with it stays open."""
        if type(value) is list:
            return bool(value) and isinstance(value[0], str) and any(map(self.chance, value[:64]))
        return isinstance(value, (_Drawn, _GuessText, _GuessChar, _GuessBytes)) or getattr(value, "maybe", False) or isinstance(value, str) and (
            value in self.drawn or self.stand_in != "" and len(value) <= 1024 and self.stand_in in value.casefold())

    def resting(self, value):
        """The same value, marked as one that was made from such a value. _Unknown for a yes or no."""
        if type(value) is bool:
            raise _Unknown
        if type(value) is not list and self.chance(value) or isinstance(value, tuple):
            return value
        if type(value) is list:
            user = self.stand_in.rpartition("\\")[2]
            made = [_GuessChar(item) if type(item) is _Char else _GuessText(item) if type(item) is str and user and user in item.casefold()
                    and not self.chance(item) else item for item in value]
            return value if all(new is old for new, old in zip(made, value)) else made  # It stays the same list where it can.
        kind = {int: _Guess, _Char: _GuessChar, str: _GuessText, bytes: _GuessBytes, bytearray: _GuessBytes}.get(type(value))
        return kind(value) if kind else value

    def observation(self, kind, value, doubtful):
        entry = kind, value, doubtful or not self.active
        if (not {entry, (kind, value, False)} & set(self.observations) and self.within(len(self.observations) < 64)
                and self.spend(len(value))):
            self.observations.append(entry)
            if self.observe is not None:
                self.observe(*entry)

    def note_tool(self, command, doubtful, tool=False):
        """Remember a line that runs one of Windows' own tools. tool says that the caller already knows it is one."""
        if len(self.observations) < MAX_TOOL_LINES and (
                tool or _stem((split_command_line(command) or ("",))[0]) in WINDOWS_TOOLS):
            self.observation("windows-tool", command[:1024], doubtful)
        program, *args = split_command_line(command) or ("",)
        if _stem(program) == "attrib" and any(re.fullmatch(r"\+[hs]", arg, re.I) for arg in args):
            for path in args:
                if path[:1] not in "/+-":
                    self.observation("hide-file", path, doubtful)

    @property
    def cut(self):
        return bool(self.cuts)

    def spend(self, size):
        """Whether there is room for this many more characters of work."""
        self.work -= size
        return self.within(self.work >= 0)

    def within(self, allowed):
        self.cuts += not allowed
        return allowed

    def limit(self, values, count):
        """Read up to the limit and flag any omitted values."""
        for index, value in enumerate(islice(values, count + 1)):
            if not self.within(index < count):
                break
            yield value

    def state(self, path, default=True, directory=False):
        """File facts are absent (False), possible (None), readable (True) or 'changed'."""
        path = path.casefold()
        if (path, directory) in self.files:
            return self.files[path, directory]
        if not self.subtrees and not self.patterns:
            return default if self.files_known else None
        parent, name = ntpath.split(path)
        if any(fnmatchcase(name, mask) for mask in self.patterns.get(parent, ())):
            return None
        while parent != path:
            if parent in self.subtrees:
                return self.subtrees[parent]
            path, parent = parent, ntpath.dirname(parent)
        return default if self.files_known else None

    def affect(self, path, state=None, tree=False, directory=False, data=None):
        """Invalidate only the names a mutation can reach."""
        if self.active:
            effect = (path.casefold() if path else None, tree, directory)
            if self.job_files is not None:
                self.job_files[effect] = path, state, data
            else:
                for _, pending in self.pending_jobs:
                    if effect in pending:
                        pending[effect] = path, None, None
                        state = None
        if not path:
            self.files.clear()
            self.subtrees.clear()
            self.patterns.clear()
            self.readonly.clear()
            self.files_known = False
            return
        key = path.casefold()
        pattern = "*" in key or "?" in key
        if (tree or pattern) and not self.spend(len(self.files) + len(self.subtrees) + len(self.patterns)):
            return
        if tree:
            prefix = key.rstrip("\\") + "\\"
            for facts in (self.files, self.subtrees, self.patterns, self.readonly):
                for name in list(facts):
                    if (name[0] if isinstance(name, tuple) else name).startswith(prefix):
                        if facts is self.readonly and state is not False:
                            facts[name] = None
                        else:
                            del facts[name]
            self.files[key, True] = self.subtrees[key] = state
        elif pattern:
            parent, mask = ntpath.split(key)
            mask = "*" if mask == "*.*" else mask
            masks = self.patterns.setdefault(parent, set())
            masks.add(mask)
            if len(masks) > MAX_MENTIONS:
                self.patterns[parent] = {"*"}
                mask = "*"
            for name, directory in list(self.files):
                folder, base = ntpath.split(name)
                if folder == parent and fnmatchcase(base, mask):
                    del self.files[name, directory]
        else:
            self.files[key, directory] = state
            if not directory and state is False:
                self.readonly.pop(key, None)

    @contextmanager
    def shadow_files(self):
        facts = self.files.copy(), self.subtrees.copy(), {path: masks.copy() for path, masks in self.patterns.items()}, self.files_known
        readonly = self.readonly.copy()
        try:
            yield
        finally:
            self.files, self.subtrees, self.patterns, self.files_known = facts
            self.readonly = readonly

    @contextmanager
    def forecasting(self, scheduled, later=True):
        if not scheduled or not self.active:
            yield
            return
        shells = self.shells
        with self.shadow_files():
            self.active = False
            if later:
                self.shells = ()  # Windows starts these with an environment of its own.
            try:
                yield
            finally:
                self.active, self.shells = True, shells

    @contextmanager
    def background_job(self, identity):
        changes, outer = {}, self.job_files
        readonly = self.readonly.copy()
        with self.shadow_files():
            self.job_files = changes
            try:
                yield
            finally:
                self.job_files = outer
                uncertain = [path for path, value in self.readonly.items() if readonly.get(path, False) is not value]
        self.readonly.update(dict.fromkeys(uncertain))
        for effect, (path, _, _) in changes.items():
            _, tree, directory = effect
            if any(effect in pending for _, pending in self.pending_jobs):
                changes[effect] = path, None, None
            self.affect(path, None, tree, directory)
        if outer is None and self.active:
            self.pending_jobs.append((identity, changes))

    def wait_for_jobs(self, query):
        if not self.active or self.job_files is not None or not self.pending_jobs:
            return
        if query == "start-job" or not query and len(self.pending_jobs) == 1:
            jobs = [self.pending_jobs.pop()]
        else:
            jobs, remaining = [], []
            for job in self.pending_jobs:
                (jobs if query == "get-job" or query in job[0] else remaining).append(job)
            self.pending_jobs = remaining
        for _, changes in jobs:
            for (_, tree, directory), (path, state, data) in changes.items():
                if data is not None:
                    written = self.write(path, data)
                    state = True if written else None
                self.affect(path, state, tree, directory)

    def doubt_paths(self, operands, cwd):
        looked = 0
        for at, operand in enumerate(operands):
            if not isinstance(operand, str) or re.search(r'[<>|\r\n]|://', operand):
                continue
            looked += 1
            if looked > MAX_MENTIONS:  # Words are no paths. Of more paths than these, any file can be the one that changes.
                if at < 4096 and not re.search(r"[\\/*?]", operand):
                    continue
                self.affect(None)
                break
            operand = re.sub(r"%[\w()]+%", lambda match: self.expand(match[0]), operand)
            path = shell_path(operand, cwd)
            if path:
                parts = path.casefold().split("\\")
                prefix = next((index for index, part in enumerate(parts[:-1]) if re.search(r"[?*]", part)), None)
                if prefix is not None:
                    root = "\\".join(parts[:prefix])
                    if ntpath.splitdrive(root)[1] == "":
                        root += "\\"
                    entries = chain(self.tree(root), self.files.copy())
                    for name, directory in entries:
                        pieces = name.casefold().split("\\")
                        if len(parts) == len(pieces) and all(fnmatchcase(piece, "*" if mask == "*.*" else mask)
                                                            for piece, mask in zip(pieces, parts)):
                            self.affect(name, tree=directory)
                    continue
                folder = self.state(path, self.directory(path), directory=True) is True
                if folder or self.state(path, self.exists(path)) is True or re.search(r"[.\\/*?]", operand):
                    self.affect(path, tree=folder or operand.endswith(("\\", "/")))

    def unknown_command(self, command, cwd, pipeline=""):
        match = PS_TOKEN.match(command)
        head = match[0] if match else ""
        name = _stem(_ps_value(head))
        tail = command[len(head):]
        if (name in READ_COMMANDS | RUNNERS | SHELLS | {"reg"} or PS_READS.fullmatch(name)
                or name == "fsutil" and re.match(r"\s+dirty\s+query(?:\s|$)", tail, re.I)):
            return
        text = tail + " " + pipeline
        self.doubt_paths((_ps_value(re.sub(r"^[-/][\w-]+[:=]", "", token)) for token in PS_TOKEN.findall(text)
                          if not re.fullmatch(r"[-/][\w-]+", token)), cwd)


class _Unknown(Exception):
    """An expression that the model cannot work out."""


class _Output:
    def __init__(self, limit, target=None, append=False, doubtful=False):
        self.data = bytearray()
        self.limit = limit
        self.target, self.append, self.doubtful = target, append, doubtful
        self.flushed = False

    def add(self, data):
        if self.data is not None:
            if data is None or len(self.data) + len(data) > self.limit:
                self.data = None
            else:
                self.data.extend(data)


def _text(value):
    if isinstance(value, (str, int)):
        return str(value)
    raise _Unknown


def _ps_join_flag(name, given):
    """Whether what stands behind this parameter of Join-Path is no part of the path. None when it has no such parameter. given: a colon stands behind it."""
    options = [option for option in ("path", "childpath", "additionalchildpath", "resolve", "credential") if option.startswith(name)]
    if not options:
        name = PS_COMMON_ALIASES.get(name, name)
        options = [option for option in (*PS_COMMON, *PS_COMMON_SWITCHES) if option.startswith(name)]
    if len(options) != 1 and name not in options:
        return None
    name = name if name in options else options[0]
    return bool(given) if name in ("resolve", *PS_COMMON_SWITCHES) else name not in ("path", "childpath", "additionalchildpath")


class _Unordered(list):
    """The keys or values of a table that has no order of its own. What depends on their order cannot be told."""


class _Several(list):
    """Items of which some or all can be missing, or of which there can be more."""
    known, maybe = False, True


def _joined(values, separator=""):
    if isinstance(values, _Unordered):
        raise _Unknown
    values = [_text(value) for value in values]
    if sum(map(len, values)) + len(separator) * max(0, len(values) - 1) > MAX_VALUE:
        raise _Unknown
    return separator.join(values)


def _path(parts):
    if len(_joined(parts, "\\")) > MAX_SCRIPT:  # Far longer than any path.
        raise _Unknown
    return ntpath.join(*map(_text, parts))


def _replaced(value, old, new, flags=0, count=0):
    """Replace a literal without building an oversized value."""
    if not old:
        return value
    pattern = re.compile(re.escape(old), flags)
    hits = sum(1 for _ in islice(pattern.finditer(value), count or None))
    if len(value) + hits * (len(new) - len(old)) > MAX_VALUE:
        return None
    return pattern.sub(lambda _: new, value, count)


PATTERN_PART = re.compile(r"(\\.|\[\^?\]?(?:\\.|[^\]\\])*\]|\((?:\?(?:<\w+>|<?[=!]|:|[imsnx]+\)))?|[)|^$]|.)([*+?]|\{\d*,?\d*\})?\??", re.S)


def _reads_alike(pattern, text):
    """Whether .NET and Python agree on every character here: on what a blank, a letter or the same letter in capitals is."""
    odd = {char for char in pattern + text if char > "\x7f" or "\x1c" <= char <= "\x1f"}
    if odd & set("\u0130\u0131\u017f\u212a"):
        return False
    if re.search(r"\\[sS]", pattern) and odd & set("\x1c\x1d\x1e\x1f"):
        return False
    return not re.search(r"\\[wWbB]", pattern) or all(
        char.isalnum() == (unicodedata.category(char)[0] == "L" or unicodedata.category(char) == "Nd")
        and unicodedata.category(char) not in ("Mn", "Mc", "Pc") and char not in "\u200c\u200d" for char in odd)


def _regex(pattern, text, world):
    """A pattern of .NET as one of Python. None when it is not understood or could take very long on this text."""
    # A repeated group can backtrack without end. .NET numbers named groups after the others, and has parts that Python lacks.
    if len(pattern) > 200 or re.search(r"\)[*+{]|\(\?[^:=!<ims]|\\[ZGpPk]|\{,|-\[", pattern) or (
            re.search(r"\(\?<\w", pattern) and re.search(r"(?<!\\)\((?!\?)", pattern)) or not _reads_alike(pattern, text):
        return None
    # The most steps that a failed search can take: from each place where it can begin, every way to share out the text.
    steps, parts = 2 ** (pattern.count("|") + pattern.count(")?")), PATTERN_PART.findall(pattern)
    # Where it can begin: everywhere, unless its first part has to be there.
    first = len(text) + 1 if re.search(r"\(\?<?!|\||\)\?|\(\?\w*m", pattern) else None
    try:
        for at, (part, many) in enumerate(parts):
            plain = part[0] not in "(|)^$"
            if first is None and (plain or part == "^"):
                needed = many[:1] not in ("*", "?") and not re.match(r"\{0*[,}]", many)
                first = len(text) + 1 if not needed else 1 if part == "^" else sum(1 for _ in re.finditer(part, text, re.I | re.S))
            if plain and many and at < len(parts) - 1:
                low, _, high = many.strip("{}").partition(",")
                if many in ("*", "+") or many.endswith(",}"):
                    line = "(?i)" if part == "." and not re.search(r"\(\?\w*s", pattern) else "(?is)"
                    steps *= 1 + max((len(run[0]) for run in re.finditer(f"{line}(?:{part})+", text)), default=0)
                elif many == "?" or high:
                    steps *= 2 if many == "?" else max(1, int(high) - int(low or 0) + 1)
        steps *= first or 1
        if steps > MAX_STEPS or steps > world.work >> 1 or not world.spend(steps >> 2):  # Always leaves work for what follows.
            return None
        return re.compile(re.sub(r"\(\?<(?![=!])", "(?P<", pattern))
    except (re.error, OverflowError, ValueError):
        return None


def _substituted(pattern, template, value, flags, world):
    """-replace with a general pattern, where "$1" and "${name}" stand for what the groups found."""
    found = _regex(pattern, value, world)
    if found is None:
        return None
    found = re.compile(found.pattern, flags)
    size = [len(value)]

    def put(match):
        def part(token):
            name = token[1].strip("{}")
            if name in ("$", "&"):
                return "$" if name == "$" else match[0]
            try:
                return match[int(name) if name.isdigit() else name] or ""
            except (IndexError, KeyError):
                return token[0]

        text = re.sub(r"\$(\$|&|\d+|\{\w+\})", part, template)
        size[0] += len(text) - len(match[0])
        if size[0] > MAX_VALUE:
            raise _Unknown
        return text

    return found.sub(put, value)


def _shaped(value, shape):
    """A number in one of the plain formats, such as x2 or D4."""
    if not isinstance(value, int) or not re.fullmatch(r"[xXdD]\d?", shape):
        raise _Unknown
    return format(value, f"0{shape[1:] or 1}{'d' if shape[0] in 'dD' else shape[0]}")


# Options of curl and wget that take a value: those that name the file for the answer or its folder, those with data to send, and others.
FETCH_LETTERS = {"curl": ("o", "dFT", "ACDEHKPQXYbcehmrtuwxyz"), "wget": ("O", "", "ABDIQRTUXaeilotw")}
FETCH_FILE = {"output", "output-document"}
FETCH_FOLDER = {"output-dir", "directory-prefix"}
FETCH_DATA = set("data data-raw data-binary data-ascii data-urlencode json form form-string upload-file post-data post-file body-data "
                 "body-file".split())
FETCH_OTHER = set("""abstract-unix-socket alt-svc append-output aws-sigv4 cacert capath cert cert-type ciphers config connect-timeout connect-to
cookie cookie-jar crlfile curves delegation dns-interface dns-ipv4-addr dns-ipv6-addr dns-servers doh-url dump-header egd-file engine
execute expect100-timeout ftp-account ftp-method ftp-port ftp-user ftp-password happy-eyeballs-timeout-ms header hostpubmd5 hsts
http-password http-user interface keepalive-time key key-type krb level limit-rate load-cookies local-port login-options mail-from mail-rcpt
max-filesize max-redirect max-redirs max-time method netrc-file noproxy oauth2-bearer output-file parallel-max pass password pinnedpubkey
preproxy proto proto-default proto-redir proxy proxy-cacert proxy-capath proxy-cert proxy-ciphers proxy-header proxy-key proxy-pass
proxy-password proxy-user pubkey quote random-file range rate referer reject request request-target resolve retry retry-delay retry-max-time
save-cookies service-name socks4 socks4a socks5 socks5-hostname speed-limit speed-time stderr telnet-option time-cond timeout tls-max
tls13-ciphers trace trace-ascii tries unix-socket url-query user user-agent variable wait write-out""".split())
ADDRESS = re.compile(r"(?i)(?:https?|ftp)://\S+")


def fetches(tool, args):
    """What a program of Windows fetches or sends: (kind, address, file or None, data) for each step."""
    low = [arg.casefold().lstrip("-/") for arg in args]
    if tool == "bitsadmin":  # Each address comes with its own file.
        kind = "send" if "upload" in low else "download"
        return [(kind, url, target, "") for url, target in zip(args, args[1:]) if ADDRESS.match(url)]
    if tool == "certutil":
        at = next((at for at, arg in enumerate(args) if ADDRESS.match(arg)), None)
        if at is None or "delete" in low or not {"urlcache", "verifyctl"} & set(low):
            return []
        return [("download", args[at], next((arg for arg in args[at + 1:] if arg[:1] not in "-/"), None), "")]
    into, sends, others = FETCH_LETTERS[tool]
    outputs, data, words, folder, pending = [], [], [], "", None

    def given(kind, value):
        nonlocal folder
        if kind == "file":
            outputs.append(value)
        elif kind == "data":
            data.append(value)
        elif kind == "folder":
            folder = value

    for arg in args:
        if pending:
            given(pending, arg)
            pending = None
        elif arg.startswith("--"):
            name, equals, value = arg[2:].partition("=")
            kind = ("file" if name in FETCH_FILE else "folder" if name in FETCH_FOLDER else "data" if name in FETCH_DATA
                    else "other" if name in FETCH_OTHER else None)
            if name == "remote-name":
                outputs.append(None)
            elif kind and equals:
                given(kind, value)
            else:
                pending = kind
        elif arg.startswith("-") and len(arg) > 1:
            for at, sign in enumerate(arg[1:], 2):
                kind = ("file" if sign in into else "data" if sign in sends else "folder" if sign == "P" and tool == "wget"
                        else "other" if sign in others else None)
                if sign == "O" and tool == "curl":
                    outputs.append(None)
                elif sign == "n" and tool == "wget":  # "-nc" and its like are one option.
                    break
                elif kind:
                    if arg[at:]:
                        given(kind, arg[at:])
                    else:
                        pending = kind
                    break
        else:
            words.append(arg)
    urls = [match[0] for word in words if (match := ADDRESS.search(word))]
    # An address without a protocol is still an address.
    urls = urls or [word for word in words if re.fullmatch(r"[\w-]+(?:\.[\w-]+)+(?::\d+)?/\S*", word)]
    found = []
    for at, url in enumerate(urls[:16]):
        target = outputs[at] if at < len(outputs) else None if tool == "wget" else ""
        if target is None:  # The name at the end of the address.
            target = url.split("?")[0].rstrip("/").rpartition("/")[2]
        target = target if target not in ("", "-", "nul", "NUL") else None
        if data:
            found.append(("send", url, None, " ".join(data)))
        if target or not data:
            found.append(("download" if target else "request", url, ntpath.join(folder, target) if target else None, ""))
    return found


def _type_named(value):
    """A type of .NET that a script takes by its name, as in "ScriptBlock" -as [type]."""
    if not isinstance(value, str) or not re.fullmatch(r"(?i)[a-z][\w.]*(?:\[\])?", value):
        raise _Unknown
    return "type", re.sub(r"^(?:system\.)?(?:management\.automation\.)?", "", value.casefold())


class _Char(str):
    """One character of a text. PowerShell counts with its number, while a text of one digit stands for that digit."""


class _GuessChar(_Char):
    """One that rests on the stand-in machine."""


def _numbered(value):
    """What arithmetic makes of a value: the number of a character, or a text that is a written number."""
    if isinstance(value, str) and not isinstance(value, _Char) and re.fullmatch(r"\s*(?:-?\d{1,9}|0[xX][\da-fA-F]{1,7})\s*", value, re.ASCII):
        return int(value, 16 if "x" in value.casefold() else 10)
    return _counted(value)


def _ranks(values):
    """Values that Python sorts as PowerShell sorts these. None when that depends on the language of Windows, or mixes kinds."""
    if values and all(type(value) is int for value in values):
        return list(values)
    if not all(isinstance(value, str) for value in values):
        return None
    signs = {char for value in values for char in value if not (char.isascii() and char.isalnum())}
    if len(signs) > 1 or not signs <= set(" ._/\\:,;!?@#%&"):
        return None
    return [re.sub(r"[^a-z0-9]", " ", value.casefold()) for value in values]


def _byte_array(items):
    """The bytes that a list stands for. Its texts have to be numbers, such as '97' or '0x61'."""
    return bytearray([_numbered(item) if isinstance(item, str) else item for item in items] if isinstance(items, list) else items)


def _counted(value):
    return ord(value) if isinstance(value, _Char) else value


MAX_NUMBER = 96  # Bits of the largest whole number that is kept, which is as much as a Decimal of .NET holds.


SEQUENCES = (list, bytes, bytearray, range)
# Commands whose answer the reader works out as the value of a group.
PS_GIVING = re.compile(r"(?i)(?:get-(?:content|command|alias|variable|wmiobject|random|item)|new-(?:object|guid|temporaryfile)|split-path"
                       r"|convertto-securestring|g(?:c|cm|al|v|wmi|i))(?![\w-])")
COMPARISON = re.compile(r"-([ci]?)(eq|ne|[lg][te]|(?:not)?(?:like|contains|in))")
PS_SIZES = {"kb": 1 << 10, "mb": 1 << 20, "gb": 1 << 30}


class _Value:
    """One expression of a script, read as the text, number or list that it stands for. None is an object the model does
    not know, and _Unknown says that the whole cannot be told. Length, nesting and work are bounded."""

    def __init__(self, text, kind, shell):
        before = shell.world.cuts
        size = getattr(shell, "ps_size", MAX_SCRIPT)
        shell.world.within(len(text) <= size)
        self.text, self.kind, self.shell = text[:size], kind, shell
        self.tokens = list(islice(EXPRESSION[kind].finditer(self.text), MAX_TOKENS + 1))
        if not shell.world.within(len(self.tokens) <= MAX_TOKENS):
            self.tokens.pop()
        self.complete = shell.world.cuts == before
        self.at = self.depth = 0
        self.commas = False  # Whether a comma makes a list here, as in a group.
        self.counted = {}  # What "$i++" made of the variables on the way.
        self.work = 4 * MAX_TOKENS
        self.guesses = 0  # How many values on the way were random or only true for the stand-in machine.

    def made(self, value):
        """Every value that is read or built comes through here, which bounds its length and the memory of all together."""
        size = len(value) if isinstance(value, (str, bytes, bytearray, list, range)) else 1
        if type(value) is int and value.bit_length() > MAX_NUMBER:
            raise _Unknown
        if not self.shell.world.within(size <= getattr(self.shell, "ps_size", MAX_SCRIPT)) or not self.shell.world.spend(size):
            raise _Unknown
        return value

    def peek(self):
        return self.tokens[self.at][0] if self.at < len(self.tokens) else ""

    def take(self, expected=None):
        token = self.peek()
        if not token or expected and token.casefold() != expected:
            raise _Unknown
        self.at += 1
        return token

    def accept(self, expected):
        found = self.peek().casefold() == expected
        self.at += found
        return found

    def expression(self):
        value = self.choice()
        if self.kind == ".ps1" and self.peek() == "?":  # "$test ? $yes : $no" of PowerShell 7.
            if not isinstance(value, (str, int)):
                raise _Unknown
            self.take()
            found = self.shell.names.get("$matches")
            yes = self.expression()
            self.take(":")
            if value:
                found = self.shell.names.get("$matches")
            no = self.expression()
            if value and "$matches" in self.shell.names:  # Only one of the two is run.
                self.shell.names["$matches"] = found
            value = yes if value else no
        return value

    def choice(self):
        guesses, value = self.guesses, self.concatenation()
        if self.peek().casefold() == "-as" and (kind := "".join(match[0] for match in self.tokens[self.at + 1:self.at + 4]).casefold()) in (
                "[char]", "[int]", "[byte]", "[string]"):
            self.at += 4
            value = self.known(self.shell.ps_cast(kind, value))
        if self.peek().casefold() == "-as" and [match[0].casefold() for match in self.tokens[self.at + 1:self.at + 4]] == ["[", "type", "]"]:
            self.at += 4
            return _type_named(value)
        while (op := self.peek().casefold()) in ("-join", "-replace", "-split", "-ireplace", "-creplace", "-isplit", "-csplit"):
            self.take()
            flags = 0 if op.startswith("-c") else re.I
            op = "-" + op[2:] if op[1] in "ic" else op
            if op == "-join":
                value = _joined(value if isinstance(value, (list, bytes, bytearray, range)) else [value],
                                _text(self.concatenation()))
                continue
            given = self.concatenation()  # In a group the operands behind the first comma come with it.
            given = given if self.commas and isinstance(given, list) else [given]
            while self.accept(","):
                given.append(self.concatenation())
            old = _text(given[0])
            if op == "-split":
                if isinstance(value, list) and len(given) == 1 and not isinstance(value, _Unordered):  # Each text of the list is cut.
                    pattern = _regex(old, "".join(map(_text, value)), self.shell.world)
                    if pattern is None:
                        raise _Unknown
                    value = self.made([part for text in value for part in re.split(pattern.pattern, _text(text), flags=flags)])
                    if not self.shell.world.within(len(value) <= MAX_TOKENS):
                        raise _Unknown
                    continue
                if not isinstance(value, str) or not old:
                    raise _Unknown
                count = given[1] if len(given) > 1 else 0
                if type(count) is not int or count < 0 or len(given) > 2:
                    raise _Unknown
                if old in ("(..)", "(.{2})") and not count:  # Cuts a hex text into its pairs.
                    value = re.split("(..)", value[:MAX_SCRIPT // 4])
                    continue
                if old == r"\s+":
                    pattern = old
                elif re.fullmatch(r"(?:[\w #@!~,;:=%&'/\x22-]|\\[.\[\]()+*?{}|^$\\])+", old):
                    pattern = old
                else:
                    pattern = _regex(old, value, self.shell.world)
                    if pattern is None or not self.shell.world.spend(len(value) >> 4):
                        raise _Unknown
                    pattern = pattern.pattern
                parts = re.split(pattern, value, maxsplit=min(count - 1, MAX_TOKENS) if count > 1 else MAX_TOKENS, flags=flags)
                value = [value] if count == 1 else parts
                if not self.shell.world.within(len(value) <= MAX_TOKENS):
                    raise _Unknown
                continue
            if len(given) > 2:
                raise _Unknown
            new = _text(given[1]) if len(given) > 1 else ""
            shape = re.fullmatch(r"((?:[\w #@!~,;:=%&'/-]|\\[.\[\]()+*?{}|^$\\])+)(\.\*\$?)?", old)
            if "$" in new or isinstance(value, list) or not shape or shape[2] and new or not _reads_alike(old, _text(value)):
                if isinstance(value, _Unordered):
                    raise _Unknown
                texts = value if isinstance(value, list) else [value]
                results = []
                for text in texts:
                    text = _text(text)
                    if not self.shell.world.spend(len(text) >> 4):
                        raise _Unknown
                    results.append(_substituted(old, new, text, flags, self.shell.world))
                    if results[-1] is None:
                        raise _Unknown
                value = results if isinstance(value, list) else results[0]
                continue
            plain = re.sub(r"\\(.)", r"\1", shape[1])
            value = (re.sub(re.escape(plain) + shape[2], "", _text(value), flags=flags) if shape[2]
                     else _replaced(_text(value), plain, new, flags))
        op = self.peek().casefold()
        if op in ("-is", "-isnot"):
            self.take()
            value = self.is_kind(value) == (op == "-is")
        elif compare := COMPARISON.fullmatch(op):
            null = [self.tokens[self.at - 1][0].casefold() == "$null", False]
            self.take()
            at, other = self.at, self.concatenation()
            null[1] = self.tokens[at][0].casefold() == "$null" and self.at == at + 1
            if self.guesses > guesses:
                # Only that there is such a text at all is certain.
                if compare[2] not in ("eq", "ne") or not (self.shell.world.chance(value) and other == "" or self.shell.world.chance(other) and value == ""):
                    raise _Unknown
                self.guesses = guesses
            value = self.compared(compare[1] == "c", compare[2], value, other, null)
        elif matching := re.fullmatch(r"-([ci]?)(not)?match", op) if self.kind == ".ps1" else None:
            self.take()
            texts, pattern = value if isinstance(value, list) else [_text(value)], _text(self.concatenation())
            fits = []
            for text in texts:
                found = _regex(pattern, _text(text), self.shell.world)
                if found is None or self.guesses > guesses or not self.shell.world.spend(len(text) >> 4):
                    raise _Unknown
                found = re.compile(found.pattern, 0 if matching[1] == "c" else re.I).search(text)
                if bool(found) != bool(matching[2]):
                    fits.append(text)
            if isinstance(value, list):  # A list gives back its fitting items.
                value = _Unordered(fits) if isinstance(value, _Unordered) else fits
            else:
                if found:
                    self.shell.ps_matched(found)
                value = bool(fits)
        bitwise = {"-bxor": int.__xor__, "-band": int.__and__, "-bor": int.__or__,
                   "-shl": self.shifted, "-shr": lambda a, b: a >> (b & 31)}
        while (op := self.peek().casefold()) in bitwise:
            self.take()
            value, other = _numbered(value), _numbered(self.concatenation())
            if type(value) is not int or type(other) is not int:
                raise _Unknown
            value = bitwise[op](value, other)
        return self.made(value)

    def shifted(self, value, count):
        """What -shl makes of a number of 32 bits. A longer one keeps the bits that this one loses, so then it cannot be told."""
        result = ((value << (count & 31)) + (1 << 31) & 0xffffffff) - (1 << 31)
        if value << (count & 63) == result:
            return result
        if self.shell.ps_long is None:  # Whether the script has longer numbers at all.
            code = getattr(self.shell, "ps_code", None) or self.text
            self.shell.ps_long = re.search(r"(?i)\[(?:system\.)?(?:u?(?:long|int64)|uint32)\]|\d+l\b|to(?:uint32|u?int64)", code) is not None
        if self.shell.ps_long or value.bit_length() > 31:
            raise _Unknown
        return result

    def is_kind(self, value):
        """Whether a value is of the type in brackets behind -is."""
        names = []
        self.take("[")
        while (token := self.take()) != "]" or names[-1:] == ["["]:
            names.append(token.casefold())
        kind = "".join(names).removeprefix("system.")
        found = {bool: "bool", int: "int", str: "string", _Char: "char", list: "array", range: "array", bytes: "array", bytearray: "array"}.get(type(value))
        kind = {"int32": "int", "boolean": "bool", "object[]": "array"}.get(kind, kind)
        if found is None or value == "" or kind not in ("bool", "int", "string", "char", "array", "hashtable", "scriptblock"):
            raise _Unknown
        return found == kind

    def compared(self, exact, op, value, other, null=(False, False)):
        """An operator that compares. A list on the left gives back its fitting items. null says which side is written as $null."""
        turned = op.startswith("not")
        op = op.removeprefix("not")
        if op in ("in", "contains"):
            value, other = (other, value) if op == "in" else (value, other)
            found = [self.alike(exact, item, other) for item in (value if isinstance(value, SEQUENCES) else [value])]
            if None in found and True not in found:
                raise _Unknown
            return (True in found) != turned
        if isinstance(value, SEQUENCES):
            if null[1] and not value:  # An empty list, or nothing at all.
                raise _Unknown
            if getattr(value, "maybe", False):
                raise _Unknown
            fits = [item for item in value if self.compared(exact, "not" * turned + op, item, other, (False, null[1]))]
            return _Unordered(fits) if isinstance(value, _Unordered) else fits
        if op == "like":
            pattern = _text(other)
            if re.search(r"[\[\x60]", pattern) or len(pattern) > 200 or pattern.count("*") > 8 or not self.shell.world.spend(len(_text(value))):
                raise _Unknown
            value, pattern = (_text(value), pattern) if exact else (_text(value).casefold(), pattern.casefold())
            return fnmatchcase(value, pattern) != turned
        if op in ("eq", "ne"):
            if getattr(value, "maybe", False) or getattr(other, "maybe", False):
                raise _Unknown
            alike = (False if null[1] and (type(value) is not str or value) or null[0] and (type(other) is not str or other)
                     else self.alike(exact, value, other))
            if alike is None:
                raise _Unknown
            return alike == (op == "eq")
        if type(value) is str and type(other) is int and not value and other <= 0 or type(value) is bool or type(other) is bool:
            raise _Unknown
        if type(value) is int:  # What stands on the left decides how the two are compared.
            other = _numbered(other)
            if type(other) is not int:
                raise _Unknown
        else:
            value, other = _text(value), _text(other)
            ranks = (0, 0) if value.casefold() == other.casefold() else _ranks([value, other])
            if exact or ranks is None:
                raise _Unknown
            value, other = ranks
        return {"lt": value < other, "le": value <= other, "gt": value > other, "ge": value >= other}[op]

    @staticmethod
    def alike(exact, value, other):
        """What "value -eq other" gives. None when that cannot be told."""
        if not isinstance(value, (str, int)) or not isinstance(other, (str, int)):
            return None
        if type(value) is bool:
            return value == (other != "" if isinstance(other, str) else other != 0)
        if type(value) is int:
            if other == "":
                return False if value else None  # An empty text counts as 0, and nothing does not.
            other = _numbered(other)
            return value == other if isinstance(other, int) else None if re.search(r"\d", other) else False  # Such as '5.0'.
        value, other = str(value), str(other)
        if exact or value.casefold() != other.casefold():
            return value == other
        return True if value.lower() == other.lower() else None  # Whether "ß" is "ss" depends on the version.

    def concatenation(self):
        value = self.product()
        while self.peek() in ("+", "-"):
            sign, other = self.take(), self.product()
            if sign == "-" or isinstance(value, _Char) and type(other) is int:
                value, other = _numbered(value), _numbered(other)
            if type(value) is int and isinstance(other, str):  # What stands on the left decides: a number is added to.
                other = _numbered(other)
            if sign == "+" and isinstance(value, (list, bytes, bytearray, range)):
                suffix = other if isinstance(other, (list, bytes, bytearray, range)) else [other]
                if isinstance(value, _Unordered) or isinstance(other, _Unordered):
                    raise _Unknown
                if not self.shell.world.within(len(value) + len(suffix) <= MAX_SCRIPT):
                    raise _Unknown
                value = [*value, *suffix]
            elif sign in ("+", "-") and type(value) is int and type(other) is int:
                value = value + other if sign == "+" else value - other
            elif sign == "+" and isinstance(value, str):
                value = _joined((value, _joined(other, self.between()) if isinstance(other, SEQUENCES) else other))
            else:
                raise _Unknown
            self.made(value)
        return value

    def product(self):
        value = self.formatted()
        while self.peek() in ("*", "/", "%"):
            op, other = self.take(), self.formatted()
            value = self.multiplied(op, value, other)
        return value

    @staticmethod
    def multiplied(op, value, other):
        """The product, quotient or rest of two values. "*" also repeats a text or a list."""
        if op == "*" and isinstance(value, (list, str)) and not isinstance(value, (_Char, _Unordered)):
            other = _numbered(other)
            if type(other) is not int or not 0 <= other * len(value) <= MAX_VALUE:
                raise _Unknown
            return value * other
        value, other = _numbered(value), _numbered(other)
        if type(value) is not int or type(other) is not int or op != "*" and not other or op == "/" and value % other:
            raise _Unknown  # A quotient that is no whole number is a Double.
        value = value * other if op == "*" else value // other if op == "/" else abs(value) % abs(other) * (1 if value >= 0 else -1)
        if abs(value) >= 1 << 63:
            raise _Unknown
        return value

    def formatted(self):
        value = self.span()
        if self.accept("-f"):
            items = [self.span()]
            while self.accept(","):
                items.append(self.span())
            value = self.format(value, items[0] if len(items) == 1 and type(items[0]) is list else items)
        return value

    def item(self):
        """A term, or in a group the list that commas make of several. A comma binds before any operator."""
        values = [] if self.commas and self.accept(",") else None  # ",x" is a list of one.
        value = self.term()
        if values is not None:
            if self.peek() == ",":
                raise _Unknown
            return [value]
        if not self.commas or self.peek() != ",":
            return value
        values = [value]
        while self.accept(","):
            values.append(self.term())
        return self.made(values)

    def span(self):
        value = self.item()
        if self.accept(".."):
            value, end = _counted(value), _counted(self.item())
            if type(value) is not int or type(end) is not int or not self.shell.world.within(abs(end - value) < MAX_SCRIPT):
                raise _Unknown
            step = 1 if end >= value else -1
            return range(value, end + step, step)
        return value

    @staticmethod
    def format(template, items):
        parts = re.split(r"(\{\{|\}\}|\{\d{1,3}(?::[xXdD]\d?)?\})", _text(template))
        if any("{" in part or "}" in part for part in parts[::2]):
            raise _Unknown

        def item(part):
            number, _, shape = part[1:-1].partition(":")
            return _shaped(items[int(number)], shape) if shape else items[int(number)]
        parts[1::2] = [part[0] if part in ("{{", "}}") else item(part) for part in parts[1::2]]
        return _joined(parts)

    def term(self):
        self.depth += 1
        self.work -= 1
        if not self.shell.world.within(self.depth <= MAX_NESTING and self.work >= 0):
            raise _Unknown
        value, chain = self.primary()
        while True:
            if (type(value) is not list or self.peek() not in ("[", ".") or self.tokens[self.at + 1:] and self.tokens[self.at + 1][0].casefold() == "contains"
                    ) and self.shell.world.chance(value):
                self.guesses += 1
                value = int(value) if type(value) is _Guess else value
            if self.peek() != "[":  # One element of a long list costs no more than the element.
                self.made(value)
            if self.peek() == "::" and isinstance(value, tuple) and value[:1] == ("type",):  # $t::New() of a type in a variable.
                value, chain = self.static_member(value[1]), ""
                continue
            if self.accept("."):
                name = self.take()
                name = _text(self.variable(name)) if name[0] == "$" and len(name) > 1 else name  # "$map.$key".
                if name == "(":  # A member whose name is worked out, as in "".("ins" + "ert").
                    self.at -= 1
                    name = _text(self.listed("(", ")")[0])
                    if isinstance(value, str) and name.casefold() == "insert" and self.peek() != "(":
                        value = "string Insert(int startIndex, string value)"
                        continue
                value = (self.method(value, chain, name.casefold(), self.listed("(", ")")) if self.peek() == "("
                         else self.member(value, chain, name))
                chain = f"{chain}.{name}"
            elif self.peek() == "[" and isinstance(value, (str, list, bytes, bytearray, range, dict)):
                index = self.listed("[", "]")
                if not isinstance(value, dict):  # A number that was written as a text counts too.
                    index = [int(item) if isinstance(item, str) and re.fullmatch(r"\d{1,6}", item) else item for item in index]
                if isinstance(value, dict):
                    if len(index) != 1 or not isinstance(index[0], (str, int)):
                        raise _Unknown
                    value = value.at(index[0]) if hasattr(value, "at") else value.get(str(index[0]).casefold())
                elif isinstance(value, _Unordered):
                    raise _Unknown
                elif len(index) != 1 or isinstance(index[0], range):
                    indexes = index[0] if len(index) == 1 else index
                    if not all(type(item) is int for item in indexes):
                        raise _Unknown
                    # PowerShell leaves out the places that are not there, as in $s[$s.Length..0].
                    value = [value[i] for i in indexes if -len(value) <= i < len(value)]
                elif self.kind == ".ps1" and type(index[0]) is int and not -len(value) <= index[0] < len(value):
                    value = ""  # PowerShell gives $null for a place that is not there.
                else:
                    value = _Char(value[index[0]]) if isinstance(value, str) and self.kind == ".ps1" else value[index[0]]
            else:
                self.depth -= 1
                return value

    def listed(self, opening, closing):
        """The arguments of a method or the places in brackets, which commas separate."""
        self.take(opening)
        values, (commas, self.commas) = [], (self.commas, False)
        while not self.accept(closing):
            if values:
                self.take(",")
            values.append(self.expression())
        self.commas = commas
        return values

    def group(self):
        """The value in parentheses, an empty list when nothing stands there."""
        self.take("(")
        commas, self.commas = self.commas, self.kind == ".ps1"
        value = [] if self.peek() == ")" else self.expression()
        self.take(")")
        self.commas = commas
        return value

    def primary(self):
        """The value that a term begins with, and the name it goes by."""
        token = self.take()
        word = token.casefold()
        if token[0] in "'\"" or token.startswith(("@'", '@"')):
            return self.literal(token), ""
        if token.isdigit() or word.startswith("0x"):
            number = int(token, 16 if word.startswith("0x") else 10) if len(token) <= 20 else 1 << 64
            if self.peek().casefold() in PS_SIZES and self.tokens[self.at].start() == self.tokens[self.at - 1].end():
                number *= PS_SIZES[self.take().casefold()]
            if number >= 1 << 63 or word.startswith("0x") and number >= 1 << 31:
                raise _Unknown
            return number, ""
        if token == "+" and self.peek() == "$" and [match[0] for match in self.tokens[self.at + 1:self.at + 3]] == ["(", ")"]:
            self.at += 3
            return 0, ""
        if word == "-bnot":
            value = self.term()
            if type(value) is not int:
                raise _Unknown
            return ~value, ""
        if token == "-" and self.count(self.at - 1) is None:
            value = self.term()
            if type(value) is not int:
                raise _Unknown
            return -value, ""
        sub = token == "@" or token == "$" and self.peek() == "("
        if token == "$" and sub:
            token = self.take()
        if token in ("(", "@"):
            alone = [match[0] for match in self.tokens[self.at + (token == "@"):self.at + 4 + (token == "@")]]
            if sub and len(alone) == 4 and alone[3] == ")" and self.count(self.at + 1 + (token == "@")):  # "$($i++)" gives back nothing.
                self.at += 1 + (token == "@")
                self.count_on(self.tokens[self.at - 1][0].casefold(), self.at, False)
                self.take(")")
                return ([] if token == "@" else ""), ""
            if sub and self.count(at := self.at + (token == "@")) and [match[0][:1] for match in self.tokens[at + 2:at + 4]] == ["$", ")"]:
                self.at = at + 4  # Nor does "$(++$i)".
                self.count_on(self.tokens[at + 2][0].casefold(), at, True)
                self.at += 1
                return ([] if token == "@" else ""), ""
            if token == "(":
                value = self.command_group()
                if value is not None:
                    return value, ""
            self.at -= token == "("
            value = self.group()
            if token == "@":
                value = value if isinstance(value, _Unordered) else list(value) if isinstance(value, SEQUENCES) else [value]
            return value, ""
        if token == "[":
            return self.static(), ""
        if word == "-join":
            value = self.term()
            return _joined(value if isinstance(value, (list, bytes, bytearray, range)) else [value]), ""
        if word == "-split":
            text = _text(self.term()).strip()  # Often the bytes of a payload.
            if not self.shell.world.spend(len(text) >> 2):
                raise _Unknown
            return re.split(r"\s+", text, maxsplit=MAX_SCRIPT), ""
        if word == "join-path":
            return self.join_path(), ""
        if token[0] == "$":
            return self.variable(token) if self.count(self.at) is None else self.count_on(word, self.at, False), word
        if token in "+-" and self.count(self.at - 1) and self.tokens[self.at + 1][0][0] == "$":
            name = self.tokens[self.at + 1][0].casefold()
            return self.count_on(name, self.at - 1, True), name
        raise _Unknown

    def count(self, at):
        """What a "++" or "--" adds that stands here in one piece. None when there is none."""
        signs = [match[0] for match in self.tokens[at:at + 2]]
        return {"+": 1, "-": -1}[signs[0]] if signs in (["+", "+"], ["-", "-"]) and self.text[self.tokens[at].start() + 1] == signs[0] else None

    def count_on(self, name, at, before):
        """The value of "$i++" or "++$i". The variable itself changes when its statement is done, as this can be read again."""
        value, step = self.counted.get(name, self.shell.names.get(name)), self.count(at)
        if type(value) is not int or not re.fullmatch(r"\$\w+", name):
            raise _Unknown
        self.at = at + 3 if before else at + 2
        self.counted[name] = value + step
        return value + step if before else value

    def command_group(self):
        """The value of a group after its "(" that holds a command, a pipeline or a long list of numbers.
        None for a plain expression."""
        start = self.tokens[self.at - 1].end()
        word = re.compile(r"\s*([\w-]+|%)(?=\s|$|\))").match(self.text, start)
        word = word[1].casefold() if word else ""
        command = PS_GIVING.match(word) is not None
        if setting := PS_SETS_BETWEEN.match(self.text, start):  # It gives nothing back, and holds for what follows.
            self.shell.ps_between = setting[1][1:-1]
            while self.at < len(self.tokens) and self.tokens[self.at].start() < setting.end():
                self.at += 1
            return ""
        numbers = PS_NUMBERS.match(self.text, start)
        # "$( )" around a loop or a choice stands for what its statements give back.
        statements = (self.text[start - 2:start - 1] == "$"
                      and re.compile(r"(?i)\s*(?:for|foreach|if|while|do|switch)\s*[({]").match(self.text, start) is not None)
        # A block that is called right where its value is used, as in (&{param($x) $x}("a")).
        statements = statements or re.compile(r"\s*[&.]\s*\{").match(self.text, start) is not None
        if block := re.compile(r"\s*[&.]\s*(\$\w+)(?=[\s)])").match(self.text, start):  # Or one that a variable holds.
            held = self.shell.names.get(block[1].casefold())
            statements = isinstance(held, tuple) and held[:1] == ("scriptblock",)
        if not (command or numbers or statements or word in self.shell.functions or "|" in self.text):
            return None
        if not self.shell.world.spend(len(self.text) - start):
            raise _Unknown
        inside, tail = _group(self.text[start - 1:], "(", ")")
        end = len(self.text) - len(tail)
        if numbers and self.text[numbers.end():].lstrip()[:1] == ")":
            value = [int(item, 0) for item in numbers[0].split(",")]
        elif command or statements or word in self.shell.functions or any(before == "|" for before, _ in _statements(inside, ".ps1")):
            value = self.shell.ps_assigned(inside, self.depth) if command else self.shell.ps_value_of(inside)
            if value is None and word == "new-object" and "|" in inside:
                value = self.shell.ps_value_of(inside)
            if value is None:
                raise _Unknown
        else:
            return None
        while self.at < len(self.tokens) and self.tokens[self.at].start() < end:
            self.at += 1
        return value

    def literal(self, token):
        here = token.startswith(("@'", '@"'))
        quote = token[1] if here else token[0]
        if here:
            if not token.endswith("\n" + quote + "@"):
                raise _Unknown
            body = token.partition("\n")[2][:-2].removesuffix("\n").removesuffix("\r")
        elif len(token) < 2 or token[-1] != quote:
            raise _Unknown
        else:
            body = token[1:-1]
        if quote == "'":
            return body if here else body.replace("''", "'")
        escapes = r"\x60." if here else r'\x60.|""'
        body = re.sub(r"(?<!\x60)\$\(\s*@\{\s*\}\s*\)", "System.Collections.Hashtable", body).replace("$?", "True")
        parts = _text_parts(body, escapes)
        if any("$(" in part for part in parts[::2]):
            raise _Unknown
        size, most = 0, getattr(self.shell, "ps_size", MAX_SCRIPT)
        for index in range(1, len(parts), 2):
            part = parts[index]
            if not self.shell.world.within(size <= most):  # One that grows with each round would use up the work of all that follows.
                raise _Unknown
            if part[0] == "$":
                reader = _Value(part, self.kind, self.shell)
                # A variable alone takes little. An expression may take half of what is left.
                reader.counted = self.counted
                reader.depth, reader.work = self.depth + 1, self.work // 2 if part.startswith("$(") else self.work
                if not reader.complete:
                    raise _Unknown
                value = reader.expression()
                if reader.at != len(reader.tokens):
                    raise _Unknown
                parts[index] = _text(value) if not isinstance(value, list) else _joined(value, self.between())
                size += len(parts[index])
                self.work, self.guesses = reader.work, self.guesses + reader.guesses
            else:
                parts[index] = {"0": "\0", "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
                                "v": "\v"}.get(part[1], part[1])
        return _joined(parts)

    def between(self):
        """What stands between the items of a list that becomes a text."""
        if self.shell.ps_between is not None:
            return self.shell.ps_between
        return _text(self.known(self.shell.names.get("$ofs", " ")))

    def variable(self, token):
        name = token[1:].strip("{}")
        if name.casefold().startswith("env:"):
            names = self.shell.ps_names(name.casefold())
            key = "$" + name.casefold()
            return self.environment(name[4:]) if key not in names else self.known(names[key])
        name = name.casefold()
        if name.startswith("function:"):
            body, _, params = [*self.known(self.shell.functions.get(name[9:])), ""][:3]
            return "scriptblock", f"param{params} {body}" if params else body
        if "$" + name in self.counted:
            return self.counted["$" + name]
        if name == "pshome":
            return self.known(self.shell.ps_home)
        if name == "pscommandpath" and self.shell.path:
            return self.shell.path
        if name == "psscriptroot" and self.shell.path:
            return ntpath.dirname(self.shell.path)
        if name == "pwd" and self.shell.cwd:
            return self.shell.cwd
        if name.startswith("using:"):
            return self.known(self.shell.names.get("$" + name))
        automatic = {"null": "", "true": True, "false": False, "args": None if type(self.shell.arguments) is _Open else list(self.shell.arguments),
                     "myinvocation": ("invocation",), "executioncontext": ("execution-context",),
                     # Obfuscators take the letters of iex from these.
                     "shellid": "Microsoft.PowerShell", "verbosepreference": "SilentlyContinue"}
        automatic = {**automatic, **{key: self.shell.names["$" + key] for key in ("shellid", "verbosepreference")
                                     if "$" + key in self.shell.names}}
        name, names = "_" if name == "psitem" else name, self.shell.ps_names(name)
        value = automatic.get(name, names.get("$" + name.split(":")[-1]))
        return "" if value is None and self.shell.ps_is_null(name, names) else self.known(value)

    @staticmethod
    def known(value):
        if value is None:
            raise _Unknown
        return value

    def environment(self, name):
        value = self.shell.expand(f"%{name}%")
        if value == f"%{name}%":
            raise _Unknown
        return value

    def join_path(self):
        """Join-Path takes words as a command does, up to the end of the group."""
        rest = self.text[self.tokens[self.at - 1].end():]
        if not self.shell.world.spend(len(rest)):
            raise _Unknown
        inside, _ = _group("(" + rest, "(", ")")
        rest = inside or rest
        end = self.tokens[self.at - 1].end() + len(rest)
        while self.at < len(self.tokens) and self.tokens[self.at].start() < end:
            self.at += 1
        words, left, extra = [], rest.strip(), False
        while left:
            if left.startswith(("(", "$(")):
                group, left = _group(left.lstrip("$"), "(", ")")
                value = _value(f"({group})", ".ps1", self.shell)
            elif member := re.match(r"\$\w+(?:\.\w+)+(?=[\s,]|$)", left):
                value = _value(member[0], ".ps1", self.shell)
                left = left[member.end():]
            elif not extra and (flag := re.match(r"-([a-z]\w*)(:?)\s*", left, re.I)):
                if (extra := _ps_join_flag(flag[1].casefold(), flag[2])) is None:
                    raise _Unknown
                left = left[flag.end():]
                continue
            elif token := PS_TOKEN.match(left):
                left = left[token.end():]
                value = _ps_value(self.shell.ps_expand(token[0]))
                value = None if "$" in value else value
            else:
                raise _Unknown
            if not extra:
                if value is None:
                    raise _Unknown
                words.append(_text(value))
            extra = False
            left = left.lstrip(", \t\r\n")
        if len(words) < 2:
            raise _Unknown
        return _path(words)

    def static(self):
        """[Type]::Member, or a cast such as [char]97."""
        names = []
        while (token := self.take()) != "]" and len(names) < 12:
            names.append(token.casefold())
        if token != "]":
            raise _Unknown
        kind = "".join(names).removeprefix("system.")
        if kind.endswith("[") and self.peek() == "]":
            self.take("]")
            kind = kind[:-1] + "[]"
        if kind in ("char", "string", "byte", "int", "int32", "long", "int64", "char[]", "byte[]", "wmiclass", "uri", "type",
                    "io.memorystream") and self.peek() != "::":
            # [byte][char] and [int][char] give the number of the character.
            coded = (kind in ("byte", "int", "int32", "long", "int64") and self.peek() == "["
                     and [match[0].casefold() for match in self.tokens[self.at + 1:self.at + 3]] == ["char", "]"])
            value = self.term()
            if coded and isinstance(value, str) and len(value) == 1:
                value = ord(value)
            if kind in ("byte", "int", "int32", "long", "int64"):
                value = _numbered(value)
            if kind == "uri":
                return _text(value)
            if kind == "type":
                return _type_named(value)
            if kind == "io.memorystream":
                return self.known(self.shell.ps_construct(kind, [value]))
            if kind == "wmiclass":
                if isinstance(value, str) and re.fullmatch(r"(?i)(?:(?:\\\\[.\w]+\\)?root\\cimv2:)?win32_process", value):
                    return ("win32-process",)
                raise _Unknown
            if kind == "byte[]":
                if isinstance(value, bytearray):  # It is one already, so it stays the same array.
                    return value
                return _byte_array(value if isinstance(value, (list, bytes, range)) else [value])
            if kind == "char[]":
                items = value if isinstance(value, (str, list, bytes, bytearray, range)) else [value]
                return [_Char(self.character(item)) for item in items]
            if kind == "char":
                return _Char(self.character(value))
            if kind == "string":
                return _joined(value, self.between()) if isinstance(value, list) else _text(value)
            number = int(value) if isinstance(value, (int, str)) and len(str(value)) <= 20 else None
            if number is None or not (0 <= number <= 255 if kind == "byte" else number.bit_length() < (64 if kind in ("long", "int64") else 32)):
                raise _Unknown
            return number
        if kind in ("type[]", "object[]") and self.peek() != "::":
            return self.term()
        return self.static_member(kind)

    def static_member(self, kind):
        """What stands behind "::" of a type."""
        guesses = self.guesses
        self.take("::")
        member = self.take()
        if member[0] in "$'\"(":  # "::$name" takes the name from a variable, "::('na' + 'me')" from an expression.
            self.at -= member == "("
            member = _text(self.variable(member) if member[0] == "$" else self.group() if member == "(" else self.literal(member))
            if [match[0].casefold() for match in self.tokens[self.at:self.at + 3]] == [".", "invoke", "("]:
                self.at += 2
        member = member.casefold()
        arguments = self.listed("(", ")") if self.peek() == "(" else None
        if kind == "text.encoding":
            if arguments is None and member in ("utf8", "unicode", "bigendianunicode", "ascii", "default"):
                codec = {"unicode": "utf-16le", "bigendianunicode": "utf-16be", "ascii": "ascii",
                         "default": self.shell.ps_default_encoding}.get(member, "utf-8")
                return ("encoding", self.known(codec))
            if member == "getencoding" and arguments is not None and len(arguments) == 1:
                codecs = {65001: "utf-8", 1200: "utf-16le", 1201: "utf-16be", 20127: "ascii", 1252: "cp1252",
                          28591: "latin-1", "utf-8": "utf-8", "utf-16": "utf-16le", "utf-16be": "utf-16be",
                          "us-ascii": "ascii", "windows-1252": "cp1252", "iso-8859-1": "latin-1"}
                key = arguments[0].casefold() if isinstance(arguments[0], str) else arguments[0]
                return ("encoding", self.known(codecs.get(key)))
        if arguments is None:
            return self.known(self.shell.ps_static(kind, member, arguments))
        if kind == "io.path" and member == "combine" and arguments:
            return _path(arguments)
        if kind == "io.path" and member == "gettemppath":
            return self.environment("TEMP") + "\\"
        if kind == "environment" and member == "getenvironmentvariable":
            return self.environment(_text(arguments[0]))
        if kind == "convert" and member == "frombase64string" and len(arguments) == 1:
            return base64.b64decode(_text(arguments[0]).translate({ord(c): None for c in " \t\r\n"}), validate=True)
        if kind == "convert" and member == "fromhexstring" and len(arguments) == 1:
            text = _text(arguments[0])
            if not re.fullmatch(r"[\da-fA-F]*", text, re.ASCII):
                raise _Unknown
            return bytes.fromhex(text)
        if kind == "convert" and member in ("tobyte", "toint16", "toint32") and len(arguments) in (1, 2):
            value = _text(arguments[0] if len(arguments) > 1 else _counted(arguments[0]))
            base = arguments[1] if len(arguments) > 1 else 10
            if base not in (2, 8, 10, 16) or len(value) > 40 or "_" in value or base != 10 and value.startswith("-"):
                raise _Unknown
            number = int(value, base)
            bits = 16 if member == "toint16" else 32
            if base != 10 and member != "tobyte" and 1 << bits - 1 <= number < 1 << bits:
                number -= 1 << bits
            if not (0 <= number <= 255 if member == "tobyte" else -(1 << bits - 1) <= number < 1 << bits - 1):
                raise _Unknown
            return number
        if (kind, member) in (("uri", "unescapedatastring"), ("net.webutility", "urldecode"), ("web.httputility", "urldecode")) and len(arguments) == 1:
            return unquote(_text(arguments[0]).replace("+", "+" if kind == "uri" else " "), errors="strict")
        if kind == "string" and member in ("isnullorempty", "isnullorwhitespace") and len(arguments) == 1:
            if getattr(arguments[0], "maybe", False):
                raise _Unknown
            text = _text(arguments[0])
            self.guesses = guesses if text.strip() else self.guesses
            return not (text.strip() if member.endswith("space") else text)
        if kind == "string" and member in ("join", "concat", "format"):
            if member == "concat":
                return _joined(arguments[0] if len(arguments) == 1 and isinstance(arguments[0], list) else arguments)
            if member == "format":
                items = arguments[1] if len(arguments) == 2 and isinstance(arguments[1], list) else arguments[1:]
                return self.format(arguments[0], items)
            items = arguments[1] if len(arguments) == 2 and isinstance(arguments[1], list) else arguments[1:]
            return _joined(items, _text(arguments[0]))
        return self.known(self.shell.ps_static(kind, member, arguments))

    @staticmethod
    def character(value):
        if isinstance(value, str) and len(value) == 1 and ord(value) <= 0xffff:
            return value
        if isinstance(value, int) and type(value) is not bool and 0 <= value <= 0xffff:
            return chr(value)
        raise _Unknown

    def member(self, value, chain, name):
        word = name.casefold()
        if word == "currentdirectory" and self.shell.cwd:
            return self.shell.cwd
        if word in ("path", "fullname") and isinstance(value, str):
            return value
        if word == "guid" and self.shell.world.chance(value):
            return value
        return self.known(self.shell.ps_member(value, chain, word))

    def method(self, value, chain, name, arguments):
        if name == "expandenvironmentstrings":
            parts = re.split(r"(%[\w()]+%)", _text(arguments[0]))
            parts[1::2] = map(self.shell.expand, parts[1::2])
            return _joined(parts)
        if name == "getspecialfolder" and arguments == [2]:
            return self.shell.expand("%TEMP%")
        if name == "getparentfoldername":
            return ntpath.dirname(_text(arguments[0]))
        if name == "buildpath":
            return _path(arguments[:2])
        if name in ("indexof", "lastindexof") and isinstance(value, str) and len(arguments) == 1:
            found = _text(arguments[0])
            return value.find(found) if name == "indexof" else value.rfind(found)
        if name == "tochararray" and isinstance(value, str) and not arguments:
            return list(map(_Char, value))
        if name in ("startswith", "endswith", "contains") and isinstance(value, str) and 1 <= len(arguments) <= 2:
            fold = str(arguments[1]).casefold() if len(arguments) > 1 else "ordinal"
            if fold not in ("ordinal", "currentculture", "invariantculture", "ordinalignorecase", "currentcultureignorecase", "invariantcultureignorecase"):
                raise _Unknown
            text, part = value, _text(arguments[0])
            text, part = (text.casefold(), part.casefold()) if fold.endswith("ignorecase") else (text, part)
            return text.startswith(part) if name == "startswith" else text.endswith(part) if name == "endswith" else part in text
        if name == "contains" and isinstance(value, list) and len(arguments) == 1 and None not in value:
            return any(type(item) is type(arguments[0]) and item == arguments[0] for item in value)
        if name in ("padleft", "padright") and isinstance(value, str) and 1 <= len(arguments) <= 2 and type(arguments[0]) is int:
            sign = _text(arguments[1]) if len(arguments) > 1 else " "
            if not 0 <= arguments[0] <= MAX_SCRIPT or len(sign) != 1:
                raise _Unknown
            return value.rjust(arguments[0], sign) if name == "padleft" else value.ljust(arguments[0], sign)
        if name in ("substring", "remove", "insert") and isinstance(value, str):
            if not 1 <= len(arguments) <= 2 or type(arguments[0]) is not int:
                raise _Unknown
            start = arguments[0]
            if not 0 <= start <= len(value):
                raise _Unknown
            if name == "insert":
                return _joined((value[:start], arguments[1], value[start:]))
            size = arguments[1] if len(arguments) == 2 else len(value) - start
            if type(size) is not int or not 0 <= size <= len(value) - start:
                raise _Unknown
            return value[start:start + size] if name == "substring" else value[:start] + value[start + size:]
        if isinstance(value, tuple) and len(value) == 2 and value[0] == "encoding":
            if name == "getstring" and len(arguments) in (1, 3) and isinstance(arguments[0], (bytes, bytearray, list)):
                data = bytes(arguments[0])
                if len(arguments) == 3:
                    start, size = arguments[1:]
                    if type(start) is not int or type(size) is not int or start < 0 or size < 0 or start + size > len(data):
                        raise _Unknown
                    data = data[start:start + size]
                text = data.decode(value[1], "replace")
                return text.replace("\ufffd", "?") if value[1] == "ascii" else text
            if name == "getbytes" and len(arguments) == 1 and isinstance(arguments[0], str):
                return arguments[0].encode(value[1], "replace")
        if isinstance(value, _Unordered) and name != "contains":
            raise _Unknown
        if isinstance(value, list) and name in ("join", "reverse"):
            return value[::-1] if name == "reverse" else _joined(value, _text(arguments[0]) if arguments else ",")
        if name == "tostring" and isinstance(value, int) and not isinstance(value, bool) and len(arguments) <= 1:
            return _shaped(value, _text(arguments[0]) if arguments else "d")
        if isinstance(value, str):
            if name == "replace":
                old, new = map(_text, arguments)
                return _replaced(value, old, new)
            if name == "split":
                # Windows PowerShell cuts at each of the letters. A number behind them limits the parts.
                count = arguments.pop() if len(arguments) > 1 and type(arguments[-1]) is int else 0
                drop = len(arguments) > 1 and str(arguments[-1]).casefold() == "removeemptyentries"
                if len(arguments) > 1 and (drop or str(arguments[-1]).casefold() == "none"):
                    arguments.pop()
                    count = arguments.pop() if len(arguments) > 1 and type(arguments[-1]) is int else count
                signs = [_text(sign) for given in arguments for sign in (given if isinstance(given, list) else [given])]
                if not all(signs) or count < 0 or len(signs) > 1 and max(map(len, signs)) > 1 or drop and count > 1:
                    raise _Unknown
                parts = re.split("[" + re.escape("".join(signs)) + "]" if signs else r"\s", value, maxsplit=count - 1 if count > 1 else MAX_TOKENS)
                parts = [value] if count == 1 else [part for part in parts if part] if drop else parts
                if not self.shell.world.within(len(parts) <= MAX_TOKENS):
                    raise _Unknown
                return parts
            if name in ("tolower", "tolowercase", "toupper", "touppercase", "tolowerinvariant", "toupperinvariant"):
                made = value.upper() if "upper" in name else value.lower()
                if len(made) != len(value) or not value.isascii() and set(value) & set("\u0130\u0131\u017f\u212a"):
                    # .NET changes each letter by itself, and leaves one alone that would become two.
                    made = "".join(new if len(new := char.upper() if "upper" in name else char.lower()) == 1 else char for char in value)
                return made
            if name == "tostring" and len(arguments) == 1 and self.shell.world.chance(value):
                shape = _text(arguments[0]).casefold()
                if shape in ("n", "d", "b", "p") and len(value) == 36:
                    value = {"n": value.replace("-", ""), "d": value, "b": "{" + value + "}", "p": "(" + value + ")"}[shape]
                    self.shell.world.drawn.add(value)
                    return value
            if name in ("trim", "trimstart", "trimend") and len(arguments) <= 1:
                signs = "".join(map(_text, arguments[0] if isinstance(arguments[0], list) else arguments)) if arguments else None
                return {"trim": value.strip, "trimstart": value.lstrip, "trimend": value.rstrip}[name](signs)
            if name == "tostring":
                return str(value)
        return self.known(self.shell.ps_method(value, chain, name, arguments))


def _value(text, kind, shell):
    """What an expression stands for, or None when that cannot be told."""
    if not text.strip():
        return ""
    between = shell.ps_between
    try:
        reader = _Value(text.strip(), kind, shell)
        if not reader.complete:
            return None
        value = reader.expression()
        return None if reader.at != len(reader.tokens) else shell.world.resting(value) if reader.guesses else value
    except (_Unknown, IndexError, TypeError, ValueError, OverflowError, RecursionError):  # A list can hold itself.
        return None
    finally:
        shell.ps_between = between


def _commas(text, kind):
    """The parts of a list that top-level commas separate. The end of the statement or of an outer group ends it."""
    depth, start = 0, 0
    for match in re.finditer(r"[()\[\]{},;]", _script_code(text, kind, mask_strings=True)):
        if match[0] in "([{":
            depth += 1
        elif match[0] in ")]}" and depth:
            depth -= 1
        elif not depth and match[0] != ",":
            yield text[start:match.start()]
            return
        elif not depth:
            yield text[start:match.start()]
            start = match.end()
    yield text[start:]


def _call_values(text, kind, shell):
    """The values that a method or procedure is given, with or without parentheses of its own."""
    text = text.strip()
    if text.startswith("("):
        inside, rest = _group(text, "(", ")", kind)
        if not rest.lstrip().startswith(("&", "+", ".", ",")):
            text = inside
    return [_value(part, kind, shell) for part in shell.world.limit(_commas(text, kind), MAX_SCRIPT_STARTS)]


def _method_command(method, values):
    """The command line that a start method runs, given its first value is known."""
    command = values[0]
    if method in ("shellexecute", "start"):
        command = '"' + command.strip('"') + '"'
        if len(values) > 1 and values[1]:
            command += " " + (" ".join(map(str, values[1])) if isinstance(values[1], list) else str(values[1]))
    return command


def _unknown_start(command):
    """A start whose program cannot be told. It goes on with $ in front, so that it is reported as not followed."""
    program = split_command_line(command)[0]
    return command if re.match(r"\$\w|@\w", program) else "$unknown " + command


def _changed(value, change):
    """%NAME:~start,length% and %NAME:old=new%."""
    if change is None:
        return value
    if cut := re.fullmatch(r"~\s*(-?\d{1,5})(?:\s*,\s*(-?\d{1,5}))?", change):
        start = int(cut[1])
        value = value[max(0, len(value) + start) if start < 0 else start:]
        return value if cut[2] is None else value[:int(cut[2])]
    old, separator, new = change.partition("=")
    if not separator or not old:
        return None
    if old.startswith("*"):
        found = value.casefold().find(old[1:].casefold())
        return value if found < 0 else (new + value[found + len(old) - 1:])[:MAX_COMMAND_LINE]
    return _replaced(value, old, new, re.I)


def _launcher(line):
    """The program of a command that runs what its arguments name, and where those begin. None for another program."""
    head = re.match(r'\s*(?:"[^"]*"|\S+)', line)
    return head if head and _stem(head[0].strip()) in RUNNERS | SHELLS else None


def _unread_target(line):
    """Whether what a launcher runs stayed an expression: its first argument that is no option."""
    head = _launcher(line)
    if not head:
        return False
    rest = POWERSHELL_VALUES.sub("", line[head.end():])
    target = next((word for word in rest.split() if word[0] not in "/-"), "")
    return bool(re.match(r"""["']?(?:\$[\w({:]|@[\w({]|\()""", target))


def _script_string(data):
    raw = bytes(data[:MAX_SCRIPT])
    return raw.decode("utf-16" if raw[:2] in UTF16_BOM else "utf-8-sig", "replace")


def _script_code(text, kind, mask_strings=False):
    """Blank comments and optionally literals without moving positions or line breaks."""
    # One long statement is looked at many times over, so what became of the long ones is kept.
    return (_masked_long if len(text) > 4096 else _masked)(text, kind, mask_strings)


def _masked(text, kind, mask_strings):
    if kind == ".ps1" and "\r" in text:
        text = re.sub(r"\r(?!\n)", "\n", text)  # It ends a line by itself too.
    if kind == ".ps1" and not text.isascii():  # Each character gets one in its place, so positions stay.
        def plain(match):
            if match["kept"]:
                return match[0]
            if match["dash"]:
                return "-"
            quote, inside = ("'", match["single"]) if match["single"] is not None else ('"', match["double"])
            return quote + re.sub("(?:['\u2018-\u201b]{2})" if quote == "'" else "\x60.|[\"\u201c-\u201e]{2}",
                                  lambda pair: pair[0] if pair[0][0] == "\x60" else quote * 2, inside, flags=re.S) + quote
        text = PS_TYPOGRAPHY.sub(plain, text)

    def mask(match):
        return re.sub(r"[^\r\n]", " ", match[0]) if mask_strings or match.lastindex else match[0]
    return SCRIPT_LEX[kind].sub(mask, text)


_masked_long = lru_cache(maxsize=32)(_masked)


class Shell:
    """Bounded interpretation of local shell control flow. An unmodeled result is unknown."""

    ps_long = None
    ps_between = None  # What an expression of PowerShell set $OFS to on its way.

    def __init__(self, world, path="", arguments=(), cwd="", delayed=False, doubtful=False):
        self.world, self.expand = world, world.expand
        self.path, self.arguments = path, arguments
        self.doubtful = doubtful
        # Location and its stack, variables and their scopes, file facts, last status and cmd options.
        self.cwd, self.locations = cwd, []
        self.names, self.names_known = {}, True
        self.owners = {}  # Fields by object name.
        self.wmi = False  # Whether the script names the WMI class whose Create method starts programs.
        self.scopes, self.scope_base, self.delayed = [], 0, delayed
        self.status, self.ok = 0, True  # ERRORLEVEL, and what && and || go by.
        self.functions = {}
        self.steps = MAX_SCRIPT_LINES
        self.level = 0  # How many shells this one runs inside.
        self.waits_for = self.returned = None  # The batch file or cmd.exe that this shell runs now, and the shell that read it.
        self.ended, self.called = None, False  # How this shell came to its end, and whether CALL runs what it starts now.
        self.left = False  # Whether another batch file has taken the place of this one. None is a maybe.
        self.output = None  # Output for a file or pipe.

    @staticmethod
    def environment_name(key):
        """The environment variable that is kept under this key: a batch file's as it is, one of PowerShell after $env:."""
        key = key if isinstance(key, str) else "$"
        return key[5:] if key.startswith("$env:") else "" if key.startswith("$") else key

    def variable(self, name):
        """What the script made of a variable of the environment. None is a value that cannot be told."""
        name = name.casefold()
        value = self.names.get("$env:" + name, self.names.get(name, MISSING))
        if value is MISSING or isinstance(value, str) and len(value) <= MAX_VARIABLE and not re.search(r"%[^%]+%|\$unknown", value):
            return value
        return None

    def step(self, text):
        """Count one more statement. False when the script has had its share."""
        self.steps -= 1
        return self.world.within(self.steps >= 0) and self.world.spend(len(text) + 16)

    def result(self, success, doubtful=False):
        """Note how a built-in ended. One that the model cannot judge is taken to succeed for &&, as it ordinarily does,
        so that what follows is not hidden. ERRORLEVEL and || stay open then."""
        self.status = None if doubtful or success is None else int(not success)
        self.ok = None if doubtful else "assumed" if success is None else success

    def exists(self, path, directory=False):
        path = shell_path(path, self.cwd) if path is not None else None
        if path is None:
            return None
        if not directory and ("*" in path or "?" in path):
            matches = self.glob(path)
            return None if matches is None else bool(matches)
        state = self.world.state(path, "disk", directory)
        if not directory and state == "disk":
            state = self.world.state(path, "disk", True)
        return ((self.world.directory if directory else self.world.exists)(path) if state == "disk"
                else None if state is None else bool(state))

    def parent(self, path):
        folder = ntpath.dirname(path)
        default = folder.casefold() == (self.cwd or "").casefold() or self.world.directory(folder) or None
        return self.world.state(folder, default, directory=True)

    def glob(self, path, deleting=False, directories=False):
        absolute = shell_path(path, self.cwd)
        if absolute is None or not self.world.files_known or not self.world.spend(len(self.world.files)):
            return None
        matches = self.world.glob(absolute)
        pattern = ntpath.basename(absolute.casefold())
        if pattern == "*.*":
            pattern = "*"
        folder = ntpath.dirname(absolute.casefold())
        if directories and matches is not None:
            matches += tuple(name for name, directory in self.entries(folder) if directory and ntpath.dirname(name.casefold()) == folder
                             and fnmatchcase(ntpath.basename(name).casefold(), pattern))
        # Add what the script made since then and leave out what it deleted.
        changed = {name: there for (name, directory), there in self.world.files.items()
                   if (directories or not directory) and ntpath.dirname(name) == folder
                   and fnmatchcase(ntpath.basename(name), pattern)}
        if matches is not None:
            seen = {item.strip('"').casefold(): item for item in matches}
            facts = {name: self.world.state(name, directory=directories and self.exists(name, directory=True) is True) for name in seen}
            if (None in changed.values() or None in facts.values()) and not deleting:
                return None
            kept = tuple(item for name, item in seen.items() if facts[name] is not False)
            matches = kept + tuple(f'"{name}"' if " " in name else name for name, there in changed.items()
                                   if name not in seen and there is not False)
        if not ntpath.dirname(path.strip('"')) and matches is not None:
            return tuple(f'"{base}"' if " " in base else base for base in (ntpath.basename(item.strip('"')) for item in matches))
        return matches

    def read_file(self, path):
        path = shell_path(path, self.cwd) if path is not None else None
        return self.world.read(path) if path and self.world.state(path) is True else None

    def write_file(self, path, chunks, doubtful, append=False):
        """Set the overlay even if the file's bytes cannot be saved."""
        world = self.world
        if path and path.strip('"').startswith("\\\\"):
            return None
        doubtful = doubtful or self.doubtful or not world.active
        absolute = shell_path(path, self.cwd) if path is not None else None
        if not absolute or "*" in absolute or "?" in absolute:
            folder = shell_path(ntpath.dirname(path.strip('"')), self.cwd) if path else None
            if absolute or folder:
                world.affect(absolute or folder, tree=not absolute)
            return None
        path = absolute
        parent = self.parent(path)
        readonly = world.readonly.get(path.casefold(), False)
        if parent is False or readonly is True or self.exists(path, directory=True) is True or not world.may_write(path):
            return False
        doubtful = doubtful or readonly is None
        state = None
        if parent and not doubtful:
            state = "changed"
            if append:
                old = b"" if self.exists(path) is False else world.read(path) if world.state(path) is True else None
                chunks = chain((old,), chunks)
            parts, size = [], 0
            for chunk in chunks:
                if chunk is None:
                    break
                size += len(chunk)
                if size > min(MAX_FILE, world.write_room):
                    break
                parts.append(chunk)
            else:
                data = b"".join(parts)
                if world.job_files is not None:
                    world.write_room -= size
                    world.affect(path, "changed", data=data)
                    return None
                written = world.write(path, data)
                if written is False:
                    return False
                world.write_room -= size
                if written:
                    state = True
        world.affect(path, state)
        return True if state is not None else None

    def mkdir(self, path, doubtful, force=False):
        path = shell_path(path, self.cwd) if path else None
        if not path:
            return None
        if self.exists(path, directory=True) is True or path == self.cwd:
            return force
        missing = []
        while self.exists(path, directory=True) is not True and path != self.cwd:
            if self.exists(path) is True:
                return False
            missing.append(path.casefold())
            parent = ntpath.dirname(path)
            if parent == path:
                return None
            path = parent
        state = None if doubtful or self.doubtful or not self.world.active else True
        for folder in reversed(missing):
            self.world.affect(folder, state, directory=True)
        return state

    def change_files(self, verb, paths, doubtful, *, wildcard=True, folder=True, replace=True, join=False, ascii_copy=None,
                     directories=False, recurse=False, xcopy=False):
        """Apply copy, move, rename or delete after the language has bound its operands."""
        doubtful = doubtful or not self.world.active
        if len(paths) < (1 if verb == "delete" else 2):
            return False
        sources, target = (paths, None) if verb == "delete" else (paths[:-1], paths[-1])
        absolute, unknown = [], False
        guard = doubtful or self.doubtful
        for source in sources:
            path = shell_path(source, self.cwd) if isinstance(source, str) else None
            if verb == "delete" and isinstance(source, str) and source.strip('"').startswith("\\\\"):
                continue
            if path and ("*" in path or "?" in path):
                if wildcard and recurse and (xcopy or verb == "delete"):
                    root, mask = ntpath.split(path)
                    if xcopy:
                        destination = shell_path(target, self.cwd)
                        return self.transfer_tree(verb, root, destination, guard, True, "*" if mask == "*.*" else mask)
                    items = (child for child, directory in self.entries(root)
                             if not directory and fnmatchcase(ntpath.basename(child).casefold(), mask.casefold()))
                else:
                    items = self.glob(path, deleting=verb == "delete", directories=directories and not xcopy) if wildcard else ()
                unknown |= items is None
                if verb == "delete" and items is None:
                    self.world.affect(path)
                absolute.extend(item.strip('"') for item in items or ())
            elif path:
                absolute.append(path)
            else:
                unknown = True
                if verb == "delete":
                    parent = shell_path(ntpath.dirname(source.strip('"')), self.cwd) if isinstance(source, str) else None
                    self.world.affect(parent, tree=bool(parent))
        if not self.world.spend(sum(len(path) + 16 for path in absolute)):
            return None
        if verb == "delete":
            failed = False
            for path in absolute:
                if self.exists(path, directory=True) is True:
                    if directories:
                        if not recurse and any(self.entries(path)):
                            failed = True
                            continue
                        self.world.affect(path, None if guard else False, tree=True)
                    else:
                        for child, directory in self.entries(path):
                            if not directory and (recurse or ntpath.dirname(child).casefold() == path.casefold()):
                                self.world.affect(child, None if guard else False)
                else:
                    self.world.affect(path, None if guard or self.exists(path) is None else False)
            return False if failed else None if unknown else True
        if not absolute and not unknown:
            return False
        if not isinstance(target, str):
            return self.write_file(None, (), doubtful)
        concatenate = verb == "concat"
        destination = shell_path(target, self.cwd)
        explicit_folder = target.endswith(("\\", "/"))
        to_folder = folder and destination and (explicit_folder or self.exists(destination, directory=True))
        if xcopy and to_folder and not unknown and self.mkdir(destination, guard, force=True) is False:
            return False
        concatenate |= join and not to_folder and len(absolute) > 1
        groups = [absolute] if concatenate or unknown else [[path] for path in absolute]
        if len(groups) > 1 and verb != "rename" and not to_folder:
            return False
        result = []
        for sources in groups:
            source = sources[0] if sources else ""
            path = destination
            if verb == "rename" and source:
                name = target
                if ntpath.dirname(name):
                    result.append(False)
                    continue
                if wildcard and ("*" in name or "?" in name):
                    parts = ntpath.basename(source).split(".", 1)
                    mask = name.split(".", 1)
                    name = ".".join("".join(part[index:] if char == "*" else part[index:index + 1] if char == "?" else char
                                            for index, char in enumerate(pattern))
                                    for pattern, part in zip(mask, (*parts, "")))
                path = shell_path(name, ntpath.dirname(source))
            source_dir = source and self.exists(source, directory=True) is True
            if to_folder and verb != "rename" and not (xcopy and source_dir):
                path = ntpath.join(destination, ntpath.basename(source)) if source and not unknown else None
                if path and concatenate:
                    path = None
                if not path and unknown:
                    self.world.affect(ntpath.join(destination, "*"))
                    return None
            known = [self.exists(item) for item in sources]
            occupied = self.exists(path) if replace is not True else False
            if (False in known or occupied is True and replace is False
                    or not concatenate and source and path and source.casefold() == path.casefold()
                    or not concatenate and len(sources) > 1):
                result.append(False)
                continue
            guard = doubtful or self.doubtful or unknown or None in known or occupied is None or replace is None and occupied is True
            if source_dir:
                result.append(self.transfer_tree(verb, source, path, guard, recurse) if directories else False)
                continue
            chunks = (self.read_file(item) for item in sources)
            if ascii_copy or ascii_copy is None and concatenate:
                chunks = chain((data.split(b"\x1a", 1)[0] if data is not None else None for data in chunks), (b"\x1a",))
            success = self.write_file(path or target, chunks, guard)
            if verb in ("move", "rename") and success is not False:
                for item in sources:
                    self.world.affect(item, False if success and not guard else None)
            result.append(success)
        return None if None in result else all(result)

    def entries(self, root):
        prefix = root.casefold().rstrip("\\") + "\\"
        paths = {(name.casefold(), directory): name for name, directory in self.world.tree(root)}
        if self.world.spend(len(self.world.files)):
            paths.update({(name, directory): name for name, directory in self.world.files if name.startswith(prefix)})
        return ((name, directory) for (key, directory), name in paths.items()
                if self.world.state(key, directory=directory) is not False)

    def transfer_tree(self, verb, source, target, doubtful, recurse, mask="*"):
        if not target or target.casefold() == source.casefold() or target.casefold().startswith(source.casefold().rstrip("\\") + "\\"):
            return False
        if self.parent(target) is not True or doubtful:
            self.world.affect(target, tree=True)
            if verb in ("move", "rename"):
                self.world.affect(source, tree=True)
            return None
        before = self.world.cuts
        entries = sorted(self.world.limit(self.entries(source), MAX_TOKENS)) if recurse or verb != "copy" else ()
        if self.mkdir(target, False, force=verb == "copy") is False:
            return False
        if self.world.cuts != before:
            self.world.affect(target, tree=True)
        certain = self.world.cuts == before
        for name, directory in entries:
            path = ntpath.join(target, ntpath.relpath(name, source))
            if directory:
                self.mkdir(path, False, force=True)
            elif fnmatchcase(ntpath.basename(name).casefold(), mask.casefold()):
                certain &= self.write_file(path, (self.read_file(name),), False) is True
        if verb in ("move", "rename"):
            self.world.affect(source, False if certain else None, tree=True)
        return True if certain else None

    def location(self, path, doubtful, push=False, pop=False):
        target = self.locations[-1] if pop and self.locations else shell_path(path, self.cwd)
        known = (bool(self.locations) if pop else
                 True if target is not None and target == self.cwd else self.exists(target, directory=True))
        self.result(known, doubtful)
        if known is False:
            return
        if pop:
            self.locations.pop()
        elif push:
            self.locations.append(None if doubtful or known is None else self.cwd)
        self.cwd = target if known and not doubtful else None

    def scope(self, names, delayed, cwd):
        self.names, self.delayed, self.cwd = names, delayed, cwd

    def condition(self, expression):
        """Return a known branch, or None when the model lacks its inputs."""
        expression, negated = expression.strip(), False
        depth = 0
        while True:
            outer = re.fullmatch(r"(?:(-not\b|not\b|!)\s*(.+)|\((.*)\))", expression, re.I | re.S)
            if not outer:
                break
            depth += 1
            if not self.world.within(depth <= MAX_NESTING):
                return None
            negated ^= bool(outer[1])
            expression = (outer[2] or outer[3] or "").strip()
        if expression.casefold() in ("$true", "$false"):
            return expression.casefold().endswith("true") != negated
        test = re.fullmatch(r"""(?:Test-Path\s+(?:-LiteralPath\s+|-Path\s+)?|\[(?:System\.)?IO\.File\]::Exists\(\s*)"""
                            r"""("[^"]*"|'[^']*'|[^\s()]+)(?:\s+-PathType\s+(Leaf|Container|Any))?\s*\)?""", expression, re.I)
        if not test:
            return None
        path, kind = test[1].strip('"\''), (test[2] or "").casefold()
        known = self.exists(path)
        if kind == "container" or kind == "leaf" and known:
            folder = self.exists(path, directory=True)
            known = folder if kind == "container" else None if folder is None else not folder
        return None if known is None else known != negated
