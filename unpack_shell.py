"""What scripts of every kind share: the files around them, their variables and their expressions."""

import base64
from contextlib import contextmanager
from fnmatch import fnmatchcase
from functools import lru_cache
from hashlib import shake_128
from itertools import chain, count, islice
import ntpath
import re

from unpack_start import MAX_COMMAND_LINE, MAX_MENTIONS, POWERSHELL_VALUES, PS_HERE, PS_TOKEN, RUNNERS, SHELLS, _ps_value
from unpack_start import _stem, shell_path, split_command_line

MAX_SCRIPT = 256 * 1024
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
# A string of each language. One that nothing closes goes on to the end of its line or text, so that no quote is read twice.
SCRIPT_STRINGS = {".ps1": PS_HERE + r"""|'(?:''|[^'])*'?|"(?:\x60.|""|[^"\x60])*"?""", ".bat": r'"[^"\n]*"?'}
SCRIPT_LEX = {
    ".ps1": re.compile(r"""(<#.*?(?:#>|\Z)|(?<![^\s;{}()|&])\#[^\n]*)"""
                       r"""|""" + SCRIPT_STRINGS[".ps1"] + "|`.", re.S),
}
# The quotes and dashes that PowerShell takes like the plain ones, outside of a string that begins with a plain quote.
PS_TYPOGRAPHY = re.compile(
    r"(?P<kept>" + PS_HERE + r"""|'(?:''|[^'])*'|"(?:\x60.|""|[^"\x60])*"|<#.*?(?:#>|\Z)|(?<![^\s;{}()|&])\#[^\n]*|`.)"""
    r"""|[\u2018-\u201b](?P<single>[^'\u2018-\u201b\r\n]*)['\u2018-\u201b]"""
    r"""|[\u201c-\u201e](?P<double>[^"\u201c-\u201e\r\n]*)["\u201c-\u201e]"""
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


def _statements(text, kind):
    """Split command lists without splitting quotes or grouped statements."""
    batch = kind == ".bat"
    quotes = SCRIPT_STRINGS[kind] + {".bat": r"|\^.|" + BATCH_ECHO + "|" + BATCH_DUP, ".ps1": "|`."}[kind]
    tokens = re.compile(quotes + r"|(&&|\|\||[&|;\n(){}])", re.S | (re.I if batch else 0))
    opens, closes = ("(", ")") if batch else ("({", ")}")
    nesting, before, start = 0, "", 0
    for match in tokens.finditer(text):
        token = match[1]
        if not token:
            continue
        if token in opens:
            if not (batch and not nesting and BATCH_ECHO_HEAD.match(text, start)):
                nesting += 1
        elif token in closes:
            nesting = max(0, nesting - 1)
            # A block ends its statement without a separator.
            if (token == "}" and not nesting and re.match(r"\s*(?:if|else|for|foreach|while|switch|try"
                                                          r"|function|filter|class|trap|begin|process|end|clean)\b",
                             text[start:match.start()], re.I)
                    and not re.match(r"\s*(?:else|elseif|catch|finally)\b", text[match.end():match.end() + 200], re.I)):
                yield before, text[start:match.end()].strip()
                before, start = "\n", match.end()
        elif not nesting and (not batch or token not in ";{}"):
            part = text[start:match.start()].strip()
            if token == "&" and kind == ".ps1" and part.endswith("="):
                continue  # "$x = & name" calls what stands behind it.
            if token == "\n" and not batch and (
                    # An operator at the end of a line takes what the next one begins with.
                    kind == ".ps1" and re.search(r"(?i)(?:(?<!\+)\+|[,=]|(?<!\S)-(?:f|join|replace|split|and|or|bxor|band))$", part[-12:])
                    or part[:2].casefold() == "if" and part.endswith(")") and
                    text[match.end():match.end() + 200].lstrip().startswith("{")
                    or kind == ".ps1" and part.endswith("}") and re.match(r"do\b", part, re.I)
                    and re.match(r"\s*(?:while|until)\s*\(", text[match.end():match.end() + 200], re.I)
                    or part.endswith("}") and re.match(r"\s*(?:else(?:if)?|catch|finally)\b",
                                                       text[match.end():match.end() + 200], re.I)):
                continue
            if part or token != "\n":
                yield before, part
                before = token
            start = match.end()
    if part := text[start:].strip():
        yield before, part


def _group(text, left, right, kind=".ps1"):
    """The inside of the group that a text begins with, and what follows it. Nested groups stay whole."""
    masked = (_script_code(text, kind, mask_strings=True) if kind != ".bat"
              else re.sub(r'"[^"]*"|\^.|' + BATCH_ECHO, lambda m: " " * len(m[0]), text, flags=re.I))
    depth = 0
    for match in re.finditer(re.escape(left) + "|" + re.escape(right), masked):
        depth += 1 if match[0] == left else -1
        if not depth:
            return text[1:match.start()], text[match.end():]
    return "", ""


def _branches(text, left, right, kind=".ps1"):
    """The group that a condition guards and its optional else arm."""
    if not text.startswith(left):
        return text, ""
    inside, rest = _group(text, left, right, ".bat" if left == "(" else kind)
    tail = re.match(r"\s*else\b\s*(.+)|\s*else(if\b.+)", rest, re.I | re.S)
    return inside, (tail[1] or tail[2]).strip() if tail else ""


class _Drawn(int):
    """A number that a script leaves to chance. A comparison with it stays open."""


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
        return isinstance(value, _Drawn) or isinstance(value, str) and value in self.drawn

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
        for operand in self.limit(operands, MAX_MENTIONS):
            if not isinstance(operand, str) or re.search(r'[<>|\r\n]|://', operand):
                continue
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


def _joined(values, separator=""):
    values = [_text(value) for value in values]
    if sum(map(len, values)) + len(separator) * max(0, len(values) - 1) > MAX_VALUE:
        raise _Unknown
    return separator.join(values)


def _path(parts):
    _joined(parts, "\\")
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


def _regex(pattern, size):
    """A pattern of .NET as one of Python. None when it is not understood or could take very long on a text of this size."""
    if len(pattern) > 200 or re.search(r"\)[*+{]|\(\?[^:=!<i]", pattern):  # A repeated group can backtrack without end.
        return None
    repeats = len(re.findall(r"(?<!\\)(?:[*+]|\{\d*,\d*\})", pattern))
    if repeats > 1 and size > 65536 or repeats > 2 and size > 2048:
        return None
    try:
        return re.compile(re.sub(r"\(\?<(?![=!])", "(?P<", pattern))
    except (re.error, OverflowError):
        return None


def _substituted(pattern, template, value, flags):
    """-replace with a general pattern, where "$1" and "${name}" stand for what the groups found."""
    found = _regex(pattern, len(value))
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


def _type_named(value):
    """A type of .NET that a script takes by its name, as in "ScriptBlock" -as [type]."""
    if not isinstance(value, str) or not re.fullmatch(r"(?i)[a-z][\w.]*(?:\[\])?", value):
        raise _Unknown
    return "type", re.sub(r"^(?:system\.)?(?:management\.automation\.)?", "", value.casefold())


class _Value:
    """One expression of a script, read as the text, number or list that it stands for. None is an object the model does
    not know, and _Unknown says that the whole cannot be told. Length, nesting and work are bounded."""

    def __init__(self, text, kind, shell):
        before = shell.world.cuts
        size = getattr(shell, "ps_size", MAX_SCRIPT)
        shell.world.within(len(text) <= size)
        self.text, self.kind, self.shell = text[:size], kind, shell
        self.tokens = list(shell.world.limit(EXPRESSION[kind].finditer(self.text), MAX_TOKENS))
        self.complete = shell.world.cuts == before
        self.at = self.depth = 0
        self.work = 4 * MAX_TOKENS

    def made(self, value):
        """Every value that is read or built comes through here, which bounds its length and the memory of all together."""
        size = len(value) if isinstance(value, (str, bytes, bytearray, list, range)) else 1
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
        value = self.concatenation()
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
            old = _text(self.concatenation())
            if op == "-split":
                if not isinstance(value, str) or not old:
                    raise _Unknown
                if old in ("(..)", "(.{2})"):  # Cuts a hex text into its pairs.
                    value = re.split("(..)", value[:MAX_SCRIPT // 4])
                    continue
                if old == r"\s+":
                    pattern = old
                elif re.fullmatch(r"(?:[\w #@!~,;:=%&'/\x22-]|\\[.\[\]()+*?{}|^$\\])+", old):
                    pattern = old
                else:
                    pattern = _regex(old, len(value))
                    if pattern is None or not self.shell.world.spend(len(value) >> 4):
                        raise _Unknown
                    pattern = pattern.pattern
                count = self.concatenation() if self.accept(",") else 0
                if type(count) is not int or count < 0 or self.peek() == ",":
                    raise _Unknown
                parts = re.split(pattern, value, maxsplit=min(count - 1, MAX_TOKENS) if count > 1 else MAX_TOKENS, flags=flags)
                value = [value] if count == 1 else parts
                if not self.shell.world.within(len(value) <= MAX_TOKENS):
                    raise _Unknown
                continue
            new = _text(self.concatenation()) if self.accept(",") else ""
            shape = re.fullmatch(r"((?:[\w #@!~,;:=%&'/-]|\\[.\[\]()+*?{}|^$\\])+)(\.\*\$?)?", old)
            if "$" in new or not shape or shape[2] and new:
                texts = value if isinstance(value, list) else [value]
                results = []
                for text in texts:
                    text = _text(text)
                    if not self.shell.world.spend(len(text) >> 4):
                        raise _Unknown
                    results.append(_substituted(old, new, text, flags))
                    if results[-1] is None:
                        raise _Unknown
                value = results if isinstance(value, list) else results[0]
                continue
            plain = re.sub(r"\\(.)", r"\1", shape[1])
            value = (re.sub(re.escape(plain) + shape[2], "", _text(value), flags=flags) if shape[2]
                     else _replaced(_text(value), plain, new, flags))
        compare = {"-eq": lambda a, b: a == b, "-ne": lambda a, b: a != b, "-lt": lambda a, b: a < b,
                   "-le": lambda a, b: a <= b, "-gt": lambda a, b: a > b, "-ge": lambda a, b: a >= b}
        if (op := self.peek().casefold()) in compare:
            self.take()
            other = self.concatenation()
            chance = self.shell.world.chance(value) or self.shell.world.chance(other)
            if chance or type(value) is not type(other) or not isinstance(value, (str, int)):
                raise _Unknown
            if isinstance(value, str):
                value, other = value.casefold(), other.casefold()
            value = compare[op](value, other)
        bitwise = {"-bxor": int.__xor__, "-band": int.__and__, "-bor": int.__or__,
                   "-shl": lambda a, b: a << (b & 31) & 0xffffffff, "-shr": lambda a, b: a >> (b & 31)}
        while (op := self.peek().casefold()) in bitwise:
            self.take()
            other = self.concatenation()
            if type(value) is not int or type(other) is not int:
                raise _Unknown
            value = bitwise[op](value, other)
        return self.made(value)

    def concatenation(self):
        value = self.product()
        while self.peek() in ("+", "-"):
            sign, other = self.take(), self.product()
            if sign == "+" and isinstance(value, (list, bytes, bytearray, range)):
                suffix = other if isinstance(other, (list, bytes, bytearray, range)) else [other]
                if not self.shell.world.within(len(value) + len(suffix) <= MAX_SCRIPT):
                    raise _Unknown
                value = [*value, *suffix]
            elif sign in ("+", "-") and type(value) is int and type(other) is int:
                value = value + other if sign == "+" else value - other
            elif sign == "+" and isinstance(value, str):
                value = _joined((value, other))
            else:
                raise _Unknown
            self.made(value)
        return value

    def product(self):
        value = self.formatted()
        while self.peek() in ("*", "/", "%"):
            op, other = self.take(), self.formatted()
            if (type(value) is not int or type(other) is not int or op != "*" and other <= 0 or value < 0
                    or op == "/" and value % other):  # A quotient that is no whole number is a Double.
                raise _Unknown
            value = value * other if op == "*" else value % other if op == "%" else value // other
            if value >= 1 << 63:
                raise _Unknown
        return value

    def formatted(self):
        value = self.span()
        if self.accept("-f"):
            items = [self.span()]
            while self.accept(","):
                items.append(self.span())
            value = self.format(value, items)
        return value

    def span(self):
        value = self.term()
        if self.accept(".."):
            end = self.term()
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
            if self.peek() != "[":  # One element of a long list costs no more than the element.
                self.made(value)
            if self.peek() == "::" and isinstance(value, tuple) and value[:1] == ("type",):  # $t::New() of a type in a variable.
                value, chain = self.static_member(value[1]), ""
                continue
            if self.accept("."):
                name = self.take()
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
                    if len(index) != 1 or not isinstance(index[0], str):
                        raise _Unknown
                    value = value.get(index[0].casefold())
                elif len(index) != 1 or isinstance(index[0], range):
                    indexes = index[0] if len(index) == 1 else index
                    if not all(type(item) is int for item in indexes):
                        raise _Unknown
                    # PowerShell leaves out the places that are not there, as in $s[$s.Length..0].
                    value = [value[i] for i in indexes if -len(value) <= i < len(value)]
                elif self.kind == ".ps1" and type(index[0]) is int and not -len(value) <= index[0] < len(value):
                    value = ""  # PowerShell gives $null for a place that is not there.
                else:
                    value = value[index[0]]
            else:
                self.depth -= 1
                return value

    def listed(self, opening, closing):
        self.take(opening)
        values = []
        while not self.accept(closing):
            if values:
                self.take(",")
            values.append(self.expression())
        return values

    def primary(self):
        """The value that a term begins with, and the name it goes by."""
        token = self.take()
        word = token.casefold()
        if token[0] in "'\"" or token.startswith(("@'", '@"')):
            return self.literal(token), ""
        if token.isdigit() or word.startswith("0x"):
            number = int(token, 16 if word.startswith("0x") else 10) if len(token) <= 20 else 1 << 64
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
        if token == "-":
            value = self.term()
            if type(value) is not int:
                raise _Unknown
            return -value, ""
        if token == "$" and self.peek() == "(":
            token = self.take()
        if token in ("(", "@"):
            if token == "(":
                value = self.command_group()
                if value is not None:
                    return value, ""
            self.at -= token == "("
            values = self.listed("(", ")")
            if token == "@" and len(values) == 1 and isinstance(values[0], (bytes, bytearray, list, range)):
                return list(values[0]), ""
            return (values[0] if len(values) == 1 and token == "(" else values), ""
        if token == "[":
            return self.static(), ""
        if word == "-join":
            value = self.span()
            return _joined(value if isinstance(value, (list, bytes, bytearray, range)) else [value]), ""
        if word == "-split":
            return re.split(r"\s+", _text(self.span()).strip(), maxsplit=MAX_TOKENS), ""
        if word == "join-path":
            return self.join_path(), ""
        if token[0] == "$":
            return self.variable(token), word
        raise _Unknown

    def command_group(self):
        """The value of a group after its "(" that holds a command, a pipeline or a long list of numbers.
        None for a plain expression."""
        start = self.tokens[self.at - 1].end()
        word = re.compile(r"\s*([\w-]+|%)(?=\s|$|\))").match(self.text, start)
        word = word[1].casefold() if word else ""
        command = word in ("get-content", "gc", "new-object", "get-command", "gcm", "convertto-securestring", "get-variable",
                           "gv", "split-path", "new-guid", "get-random", "new-temporaryfile", "get-item", "gi")
        numbers = PS_NUMBERS.match(self.text, start)
        # "$( )" around a loop or a choice stands for what its statements give back.
        statements = (self.text[start - 2:start - 1] == "$"
                      and re.compile(r"(?i)\s*(?:for|foreach|if|while|do|switch)\s*[({]").match(self.text, start) is not None)
        # A block that is called right where its value is used, as in (&{param($x) $x}("a")).
        statements = statements or re.compile(r"\s*[&.]\s*\{").match(self.text, start) is not None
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
        parts = re.split(r"(" + escapes + r"|\$\((?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*\)|\$\{[\w:]+\}|\$(?:(?:env|script|global|local|using):)?\w+)", body, flags=re.I)
        if any("$(" in part for part in parts[::2]):
            raise _Unknown
        for index in range(1, len(parts), 2):
            part = parts[index]
            if part[0] == "$":
                reader = _Value(part[1:] if part.startswith("$(") else part, self.kind, self.shell)
                # A variable alone takes little. An expression may take half of what is left.
                reader.depth, reader.work = self.depth + 1, self.work // 2 if part.startswith("$(") else self.work
                if not reader.complete:
                    raise _Unknown
                value = reader.expression()
                if reader.at != len(reader.tokens):
                    raise _Unknown
                parts[index] = _text(value) if not isinstance(value, list) else _joined(value, " ")
                self.work = reader.work
            else:
                parts[index] = {"0": "\0", "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
                                "v": "\v"}.get(part[1], part[1])
        return _joined(parts)

    def variable(self, token):
        name = token[1:].strip("{}")
        if name.casefold().startswith("env:"):
            names = self.shell.ps_names(name.casefold())
            key = "$" + name.casefold()
            return self.environment(name[4:]) if key not in names else self.known(names[key])
        name = name.casefold()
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
        automatic = {"null": "", "true": True, "false": False, "args": list(self.shell.arguments),
                     "myinvocation": ("invocation",), "executioncontext": ("execution-context",),
                     # Obfuscators take the letters of iex from these.
                     "shellid": "Microsoft.PowerShell", "verbosepreference": "SilentlyContinue"}
        automatic = {**automatic, **{key: self.shell.names["$" + key] for key in ("shellid", "verbosepreference")
                                     if "$" + key in self.shell.names}}
        return self.known(automatic.get(name, self.shell.ps_names(name).get("$" + name.split(":")[-1])))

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
        words, left = [], rest.strip()
        while left:
            if left.startswith(("(", "$(")):
                group, left = _group(left.lstrip("$"), "(", ")")
                value = _value(f"({group})", ".ps1", self.shell)
                if value is None:
                    raise _Unknown
                words.append(_text(value))
            elif member := re.match(r"\$\w+(?:\.\w+)+(?=[\s,]|$)", left):
                value = _value(member[0], ".ps1", self.shell)
                if value is None:
                    raise _Unknown
                words.append(_text(value))
                left = left[member.end():]
            elif token := PS_TOKEN.match(left):
                left = left[token.end():]
                word = self.shell.ps_expand(token[0])
                if word.casefold() in ("-path", "-childpath"):
                    pass
                elif "$" in (word := _ps_value(word)):
                    raise _Unknown
                else:
                    words.append(word)
            else:
                raise _Unknown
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
        if kind in ("char", "string", "byte", "int", "int32", "char[]", "byte[]", "wmiclass", "uri", "type",
                    "io.memorystream") and self.peek() != "::":
            # [byte][char] and [int][char] give the number of the character.
            coded = (kind in ("byte", "int", "int32") and self.peek() == "["
                     and [match[0].casefold() for match in self.tokens[self.at + 1:self.at + 3]] == ["char", "]"])
            value = self.term()
            if coded and isinstance(value, str) and len(value) == 1:
                value = ord(value)
            if kind == "uri":
                return _text(value)
            if kind == "type":
                return _type_named(value)
            if kind == "io.memorystream":
                return self.known(self.shell.ps_construct(kind, [value]))
            if kind == "wmiclass":
                if isinstance(value, str) and value.casefold() in ("win32_process", r"\\.\root\cimv2:win32_process"):
                    return ("win32-process",)
                raise _Unknown
            if kind == "byte[]":
                return bytearray(value if isinstance(value, (list, bytes, bytearray, range)) else [int(value)])
            if kind == "char[]":
                items = value if isinstance(value, (str, list, bytes, bytearray, range)) else [value]
                return [self.character(item) for item in items]
            if kind == "char":
                return self.character(value)
            if kind == "string":
                return _joined(value, " ") if isinstance(value, list) else _text(value)
            number = int(value) if isinstance(value, (int, str)) and len(str(value)) <= 20 else None
            if number is None or not (0 <= number <= 255 if kind == "byte" else -(1 << 31) <= number < 1 << 31):
                raise _Unknown
            return number
        if kind in ("type[]", "object[]") and self.peek() != "::":
            return self.term()
        return self.static_member(kind)

    def static_member(self, kind):
        """What stands behind "::" of a type."""
        self.take("::")
        member = self.take()
        if member.startswith("$"):  # "::$name" takes the name from a variable.
            member = _text(self.variable(member))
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
        if kind == "convert" and member in ("tobyte", "toint32") and len(arguments) in (1, 2):
            value = _text(arguments[0])
            base = arguments[1] if len(arguments) > 1 else 10
            if base not in (2, 8, 10, 16) or len(value) > 40 or "_" in value or base != 10 and value.startswith("-"):
                raise _Unknown
            number = int(value, base)
            if base != 10 and member == "toint32" and 1 << 31 <= number < 1 << 32:
                number -= 1 << 32
            if not (0 <= number <= 255 if member == "tobyte" else -(1 << 31) <= number < 1 << 31):
                raise _Unknown
            return number
        if kind == "string" and member in ("isnullorempty", "isnullorwhitespace") and len(arguments) == 1:
            text = _text(arguments[0])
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
            return list(value)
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
        if isinstance(value, list) and name in ("join", "reverse"):
            return value[::-1] if name == "reverse" else _joined(value, _text(arguments[0]) if arguments else ",")
        if name == "tostring" and isinstance(value, int) and not isinstance(value, bool) and len(arguments) <= 1:
            return _shaped(value, _text(arguments[0]) if arguments else "d")
        if isinstance(value, str):
            if name == "replace":
                old, new = map(_text, arguments)
                return _replaced(value, old, new)
            if name == "split":
                separator = _text(arguments[0])
                if len(arguments) != 1 or not separator:
                    raise _Unknown
                parts = value.split(separator, MAX_TOKENS)
                if not self.shell.world.within(len(parts) <= MAX_TOKENS):
                    raise _Unknown
                return parts
            if name in ("tolower", "tolowercase", "toupper", "touppercase"):
                return value.upper() if "upper" in name else value.lower()
            if name == "tostring" and len(arguments) == 1 and self.shell.world.chance(value):
                shape = _text(arguments[0]).casefold()
                if shape in ("n", "d", "b", "p") and len(value) == 36:
                    value = {"n": value.replace("-", ""), "d": value, "b": "{" + value + "}", "p": "(" + value + ")"}[shape]
                    self.shell.world.drawn.add(value)
                    return value
            if name in ("tostring", "trim"):
                return value.strip() if name == "trim" else value
        return self.known(self.shell.ps_method(value, chain, name, arguments))


def _value(text, kind, shell):
    """What an expression stands for, or None when that cannot be told."""
    if not text.strip():
        return ""
    try:
        reader = _Value(text.strip(), kind, shell)
        if not reader.complete:
            return None
        value = reader.expression()
        return value if reader.at == len(reader.tokens) else None
    except (_Unknown, IndexError, TypeError, ValueError, OverflowError):
        return None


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
    if kind == ".ps1" and not text.isascii():  # Each character gets one in its place, so positions stay.
        def plain(match):
            if match["kept"]:
                return match[0]
            if match["dash"]:
                return "-"
            quote = "'" if match["single"] is not None else '"'
            return quote + (match["single"] if quote == "'" else match["double"]) + quote
        text = PS_TYPOGRAPHY.sub(plain, text)

    def mask(match):
        return re.sub(r"[^\r\n]", " ", match[0]) if mask_strings or match.lastindex else match[0]
    return SCRIPT_LEX[kind].sub(mask, text)


_masked_long = lru_cache(maxsize=32)(_masked)


class Shell:
    """Bounded interpretation of local shell control flow. An unmodeled result is unknown."""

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
