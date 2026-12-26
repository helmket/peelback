"""What a batch, PowerShell, VBScript or JScript file or a command line starts, read without running it."""

import ast
import base64
from collections import ChainMap
from contextlib import contextmanager
from fnmatch import fnmatchcase
from io import BytesIO
from itertools import chain, islice
import ntpath
import operator
import re
from subprocess import list2cmdline

from unpack_start import MAX_COMMAND_LINE, MAX_MENTIONS, MAX_SHELLS, POWERSHELL_RUNS, PS_HERE, PS_REGISTRY, PS_START, PS_TOKEN
from unpack_start import POWERSHELL_VALUES, RUNNERS, SHELLS, ps_task_options
from unpack_start import _ps_parameters, _ps_quote, _ps_start, _ps_value, _stem
from unpack_start import cmd_head, shell_path, split_command_line, start_target

MAX_SCRIPT = 256 * 1024
MAX_SCRIPT_LINES = 5000
MAX_WORK = 4 * 1024 * 1024  # Characters that one launch may read from scripts and build from their variables.
MAX_FILE, MAX_WRITES = 32 << 20, 64 << 20
MAX_SCRIPT_STARTS = 8  # On one line.
MAX_TOKENS = 2048  # Of one expression.
MAX_NESTING = 16
MAX_SCOPES = 32  # SETLOCAL inside SETLOCAL, as in cmd.exe.
UTF16_BOM = (b"\xff\xfe", b"\xfe\xff")
# What may stand in front of a command in cmd.exe.
CMD_RUNS = re.compile(r'(?:"[^"]*?\bcmd(?:\.exe)?"|(?:[^\s"]*[\\/])?cmd(?:\.exe)?)((?:\s*/(?![ckr])[a-z](?::\w+)?)*)\s*/[ckr]\s*', re.I)
# The parameters of powershell.exe in the order in which it compares them: name, shortest form, another form, takes a value.
PS_PARAMETERS = (("noexit", "noe", "", False), ("noprofile", "nop", "", False), ("nologo", "nol", "", False),
                 ("noninteractive", "noni", "", False), ("command", "c", "", False), ("windowstyle", "w", "", True),
                 ("file", "f", "", False), ("executionpolicy", "ex", "ep", True), ("outputformat", "o", "of", True),
                 ("inputformat", "i", "if", True), ("encodedcommand", "e", "ec", False), ("encodedarguments", "encodeda", "ea", True),
                 ("sta", "s", "", False), ("mta", "m", "", False), ("version", "v", "", True), ("psconsolefile", "psc", "", True),
                 ("configurationname", "config", "", True), ("workingdirectory", "wo", "wd", True), ("login", "l", "", False))
PS_PARAMETER = re.compile(r"[-/\u2013-\u2015]{1,2}(\w+):?(?:\s+|$)")
PS_PARAMETER_VALUE = re.compile(r'(?:"[^"]*"|\S+)\s*')
SCRIPT_STARTS = re.compile(r"\.(run|exec|shellexecute|create)\b", re.I)  # Methods of WScript.Shell, Shell.Application and WMI.
# A string of each language. One that nothing closes goes on to the end of its line or text, so that no quote is read twice.
SCRIPT_STRINGS = {".ps1": PS_HERE + r"""|'(?:''|[^'])*'?|"(?:\x60.|""|[^"\x60])*"?""", ".vbs": r'"(?:""|[^"\n])*"?',
                  ".js": r"""'(?:\\.|[^'\\\n])*'?|"(?:\\.|[^"\\\n])*"?""", ".bat": r'"[^"\n]*"?'}
SCRIPT_LEX = {
    ".ps1": re.compile(r"""(<#.*?(?:#>|\Z)|(?<![^\s;{}()|&])\#[^\n]*)"""
                       r"""|""" + SCRIPT_STRINGS[".ps1"] + "|`.", re.S),
    ".vbs": re.compile(SCRIPT_STRINGS[".vbs"] + r"""|('[^\n]*|(?<![^\s:])Rem(?=\s|:|$)[^\n]*)""", re.I),
    ".js": re.compile(SCRIPT_STRINGS[".js"] + r"""|(//[^\n]*|/\*.*?(?:\*/|\Z))""", re.S),
}
BATCH_COMMENT = re.compile(r"\s*@?\s*(?:::|rem(?:\s|$))", re.I)
BATCH_DUP = r"[<>]&[0-9]+"
# cmd.exe reads %names% before it splits a line, and !names! when the command runs. One pass from left to right.
BATCH_PERCENT = re.compile(r"%(?:(?P<percent>%)|(?P<star>\*)|(?P<modifier>~[a-z]*)?(?P<digit>[0-9])"
                           r"|(?P<name>[^%:\n]+)(?::(?P<change>[^%\n]*))?%)", re.I)
BATCH_DYNAMIC = {"cd", "cmdcmdline", "cmdextversion", "date", "errorlevel", "highestnumanodenumber", "random", "time"}
BATCH_DELAYED = re.compile(r"!(?P<name>[^!:\n]+)(?::(?P<change>[^!\n]*))?!")
BATCH_CARET = re.compile(r'("[^"\n]*"?)|\^(.?)')
BATCH_ECHO = r"\becho\("
BATCH_REDIRECT = re.compile(r'"[^"\n]*"|\^.|(?:(?<![^\s)])([0-9]))?(' + BATCH_DUP
                            + r'|(>>?|<)\s*("[^"]*"|[^\s<>&|)]+))')
FILE_VERBS = {"copy": "copy", "xcopy": "copy", "move": "move", "ren": "rename", "rename": "rename",
              "del": "delete", "erase": "delete"}
CMD_BUILTINS = FILE_VERBS.keys() | {"goto", "call", "exit", "cd", "chdir", "pushd", "popd", "echo", "set",
                                    "if", "for", "start", "md", "mkdir", "rd", "rmdir"}
MODELED_TOOLS = {"cmd", "powershell", "pwsh", "certutil", "wmic", "forfiles"}
PS_FILES = {alias: verb for verb, aliases in {
    "copy": "copy-item copy cp cpi", "move": "move-item move mv mi", "rename": "rename-item ren rni",
    "delete": "remove-item del erase rd ri rm rmdir", "mkdir": "md mkdir", "new": "new-item ni",
    "write": "set-content sc", "output": "out-file", "append": "add-content ac"}.items() for alias in aliases.split()}
PS_FILE_METHOD = re.compile(r"\[(?:system\.)?io\.file\]\s*::\s*(copy|move|delete|writeallbytes|writealltext)\s*(?=\()", re.I)
SCRIPT_CALLS = re.compile(SCRIPT_STARTS.pattern + r"|\.(copy|move|delete|create)(file|folder)\b", re.I)
UNKNOWN_METHOD = r"(?:\.|::)(\w+)(?=\s*\(|[ \t])"
PS_VARIABLE = re.compile(r"\$(?:\{([\w:]+)\}|((?:(?:env|global|script|local):)?\w+))", re.I)
# A method that starts a program: of WScript.Shell, Shell.Application, WMI and .NET.
PS_METHOD = re.compile(r"(?:\.(run|exec|shellexecute|create|start)|::(start))\s*(?=\()", re.I)
# Another command that starts a program, given a value that was not written out.
PS_UNKNOWN_TARGET = re.compile(r"(?:invoke-item|ii)\s+(?:-(?:path|literalpath)\s+)?[$@(]", re.I)
# What leaves the contents of the files it names alone. Droppers use rights, firewall and Defender settings before a start.
READ_COMMANDS = {"echo", "ping", "timeout", "type", "dir", "attrib", "if", "findstr", "gc", "gi", "gci", "ls", "unblock-file",
                 "out-null", "where", "start", "start-process", "saps", "invoke-item", "ii", "import-module", "ipmo", "icacls",
                 "cacls", "takeown", "netsh", "taskkill", "tasklist", "fc", "setx", "net"}
PS_READS = re.compile(r"(?:get|test|resolve|split|join|select|where|compare|measure|write|format|stop|wait)-\w+"
                      r"|\w+-(?:mppreference|netfirewallrule)", re.I)
READ_METHODS = {"exists", "fileexists", "folderexists", "getfile", "getfolder", "getparentfoldername", "getabsolutepathname", "regread",
                "readallbytes", "readalllines", "readalltext", "getfiles", "getdirectories", "expandenvironmentstrings"}
# The tokens of an expression.
EXPRESSION = {
    ".ps1": re.compile(SCRIPT_STRINGS[".ps1"] + r"""|\$\{[\w:]+\}|\$[\w:]+|::|-[A-Za-z]+|\d+|[A-Za-z_][\w-]*|\S""", re.S),
    ".vbs": re.compile(SCRIPT_STRINGS[".vbs"] + r'|\d+|[A-Za-z_]\w*|\S'),
    ".js": re.compile(SCRIPT_STRINGS[".js"] + r"""|\d+|[A-Za-z_$][\w$]*|\S"""),
}
PS_TASK_INPUT = re.compile(r"(?i)(?<!\S)-(?:action|inputobject)\s+(?=\(|\$\w)")
PS_JUMPS = {"exit", "return", "throw", "break"}
PS_TEXT_ENCODINGS = {"unicode": ("utf-16le", b"\xff\xfe"), "bigendianunicode": ("utf-16be", b"\xfe\xff"),
                     "utf8": ("utf-8", b"\xef\xbb\xbf"), "default": ("cp1252", b""), "ascii": ("ascii", b"")}
VBS_ENTER, VBS_LEAVE = object(), object()


def _statements(text, kind):
    """Split command lists without splitting quotes or grouped statements."""
    batch = kind == ".bat"
    quotes = SCRIPT_STRINGS[kind] + {".bat": r"|\^.|" + BATCH_ECHO + "|" + BATCH_DUP, ".ps1": "|`.", ".js": ""}[kind]
    tokens = re.compile(quotes + r"|(&&|\|\||[&|;\n(){}])", re.S | (re.I if batch else 0))
    opens, closes = ("(", ")") if batch else ("({", ")}")
    nesting, before, start = 0, "", 0
    for match in tokens.finditer(text):
        token = match[1]
        if not token:
            continue
        if token in opens:
            nesting += 1
        elif token in closes:
            nesting = max(0, nesting - 1)
            # A block ends its statement without a separator.
            if (token == "}" and not nesting and re.match(r"\s*(?:if|else|for|foreach|while|switch|try|function)\b", text[start:match.start()], re.I)
                    and not re.match(r"\s*(?:else|elseif|catch|finally)\b", text[match.end():match.end() + 200], re.I)):
                yield before, text[start:match.end()].strip()
                before, start = "\n", match.end()
        elif not nesting and (token != ";" or not batch):
            part = text[start:match.start()].strip()
            if token == "\n" and not batch and (
                    part[:2].casefold() == "if" and part.endswith(")") and
                    (kind == ".js" or text[match.end():match.end() + 200].lstrip().startswith("{"))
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


def _ps_task_input(text):
    match = PS_TASK_INPUT.search(text)
    if not match:
        return ""
    value = text[match.end():]
    return _group(value, "(", ")")[0] if value.startswith("(") else re.match(r"\$[\w:]+", value)[0]


def _ps_redirect(part):
    depth = 0
    masked = _script_code(part, ".ps1", mask_strings=True)
    for match in re.finditer(r"[{}()]|(?<!\S)(?:1)?>>?(?!&)", masked):
        token = match[0]
        if token in ("{", "("):
            depth += 1
        elif token in ("}", ")"):
            depth -= 1
        elif not depth:
            return part[:match.start()].rstrip(), part[match.end():].strip(), token.endswith(">>")
    return part, "", False


class World:
    """What scripts and command lines find around them. Each answer may be None for not known."""

    def __init__(self, expand=str, exists=lambda _: None, glob=lambda _: None, directory=lambda _: None,
                 read=lambda _: None, write=lambda path, data: None, tree=lambda _: (), may_write=lambda _: True):
        self.expand, self.exists, self.glob, self.directory = expand, exists, glob, directory
        self.read, self.write, self.may_write = read, write, may_write
        self.tree = tree
        self.files, self.files_known = {}, True
        self.subtrees, self.patterns = {}, {}
        self.write_room = MAX_WRITES
        self.work = MAX_WORK  # What all scripts of one launch have left together.
        self.cuts = 0
        self.active = True  # Scheduled commands have not changed the disk.
        self.job_files = None
        self.pending_jobs = []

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
            self.files_known = False
            return
        key = path.casefold()
        pattern = "*" in key or "?" in key
        if (tree or pattern) and not self.spend(len(self.files) + len(self.subtrees) + len(self.patterns)):
            return
        if tree:
            prefix = key.rstrip("\\") + "\\"
            for facts in (self.files, self.subtrees, self.patterns):
                for name in list(facts):
                    if (name[0] if isinstance(name, tuple) else name).startswith(prefix):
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

    @contextmanager
    def shadow_files(self):
        facts = self.files.copy(), self.subtrees.copy(), {path: masks.copy() for path, masks in self.patterns.items()}, self.files_known
        try:
            yield
        finally:
            self.files, self.subtrees, self.patterns, self.files_known = facts

    @contextmanager
    def forecasting(self, scheduled):
        if not scheduled or not self.active:
            yield
            return
        with self.shadow_files():
            self.active = False
            try:
                yield
            finally:
                self.active = True

    @contextmanager
    def background_job(self, identity):
        changes, outer = {}, self.job_files
        with self.shadow_files():
            self.job_files = changes
            try:
                yield
            finally:
                self.job_files = outer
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
        if name in READ_COMMANDS | RUNNERS | SHELLS | {"reg"} or PS_READS.fullmatch(name):
            return
        text = command[len(head):] + " " + pipeline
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
    if sum(map(len, values)) + len(separator) * max(0, len(values) - 1) > MAX_SCRIPT:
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
    if len(value) + hits * (len(new) - len(old)) > MAX_SCRIPT:
        return None
    return pattern.sub(lambda _: new, value, count)


class _Value:
    """One expression of a script, read as the text, number or list that it stands for. None is an object the model does
    not know, and _Unknown says that the whole cannot be told. Length, nesting and work are bounded."""

    def __init__(self, text, kind, shell):
        before = shell.world.cuts
        shell.world.within(len(text) <= MAX_SCRIPT)
        self.text, self.kind, self.shell = text[:MAX_SCRIPT], kind, shell
        self.tokens = list(shell.world.limit(EXPRESSION[kind].finditer(self.text), MAX_TOKENS))
        self.complete = shell.world.cuts == before
        self.at = self.depth = 0
        self.work = 4 * MAX_TOKENS

    def made(self, value):
        """Every value that is read or built comes through here, which bounds its length and the memory of all together."""
        size = len(value) if isinstance(value, (str, bytes, list)) else 1
        if size > MAX_SCRIPT or not self.shell.world.spend(size):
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
        while self.kind == ".ps1" and self.peek().casefold() in ("-join", "-replace"):
            if self.take().casefold() == "-join":
                value = _joined(value if isinstance(value, list) else [value], _text(self.concatenation()))
                continue
            old = _text(self.term())
            new = _text(self.term()) if self.accept(",") else ""
            if not re.fullmatch(r"[\w #@!~,;:=%&'-]*", old):  # A regular expression.
                raise _Unknown
            value = _replaced(_text(value), old, new, re.I)
        return self.made(value)

    def concatenation(self):
        value = self.formatted()
        while self.peek() == "+" or self.kind == ".vbs" and self.peek() == "&":
            sign, other = self.take(), self.formatted()
            if isinstance(value, list):
                value = list(self.shell.world.limit(value + (other if isinstance(other, list) else [other]), MAX_TOKENS))
            elif sign == "+" and isinstance(value, int) and isinstance(other, int) and abs(value + other) < 1 << 32:
                value += other
            else:
                value = _joined((value, other))
            self.made(value)
        return value

    def formatted(self):
        value = self.term()
        if self.kind == ".ps1" and self.accept("-f"):
            items = [self.term()]
            while self.accept(","):
                items.append(self.term())
            parts = re.split(r"\{(\d{1,3})\}", _text(value))
            value = _joined([items[int(part)] if index % 2 else part for index, part in enumerate(parts)])
        return value

    def term(self):
        self.depth += 1
        self.work -= 1
        if not self.shell.world.within(self.depth <= MAX_NESTING and self.work >= 0):
            raise _Unknown
        value, chain = self.primary()
        while True:
            self.made(value)
            if self.accept("."):
                name = self.take()
                value = (self.method(value, chain, name.casefold(), self.listed("(", ")")) if self.peek() == "("
                         else self.member(value, chain, name))
                chain = f"{chain}.{name}"
            elif self.peek() == "[" and isinstance(value, (str, list)):
                index = self.listed("[", "]")
                value = value[index[0]] if len(index) == 1 else _joined([value[i] for i in index])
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
        if token.isdigit():
            return int(token[:10]), ""
        if token == "(" or token == "@" and self.kind == ".ps1":
            self.at -= token == "("
            values = self.listed("(", ")")
            return (values[0] if len(values) == 1 and token == "(" else values), ""
        if token == "[":
            if self.kind == ".ps1":
                return self.static(), ""
            self.at -= 1
            return self.listed("[", "]"), ""
        if self.kind == ".ps1":
            if word == "-join":
                value = self.term()
                return _joined(value if isinstance(value, list) else [value]), ""
            if word == "join-path":
                return self.join_path(), ""
            if token[0] == "$":
                return self.variable(token), ""
            raise _Unknown
        if word in ("true", "false"):
            return word == "true", ""
        if word == "new":
            name = self.take().casefold()
            return (self.function(name, self.listed("(", ")")) if self.peek() == "(" else None), ""
        if self.peek() == "(":
            return self.function(word, self.listed("(", ")")), token
        name = word if self.kind == ".vbs" else token
        return self.shell.names.get(name), name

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
        if self.kind == ".vbs":
            return body.replace('""', '"')
        if self.kind == ".js":
            return re.sub(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))",
                          lambda m: m[3] if m[3] else chr(int(m[1] or m[2], 16)), body)
        if quote == "'":
            return body if here else body.replace("''", "'")
        escapes = r"\x60." if here else r'\x60.|""'
        parts = re.split(r"(" + escapes + r"|\$\([^()]*\)|\$\{[\w:]+\}|\$(?:env:)?\w+)", body, flags=re.I)
        for index in range(1, len(parts), 2):
            part = parts[index]
            if part[0] == "$":
                reader = _Value(part[2:-1] if part.startswith("$(") else part, self.kind, self.shell)
                reader.depth, reader.work = self.depth + 1, self.work // 2
                parts[index] = _text(reader.expression())
                self.work = reader.work
            else:
                parts[index] = part[1]
        return _joined(parts)

    def variable(self, token):
        name = token[1:].strip("{}")
        if name.casefold().startswith("env:"):
            own = self.shell.names.get("$" + name.casefold())  # The script may have set it.
            return own if isinstance(own, str) else self.environment(name[4:])
        name = name.casefold()
        if name == "psscriptroot" and self.shell.path:
            return ntpath.dirname(self.shell.path)
        if name == "pwd" and self.shell.cwd:
            return self.shell.cwd
        value = {"null": "", "true": True, "false": False}.get(name, self.shell.ps_names(name).get("$" + name.split(":")[-1]))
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
        words = [_ps_value(word) for word in PS_TOKEN.findall(self.shell.ps_expand(rest))
                 if word.casefold() not in ("-path", "-childpath")]
        if len(words) < 2 or any("$" in word or word.startswith("(") for word in words):
            raise _Unknown
        return _path(words)

    def static(self):
        """[Type]::Member, or a cast such as [char]97."""
        names = []
        while (token := self.take()) != "]" and len(names) < 12:
            names.append(token.casefold())
        kind = "".join(names).removeprefix("system.")
        if kind == "byte[" and self.peek() == "]":
            self.take("]")
            value = self.term()
            if isinstance(value, (list, bytes)):
                return bytes(value)
            raise _Unknown
        if kind in ("char", "string") and self.peek() != "::":
            return chr(int(self.term())) if kind == "char" else _text(self.term())
        self.take("::")
        member = self.take().casefold()
        arguments = self.listed("(", ")") if self.peek() == "(" else None
        if kind == "text.encoding" and member in ("utf8", "unicode", "ascii", "default"):
            return ("encoding", {"unicode": "utf-16le", "ascii": "ascii"}.get(member, "utf-8"))
        if arguments is None:
            raise _Unknown
        if kind == "io.path" and member == "combine" and arguments:
            return _path(arguments)
        if kind == "io.path" and member == "gettemppath":
            return self.environment("TEMP") + "\\"
        if kind == "environment" and member == "getenvironmentvariable":
            return self.environment(_text(arguments[0]))
        if kind == "convert" and member == "frombase64string":
            return base64.b64decode(_text(arguments[0]).translate({ord(c): None for c in " \t\r\n"}), validate=True)
        if kind == "string" and member == "join":
            items = arguments[1] if len(arguments) == 2 and isinstance(arguments[1], list) else arguments[1:]
            return _joined(items, _text(arguments[0]))
        raise _Unknown

    def member(self, value, chain, name):
        word = name.casefold()
        if word == "scriptfullname" and chain.casefold() == "wscript":
            return self.shell.path
        if word == "currentdirectory" and self.shell.cwd:
            return self.shell.cwd
        if word in ("path", "fullname") and isinstance(value, str):
            return value
        return self.shell.names.get(f"{chain}.{name}".casefold() if self.kind == ".vbs" else f"{chain}.{name}")

    def method(self, value, chain, name, arguments):
        if name == "createobject":
            return self.function(name, arguments)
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
        if name == "fromcharcode" and chain.casefold() == "string":
            return _joined([chr(code) for code in arguments])
        if name == "getstring" and isinstance(value, tuple) and isinstance(arguments[0], (bytes, list)):
            return bytes(arguments[0]).decode(value[1])
        if isinstance(value, list) and name in ("join", "reverse"):
            return value[::-1] if name == "reverse" else _joined(value, _text(arguments[0]) if arguments else ",")
        if isinstance(value, str):
            if name == "replace":
                old, new = map(_text, arguments)
                return _replaced(value, old, new, count=1 if self.kind == ".js" else 0)
            if name == "split":
                separator = _text(arguments[0])
                return list(self.shell.world.limit(value.split(separator, MAX_TOKENS) if separator else value, MAX_TOKENS))
            if name in ("tolower", "tolowercase", "toupper", "touppercase"):
                return value.upper() if "upper" in name else value.lower()
            if name in ("tostring", "trim"):
                return value.strip() if name == "trim" else value
        raise _Unknown

    def function(self, name, arguments):
        """The built-in functions of VBScript. Another call gives an object the model does not know."""
        if name in ("createobject", "activexobject") and arguments and isinstance(arguments[0], str):
            return {"scripting.filesystemobject": ("fso",), "wscript.shell": ("wsh",)}.get(arguments[0].casefold())
        if self.kind != ".vbs":
            return None
        if name in ("chr", "chrw", "chrb"):
            return chr(int(arguments[0]))
        if name == "array":
            return arguments
        if name == "join":
            return _joined(arguments[0], _text(arguments[1]) if len(arguments) > 1 else " ")
        if name in ("strreverse", "lcase", "ucase", "trim", "cstr", "split", "replace"):
            value = _text(arguments[0])
            if name == "split":
                return list(self.shell.world.limit(value.split(_text(arguments[1]) if len(arguments) > 1 else " ", MAX_TOKENS),
                                                   MAX_TOKENS))
            if name == "replace":
                return _replaced(value, _text(arguments[1]), _text(arguments[2]))
            return {"strreverse": value[::-1], "lcase": value.lower(), "ucase": value.upper(), "trim": value.strip()}.get(name, value)
        return None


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
    for match in re.finditer(r"[()\[\]{},;:]" if kind == ".vbs" else r"[()\[\]{},;]", _script_code(text, kind, mask_strings=True)):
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


def _arithmetic(text, names):
    """The whole number that SET /A computes from numbers and known variables, or None."""
    signs = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
             ast.Div: lambda a, b: int(a / b), ast.Mod: lambda a, b: a - b * int(a / b)}

    def number(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.Name):
            return int(names.get(node.id.casefold(), ""))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -number(node.operand)
        if isinstance(node, ast.BinOp) and type(node.op) in signs:
            value = signs[type(node.op)](number(node.left), number(node.right))
            return (value + 2**31) % 2**32 - 2**31
        raise ValueError

    try:
        return number(ast.parse(text.strip(), mode="eval").body) if len(text) <= 100 else None
    except (SyntaxError, ValueError, ZeroDivisionError, OverflowError):
        return None


def _path_part(value, modifier, cwd):
    """%~dp0 and its relatives, of a parameter or of the variable of FOR. None for what the model does not know."""
    path, letters = value.strip('"'), modifier[1:].casefold()
    if not letters:
        return path
    if set(letters) - set("fdpnxs"):
        return None
    path = path and (shell_path(path, cwd) or path)
    if "f" in letters:
        return path
    drive, rest = ntpath.splitdrive(path)
    folder, name = ntpath.split(rest)
    stem, extension = ntpath.splitext(name)
    return ((drive if "d" in letters else "") + (folder.rstrip("\\") + "\\" if "p" in letters and folder else "")
            + (stem if "n" in letters else "") + (extension if "x" in letters else ""))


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


class _Shell:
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
        self.output = None  # Output for a file or pipe.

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
        if parent is False or self.exists(path, directory=True) is True or not world.may_write(path):
            return False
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
                        return self.transfer_tree(verb, root, destination, guard, True, mask)
                    items = (child for child, directory in self.entries(root)
                             if not directory and fnmatchcase(ntpath.basename(child).casefold(), mask.casefold()))
                else:
                    items = self.glob(path, deleting=verb == "delete", directories=directories) if wildcard else ()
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

    def scope(self, names, delayed):
        self.names, self.delayed = names, delayed

    def condition(self, expression, kind):
        """Return a known branch, or None when the model lacks its inputs."""
        expression, negated = expression.strip(), False
        depth = 0
        while True:
            outer = re.fullmatch(r"(?:(-not\b|not\b|!)\s*(.+)|\((.*)\))", expression, re.I | re.S)
            if not outer:
                break
            depth += 1
            if kind == ".ps1" and not self.world.within(depth <= MAX_NESTING):
                return None
            negated ^= bool(outer[1])
            expression = (outer[2] or outer[3] or "").strip()
        if expression.casefold() in (("$true", "$false") if kind == ".ps1" else ("true", "false")):
            return expression.casefold().endswith("true") != negated
        if kind == ".ps1":
            test = re.fullmatch(r"""(?:Test-Path\s+(?:-LiteralPath\s+|-Path\s+)?|\[(?:System\.)?IO\.File\]::Exists\(\s*)"""
                                r"""("[^"]*"|'[^']*'|[^\s()]+)\s*\)?""", expression, re.I)
        else:
            test = re.fullmatch(r"\w+\.FileExists\s*\(\s*([^()]+)\s*\)", expression, re.I)
        if not test:
            return None
        path = test[1].strip('"\'') if kind == ".ps1" else _value(test[1], kind, self)
        known = self.exists(path) if isinstance(path, str) else None
        return None if known is None else known != negated

    def _batch_expand(self, text, pattern=BATCH_PERCENT):
        """Replace %names% or !names! in one pass. What is not known stays as written."""
        self.world.within(len(text) <= MAX_COMMAND_LINE)
        text = text[:MAX_COMMAND_LINE]
        parts, size, done, position = [], 0, 0, 0
        while size <= MAX_COMMAND_LINE and (match := pattern.search(text, position)):
            value = self._batch_reference(match)
            if value is None:
                position = match.end() if self.path else match.start() + 1
                continue
            parts += text[done:match.start()], value
            size += match.start() - done + len(value)
            done = position = match.end()
        expanded = "".join(parts) + text[done:]
        self.world.within(len(expanded) <= MAX_COMMAND_LINE)
        expanded = expanded[:MAX_COMMAND_LINE]
        return expanded if self.world.spend(len(expanded)) else text

    def _batch_reference(self, match):
        found = match.groupdict()
        if found.get("name") is None:  # %%, %* and %1: a batch file has them, a command line leaves them.
            if not self.path:
                return None
            if found["percent"]:
                return "%"
            if found["star"]:
                return " ".join(f'"{arg}"' if " " in arg else arg for arg in self.arguments)[:MAX_COMMAND_LINE]
            number, modifier = int(found["digit"]), found["modifier"]
            value = self.path if not number else (self.arguments[number - 1:number] or [""])[0]
            if modifier:
                return _path_part(value, modifier, self.cwd)
            return f'"{value}"' if " " in value else value
        name = found["name"].casefold()
        reference = f"%{name}%"
        if name in self.names:
            value = self.names[name]
        elif name == "errorlevel" and self.status is not None:
            value = str(self.status)
        elif name == "cd" and self.cwd not in ("", None):
            value = self.cwd
        else:
            value = self.expand(f"%{found['name']}%")
        if value.casefold() == reference:
            if name in self.names or name in BATCH_DYNAMIC or not self.path or not self.names_known:
                return None
            return found["change"] or ""  # Never set. A batch file reads that as nothing, a command line as it stands.
        return _changed(value, found["change"])

    def _delayed(self, text):
        """!NAME! takes its value when the command runs, also inside a group."""
        return self._batch_expand(text, BATCH_DELAYED) if self.delayed else text

    def batch(self, code):
        """Follow labels and the common built-ins that govern execution."""
        code = re.sub(r"\^\r?\n", "", code)
        code = "\n".join("" if BATCH_COMMENT.match(line) else line for line in self.world.limit(code.splitlines(), MAX_SCRIPT_LINES))
        parts = list(self.world.limit(_statements(code, ".bat"), MAX_SCRIPT_LINES))
        labels = {part[1:].casefold(): index for index, (_, part) in enumerate(parts)
                  if re.fullmatch(r":[^\s:]+", part)}
        yield from self._batch_frame(parts, labels, False, 0)

    def _batch_frame(self, parts, labels, doubtful, depth, position=0):
        previous, self.scope_base = self.scope_base, len(self.scopes)
        try:
            yield from self._batch_list(parts, labels, doubtful, depth, position)
        finally:
            while len(self.scopes) > self.scope_base:
                self.scope(*self.scopes.pop())
            self.scope_base = previous

    def _batch_list(self, parts, labels, doubtful, depth, position=0, root=None):
        if not self.world.within(depth <= MAX_SHELLS * 2):
            return
        jumps, before_jump, meet = set(), doubtful, None
        expanded, end, pipe = {}, 0, None
        while position < len(parts) and self.step(parts[position][1]):
            if meet is not None and position >= meet:
                doubtful, meet = before_jump, None
            before, part = parts[position]
            if root is None:
                if position >= end:
                    end = position + 1
                    while end < len(parts) and parts[end][0] in ("&", "&&", "||", "|"):
                        end += 1
                    expanded = {index: self._batch_expand(parts[index][1]) for index in range(position, end)}
                part = expanded.get(position, part)
            position += 1
            part = part.lstrip("@ ")
            if not part or part.startswith(":") or BATCH_COMMENT.match(part):
                continue
            gated = before in ("&&", "||")
            if gated and self.ok in (True, False) and self.ok != (before == "&&"):
                continue
            guard = doubtful or gated and (self.ok is None or self.ok == "assumed" and before == "||")
            outgoing = position < len(parts) and parts[position][0] == "|"
            outer = self.output
            if outgoing:
                self.output = _Output(min(MAX_FILE, max(0, self.world.work)))
            try:
                flow = yield from self._batch_statement(part, guard, depth, parts if root is None else root, labels,
                                                        pipe=pipe if before == "|" else None)
                pipe = self.output.data if outgoing else None
            finally:
                self.output = outer
            if flow:
                if guard or flow.startswith("?"):
                    label = flow.lstrip("?")
                    jumps.add(label)
                    target = labels.get(label, len(parts)) if root is None else len(parts)
                    if target >= position:  # A loop that waits for something goes on below it.
                        doubtful, meet = True, max(target, meet or 0)
                elif root is not None:
                    return flow
                elif flow == ":eof":
                    return
                elif flow not in labels:
                    return
                else:
                    position = labels[flow] + 1
                    end = 0
        return "?" + (jumps.pop() if len(jumps) == 1 else "") if jumps else None

    def _batch_statement(self, line, doubtful, depth, parts, labels, pipe=None):
        if not self.world.within(depth <= MAX_SHELLS * 2) or not self.world.spend(len(line)):
            return
        line = line.lstrip("@ ")
        if not line:
            return
        verb, _ = cmd_head(line, CMD_BUILTINS)
        if self.output is not None and self.output.target and verb != "echo":
            self._flush_output()  # A later command can read the redirected output before the group closes.
        if verb in ("if", "for", "call"):
            if verb == "call":
                line = self._delayed(line)
            return (yield from self._batch_command(line, doubtful, depth, parts, labels, None))
        redirects = []

        def strip_redirect(match):
            if not match[2]:
                return match[0]
            redirects.append((match[1], match[2], match[3], match[4]))
            return ""

        # Remove leading redirections before identifying a group, then read only its trailing ones.
        while (leading := BATCH_REDIRECT.match(line)) and leading[2]:
            strip_redirect(leading)
            line = line[leading.end():].lstrip()
        if line.startswith("("):
            body, tail = _group(line, "(", ")", ".bat")
            BATCH_REDIRECT.sub(strip_redirect, tail)
        else:
            body = None
            line = self._delayed(line)
            line = BATCH_CARET.sub(lambda m: m[1] or m[2] or "", BATCH_REDIRECT.sub(strip_redirect, line)).lstrip("@ ")
        outer = self.output
        stdout = next((index for index in range(len(redirects) - 1, -1, -1)
                       if redirects[index][0] in (None, "1") and redirects[index][1].startswith(">")), -1)
        failed, target, append = False, None, False
        for index, (channel, _, mode, name) in enumerate(redirects):
            if not mode or not mode.startswith(">"):
                continue
            name = self._delayed(name)
            if name.strip('"').casefold() in ("nul", "con", "prn", "aux"):
                continue
            if index == stdout:
                target, append = shell_path(name, self.cwd), mode == ">>"
                if target:
                    failed |= (self.exists(ntpath.dirname(target) or ".", directory=True) is False
                               or self.exists(target, directory=True) is True or not self.world.may_write(target))
                else:
                    self.write_file(name, (), doubtful)
            elif channel in (None, "1"):
                failed |= self.write_file(name, (b"",), doubtful, mode == ">>") is False
            else:
                failed |= self.write_file(name, (None,), doubtful, mode == ">>") is False
        if failed:
            self.result(False, doubtful)
            return
        source = next((target for _, _, mode, target in reversed(redirects) if mode == "<"), None)
        stdin = (b"" if source.strip('"').casefold() == "nul" else self.read_file(source)) if source else pipe
        if stdout >= 0:
            self.output = _Output(min(MAX_FILE, self.world.write_room), target, append, doubtful) if target else None
        files, cuts = self.world.files, self.world.cuts
        key = (target.casefold(), False) if target and self.world.active and not append else None
        if key:
            files[key] = None if doubtful or self.doubtful else "changed"
        finished = False
        try:
            if body is not None:
                group = list(self.world.limit(_statements(body, ".bat"), MAX_SCRIPT_LINES))
                flow = yield from self._batch_list(group, labels, doubtful, depth + 1, root=parts)
            else:
                flow = (yield from self._batch_command(line, doubtful, depth, parts, labels, stdin)) if line else None
            finished = True
            return flow
        finally:
            if target and self.output is not None:
                if not finished or cuts != self.world.cuts:
                    self.output.data = None
                self._flush_output()
            self.output = outer

    def _batch_command(self, line, doubtful, depth, parts, labels, stdin):
        verb, rest = cmd_head(line, CMD_BUILTINS)
        if verb == "if":
            head = re.match(r"(?:(/i)\s+)?(?:(not)\s+)?", rest, re.I)
            test = rest[head.end():]
            unary = re.fullmatch(r'(exist|defined|errorlevel)\s+("[^"]*"|\S+)\s+(.+)', test, re.I | re.S)
            compare = re.fullmatch(r'("[^"]*"|[^\s=]*)\s*==\s*("[^"]*"|\S+)\s+(.+)', test, re.S)
            known, tail = None, ""
            if unary:
                key, value, tail = unary.groups()
                key, value = key.casefold(), self._delayed(value.strip('"'))
                if key == "exist":
                    known = self.exists(value)
                elif key == "defined":
                    key, reference = value.casefold(), f"%{value}%"
                    value = self.names.get(key, self.expand(reference))
                    known = None if key in self.names and value == reference else bool(value and value != reference)
                elif self.status is not None and re.fullmatch(r"-?[0-9]{1,10}", value):
                    known = self.status >= int(value)
            elif compare:
                first, second, tail = compare.groups()
                first, second = self._delayed(first), self._delayed(second)
                if not re.search("[%!]", first + second):
                    known = first.casefold() == second.casefold() if head[1] else first == second
            else:
                other = re.match(r'\S+\s+(?:equ|neq|lss|leq|gtr|geq)\s+\S+\s+(.+)', test, re.I | re.S)
                if other:
                    tail = other[1]
            if known is not None and head[2]:
                known = not known
            yes, no = _branches(tail, "(", ")")
            if tail.startswith("(") and not no and BATCH_REDIRECT.match(_group(tail, "(", ")", ".bat")[1].lstrip()):
                yes = tail
            possible_flow = None
            for result, block in ((True, yes), (False, no)):
                if block and (known is None or known == result):
                    group = list(self.world.limit(_statements(block, ".bat"), MAX_SCRIPT_LINES))
                    flow = yield from self._batch_list(group, labels, doubtful or known is None, depth + 1, root=parts)
                    if flow:
                        possible_flow = flow if known is not None else (
                            "?" + flow.lstrip("?") if possible_flow in (None, "?" + flow.lstrip("?")) else "?")
            return possible_flow
        if verb == "for":
            loop = re.fullmatch(r"(.*?)\s+%{1,2}([a-z])\s+in\s+\((.*?)\)\s+do\s+(.+)", " " + rest, re.I | re.S)
            if loop:
                options, variable, values, body = loop.groups()
                elements = list(self.world.limit((match[0] for match in re.finditer(r'"[^"]*"|[^\s,;]+', values)), MAX_MENTIONS))
                simple = not options.strip() and "%" not in values
                if simple and any("*" in value or "?" in value for value in elements):
                    found = [self.glob(value) if "*" in value or "?" in value else (value,) for value in elements]
                    simple = all(matches is not None for matches in found)
                    if simple:
                        elements = [match for matches in found for match in matches]
                for value in self.world.limit(elements if simple else ("",), MAX_MENTIONS):
                    if not self.step(body):
                        break
                    command = body if not simple else re.sub(
                        rf"%{{1,2}}(~[a-zA-Z]*)?{variable}(?!\w)",
                        lambda m: value if not m[1] else _path_part(value, m[1], self.cwd) or m[0], body)
                    flow = yield from self._batch_statement(command, doubtful or not simple, depth + 1, parts, labels)
                    if flow:
                        return flow if simple else "?" + flow.lstrip("?")
            return
        if verb == "goto":
            label = rest.casefold().lstrip(":")
            return ":eof" if label == "eof" else label
        if verb == "exit":
            value = rest[2:].strip() if rest.casefold().startswith("/b") else rest
            if value:
                self.status = int(value) if not doubtful and re.fullmatch(r"-?[0-9]{1,10}", value) else None
                self.ok = None if self.status is None else not self.status
            return ":eof"
        if verb == "call" and rest.startswith(":"):
            label, *arguments = split_command_line(rest)
            if label[1:].casefold() in labels:
                previous, self.arguments = self.arguments, arguments
                try:
                    yield from self._batch_frame(parts, labels, doubtful, depth + 1, labels[label[1:].casefold()] + 1)
                finally:
                    self.arguments = previous
            return
        if verb == "call":  # CALL reads the %names% of its command once more.
            self.names_known = self.names_known and ".exe" in rest.casefold()  # Another batch file may set some.
            return (yield from self._batch_statement(self._batch_expand(rest), doubtful, depth + 1, parts, labels))

        if verb == "set":
            if prompt := re.fullmatch(r'/p\s+"?=([^"]*)"?\s*', rest, re.I):
                self._batch_output(prompt[1], doubtful or stdin != b"")
            self._batch_set(rest, doubtful)
            return
        if verb in ("setlocal", "endlocal"):
            if verb == "setlocal":
                if not self.world.within(len(self.scopes) - self.scope_base < MAX_SCOPES):
                    return
                self.scopes.append((self.names.copy(), self.delayed))
                for option in rest.casefold().split():
                    if option in ("enabledelayedexpansion", "disabledelayedexpansion"):
                        self.delayed = None if doubtful else option.startswith("enable")
                if rest:
                    self.result(True, doubtful)
            elif len(self.scopes) > self.scope_base:
                names, delayed = self.scopes.pop()
                if doubtful:
                    names = {name: value if self.names.get(name) == value else f"%{name}%"
                             for name, value in (self.names | names).items()}
                    delayed = delayed if delayed == self.delayed else None
                self.scope(names, delayed)
            return
        if verb in ("cd", "chdir", "pushd", "popd"):
            path = re.sub(r"^/d\s+", "", rest, flags=re.I)
            drive = ntpath.splitdrive(path.strip('"'))[0]
            if verb in ("cd", "chdir") and (not path or drive and not rest.casefold().startswith("/d ")
                                           and self.cwd and drive.casefold() != self.cwd[:2].casefold()):
                self.result(self.exists(path, directory=True) if path and len(path) > 2 else True, doubtful)
            else:
                self.location(path, doubtful, push=verb == "pushd", pop=verb == "popd")
            return
        if re.fullmatch(r"[a-z]:", verb) and not rest:
            if not self.cwd or self.cwd[:2].casefold() != verb:
                self.cwd = None  # Another drive's remembered directory is outside this model.
            self.result(None if self.cwd is None else True, doubtful)
            return
        if echo := re.fullmatch(r"echo(?:[.:(=,;\\/](.*)|[ \t](.*))?", line, re.I):
            text = echo[1] if echo[1] is not None else echo[2]
            if echo[2] is None or echo[2].strip().casefold() not in ("on", "off"):
                self._batch_output(None if text is None else text + "\r\n", doubtful)
            self.ok = None if doubtful else True
            return
        if verb in ("title", "cls", "color", "pause"):
            if verb == "pause":
                self._batch_output(None, doubtful)
            self.ok = None if doubtful else True
            return
        if verb in ("ver", "timeout", "chcp") or verb == "ping" and re.search(r"\s(?:127\.0\.0\.1|localhost)\b", line, re.I):
            self._batch_output(None, doubtful)
            self.result(True, doubtful)
            return
        if verb == "type" or _stem(verb) == "findstr":
            self._batch_text(verb, rest, stdin, doubtful)
            return
        if _stem(split_command_line(line)[0]) == "certutil" and self.certutil(line, doubtful):
            self._batch_output(None, doubtful)
            return
        if verb in FILE_VERBS or verb in ("attrib", "md", "mkdir", "rd", "rmdir"):
            self._batch_files(verb, rest, doubtful)
            if verb in ("copy", "xcopy", "move", "attrib"):
                self._batch_output(None, doubtful)
            return
        if stdin:
            self.world.unknown_command(line, self.cwd, stdin[:MAX_COMMAND_LINE].decode("cp1252", "replace"))
        self.status = self.ok = None
        self._batch_output(None, doubtful)
        yield line.rstrip(), doubtful or self.delayed is None and "!" in line, self.cwd

    def _batch_set(self, rest, doubtful):
        flag = re.match(r"/([ap])\s*", rest, re.I)
        body = rest[flag.end():] if flag else rest
        if quoted := re.fullmatch(r'"(.*)"[^"]*', body):
            body = quoted[1]
        flag = flag[1].casefold() if flag else ""
        assignment = re.fullmatch(r"([^=]+?)([-+*/]?)=(.*)" if flag == "a" else r"([^=]+)()=(.*)", body, re.S)
        if not assignment:
            return
        name, sign, value = assignment[1].strip().casefold(), assignment[2], assignment[3]
        if flag == "a":
            number = _arithmetic(f"{name}{sign}({value})" if sign else value, self.names)
            value = None if number is None else str(number)
        elif flag == "p":
            value = None
        self.names[name] = f"%{name}%" if doubtful or value is None else value
        if not doubtful:
            self.ok = True

    def _batch_output(self, text, doubtful):
        if self.output is not None:
            data = text.encode("cp1252", "replace") if isinstance(text, str) else text
            self.output.add(None if doubtful else data)

    def _flush_output(self):
        output = self.output
        if output is None or output.target is None or output.flushed and output.data == b"":
            return
        self.write_file(output.target, (output.data,), output.doubtful, output.append or output.flushed)
        output.data = bytearray()
        output.flushed = True

    def _batch_text(self, verb, rest, stdin, doubtful):
        args = re.findall(r'"[^"]*"|[^\s"]+', rest)
        if verb == "type":
            if self.output is not None:
                for path in args:
                    if path.casefold() != "nul" and self.exists(path) is not False:
                        self._batch_output(self.read_file(path), doubtful)
            known = [self.exists(path) for path in args if path.casefold() != "nul"]
            self.result(None if None in known else all(known), doubtful)
            return
        args = split_command_line("findstr " + rest)[1:]
        opts = {arg.casefold() for arg in args if arg.startswith("/") and not arg.casefold().startswith("/c:")}
        operands = [arg[3:] if arg.casefold().startswith("/c:") else arg for arg in args
                    if not arg.startswith("/") or arg.casefold().startswith("/c:")]
        data = self.read_file(operands[1]) if len(operands) == 2 else stdin if len(operands) == 1 else None
        word = operands[0] if operands else ""
        if data is None or not re.fullmatch(r"[\w-]+", word) or opts - {"/v", "/i", "/l", "/r"} or not self.world.spend(len(data)):
            self._batch_output(None, doubtful)
            self.status = self.ok = None
            return
        needle = word.encode("cp1252", "replace")
        if "/i" in opts:
            needle = needle.lower()
        inverse = "/v" in opts
        result = bytearray()
        for line in BytesIO(data):
            if (needle in (line.lower() if "/i" in opts else line)) != inverse:
                result.extend(line)
        self._batch_output(result, doubtful)
        self.result(bool(result), doubtful)

    def certutil(self, line, doubtful):
        parts = split_command_line(line)
        flags = ("-decode", "-decodehex")
        mode = next((arg.casefold() for arg in parts[1:] if arg.casefold() in flags), "")
        if not mode:
            return False
        operands = [arg for arg in parts[1:] if not arg.startswith("-")]
        if len(operands) not in (2, 3):
            self.result(False, doubtful)
            return True
        source, target = operands[:2]
        known = self.exists(source)
        overwrite = any(arg.casefold() == "-f" for arg in parts[1:])
        occupied = False if overwrite else self.exists(target)
        if known is False or occupied is True:
            self.result(False, doubtful)
            return True
        data = self.read_file(source) if not doubtful else None
        if data is not None and self.world.spend(len(data)):
            try:
                if mode == "-decode":
                    data = data.strip()
                    if data.startswith(b"-----BEGIN "):
                        data = data.split(b"\n", 1)[-1].partition(b"-----END ")[0]
                    data = base64.b64decode(data.translate(None, b" \t\r\n"), validate=True)
                else:
                    fmt = int(operands[2], 16 if operands[2].lower().startswith("0x") else 10) if len(operands) == 3 else 4
                    data = bytes.fromhex(data.decode("ascii")) if fmt in (4, 12) else None
            except ValueError:
                self.result(False, doubtful)
                return True
        else:
            data = None
        self.result(self.write_file(target, (data,), doubtful or known is None or occupied is None), doubtful)
        return True

    def _batch_files(self, verb, rest, doubtful):
        # Batch quotes don't escape a backslash at the end of a folder name.
        pattern = r'"[^"]*"|\+|[^\s"+]+' if verb == "copy" else r'"[^"]*"|[^\s"]+'
        tokens = re.findall(pattern, rest)
        options = {arg.casefold() for arg in tokens if arg.startswith("/")}
        args = [arg.strip('"') for arg in tokens if not arg.startswith("/")
                and not (verb == "attrib" and re.fullmatch(r"[+-][a-z]", arg, re.I))]
        if verb in FILE_VERBS:
            op = FILE_VERBS[verb]
            if verb == "copy" and "+" in args:
                args = [arg for arg in args if arg != "+"]
                op = "concat"
                tokens = [m[0] for m in re.finditer(pattern, rest) if not m[0].startswith("/")]
                if len(tokens) > 2 and tokens[-2] == "+":
                    args.append(args[0])  # With no destination, COPY concatenates into its first operand.
            modes = re.findall(r'"[^"]*"|(?<!\S)/([ab])(?=\s|$)', rest, re.I) if verb == "copy" else []
            mode = next((mode.casefold() for mode in reversed(modes) if mode), None)
            if verb == "xcopy" and len(args) >= 2 and self.exists(args[-1]) is not True:
                if not args[-1].endswith(("\\", "/")):
                    doubtful |= "/i" not in options or not (self.exists(args[0], directory=True) or re.search(r"[?*]", args[0]))
                    if "/i" in options:
                        args[-1] += "\\"
            replace = None if "/-y" in options and op not in ("delete", "rename") else op != "rename"
            if verb == "copy" and op == "copy" and args and self.exists(args[0], directory=True) is True:
                args[0] = ntpath.join(args[0], "*")
            success = self.change_files(op, args, doubtful, replace=replace, join=verb == "copy",
                                        ascii_copy=mode == "a" if mode else None, directories=verb in ("xcopy", "move", "ren", "rename"),
                                        recurse=bool(options & {"/s", "/e"}), xcopy=verb == "xcopy")
            self.result(success, doubtful)
            return
        if verb in ("rd", "rmdir"):
            guard = doubtful or "/s" in options and "/q" not in options
            results = []
            for path in args:
                known = self.exists(path, directory=True)
                if known is True:
                    known = self.change_files("delete", [path], guard, wildcard=False, directories=True, recurse="/s" in options)
                elif known is None and (target := shell_path(path, self.cwd)):
                    self.world.affect(target, tree=True)
                results.append(known)
            self.result(False if False in results or not results else None if None in results else True, guard)
            return
        results = [self.exists(path) if verb == "attrib" else self.mkdir(path, doubtful) for path in args]
        self.result(None if None in results or not args else all(results), doubtful)

    def ps_file(self, call, part, doubtful):
        method = call[1].casefold()
        values = _call_values(part[call.end():], ".ps1", self)
        if not method.startswith("write"):
            overwrite = len(values) > 2 and values[2] is True
            self.change_files(method, values[:1 if method == "delete" else 2], doubtful, wildcard=False, folder=False,
                              replace=overwrite)
            return
        if len(values) < 2:
            return
        target, value = values[:2]
        data = value if isinstance(value, bytes) and method == "writeallbytes" else None
        if method == "writeallbytes" and isinstance(value, list) and all(type(item) is int and 0 <= item <= 255 for item in value):
            data = bytes(value)
        if method == "writealltext" and isinstance(value, str):
            encoding = ("encoding", "utf-8") if len(values) == 2 else values[2]
            if isinstance(encoding, tuple) and encoding[0] == "encoding":
                data = value.encode(encoding[1], "replace")
                if len(values) > 2:
                    data = {"utf-8": b"\xef\xbb\xbf", "utf-16le": b"\xff\xfe"}.get(encoding[1], b"") + data
        self.write_file(target if isinstance(target, str) else None, (data,), doubtful)

    def ps_item(self, verb, rest, doubtful, incoming=None, content=None):
        switches = ("force", "recurse", "passthru", "append", "noclobber", "nonewline")
        parameters = ("path", "literalpath", "destination" if verb != "rename" else "newname", "filter", "include", "exclude",
                      "itemtype", "name", "value", "filepath", "encoding", "width")
        aliases = (("lp", "literalpath"), ("pspath", "literalpath"))
        position, named, enabled, _ = _ps_parameters(rest, parameters, switches, aliases, arrays=True)
        if "whatif" in enabled:
            return True
        for path in ("literalpath", "path", "filepath"):
            if path in named:
                position.insert(0, named[path])
                break
        if incoming and not position:
            position.append(incoming)
            named["literalpath"] = incoming
        if not position and "name" not in named:
            return False
        paths = position.pop(0) if position else ""
        paths = tuple(self.world.limit(paths, MAX_MENTIONS)) if isinstance(paths, tuple) else (paths,)
        if verb in ("new", "mkdir", "write", "append", "output"):
            name, itemtype, encoding = (named.get(key, "") for key in ("name", "itemtype", "encoding"))
            if not all(isinstance(value, str) for value in (name, itemtype, encoding)):
                return False
            value = named.get("value", position[0] if position else content)
            if isinstance(value, tuple) and "$unknown" not in value:
                value = ("" if "nonewline" in enabled else "\r\n").join(value)
            append = verb == "append" or "append" in enabled
            no_replace = verb == "new" and "force" not in enabled or "noclobber" in enabled
            for path in paths:
                if name:
                    path = ntpath.join(path, name)
                if verb == "mkdir" or verb == "new" and itemtype.casefold() in ("directory", "container"):
                    self.mkdir(path, doubtful, force="force" in enabled)
                    continue
                if not path or no_replace and self.exists(path) is True:
                    continue
                data = b"" if verb == "new" and not position and "value" not in named else None
                previous = self.read_file(path) if append else None
                codec = encoding.casefold() or ("unicode" if verb == "output" else next(
                    (key for key, (_, bom) in PS_TEXT_ENCODINGS.items() if bom and previous and previous.startswith(bom)), "default"))
                if isinstance(value, str) and value != "$unknown" and codec in PS_TEXT_ENCODINGS:
                    codec, bom = PS_TEXT_ENCODINGS[codec]
                    text = value if "nonewline" in enabled else value + "\r\n"
                    data = (b"" if previous else bom) + text.encode(codec, "replace")
                self.write_file(path, (data,), doubtful, append=append)
            return bool(name) or any(paths)
        if verb != "delete":
            target = named.get("newname", named.get("destination", position[0] if position else "." if verb == "copy" else None))
            if not isinstance(target, str):
                return False
            paths = (*paths, target)
        self.change_files(verb, paths, doubtful or any(key in named for key in ("filter", "include", "exclude")),
                          wildcard="literalpath" not in named, replace=verb == "copy" or verb == "move" and "force" in enabled,
                          directories=True, recurse="recurse" in enabled)
        return True

    def ps_expand(self, text):
        def variable(match):
            name = (match[1] or match[2]).casefold()
            if name.startswith("env:") and not isinstance(self.names.get("$" + name), str):
                reference = "%" + name[4:] + "%"
                value = self.expand(reference)
                return value if value != reference else match[0]
            if name == "psscriptroot" and self.path:
                return ntpath.dirname(self.path)
            if name == "pwd" and self.cwd:
                return self.cwd
            value = self.ps_names(name).get("$" + re.sub(r"^(?:script|global|local):", "", name))
            known = isinstance(value, (str, int)) and self.world.spend(len(str(value)))
            return str(value) if known else match[0]

        def token(match):
            raw = match[0]
            if raw.startswith(("'", "\x60")):
                return raw
            inner = raw[1:-1] if raw.startswith('"') else raw
            value = PS_VARIABLE.sub(variable, inner)
            return _ps_quote(value) if value != inner else raw

        value = re.sub(PS_HERE + r"""|'(?:''|[^'])*'|"(?:\x60.|[^"\x60])*"|\x60.|\$(?:\{[\w:]+\}|[\w:]+)[\\/\w.-]*""",
                       token, text, flags=re.S)
        self.world.within(len(value) <= MAX_SCRIPT)
        return value[:MAX_SCRIPT]

    def ps_assigned(self, expression, depth=0):
        """What an assignment stores: a text, a number, a list or a table. None when a command gives it or it is unknown."""
        expression = expression.strip()
        if not self.world.within(depth <= MAX_NESTING):
            return None
        if expression.casefold().startswith(("new-scheduledtaskaction ", "new-scheduledtask ")):
            return self.ps_task_action(expression)
        if content := self.ps_content(expression):
            return content
        if expression.startswith("@{"):
            inside, _ = _group(expression[1:], "{", "}")
            entries = (re.fullmatch(r"(\w+)\s*=\s*(.*)", part, re.S)
                       for _, part in self.world.limit(_statements(inside, ".ps1"), MAX_MENTIONS))
            return {entry[1]: self.ps_assigned(entry[2], depth + 1) for entry in entries if entry}
        if span := re.fullmatch(r"(-?\d{1,9})\s*\.\.\s*(-?\d{1,9})", expression):
            first, last = int(span[1]), int(span[2])
            step = 1 if last >= first else -1
            return range(first, last + step, step)
        value = _value(expression, ".ps1", self) if expression else None
        if value is None and len(parts := list(self.world.limit(_commas(expression, ".ps1"), MAX_MENTIONS))) > 1:
            values = [_value(part, ".ps1", self) for part in parts]
            return None if None in values else values
        return value

    def ps_literals(self, part, unknown_values=False, arrays=False):
        """The statement with each value that can be told written in its place."""
        self.world.within(len(part) <= MAX_SCRIPT)
        part = part[:MAX_SCRIPT]
        reader = _Value(part, ".ps1", self)
        if not reader.complete:
            return "$unknown"
        pieces, done = [], 0
        while reader.at < len(reader.tokens):
            start, match = reader.at, reader.tokens[reader.at]
            token, before, written = match[0], part[max(0, match.start() - 1):match.start()], None
            if token == "@" and (name := re.compile(r"\w+").match(part, match.end())):
                table = self.names.get("$" + name[0].casefold())
                if isinstance(table, dict):
                    written = " ".join(f"-{key} " + _ps_quote(" ".join(map(str, value)) if isinstance(value, list)
                                                             else "$unknown" if value is None else str(value))
                                       for key, value in table.items())
                    end, reader.at = name.end(), start + 2
                elif arrays and isinstance(table, list) and table and all(isinstance(item, str) for item in table):
                    written, end, reader.at = " ".join(map(_ps_quote, table)), name.end(), start + 2
            if written is None and (token[0] in "'\"$[" or token.startswith(("@'", '@"'))
                  or token == "(" and not re.match(r"[\w)\]@]", before) or arrays and token == "@"
                  or token.casefold() == "-join") and (
                    not re.match(r"[\w\\]", before)):
                reader.depth = 0
                try:
                    value = reader.expression()
                    end = reader.tokens[reader.at - 1].end()
                    plain = reader.at == start + 1 and token[0] in "'\"" and "$(" not in token and "`" not in token
                    if type(value) in (str, int) and not plain and part[end:end + 1] in ("", " ", "\t", "\n", "\r", ")", ",", ";"):
                        written = _ps_quote(str(value))
                    elif arrays and isinstance(value, list) and all(isinstance(item, str) for item in value):
                        written = ",".join(map(_ps_quote, value)) or "$unknown"
                except (_Unknown, IndexError, TypeError, ValueError, OverflowError):
                    if token.startswith(("@'", '@"')) or unknown_values and token[0] in '$"':
                        end, written = match.end(), "$unknown"
            if written is None:
                reader.at = start + 1
                continue
            pieces += part[done:match.start()], written
            done = end
        return self.ps_expand("".join(pieces) + part[done:])

    def ps_call(self, part, guard):
        """The start that a method call makes, as (command, doubtful, folder). None when the statement calls none."""
        masked = _script_code(part, ".ps1", mask_strings=True)
        call = PS_METHOD.search(masked)
        if not call:
            return None
        method, owner = (call[1] or call[2]).casefold(), masked[:call.start()].rstrip()
        inside, _ = _group(part[call.end():], "(", ")")
        if call[2] and not owner.casefold().endswith("process]"):
            return None
        info = None  # A ProcessStartInfo object whose fields were set before.
        if method == "start":
            name = inside.strip() if call[2] else (re.search(r"\$[\w.]+$", owner) or [""])[0]
            keys = (f"{name}.startinfo.filename", f"{name}.filename") if name.startswith("$") else ()
            info = next((key.casefold()[:-9] for key in keys if key.casefold() in self.names), None)
            if info is None and not call[2]:
                return None
        if info is None:
            values = _call_values(part[call.end():], ".ps1", self)
        else:
            values = [self.names.get(info + ".filename"), self.names.get(info + ".arguments", "")]
        if values[:1] in ([], [""]):
            return None
        if not isinstance(values[0], str):
            return _unknown_start(part), True, self.cwd
        command = re.sub(r"%[\w()]+%", lambda m: self.expand(m[0]), _method_command(method, values))
        folder, guard = self.cwd, guard or method == "create" and not self.wmi
        if method == "shellexecute" and len(values) > 2 and values[2] != "":
            folder = shell_path(values[2], folder) if isinstance(values[2], str) else None
        return command, guard, folder

    def ps_launched(self, statement):
        """A statement that starts a program, with its lists written out."""
        text = self.ps_literals(statement, arrays=True).removeprefix("&").removeprefix(". ").lstrip()
        if text.startswith("'") and (token := PS_TOKEN.match(text)):
            text = '"' + _ps_value(token[0]) + '"' + text[token.end():]
        return text

    def ps_started(self, command, line, doubtful, folder):
        """Follow a command. A launcher whose target stayed an expression is reported as not followed."""
        told = False
        for step in self.ps_run(command, doubtful, folder):
            told = told or step[0].startswith("$")
            yield step
        if not told and _unread_target(line):
            yield _unknown_start(line), True, folder

    def ps_run(self, command, doubtful, folder):
        """A program that PowerShell starts, also through the shells that it starts it in."""
        yield from command_contexts(command, self.world, folder, self.level + 1, doubtful or self.doubtful)

    def ps_output(self, text):
        text = re.sub(r"^(?:write-output|echo|write)\s+(?:-inputobject\s+)?", "", text, flags=re.I)
        value = _value(text, ".ps1", self) if text else None
        return value if isinstance(value, str) else None

    def ps_content(self, text):
        """Read the text of the file named by Get-Content -Raw or Get-Content | Out-String."""
        if not re.match(r"(?i)\s*\(?\s*(?:get-content|gc)\s", text):
            return None
        if text.startswith("("):
            text, tail = _group(text, "(", ")")
            if tail.strip():
                return None
        steps = list(islice(_statements(text, ".ps1"), 3))
        if not steps or len(steps) > 2:
            return None
        piped = len(steps) == 2 and steps[1][0] == "|" and steps[1][1].casefold() == "out-string"
        if len(steps) == 2 and not piped:
            return None
        _, *tail = steps[0][1].split(None, 1)
        rest = tail[0] if tail else ""
        position, options, switches, unknown = _ps_parameters(self.ps_literals(rest), ("path", "literalpath"), ("raw",))
        path = options.get("literalpath", options.get("path", position[0] if position else ""))
        if not unknown and path and (piped or "raw" in switches):
            data = self.read_file(path)
            if data is not None and self.world.within(len(data) <= MAX_SCRIPT) and self.world.spend(len(data)):
                return _script_string(data)
        return None

    def ps_process_method(self, word, rest):
        wmi = word == "invoke-wmimethod"
        options = ("class", "name", "argumentlist") if wmi else ("classname", "methodname", "arguments")
        collection = re.search(r"(?<![\w])@(\(|\{)", _script_code(rest, ".ps1", mask_strings=True))
        value = None
        if collection:
            expression = rest[collection.start():]
            _, tail = _group(expression[1:], collection[1], ")" if collection[1] == "(" else "}")
            end = len(rest) - len(tail)
            value = self.ps_assigned(rest[collection.start():end])
            rest = rest[:collection.start()] + "$collection" + rest[end:]
        aliases = (("args", "argumentlist"),) if wmi else ()
        positional, named, _, unknown = _ps_parameters(
            self.ps_literals(rest), options + ("computername", "namespace", "cimsession", "credential",
                                                "throttlelimit", "operationtimeoutsec"), ("asjob", "enableallprivileges"), aliases)
        for option in options:
            if option not in named and positional:
                named[option] = positional.pop(0)
        if named.get(options[0], "").casefold() != "win32_process" or named.get(options[1], "").casefold() != "create":
            return None
        if unknown or "cimsession" in named or named.get("computername", ".").casefold() not in (".", "localhost"):
            return "$unknown"
        argument = named.get(options[2], "$unknown")
        if value is None:
            value = self.ps_names(argument[1:]).get(argument.casefold()) if argument.startswith("$") else None
        if isinstance(value, dict):
            return next((item for key, item in value.items() if key.casefold() == "commandline" and isinstance(item, str)), "$unknown")
        if wmi and isinstance(value, list):
            return value[0] if value and isinstance(value[0], str) else "$unknown"
        return argument if wmi else "$unknown"

    def ps_names(self, name):
        if name.lstrip("$").startswith(("script:", "global:", "env:")) and isinstance(self.names, ChainMap):
            return self.names.maps[-1]
        if name.lstrip("$").startswith("local:") and isinstance(self.names, ChainMap):
            return self.names.maps[0]
        return self.names

    @contextmanager
    def ps_scope(self, local):
        names, functions = self.names, self.functions
        if local:
            self.names = names.new_child() if isinstance(names, ChainMap) else ChainMap({}, names)
            self.functions = functions.copy()
        try:
            yield
        finally:
            self.names, self.functions = names, functions

    def ps_items(self, text):
        word, *tail = text.split(None, 1)
        if word.casefold() not in ("get-item", "gi", "get-childitem", "gci", "ls"):
            return None
        tokens = PS_TOKEN.findall(tail[0] if tail else "")
        flags = {token.casefold() for token in tokens if token.startswith("-")}
        paths = [_ps_value(token) for token in tokens if not token.startswith("-")]
        if flags - {"-path", "-literalpath", "-force", "-file", "-directory"}:
            return None
        listing = word.casefold() in ("get-childitem", "gci", "ls")
        matches = []
        for path in self.world.limit(paths or (["."] if listing else []), MAX_MENTIONS):
            if listing and self.exists(path, directory=True) is True:
                matches.append(self.glob(ntpath.join(path, "*"), directories="-file" not in flags))
            elif "-literalpath" not in flags and re.search(r"[?*]", path):
                matches.append(self.glob(path, directories="-file" not in flags))
            else:
                matches.append({True: (path,), None: None, False: ()}[self.exists(path)])
        return None if None in matches else [path.strip('"') for found in matches for path in found
                                            if "-directory" not in flags or self.exists(path, directory=True) is True]

    def ps_task_action(self, text, depth=0):
        if not self.world.within(depth <= MAX_NESTING) or not self.world.spend(len(text)):
            return None
        word, _, rest = text.strip().partition(" ")
        if word.casefold() == "new-scheduledtaskaction":
            options = ps_task_options(self.ps_literals(rest))
            return ("task-action", options) if options.get("execute") else None
        if word.casefold() == "new-scheduledtask":
            return self.ps_task_action(_ps_task_input(rest), depth + 1)
        value = self.names.get(text.casefold())
        return value if isinstance(value, tuple) and value[0] == "task-action" else None

    def powershell(self, code, doubtful=False, depth=0):
        """Follow conditions, blocks and functions. Returns how the code may have ended early."""
        if not self.world.within(depth <= MAX_SHELLS * 2) or not self.world.spend(len(code)):
            return
        self.wmi = self.wmi or "win32_process" in code.casefold()
        leaving, previous = None, ""
        code = re.sub(r"\x60\r?\n", " ", code)
        statements = self.world.limit(_statements(code, ".ps1"), MAX_SCRIPT_LINES)
        trap = False
        if "trap" in code.casefold():
            statements = list(statements)
            trap = any(re.match(r"trap\s*(?:\[[^\]]+\]\s*)?\{", part, re.I) for _, part in statements)
        for before, part in statements:
            if part.startswith("}"):
                part = part.lstrip("} ")
            if not self.step(part):
                break
            # A backtick in front of a letter of a bare word changes nothing.
            part = re.sub("(" + PS_HERE + r"""|'(?:''|[^'])*'|"(?:\x60.|[^"\x60])*")|\x60(.?)""",
                          lambda m: m[1] or m[2], part, flags=re.S)
            if not part:
                continue
            guard = doubtful or before in ("&&", "||")
            piped, previous = previous if before == "|" else "", ""
            if ">" in part:
                part, output, append = _ps_redirect(part)
                if output:
                    self.ps_item("output", self.ps_literals(output) + (" -Append" if append else ""), guard,
                                 content=self.ps_output(part))
            assignment = re.fullmatch(r"(\$[\w:]+(?:\.\w+){0,2})\s*(\+?)=(?!=)\s*(.*)", part, re.S)
            if assignment:
                key, value = assignment[1].casefold(), self.ps_assigned(assignment[3])
                names = self.ps_names(key)
                key = re.sub(r"^\$(?:script|global|local):", "$", key)
                if assignment[2]:
                    old = names.get(key)
                    size = len(old) + len(value) if isinstance(old, str) and isinstance(value, str) else 0
                    value = old + value if size and size <= MAX_SCRIPT and self.world.spend(size) else None
                    if isinstance(old, list) and self.world.within(len(old) < MAX_MENTIONS):
                        more = self.ps_assigned(assignment[3])
                        more = more if isinstance(more, list) else [more]
                        value = None if None in more else old + more
                fields = self.owners.get(key, ())
                for name in fields:
                    if isinstance(names, ChainMap):
                        names[name] = None  # Mask fields inherited from the caller.
                    else:
                        names.pop(name, None)
                for dot in re.finditer(r"\.", key):
                    self.owners.setdefault(key[:dot.start()], set()).add(key)
                names[key] = None if guard else value
                if value is not None:
                    continue
                part = assignment[3]  # What is assigned is what a command returns: the command runs.
                if not part:
                    continue
            condition = re.fullmatch(r"if\s*\((.*?)\)\s*(\{.+)", part, re.I | re.S)
            if condition:
                known = self.condition(self.ps_expand(condition[1]), ".ps1")
                yes, no = _branches(condition[2], "{", "}")
                ended = (yield from self.powershell(yes, guard or known is None, depth + 1)) if known is not False else None
                if known is not True and no:
                    body, _ = _branches(no, "{", "}")
                    otherwise = yield from self.powershell(body, guard or known is None, depth + 1)
                    ended = ended or otherwise
                if ended in PS_JUMPS and not (trap and ended == "throw"):
                    return ended
                leaving = leaving or ended
                doubtful = doubtful or bool(ended)
                continue
            dot = part.startswith(". ")
            word = re.match(r"[\w-]+", part[2:].lstrip() if dot else part)
            word = word[0].casefold() if word else ""
            if word == "throw" and trap:
                leaving, doubtful = "maybe throw", True
                continue
            if word in PS_JUMPS:
                return "maybe " + word if guard else word
            if word in ("wait-job", "receive-job"):
                position, options, switches, unknown = _ps_parameters(part[len(word):], ("job", "name", "timeout"),
                                                                      ("any", "force", "keep", "wait"))
                if not (guard or unknown or "any" in switches or "timeout" in options) and (word == "wait-job" or "wait" in switches):
                    query = options.get("job", position[0] if position else piped)
                    self.world.wait_for_jobs(f'-name {options["name"].casefold()}' if "name" in options else query.casefold())
                continue
            if word in ("invoke-wmimethod", "invoke-cimmethod", "iwmi", "icim"):
                method = {"iwmi": "invoke-wmimethod", "icim": "invoke-cimmethod"}.get(word, word)
                command = self.ps_process_method(method, part[len(word):])
                if command and command.startswith("$"):
                    yield "$unknown " + part, True, self.cwd
                elif command:
                    yield from self.ps_run(command, guard, self.cwd)
                continue
            if word in ("new-scheduledtaskaction", "new-scheduledtask"):
                previous = part
                continue
            if word in ("register-scheduledtask", "set-scheduledtask"):
                value = self.ps_task_action(_ps_task_input(part) or piped)
                if xml := re.search(r"(?i)(?<!\S)-xml\s+(?=\()", _script_code(part, ".ps1", mask_strings=True)):
                    _, tail = _group(part[xml.end():], "(", ")")
                    end = len(part) - len(tail)
                    operand = part[xml.end():end]
                    text = self.ps_content(operand) or _value(operand, ".ps1", self)
                    part = part[:xml.end()] + _ps_quote(text if isinstance(text, str) else "$unknown") + tail
                part = self.ps_literals(part)
                if value:
                    options = " ".join(f"-{key} {_ps_quote(value[1][key])}" for key in ("execute", "argument", "workingdirectory")
                                       if key in value[1])
                    part += " -Action (New-ScheduledTaskAction " + options + " )"
                yield "powershell " + part, guard, self.cwd
                continue
            if word in PS_REGISTRY or word in (
                    "unregister-scheduledtask", "disable-scheduledtask", "enable-scheduledtask", "start-scheduledtask",
                    "new-service", "remove-service", "set-service", "start-service", "set-itemproperty", "new-itemproperty",
                    "remove-itemproperty", "clear-itemproperty"):
                yield "powershell " + self.ps_literals(part), guard, self.cwd
                continue
            if word in PS_FILES and not dot:
                verb = PS_FILES[word]
                writes_text = verb in ("write", "append", "output")
                operands = self.ps_literals(part[len(word):], unknown_values=writes_text, arrays=True)
                content = self.ps_output(piped) if piped and writes_text else None
                items = self.ps_items(piped) if piped and content is None else None
                if items is None:
                    if not self.ps_item(verb, operands, guard, content=content) and piped:
                        self.world.doubt_paths(map(_ps_value, PS_TOKEN.findall(piped)[1:]), self.cwd)
                else:
                    for item in self.world.limit(items, MAX_MENTIONS):
                        self.ps_item(verb, operands, guard, item)
                continue
            if word in ("set-location", "sl", "cd", "chdir", "push-location", "pushd", "pop-location", "popd"):
                positional, options, _, unknown = _ps_parameters(
                    self.ps_literals(part[len(word):]), ("path", "literalpath", "stackname"),
                    ("passthru",), (("lp", "literalpath"), ("pspath", "literalpath")))
                value = options.get("literalpath", options.get("path", positional[0] if positional else "$unknown"))
                if unknown or "stackname" in options:
                    value = "$unknown"
                self.location(value, guard, push=word in ("push-location", "pushd"), pop=word in ("pop-location", "popd"))
                continue
            # Any other block may run: a loop, an arm of switch or what a command such as ForEach-Object is given.
            block = re.search(r"(?<![$@])\{", _script_code(part, ".ps1", mask_strings=True))
            if block and word != "catch" or word in ("function", "filter", "class", "foreach", "for", "while", "switch"):
                if not block:
                    continue
                body, tail = _group(part[block.start():], "{", "}")
                name = re.match(r"(?:function|filter)\s+([\w-]+)", part, re.I)
                if name:
                    self.functions[name[1].casefold()] = [body, False]
                    continue
                head = part[:block.start()].strip()
                if word in ("where-object", "where", "select-object", "select") and piped:
                    previous = "? " + piped.partition(" ")[2]
                if not head and before != "&":
                    previous = part
                    continue
                invoked = head == "." or not head and before == "&"
                if word in ("start-job", "start-threadjob"):
                    _, options, _, _ = _ps_parameters(head[len(word):], ("name", "scriptblock"), ())
                    identity = (assignment[1].casefold() if assignment else None, f'-name {options["name"].casefold()}'
                                if "name" in options else None)
                    folder, locations = self.cwd, self.locations.copy()
                    with self.ps_scope(True), self.world.background_job(identity):
                        try:
                            yield from self.powershell(body, guard, depth + 1)
                        finally:
                            self.cwd, self.locations = folder, locations
                    previous = "start-job"
                    continue
                certain = invoked or word in ("try", "do", "finally")
                rounds = [None]
                pipeline = word == "foreach-object" or head == "%"
                if pipeline and piped:
                    items = self.ps_items(piped)
                    if items is not None:
                        rounds, certain = items, True
                    else:
                        self.world.doubt_paths(map(_ps_value, PS_TOKEN.findall(piped)[1:]), self.cwd)
                if loop := re.fullmatch(r"foreach\s*\(\s*(\$\w+)\s+in\s+(.+)\)", head, re.I | re.S):
                    items = self.ps_assigned(loop[2])
                    items = [items] if isinstance(items, (str, int)) else items
                    if isinstance(items, (list, range)) and not items:
                        continue
                    certain = isinstance(items, (list, range))
                    rounds = items if certain else [None]
                    simple = body.strip()
                    if PS_START.match(simple) and not re.search(r"[;|&\n]|" + re.escape(loop[1]) + r"\b", simple, re.I):
                        target, _ = _ps_start(self.ps_literals(simple))
                        program = split_command_line(target)[0]
                        if program.casefold().endswith(".exe") and _stem(program) not in MODELED_TOOLS:
                            rounds = rounds[:1]  # Every round starts the same executable.
                for item in self.world.limit(rounds, MAX_MENTIONS):
                    if loop:
                        self.names[loop[1].casefold()] = item
                    if pipeline:
                        self.names["$_"] = item
                    with self.ps_scope(invoked and head != "."):
                        ended = yield from self.powershell(body, guard or not certain, depth + 1)
                    if word == "try":
                        typed_jump = None
                        while catch := re.match(r"\s*catch\b([^{]*)(?=\{)", tail, re.I):
                            handler, tail = _group(tail[catch.end():], "{", "}")
                            if ended not in ("throw", "maybe throw"):
                                continue
                            typed = bool(catch[1].strip())
                            result = yield from self.powershell(handler, guard or typed or ended != "throw", depth + 1)
                            if not typed:
                                ended = result or typed_jump
                            else:
                                typed_jump = typed_jump or result
                                ended = "maybe throw"
                    if word == "try" and (final := re.match(r"\s*finally\s*(?=\{)", tail, re.I)):
                        handler, _ = _group(tail[final.end():], "{", "}")
                        ended = (yield from self.powershell(handler, guard, depth + 1)) or ended
                    if invoked and ended in ("return", "maybe return"):
                        break
                    if ended in ("break", "maybe break") and word in ("for", "foreach", "while", "switch", "do"):
                        break
                    if ended in PS_JUMPS and not (trap and ended == "throw"):
                        return ended
                    leaving = leaving or ended
                    doubtful = doubtful or bool(ended)
                continue
            if word in self.functions:
                self.functions[word][1] = True
                with self.ps_scope(not dot):
                    ended = yield from self.powershell(self.functions[word][0], guard, depth + 1)
                if ended in PS_JUMPS - {"return"} and not (trap and ended == "throw"):
                    return ended
                if ended and ended.removeprefix("maybe ") != "return":
                    leaving, doubtful = ended, True
                continue
            if dot and (target := PS_TOKEN.match(self.ps_literals(part[2:].lstrip()))):
                path = shell_path(_ps_value(target[0]), self.cwd)
                if path and path.casefold().endswith(".ps1") and (data := self.read_file(path)) is not None:
                    if self.world.within(len(data) <= MAX_SCRIPT):
                        prior, self.path = self.path, path
                        try:
                            ended = yield from self.powershell(_script_code(_script_string(data), ".ps1"), guard, depth + 1)
                        finally:
                            self.path = prior
                        if ended in PS_JUMPS - {"return"} and not (trap and ended == "throw"):
                            return ended
                        if ended and ended.removeprefix("maybe ") != "return":
                            leaving, doubtful = ended, True
                    continue
            if file_call := PS_FILE_METHOD.match(part):
                self.ps_file(file_call, part, guard)
                continue
            statement, part = part, self.ps_literals(part)
            previous = "? " + piped.partition(" ")[2] if word in ("where-object", "where", "select-object", "select") and piped else part
            call = self.ps_call(part, guard)
            if call:
                command, unsure, folder = call
                yield from self.ps_run(command, unsure, folder)
                continue
            for method in self.world.limit(re.finditer(r"(?:\.|::)(\w+)(?=\s*\()", _script_code(part, ".ps1", mask_strings=True)),
                                           MAX_SCRIPT_STARTS):
                if method[1].casefold() not in READ_METHODS:
                    self.world.doubt_paths(_call_values(part[method.end():], ".ps1", self), self.cwd)
            called = before == "&" or part.startswith("&") or part.startswith(". ")
            part = part.removeprefix("&").removeprefix(". ").lstrip()
            if evaluated := re.match(r"(?:iex|invoke-expression)(?![\w-])\s*(?:-command\s+)?(.*)", part, re.I | re.S):
                text = _value(evaluated[1] or piped, ".ps1", self) if evaluated[1] or piped else None
                if isinstance(text, str) and self.world.within(depth < MAX_SHELLS * 2):
                    ended = yield from self.powershell(text, guard, depth + 1)
                    if ended in PS_JUMPS and not (trap and ended == "throw"):
                        return ended
                    if ended:
                        leaving, doubtful = ended, True
                else:
                    yield _unknown_start(part), True, self.cwd
                continue
            if not part:
                continue
            if called:
                if part.startswith("'") and (token := PS_TOKEN.match(part)):
                    part = '"' + _ps_value(token[0]) + '"' + part[token.end():]
            elif part[0] in "'\"$[@(-!" or part[0].isdigit():
                continue  # A value, which runs nothing.
            program = split_command_line(part)[0]
            if not program:
                continue
            if PS_START.match(part):
                part = self.ps_launched(statement)
                target, folder = _ps_start(part)
                if target and re.match(r"[$@(]", split_command_line(target)[0]):
                    yield _unknown_start(target), True, self.cwd
                    continue
                if target and _stem(split_command_line(target)[0]) in MODELED_TOOLS:
                    current = shell_path(folder, self.cwd) if folder else self.cwd
                    yield from self.ps_started(target, target, guard or current is None, current)
                    continue
                if target and _unread_target(target):
                    yield _unknown_start(target), True, self.cwd
            elif re.match(r"[$@(]", program) or PS_UNKNOWN_TARGET.match(part):
                yield _unknown_start(part), True, self.cwd
                continue
            if (called or re.match(r"(?i)\.{0,2}[\\/]|[a-z]:", program)
                    or program.casefold().endswith((".exe", ".com", ".bat", ".cmd"))
                    or _stem(program) in (RUNNERS | SHELLS | {"reg", "certutil"}) - {"call", "sc"}):
                if piped:
                    self.world.unknown_command(part, self.cwd, piped)
                if PS_START.match(part):
                    yield from self.ps_run(part, guard, self.cwd)
                else:
                    line = _ps_native(self.ps_launched(statement))
                    yield from self.ps_started(line, line, guard, self.cwd)
            else:
                self.world.unknown_command(part, self.cwd, piped)
                yield "powershell " + part, guard, self.cwd
        if not depth:
            for body, called in list(self.functions.values()):
                if not called:
                    with self.ps_scope(True), self.world.forecasting(True):
                        yield from self.powershell(body, True, 1)
        return leaving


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


def _ps_native(line):
    """The command line that PowerShell gives a program: each item of a list is an argument, without single quotes."""
    head = re.match(r'\s*(?:"[^"]*"|\S+)', line)
    if not head:
        return line

    def words(match):
        items = PS_TOKEN.findall(match[0])
        # The sample gets its own arguments as they are written.
        if len(items) == 1 and not (items[0].startswith("'") and _launcher(line)):
            return match[0]
        return " ".join(f'"{value}"' if (not value or " " in value) and '"' not in value else value
                        for value in map(_ps_value, items))

    quoted = r"""(?:'(?:''|[^'])*'|"(?:\x60.|[^"\x60])*")"""
    arguments = rf"""(?<!\S){quoted}(?:\s*,\s*{quoted})*(?!\S)|"(?:\x60.|[^"\x60])*\""""
    return line[:head.end()] + re.sub(arguments, words, line[head.end():])


def _forfiles_runs(command, args, world, cwd):
    """The command of FORFILES for each file that the model has, with the folder in which it runs."""
    given = {flag.casefold(): value for flag, value in zip(args, args[1:]) if flag.casefold() in ("/p", "/m")}
    folder = shell_path(world.expand(given.get("/p", ".")), cwd or None)
    mask = given.get("/m", "*")
    variable = r"(?i)@(file|fname|ext|path)\b"
    paths = None
    if folder and re.search(variable, command):
        if any(arg.casefold() == "/s" for arg in args):
            paths = [path for path, directory in world.tree(folder) if not directory
                     and (mask in ("*", "*.*") or fnmatchcase(ntpath.basename(path).casefold(), mask.casefold()))]
        else:
            paths = world.glob(ntpath.join(folder, mask))
    if not paths:
        return ((command, cwd),)  # As it stands, which is reported where it cannot be followed.

    def run(path):
        path = path.strip('"')
        name = ntpath.basename(path)
        stem, extension = ntpath.splitext(name)
        values = {"file": name, "fname": stem, "ext": extension[1:], "path": path}
        # FORFILES puts each value in quotes.
        line = re.sub(variable, lambda match: f'"{values[match[1].casefold()]}"', command)
        return line.replace('"."', "."), ntpath.dirname(path)  # "name"."ext" is one word to CMD.

    return tuple(map(run, world.limit(paths, MAX_MENTIONS)))


def _powershell_code(line):
    """What follows the options of powershell.exe, and whether that is a command, a file or an encodedcommand."""
    while option := PS_PARAMETER.match(line):
        word = option[1].casefold()
        name, takes_value = next(((name, value) for name, shortest, other, value in PS_PARAMETERS
                                  if word == other or name.startswith(word) and word.startswith(shortest)), ("", False))
        if not name:
            break  # The first word that is no parameter begins the command.
        line = line[option.end():]
        if name in ("command", "file", "encodedcommand"):
            return name, line
        if takes_value:
            line = PS_PARAMETER_VALUE.sub("", line, 1)
    return "command", line


def command_steps(command, *world):
    """Yield commands and whether their execution is uncertain."""
    return ((part, doubtful) for part, doubtful, _ in command_contexts(command, World(*world)))


def _commands(steps, world, doubtful=False):
    """Keep the emitted commands within the Windows command line limit."""
    for command, guard, cwd in steps:
        limit = MAX_SCRIPT if command.casefold().startswith("powershell register-scheduledtask ") else MAX_COMMAND_LINE
        world.within(len(command) <= limit)
        yield command[:limit], doubtful or guard, cwd


def command_contexts(command, world, cwd="", depth=0, doubtful=False):
    """Yield commands, uncertainty and the directory at each invocation."""
    yield from _commands(_command_contexts(command, world, cwd, depth, doubtful), world)


def _command_contexts(command, world, cwd, depth, doubtful):
    command = command.strip()
    world.within(len(command) <= MAX_COMMAND_LINE)
    command = command[:MAX_COMMAND_LINE]
    if not command:
        return
    if not world.within(depth < MAX_SHELLS):
        yield _unknown_start(command), True, cwd
        return
    inner, folder = start_target(command)
    # PowerShell's own reader expands the lists and variables that the short way leaves as they are.
    if inner != command and _stem(split_command_line(inner)[0]) in MODELED_TOOLS and not (
            POWERSHELL_RUNS.match(command) and _unread_target(inner)):
        current = shell_path(folder, cwd) if folder else cwd
        if current and folder and world.state(current, world.directory(current), directory=True) is not True:
            current = None
        yield from command_contexts(inner, world, current, depth + 1, doubtful or current is None)
        return
    shell = CMD_RUNS.match(command)
    if shell:
        rest = command[shell.end():].strip()
        plain = rest.count('"') == 2 and not re.search(r"[&<>()@^|]", rest) and "/s" not in shell[1].lower()
        if rest.startswith('"') and not plain:
            before, _, after = rest[1:].rpartition('"')
            rest = before + after
        delayed = shell[1].casefold().rfind("/v:on") > shell[1].casefold().rfind("/v:off")
        for part, guard, folder in _Shell(world, cwd=cwd, delayed=delayed, doubtful=doubtful).batch(rest):
            yield from command_contexts(part, world, folder, depth + 1, doubtful or guard)
        return
    shell = POWERSHELL_RUNS.match(command)
    if shell:
        kind, code = _powershell_code(command[shell.end():].strip())
        reader = _Shell(world, cwd=cwd, doubtful=doubtful)
        reader.level = depth
        if kind == "encodedcommand":
            try:
                code = base64.b64decode(code.split(None, 1)[0].strip("\"'"), validate=True).decode("utf-16le")
            except (ValueError, IndexError):
                yield _unknown_start(command), True, cwd
                return
            yield from _commands(reader.powershell(_script_code(code, ".ps1")), world, doubtful)
        elif kind == "file":
            target = split_command_line(code)[0]
            if target.casefold().endswith(".ps1"):
                yield "powershell -File " + code, doubtful, cwd
            elif "$" in target or "%" in target:
                yield _unknown_start(command), True, cwd
        elif code == "-":
            yield _unknown_start(command), True, cwd  # The code comes from another program.
        else:
            if len(code) >= 2 and code[0] == code[-1] == '"':
                code = code[1:-1]
            yield from _commands(reader.powershell(_script_code(code, ".ps1")), world, doubtful)
        return
    program, *args = split_command_line(command)
    tool = _stem(program)
    if tool in ("wmic", "forfiles"):
        options = [arg.casefold() for arg in args]
        created = tool == "wmic" and {"process", "win32_process"} & set(options) and next(
            (at + 2 for at in range(len(options)) if options[at:at + 2] == ["call", "create"]), 0)
        if created:
            target = args[created] if len(args) > created else ""
        elif tool == "forfiles":
            target = next((arg for flag, arg in zip(options, args[1:]) if flag == "/c"), "")
            target = re.sub("0x22", '"', target, flags=re.I)
        else:
            target = ""
        if target:
            remote = any(option.startswith("/node:") for option in options)
            runs = _forfiles_runs(target, args, world, cwd) if tool == "forfiles" else ((target, cwd),)
            for line, folder in runs:
                yield from command_contexts(line, world, folder, depth + 1, doubtful or remote or tool == "forfiles")
        elif created:
            yield _unknown_start(command), True, cwd
        return
    if tool == "certutil" and _Shell(world, cwd=cwd).certutil(command, doubtful):
        return
    if re.match(r'(?:"[^"]*?|[^"\s]*?)\bschtasks(?:\.exe)?"?\s', command, re.I):
        # SCHTASKS reads quotes inside the quotes of /tr as quotes around the program.
        command = re.sub(r"""(/tr\s+")(?:'([^'"]*)'|\\"([^"\\]*(?:\\(?!")[^"\\]*)*)\\")""",
                         lambda m: m[1] + (m[2] or m[3] or ""), command, flags=re.I)
    world.unknown_command(inner, shell_path(folder, cwd) if folder else cwd)
    yield command, doubtful, cwd


def command_parts(command, exists=lambda _: None):
    """The shell commands whose execution can be established."""
    return tuple(part for part, doubtful in command_steps(command, str, exists) if not doubtful)


def _script_string(data):
    raw = bytes(data[:MAX_SCRIPT])
    return raw.decode("utf-16" if raw[:2] in UTF16_BOM else "utf-8-sig", "replace")


def _script_code(text, kind, mask_strings=False):
    """Blank comments and optionally literals without moving positions or line breaks."""
    def mask(match):
        return re.sub(r"[^\r\n]", " ", match[0]) if mask_strings or match.lastindex else match[0]
    return SCRIPT_LEX[kind].sub(mask, text)


def _js_statements(text, world, doubtful=False, depth=0, functions=None):
    """Yield statements in the order they run. A function runs where it is called."""
    if not world.within(depth <= MAX_SHELLS) or not world.spend(len(text)):
        return
    parts, top = [], functions is None
    functions = {} if top else functions
    for before, part in world.limit(_statements(text, ".js"), MAX_SCRIPT_LINES):
        while True:
            declared = re.match(r"function\s+(\w+)\s*\([^()]*\)\s*(?=\{)", part) or re.match(
                r"(?:(?:var|let|const)\s+)?(\w+)\s*=\s*function\b[^{]*(?=\{)", part)
            if not declared:
                break
            body, part = _group(part[declared.end():], "{", "}", ".js")
            functions[declared[1]] = [body, False]
            part = part.strip()
        if part:
            parts.append((before, part))
    possible_throw = False
    for before, part in parts:
        guard = doubtful or before in ("&&", "||")
        if re.match(r"throw\b", part):
            return "maybe throw" if guard else "throw"
        ended = None
        condition = re.fullmatch(r"if\s*\((.*?)\)\s*(.+)", part, re.S)
        block = re.match(r"(else|for|while|switch|try|do)\b[^{]*(?=\{)|[(!+~-]*function\b[^{]*(?=\{)", part)
        loop = None if block else re.match(r"(?:for|while)\s*(?=\()", part)
        if loop:
            body = _group(part[loop.end():], "(", ")", ".js")[1].strip()
            ended = yield from _js_statements(body, world, True, depth + 1, functions)
        elif condition:
            test = condition[1].strip()
            yes, no = _branches(condition[2], "{", "}", ".js")
            if test != "false":
                ended = yield from _js_statements(yes, world, guard or test != "true", depth + 1, functions)
            if test != "true" and no:
                body, _ = _branches(no, "{", "}", ".js")
                other = yield from _js_statements(body, world, guard or test != "false", depth + 1, functions)
                ended = ended or other
        elif block:
            body, tail = _group(part[block.end():], "{", "}", ".js")
            ended = yield from _js_statements(body, world, guard or block[1] not in (None, "try", "do"), depth + 1, functions)
            if block[1] == "try":
                if handler := re.match(r"\s*catch\s*\([^()]*\)\s*(?=\{)", tail):
                    body, tail = _group(tail[handler.end():], "{", "}", ".js")
                    if ended:
                        ended = yield from _js_statements(body, world, guard or ended != "throw", depth + 1, functions)
                if handler := re.match(r"\s*finally\s*(?=\{)", tail):
                    body, _ = _group(tail[handler.end():], "{", "}", ".js")
                    ended = (yield from _js_statements(body, world, guard, depth + 1, functions)) or ended
        else:
            for name in re.findall(r"(?<![\w.$])(\w+)\s*\(", _script_code(part, ".js", mask_strings=True)):
                if name in functions and not functions[name][1]:
                    functions[name][1] = not guard
                    ended = yield from _js_statements(functions[name][0], world, guard, depth + 1, functions)
                    if ended:
                        break
            if ended != "throw":
                yield part, guard or bool(ended)
        if ended == "throw":
            return ended
        if ended:
            possible_throw = doubtful = True
    if top:
        for body, called in list(functions.values()):
            if not called:
                yield from _js_statements(body, world, True, 1, functions)
    return "maybe throw" if possible_throw else None


def _vbs_statements(text, world):
    """Yield lines in the order they run. A procedure runs where it is called."""
    main, procedures, inside = [], {}, None
    for line in world.limit((part.strip() for line in text.splitlines() for part in _vbs_parts(line)), MAX_SCRIPT_LINES):
        begin = re.match(r"(?:(?:public|private)\s+)?(?:default\s+)?(?:sub|function)\s+(\w+)", line, re.I)
        if begin:
            inside = procedures[begin[1].casefold()] = [[], False]
        elif re.fullmatch(r"end\s+(?:sub|function)", line, re.I):
            inside = None
        elif line:
            (main if inside is None else inside[0]).append(line)

    def follow(lines, depth):
        for line in lines:
            if not world.spend(len(line) + 16):
                return
            called = re.match(r"(?:call\s+)?(\w+)(?!\s*=)(?=[\s(]|$)|\w+\s*=\s*(\w+)\s*(?=\(|$)", line, re.I)
            name = (called[1] or called[2]).casefold() if called else ""
            if name in procedures and world.within(depth < MAX_SHELLS):
                procedures[name][1] = True
                yield VBS_ENTER, False
                yield from follow(procedures[name][0], depth + 1)
                yield VBS_LEAVE, False
            else:
                yield line, False

    yield from follow(main, 0)
    for lines, called in procedures.values():
        if not called:
            yield from ((line, True) for line in lines)


def _vbs_parts(line):
    """The statements that colons separate on one line. What follows Then stays with its condition."""
    start, code = 0, _script_code(line, ".vbs", mask_strings=True)
    if re.match(r"\s*if\b.*\bthen\s+\S", code, re.I):
        code = ""
    for match in re.finditer(":", code):
        yield line[start:match.start()]
        start = match.end()
    yield line[start:]


def script_steps(path, data, expand, command="", *files):
    """Yield a script's commands with their control-flow certainty."""
    return ((part, doubtful) for part, doubtful, _ in script_contexts(path, data, World(expand, *files), command))


def script_contexts(path, data, world, command="", cwd="", doubtful=False):
    yield from _commands(_script_contexts(path, data, world, command, cwd, doubtful), world, doubtful)


def _script_contexts(path, data, world, command, cwd, doubtful):
    kind = ntpath.splitext(path)[1].lower()
    if kind not in (".bat", ".cmd", ".ps1", ".vbs", ".js"):
        return
    arguments = split_command_line(command)[1:]
    text = _script_string(data)
    if not world.within(len(data) <= MAX_SCRIPT):
        text = text[:text.rfind("\n") + 1]
    shell = _Shell(world, path, arguments, cwd, doubtful=doubtful)
    if kind in (".bat", ".cmd"):
        if data[:2] in UTF16_BOM:
            shell.doubtful = True
        elif "\ufffd" in text:
            text = bytes(data[:MAX_SCRIPT]).decode("cp1252", "replace")
        yield from _commands(shell.batch(text), world, shell.doubtful)
        return
    if kind == ".vbs":
        text = re.sub(r"[ \t]_[ \t]*\r?\n[ \t]*", " ", text)  # A statement that goes on on the next line.
    text = _script_code(text, kind)
    if kind == ".ps1":
        params = re.match(r"\s*param\s*\(([^()]*)\)\s*;?", text, re.I)
        if params:
            for name, value in zip(re.findall(r"\$\w+", params[1]), arguments):
                shell.names[name.casefold()] = value
            text = text[params.end():]
        yield from shell.powershell(text)
        return
    yield from _script_lines(text, kind, shell)


def _script_lines(text, kind, shell, unsure=False, depth=0, resume=False):
    """Follow the statements of VBScript or JScript. Returns True when they end the script, "maybe" when they may."""
    if kind == ".js":  # object['Run'] is object.Run.
        text = re.sub(r"""(?<=[\w)\]])\[\s*(["'])([A-Za-z_]\w*)\1\s*\]""", r".\2", text)
    blocks, frames, ended, raising = [], [], False, False
    shell.wmi = shell.wmi or "win32_process" in text.casefold()
    statements = (_js_statements if kind == ".js" else _vbs_statements)(text, shell.world)
    for line, doubtful in shell.world.limit(statements, MAX_SCRIPT_LINES):
        if line is VBS_ENTER:
            frames.append((resume, len(blocks)))
            resume = False
            continue
        if line is VBS_LEAVE:
            resume, level = frames.pop()
            del blocks[level:]
            if raising and resume is not False:
                ended, raising = ended or resume is None, False
            if raising and not frames:
                return True
            continue
        if raising:
            continue
        doubtful = doubtful or unsure
        if not shell.step(line):
            break
        if kind == ".vbs":
            line = line.strip()
            if re.match(r"(?:end\s+(?:if|select)|next|loop|wend)\b", line, re.I) and blocks:
                blocks.pop()
                continue
            if re.match(r"(?:select\s+case|for|do|while)\b", line, re.I):
                blocks.append((None, None))
                continue
            if re.match(r"case\b", line, re.I):
                continue
            otherwise = re.fullmatch(r"else(?:if\s+(.+?)\s+then)?", line, re.I)
            if otherwise and blocks:
                _, taken = blocks[-1]
                active = False if taken is True else (None if taken is None else
                         shell.condition(otherwise[1], kind) if otherwise[1] else True)
                blocks[-1] = active, taken if active is False else active
                continue
            branch = re.fullmatch(r"if\s+(.+?)\s+then(?:\s+(.*))?", line, re.I)
            if branch:
                active = shell.condition(branch[1], kind)
                if not branch[2]:
                    blocks.append((active, active))
                    continue
                line = branch[2]
                tail = re.search(r"\s+else\s+", _script_code(line, kind, mask_strings=True), re.I)
                if tail and active is not None:
                    line = line[:tail.start()] if active else line[tail.end():]
                    active = True
            else:
                active = True
            guards = [current for current, _ in blocks]
            if active is False or False in guards:
                continue
            doubtful = doubtful or active is None or None in guards
            if re.fullmatch(r"on\s+error\s+(?:resume\s+next|goto\s+0)", line, re.I):
                setting = "resume" in line.casefold()
                resume = None if doubtful and resume != setting else setting
                continue
        doubtful = doubtful or ended
        _assign(line, kind, shell, doubtful)
        if line:
            code = _script_code(line, kind, mask_strings=True)
            quit_call = re.search(r"\bwscript\.quit\b", code, re.I)
            if kind == ".vbs" and resume is not True and re.match(r"(?:call\s+)?err\s*\.\s*raise\b", code, re.I):
                if not doubtful and resume is False:
                    if not frames:
                        return True
                    raising = True
                else:
                    ended = True
                continue
            evaluated = re.search(r"(?<![\w.])(?:execute(?:global)?|eval)\b", code, re.I)
            if evaluated:
                source = _call_values(line[evaluated.end():], kind, shell)[0]
                if not isinstance(source, str) or not shell.world.within(depth < MAX_SHELLS):
                    yield "$unknown " + line, True, shell.cwd
                else:
                    end = yield from _script_lines(_script_code(source, kind), kind, shell, doubtful, depth + 1, resume)
                    if end is True and not doubtful:
                        return True
                    ended = ended or bool(end)
                continue
            for match in shell.world.limit(re.finditer(SCRIPT_CALLS.pattern + "|" + UNKNOWN_METHOD, code, re.I), MAX_SCRIPT_STARTS):
                if quit_call and quit_call.start() < match.start():
                    break
                values = _call_values(line[match.end():], kind, shell)
                if match[4]:
                    method = match[4].casefold()
                    if method in ("regwrite", "regdelete"):
                        owner = re.search(r"([\w$]+)\s*$", code[:match.start()])
                        name = owner[1].casefold() if owner and kind == ".vbs" else owner[1] if owner else ""
                        if shell.names.get(name) == ("wsh",) or not owner and re.search(
                                r"""(?:CreateObject|ActiveXObject)\s*\(["']WScript\.Shell["']\s*\)\s*$""", line[:match.start()], re.I):
                            if isinstance(values[0], str):
                                key, _, value_name = values[0].rpartition("\\")
                                if key and method == "regdelete":
                                    args = ["reg", "delete", key, *(("/v", value_name) if value_name else ("/f",))]
                                    yield list2cmdline(args), doubtful, shell.cwd
                                elif key and len(values) > 1 and isinstance(values[1], (str, int)):
                                    args = ["reg", "add", key, *(("/v", value_name) if value_name else ("/ve",))]
                                    if len(values) > 2 and isinstance(values[2], str):
                                        args += ["/t", values[2]]
                                    yield list2cmdline(args + ["/d", str(values[1])]), doubtful, shell.cwd
                            continue
                    if method not in READ_METHODS:
                        shell.world.doubt_paths(values, shell.cwd)
                    continue
                method = (match[1] or match[2]).casefold()
                if match[2]:
                    owner = re.search(r"([\w$]+)\s*$", code[:match.start()])
                    name = owner[1].casefold() if owner and kind == ".vbs" else owner[1] if owner else ""
                    if shell.names.get(name) == ("fso",) or not owner and re.search(
                            r"""(?:CreateObject|ActiveXObject)\s*\(["']Scripting\.FileSystemObject["']\s*\)\s*$""",
                            line[:match.start()], re.I):
                        folder = match[3].casefold() == "folder"
                        if method == "create" and folder:
                            success = shell.mkdir(values[0], doubtful) if isinstance(values[0], str) else None
                        else:
                            success = shell.change_files(method, values[:1 if method == "delete" else 2], doubtful,
                                                         replace=method == "copy" and (len(values) < 3 or values[2] is not False),
                                                         directories=folder, recurse=folder)
                        if success is False and kind == ".vbs" and resume is not True:
                            if not doubtful and resume is False:
                                if not frames:
                                    return True
                                raising = True
                            else:
                                ended = True
                            break
                    else:
                        shell.world.doubt_paths(values, shell.cwd)
                    continue
                if not isinstance(values[0], str):
                    yield line, True, shell.cwd
                    continue
                folder = shell.cwd
                if method == "shellexecute" and len(values) > 2 and values[2] != "":
                    folder = shell_path(values[2] if isinstance(values[2], str) else "$unknown", folder)
                started = _method_command(method, [values[0], *(value if isinstance(value, str) else "" for value in values[1:2])])
                started = re.sub(r"%[\w()]+%", lambda m: shell.expand(m[0]), shell.expand(started.strip()))
                yield started, doubtful or method == "create" and not shell.wmi or bool(re.search(r"%[\w()]+%", started)), folder
            if quit_call:
                if not doubtful:
                    return True
                ended = True
    return "maybe" if ended else False


def _assign(line, kind, shell, doubtful):
    """Note the variables that a statement of VBScript or JScript sets."""
    declared = re.match(r"\s*(?:var|let|const|dim|set)\s+", line, re.I)
    parts = _commas(line[declared.end() if declared else 0:], kind)
    parts = shell.world.limit(parts, MAX_MENTIONS) if declared else islice(parts, 1)
    for part in parts:
        assignment = re.match(r"\s*([\w.]+)\s*([+&]?)=(?!=)(.*)", part, re.S)
        if not assignment:
            continue
        key = assignment[1].casefold() if kind == ".vbs" else assignment[1]
        value = _value(assignment[3], kind, shell)
        if assignment[2]:
            old = shell.names.get(key)
            size = len(old) + len(value) if isinstance(old, str) and isinstance(value, str) else 0
            value = old + value if size and size <= MAX_SCRIPT and shell.world.spend(size) else None
        if key.casefold().endswith(".currentdirectory"):
            shell.location(value if isinstance(value, str) else "$unknown", doubtful)
        elif doubtful or value is None:
            shell.names.pop(key, None)
        else:
            shell.names[key] = value


def script_commands(path, data, expand, command=""):
    """The commands a supported script reaches."""
    return (part for part, doubtful in script_steps(path, data, expand, command) if not doubtful)
