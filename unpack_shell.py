"""What scripts of every kind share: the files around them, their variables and their expressions."""

import base64
from contextlib import contextmanager
from fnmatch import fnmatchcase
from itertools import chain, islice
import ntpath
import re

from unpack_start import MAX_COMMAND_LINE, MAX_MENTIONS, POWERSHELL_VALUES, PS_HERE, PS_TOKEN, RUNNERS, SHELLS, _ps_value
from unpack_start import _stem, shell_path, split_command_line

MAX_SCRIPT = 256 * 1024
MAX_SCRIPT_LINES = 5000
MAX_WORK = 4 * 1024 * 1024  # Characters that one launch may read from scripts and build from their variables.
MAX_FILE, MAX_WRITES = 32 << 20, 64 << 20
MAX_SCRIPT_STARTS = 8  # On one line.
MAX_TOKENS = 2048  # Of one expression.
MAX_NESTING = 16
UTF16_BOM = (b"\xff\xfe", b"\xfe\xff")
# A string of each language. One that nothing closes goes on to the end of its line or text, so that no quote is read twice.
SCRIPT_STRINGS = {".ps1": PS_HERE + r"""|'(?:''|[^'])*'?|"(?:\x60.|""|[^"\x60])*"?""", ".vbs": r'"(?:""|[^"\n])*"?',
                  ".js": r"""'(?:\\.|[^'\\\n])*'?|"(?:\\.|[^"\\\n])*"?""", ".bat": r'"[^"\n]*"?'}
SCRIPT_LEX = {
    ".ps1": re.compile(r"""(<#.*?(?:#>|\Z)|(?<![^\s;{}()|&])\#[^\n]*)"""
                       r"""|""" + SCRIPT_STRINGS[".ps1"] + "|`.", re.S),
    ".vbs": re.compile(SCRIPT_STRINGS[".vbs"] + r"""|('[^\n]*|(?<![^\s:])Rem(?=\s|:|$)[^\n]*)""", re.I),
    ".js": re.compile(SCRIPT_STRINGS[".js"] + r"""|(//[^\n]*|/\*.*?(?:\*/|\Z))""", re.S),
}
BATCH_DUP = r"[<>]&[0-9]+"
BATCH_ECHO = r"\becho\("
FILE_VERBS = {"copy": "copy", "xcopy": "copy", "move": "move", "ren": "rename", "rename": "rename",
              "del": "delete", "erase": "delete"}
MODELED_TOOLS = {"cmd", "powershell", "pwsh", "certutil", "wmic", "forfiles"}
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
    def mask(match):
        return re.sub(r"[^\r\n]", " ", match[0]) if mask_strings or match.lastindex else match[0]
    return SCRIPT_LEX[kind].sub(mask, text)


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
