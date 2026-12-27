"""Batch files and the commands of cmd.exe, read without running them."""

import ast
import base64
from contextlib import closing
from fnmatch import fnmatchcase
from io import BytesIO, StringIO
from itertools import islice, repeat
import ntpath
import operator
import re
from urllib.parse import urlsplit

from unpack_formats import DECODER_ERRORS, FormatError, archive_members, decode_stream, detect_format
from unpack_shell import BATCH_DUP, FILE_VERBS, MAX_FILE, MAX_SCRIPT_LINES, _Output, _branches, _changed, _group
from unpack_shell import _statements
from unpack_start import MAX_COMMAND_LINE, MAX_MENTIONS, MAX_SHELLS, _stem, cmd_head, shell_path, split_command_line, start_target

MAX_SCOPES = 32  # SETLOCAL inside SETLOCAL, as in cmd.exe.
# What may stand in front of a command in cmd.exe.
CMD_RUNS = re.compile(r'(?:"(?:[^"]*[\\/])?cmd(?:\.exe)?"|(?:[^\s"]*[\\/])?cmd(?:\.exe)?)((?:\s*/(?![ckr])[a-z](?::\w+)?)*)\s*/[ckr]\s*', re.I)
BATCH_COMMENT = re.compile(r"\s*(?:@\s*)?(?:::|rem(?:\s|$))", re.I)
BATCH_LABEL = re.compile(r"^[ \t]*:([^\s:;,=&|()]+)[^\n]*", re.M)
PATH_MODIFIER = r"~(?i:[fdpnxsatz]*)(?:\$\w+:)?"
# cmd.exe reads %names% before it splits a line, and !names! when the command runs. One pass from left to right.
BATCH_PERCENT = re.compile(r"%(?:(?P<percent>%)|(?P<star>\*)|(?P<modifier>" + PATH_MODIFIER + r")?(?P<digit>[0-9])"
                           r"|(?P<name>[^%:\n]+)(?::(?P<change>[^%\n]*))?%)", re.I)
BATCH_DYNAMIC = {"cd", "cmdcmdline", "cmdextversion", "date", "errorlevel", "highestnumanodenumber", "random", "time"}
BATCH_DELAYED = re.compile(r"!+(?P<name>[^!:\n]+)(?::(?P<change>[^!\n]*))?!")
BATCH_DELAYED_USE = re.compile(r"(?<!!)" + BATCH_DELAYED.pattern)  # Reads a long run of ! only once.
BATCH_DELAY_SCAN = re.compile(r"\^(?P<escape>.)|" + BATCH_DELAYED.pattern + r"|(?P<bang>!+)")
BATCH_CARET = re.compile(r'("[^"\n]*"?)|\^(.?)')
BATCH_REDIRECT = re.compile(r'"[^"\n]*"|\^.|(?:(?<![^\s)])([0-9]))?(' + BATCH_DUP
                            + r'|(>>?|<)\s*("[^"]*"|(?:\^.|[^\s<>&|)^])+))')
CMD_BUILTINS = FILE_VERBS.keys() | {"goto", "call", "exit", "cd", "chdir", "pushd", "popd", "echo", "set",
                                    "if", "for", "start", "md", "mkdir", "rd", "rmdir", "shift", "setlocal", "endlocal",
                                    "rem", "type", "chcp"}
CMD_ARGS = re.compile(r'(?:"[^"]*"|[^\s;=,"])+')
COMPARISONS = {"equ": operator.eq, "neq": operator.ne, "lss": operator.lt, "leq": operator.le,
               "gtr": operator.gt, "geq": operator.ge}
BATCH_TOOLS = {"7z", "7za", "7zr", "unrar", "tar", "expand", "extrac32", "makecab", "robocopy", "replace", "xcopy"}
OBSERVED_TOOLS = {"at", "bcdedit", "bitsadmin", "curl", "mklink", "subst", "vssadmin", "waitfor"}
BATCH_CODEPAGES = {"437": "cp437", "850": "cp850", "1252": "cp1252", "65001": "utf-8"}
BATCH_URL = re.compile(r"(?:https?|ftp)://", re.I)
CMD_EXTENSION_VERSION = 2
BATCH_UNRESOLVED = re.compile(r"%[~\w][^%\s]*%|%~?[0-9A-Za-z]\b")
CURL_VALUES = {"-A", "-b", "-c", "-d", "-e", "-H", "-u", "-U", "-x", "-X", "-K", "--header", "--data", "--data-raw",
               "--cookie", "--cookie-jar", "--proxy", "--user", "--proxy-user", "--request", "--referer", "--user-agent", "--config"}


def _cmd_arguments(text):
    return tuple(match[0] for match in CMD_ARGS.finditer(text))


def _cmd_body(text, options, executable):
    quoted = re.match(r'"([^"]+)"', text)
    plain = (quoted and executable(quoted[1]) and text.count('"') == 2 and
             not re.search(r"[&<>()@^|]", text) and "/s" not in options.split())
    if text.startswith('"') and not plain:
        before, _, after = text[1:].rpartition('"')
        return before + after
    return text


def _arithmetic(text, names):
    """The whole number that SET /A computes from numbers and known variables, or None."""
    signs = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
             ast.Div: lambda a, b: int(a / b), ast.Mod: lambda a, b: a - b * int(a / b),
             ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor,
             ast.LShift: lambda a, b: a << (b & 31), ast.RShift: lambda a, b: a >> (b & 31)}
    unary = {ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Invert: operator.invert}

    def signed(value):
        return (value + 2**31) % 2**32 - 2**31

    def number(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return signed(node.value)
        if isinstance(node, ast.Name):
            return signed(int(names.get(node.id.casefold(), "")))
        if isinstance(node, ast.UnaryOp) and type(node.op) in unary:
            return signed(unary[type(node.op)](number(node.operand)))
        if isinstance(node, ast.BinOp) and type(node.op) in signs:
            return signed(signs[type(node.op)](number(node.left), number(node.right)))
        raise ValueError

    try:
        text = re.sub(r"(?<!\w)0([0-7]+)(?!\w)", r"0o\1", text)
        return number(ast.parse(text.strip(), mode="eval").body) if len(text) <= 100 else None
    except (SyntaxError, TypeError, ValueError, ZeroDivisionError, OverflowError):
        return None


def _path_part(value, modifier, shell):
    """%~dp0 and its relatives, of a parameter or of the variable of FOR. None for what the model does not know."""
    path = value.strip('"')
    letters, search, variable = modifier[1:].partition("$")
    letters = letters.casefold()
    if search:
        name = variable.rstrip(":")
        folders = shell.names.get(name.casefold(), shell.expand(f"%{name}%"))
        if not folders or folders.casefold() == f"%{name.casefold()}%":
            return None
        for folder in shell.world.limit(folders.split(";"), MAX_MENTIONS):
            candidate = shell_path(ntpath.join(folder.strip('"'), path), shell.cwd)
            found = shell.exists(candidate)
            if found is None:
                return None
            if found:
                path = candidate
                break
        else:
            return ""
    if not letters:
        return path
    if set(letters) - set("fdpnxsz"):
        return None
    path = shell_path(path, shell.cwd) if path else ""
    if path is None:
        return None
    if "z" in letters:
        data = shell.read_file(path)
        return str(len(data)) if data is not None and letters == "z" else None
    if "s" in letters and any(not re.fullmatch(r"[\w~!-]{1,8}(?:\.[\w~!-]{1,3})?", part, re.ASCII)
                              for part in ntpath.splitdrive(path)[1].split("\\") if part):
        return None
    if "f" in letters or letters == "s":
        return path
    drive, rest = ntpath.splitdrive(path)
    folder, name = ntpath.split(rest)
    stem, extension = ntpath.splitext(name)
    return ((drive if "d" in letters else "") + (folder.rstrip("\\") + "\\" if "p" in letters and folder else "")
            + (stem if "n" in letters else "") + (extension if "x" in letters else ""))


def _forfiles_runs(command, args, world, cwd):
    """The command of FORFILES for each file that the model has, with the folder in which it runs."""
    given = {flag.casefold(): value for flag, value in zip(args, args[1:]) if flag.casefold() in ("/p", "/m")}
    folder = shell_path(world.expand(given.get("/p", ".")), cwd or None)
    mask = given.get("/m", "*")
    variable = r"(?i)@(file|fname|ext|path|fsize)\b"
    paths = None
    if folder and re.search(variable, command):
        if any(arg.casefold() == "/s" for arg in args):
            paths = [path for path, directory in world.tree(folder) if not directory
                     and (mask in ("*", "*.*") or fnmatchcase(ntpath.basename(path).casefold(), mask.casefold()))]
        else:
            paths = world.glob(ntpath.join(folder, mask))
    if paths is None:
        return ((command, cwd, True),)  # As it stands, which is reported where it cannot be followed.
    uncertain = any(arg.casefold() == "/d" for arg in args) or bool(re.search(r"@(?:relpath|isdir|fdate|ftime)\b", command, re.I))

    def run(path):
        path = path.strip('"')
        name = ntpath.basename(path)
        stem, extension = ntpath.splitext(name)
        values = {"file": name, "fname": stem, "ext": extension[1:], "path": path}
        known = world.state(path) is True
        if re.search(r"@fsize\b", command, re.I):
            data = world.read(path) if known else None
            if data is not None:
                values["fsize"] = str(len(data))
            else:
                known = False

        def replace(match):
            name = match[1].casefold()
            if name == "fsize":
                return values.get(name, match[0])
            return f'"{values[name]}"'

        line = re.sub(variable, replace, command)
        # "name"."ext" is one word to CMD.
        return line.replace('"."', "."), ntpath.dirname(path), not known or uncertain

    return tuple(run(path) for path in world.limit(paths, MAX_MENTIONS) if world.state(path.strip('"')) is not False)


class BatchFiles:
    """How cmd.exe reads its files and command lines."""

    extensions = True
    argument_tail = ""
    error_output = None
    max_lines = MAX_SCRIPT_LINES  # A batch file that is the input itself may be longer.

    def read_ahead(self, parts, index):
        """A reader that wants to know how cmd.exe saw each statement overrides this."""

    def redirect_path(self, name):
        return shell_path(name, self.cwd)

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
        if found.get("escape") is not None:
            return found["escape"]
        if found.get("bang"):
            return ""
        if found.get("name") is None:  # %%, %* and %1: a batch file has them, a command line leaves them.
            if not self.path:
                return None
            if found["percent"]:
                return "%"
            if found["star"]:
                return self.argument_tail[:MAX_COMMAND_LINE]
            number, modifier = int(found["digit"]), found["modifier"]
            params = getattr(self, "parameters", (f'"{self.path}"' if " " in self.path else self.path, *self.arguments))
            value = params[number] if number < len(params) else ""
            if modifier:
                if number == 0 and modifier != "~" and value.startswith(":"):
                    value = self.path
                return _path_part(value, modifier, self)
            return value
        name = found["name"].casefold()
        reference = f"%{name}%"
        if name in self.names:
            value = self.names[name]
        else:
            value = self.expand(f"%{found['name']}%")
            if value.casefold() == reference:
                if name == "errorlevel" and isinstance(self.status, int):
                    value = str(self.status)
                elif name == "cd" and self.cwd:
                    value = self.cwd
                elif name == "cmdextversion" and self.extensions is True:
                    value = str(CMD_EXTENSION_VERSION)
        if value.casefold() == reference:
            if name in self.names or name in BATCH_DYNAMIC or not self.names_known or not self.path and "bang" not in found:
                return None
            return found["change"] or ""  # Never set. A batch file reads that as nothing, a command line as it stands.
        return _changed(value, found["change"])

    def _delayed(self, text):
        """!NAME! takes its value when the command runs, also inside a group."""
        return self._batch_expand(text, BATCH_DELAY_SCAN) if self.delayed and "!" in text else text

    def batch(self, code, doubtful=False, depth=0):
        """Follow labels and the common built-ins that govern execution."""
        code = re.sub(r"(?<!\^)((?:\^\^)*)\^\r?\n", r"\1", code)
        code = "\n".join(line if not BATCH_COMMENT.match(line) and self.world.within(len(line) <= MAX_COMMAND_LINE) else ""
                         for line in self.world.limit(code.split("\n"), self.max_lines))
        code = BATCH_LABEL.sub(r":\1", code)
        parts = list(self.world.limit(_statements(code, ".bat"), self.max_lines))
        labels = {label[1].casefold(): index for index, (_, part) in enumerate(parts) if (label := BATCH_LABEL.match(part))}
        frame = self._batch_frame(parts, labels, False, depth)
        while True:
            try:
                part, guard, folder = next(frame)
            except StopIteration as end:
                return end.value
            yield part, doubtful or guard, folder

    assumed = False  # Whether the last exit status is only the likely one, so that the other way is worth reading too.

    def aside(self, code, parts, labels, depth):
        """Read commands that the likely way leaves out. Only a report of the file itself shows them."""

    def batch_source(self, raw, decoded, command):
        """Read declared OEM or ANSI pages. Preserve the existing decoding for an undeclared page."""
        if not raw.startswith(b"\xef\xbb\xbf") and re.search(rb"[\x80-\xff]", raw):
            encoding, lines = ("cp1252" if "\ufffd" in decoded else "utf-8"), []
            prologue = True
            for line in raw.split(b"\n"):
                lines.append(line.decode(encoding, "replace"))
                page = re.match(rb"\s*@?chcp\s+(\d{1,5})(?:\s*(?:>\s*nul)?\s*\r?$)", line, re.I)
                if prologue and page:
                    encoding = BATCH_CODEPAGES.get(page[1].decode("ascii"), encoding)
                elif not re.match(rb"\s*(?:@\s*)?(?:(?:echo\s+off|cls|rem)\b|::|$)", line, re.I):
                    prologue = False
            decoded = "\n".join(lines)
        program = CMD_ARGS.match(command)
        self.argument_tail = command[program.end():].lstrip() if program else ""
        self.arguments = _cmd_arguments(self.argument_tail)
        return self.batch(decoded, self.doubtful)

    def _batch_frame(self, parts, labels, doubtful, depth, position=0):
        previous = self.scope_base, self.left
        self.scope_base, self.left = len(self.scopes), False
        try:
            return (yield from self._batch_list(parts, labels, doubtful, depth, position))
        finally:
            while len(self.scopes) > self.scope_base:
                self.extensions, *state = self.scopes.pop()
                self.scope(*state)
            self.scope_base, self.left = previous

    def _batch_for(self, rest, doubtful, depth, parts, labels):
        loop = re.fullmatch(r"(.*?)\s+%{1,2}([a-z])\s+in\s*\((.*?)\)\s+do\s+(.+)", " " + rest, re.I | re.S)
        if not loop:
            return
        options, variable, values, body = loop.groups()
        options = options.strip()
        values = self._delayed(values)
        waiting = False
        if re.fullmatch(r"/l", options, re.I):
            nums = re.fullmatch(r"\s*(-?\d{1,10})\s*,\s*(-?\d{1,10})\s*,\s*(-?\d{1,10})\s*", values)
            if nums and all(-(1 << 31) <= int(value) < 1 << 31 for value in nums.groups()):
                begin, step, end = map(int, nums.groups())
                waiting = step == 0 and begin <= end
                elements = (((str(value),) for value in range(begin, end + (1 if step > 0 else -1), step)) if step else
                            repeat((str(begin),)) if waiting else ())
            else:
                elements = (None,)
        elif match := re.fullmatch(r'/f(?:\s+"([^"]*)")?', options, re.I):
            elements = yield from self._batch_for_text(match[1] or "", values, doubtful, depth)
        elif options.casefold() in ("", "/d") and "%" not in values:
            elements = self._batch_for_words(values, bool(options))
        elif recursive := re.fullmatch(r'/r(?:\s+("[^"]*"|[^\s"]+))?', options, re.I):
            root = shell_path(recursive[1] or ".", self.cwd)
            masks = tuple(self.world.limit(_cmd_arguments(values), MAX_MENTIONS))
            if root and self.exists(root, directory=True) is True and all(
                    not ntpath.dirname(mask.strip('"')) and re.search(r"[*?]", mask) for mask in masks):
                elements = ((path,) for path, directory in self.world.limit(self.entries(root), self.max_lines)
                            if not directory and any(
                    mask.strip('"') in ("*", "*.*") or fnmatchcase(ntpath.basename(path).casefold(), mask.strip('"').casefold())
                    for mask in masks))
            else:
                elements = () if root and self.exists(root, directory=True) is False else (None,)
        else:
            elements = (None,)
        for row in self.world.limit(elements, self.max_lines):
            if not self.step(body):
                break
            bindings = {chr(ord(variable) + index): value for index, value in enumerate(row or ())}

            def bind(match):
                if match[2] is None:
                    return match[0]
                value = bindings.get(match[2])
                if value is None:
                    return match[0]
                result = _path_part(value, match[1], self) if match[1] else value
                if result is None:
                    return match[0]
                return result if body[:match.start()].count('"') % 2 else re.sub(r"([&|<>^()])", r"^\1", result)

            references = r"\^(?:[^%\r\n]|$)|%(" + PATH_MODIFIER + r")?([a-zA-Z])"
            command = re.sub(references, bind, body) if bindings and "%" in body else body
            if command.startswith("("):
                flow = yield from self._batch_statement(command, doubtful or row is None, depth + 1, parts, labels)
            else:
                commands = list(self.world.limit(_statements(command, ".bat"), self.max_lines))
                flow = yield from self._batch_list(commands, labels, doubtful or row is None, depth + 1, root=parts)
            if flow:
                return "?" + flow.lstrip("?") if row is None else flow
        if waiting:
            return "?:eof"

    def _batch_for_words(self, values, directories):
        for value in self.world.limit(_cmd_arguments(values), self.max_lines):
            if "*" not in value and "?" not in value:
                yield (value,)
                continue
            paths = self.glob(value, directories=directories)
            if paths is None:
                yield None
                continue
            for path in self.world.limit(paths, self.max_lines):
                if directories:
                    if self.exists(path, directory=True) is not True:
                        continue
                    path = path.strip('"')
                    if value.startswith('"'):
                        path = f'"{path}"'
                yield (path,)

    def _batch_for_text(self, spec, source, doubtful, depth):
        options = {}
        for option in re.finditer(r"(?:^|\s)(usebackq|skip|tokens|eol|delims)(?:=(.*?))?(?=\s+\w+=|\s+usebackq\b|$)", spec, re.I):
            options[option[1].casefold()] = option[2]
        if spec and not options:
            return (None,)
        usebackq = "usebackq" in options
        command, literal = ("\x60", "'") if usebackq else ("'", '"')
        source = source.strip()
        if not source:
            return ()
        if source[0] == source[-1] == literal:
            inputs = (source[1:-1],)
        elif source[0] == source[-1] == command:
            reader = self.__class__(self.world, cwd=self.cwd, doubtful=doubtful or self.doubtful)
            reader.names, reader.names_known = self.names.copy(), self.names_known
            reader.batch_encoding = getattr(self, "batch_encoding", "cp1252")
            reader.output = _Output(min(MAX_FILE, max(0, self.world.work)))
            nested = re.sub(r"\^([&|<>^])", r"\1", source[1:-1])
            if wrapper := CMD_RUNS.match(nested):
                switches = wrapper[1].casefold()
                nested = _cmd_body(nested[wrapper.end():].strip(), switches, lambda path: bool(self.exists(path)))
                if "/u" in switches.split():
                    reader.batch_output_encoding = "utf-16le"
                reader.delayed = switches.rfind("/v:on") > switches.rfind("/v:off")
                reader.extensions = switches.rfind("/e:off") <= switches.rfind("/e:on")
            yield from reader.batch(nested, doubtful, depth + 1)
            inputs = (reader.output.data,)
        else:
            inputs = (self.read_file(path) for path in self.world.limit(_cmd_arguments(source), MAX_MENTIONS)
                      if self.exists(path) is not False)
        skip, delimiters, eol = options.get("skip", "0"), options.get("delims", " \t"), options.get("eol", ";")
        if skip is None or not re.fullmatch(r"\d{1,9}", skip) or delimiters is None or eol is None:
            return (None,)
        selectors = (options.get("tokens") or "1").split(",")
        wanted, remainder = [], selectors[-1].endswith("*")
        for selector in selectors:
            selector = selector.rstrip("*")
            if not selector:
                continue
            if not (span := re.fullmatch(r"([1-9]\d?)(?:-([1-9]\d?))?", selector)):
                return (None,)
            wanted.extend(range(int(span[1]), int(span[2] or span[1]) + 1))
            if not self.world.within(len(wanted) <= MAX_MENTIONS):
                return (None,)
        wanted.sort()
        word = re.compile("[^" + re.escape(delimiters) + "]+") if delimiters else re.compile(".+", re.S)
        rows = []
        for raw in inputs:
            if raw is None or not self.world.spend(len(raw)):
                rows.append(None)
                continue
            data = raw if isinstance(raw, str) else raw.decode(getattr(self, "batch_encoding", "cp1252"), "replace")
            for index, line in enumerate(self.world.limit(StringIO(data), self.max_lines)):
                line = line.rstrip("\r\n")
                if index < int(skip):
                    continue
                if not line or eol and line.lstrip(delimiters).startswith(eol[0]):
                    continue
                fields = list(islice(word.finditer(line), max(wanted or [1])))
                if wanted and wanted[0] > len(fields):
                    continue
                row = [fields[index - 1][0] if index <= len(fields) else "" for index in wanted]
                if remainder:
                    offset = fields[min(max(wanted), len(fields)) - 1].end() if wanted else 0
                    row.append(line[offset:].lstrip(delimiters))
                if not self.world.within(len(rows) < self.max_lines):
                    return rows
                rows.append(row)
        return rows

    def _batch_list(self, parts, labels, doubtful, depth, position=0, root=None):
        if not self.world.within(depth <= MAX_SHELLS * 2):
            return
        jumps, before_jump, meet = set(), doubtful, None
        expanded, end, pipe = {}, 0, None
        while position < len(parts) and self.step(parts[position][1]):
            if root is None and position >= end and self.left is not False:
                if self.left:
                    return ":eof"
                self.left = False
                jumps.add(":eof")
                doubtful, meet = True, len(parts)
            if meet is not None and position >= meet:
                doubtful, meet = before_jump, None
            before, part = parts[position]
            if root is None:
                if position >= end:
                    end = position + 1
                    while end < len(parts) and parts[end][0] in ("&", "&&", "||", "|"):
                        end += 1
                    expanded = {index: self._batch_expand(parts[index][1]) for index in range(position, end)}
                    for index in range(position, end):
                        self.read_ahead(parts, index)
                part = expanded.get(position, part)
            position += 1
            part = part.lstrip("@ ")
            if not part or part.startswith(":") or BATCH_COMMENT.match(part):
                continue
            gated = before in ("&&", "||")
            if gated and self.ok in (True, False) and self.ok != (before == "&&"):
                if self.assumed:
                    self.aside(part, parts if root is None else root, labels, depth)
                continue
            guard = doubtful or gated and (self.ok is None or self.ok == "assumed" and before == "||")
            outgoing = position < len(parts) and parts[position][0] == "|"
            piped = outgoing or before == "|"
            outer = self.output
            if piped:
                own = self.batch_state()
                if "%" in part:  # A cmd.exe of its own reads each side once more, as it reads a line that is typed.
                    path, self.path = self.path, ""
                    try:
                        part = self._batch_expand(part)
                    finally:
                        self.path = path
            if outgoing:
                self.output = _Output(min(MAX_FILE, max(0, self.world.work)))
            try:
                source = parts if root is None else root
                children = list(self.world.limit(_statements(part, ".bat"), self.max_lines)) if (
                    root is None and part != parts[position - 1][1].lstrip("@ ") and re.search(r"[&|]", part)) else ()
                if len(children) > 1:
                    flow = yield from self._batch_list(children, labels, guard, depth + 1, root=source)
                else:
                    # An assignment after a possible exit has its value on every path that reaches it.
                    assignment_guard = guard
                    if not (gated or before_jump or depth or root is not None) and jumps and jumps <= {":eof", ":exit"}:
                        assignment_guard = False
                    flow = yield from self._batch_statement(part, guard, depth, source, labels,
                                                            pipe=pipe if before == "|" else None,
                                                            assignment_guard=assignment_guard)
                pipe = self.output.data if outgoing else None
            finally:
                self.output = outer
                if piped:
                    self.batch_state(own)
            if piped and flow != "?:eof":  # Only a program that may never end keeps the other cmd.exe waiting.
                flow = None
            if flow and self.left and not flow.endswith(":exit"):
                flow = ":eof"  # The labels are those of a file that cmd.exe has left.
            if flow:
                if guard or flow.startswith("?"):
                    label = flow.lstrip("?")
                    jumps.add(label)
                    target = labels.get(label, len(parts)) if root is None else len(parts)
                    if target >= position:  # A loop that waits for something goes on below it.
                        doubtful, meet = True, max(target, meet or 0)
                elif root is not None:
                    return flow
                elif flow in (":eof", ":exit"):
                    return flow
                elif flow not in labels:
                    return
                else:
                    position = labels[flow] + 1
                    end = 0
        return "?" + (jumps.pop() if len(jumps) == 1 else "") if jumps else None

    def _batch_statement(self, line, doubtful, depth, parts, labels, pipe=None, assignment_guard=None):
        if not self.world.within(depth <= MAX_SHELLS * 2) or not self.world.spend(len(line)):
            return
        line = line.lstrip("@ ")
        if not line:
            return
        verb, _ = cmd_head(line, CMD_BUILTINS)
        if verb != "echo":
            # A later command can read the redirected output before the group closes.
            self._flush_output(self.output)
            if self.error_output is not self.output:
                self._flush_output(self.error_output)
        if verb in ("if", "for", "call"):
            if verb == "call":
                line = self._delayed(line)
            return (yield from self._batch_command(line, doubtful, depth, parts, labels, None))
        redirects = []

        def strip_redirect(match):
            if not match[2]:
                return match[0]
            name = BATCH_CARET.sub(lambda m: m[1] or m[2] or "", match[4]) if match[4] else None
            redirects.append((match[1], match[2], match[3], name))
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
            line = BATCH_CARET.sub(lambda m: m[1] or m[2] or "", BATCH_REDIRECT.sub(strip_redirect, line)).lstrip("@ ")
            line = self._delayed(line)
        outer, outer_error = self.output, self.error_output
        streams, opened = {"1": outer, "2": outer_error}, []
        failed, source = False, None
        for channel, redirect, mode, name in redirects:
            if redirect.startswith(">&"):
                streams[channel or "1"] = streams.get(redirect[2:])
            elif mode == "<":
                source = self._delayed(name)
                if source.strip('"').casefold() != "nul" and self.exists(source) is False:
                    failed = True
                    break
            elif mode and mode.startswith(">"):
                name = self._delayed(name)
                target = None
                if name.strip('"').casefold() not in ("nul", "con", "prn", "aux"):
                    target = self.redirect_path(name)
                    if target:
                        if (self.exists(ntpath.dirname(target) or ".", directory=True) is False
                                or self.exists(target, directory=True) is True or not self.world.may_write(target)):
                            failed = True
                            break
                    else:
                        self.write_file(name, (), doubtful)
                output = _Output(min(MAX_FILE, self.world.write_room), target, mode == ">>", doubtful) if target else None
                streams[channel or "1"] = output
                if output:
                    opened.append(output)
        if failed:
            for output in opened:
                self._flush_output(output)
            self.result(False, doubtful)
            return
        stdin = (b"" if source.strip('"').casefold() == "nul" else self.read_file(source)) if source else pipe
        self.output, self.error_output = streams["1"], streams["2"]
        cuts = self.world.cuts
        for output in opened:
            if self.world.active and not output.append:
                self.world.files[output.target.casefold(), False] = None if doubtful or self.doubtful else "changed"
        finished = False
        try:
            if body is not None:
                group = list(self.world.limit(_statements(body, ".bat"), self.max_lines))
                flow = yield from self._batch_list(group, labels, doubtful, depth + 1, root=parts)
            else:
                flow = (yield from self._batch_command(line, doubtful, depth, parts, labels, stdin, assignment_guard)) if line else None
            finished = True
            return flow
        finally:
            for output in opened:
                if not finished or cuts != self.world.cuts:
                    output.data = None
                self._flush_output(output)
            self.output, self.error_output = outer, outer_error

    def _batch_command(self, line, doubtful, depth, parts, labels, stdin, assignment_guard=None):
        verb, rest = cmd_head(line, CMD_BUILTINS)
        if verb == "if":
            head = re.match(r"(?:(/i)\s+)?(?:(not)\s+)?", rest, re.I)
            test = rest[head.end():]
            unary = re.fullmatch(r'(exist|defined|errorlevel|cmdextversion)\s+("[^"]*"|\S+)\s+(.+)', test, re.I | re.S)
            compare = re.fullmatch(r'("[^"]*"|[^\s=]*)\s*==\s*("[^"]*"|\S+)\s+(.+)', test, re.S)

            def operand(word):
                return self._delayed(BATCH_CARET.sub(lambda m: m[1] or m[2] or "", word))

            def uncertain(word):
                return BATCH_UNRESOLVED.search(word) or self.delayed is not False and BATCH_DELAYED_USE.search(word)

            known, tail = None, ""
            if unary:
                key, value, tail = unary.groups()
                key, value = key.casefold(), operand(value).strip('"')
                if key == "exist":
                    if "*" in value or "?" in value:
                        matches = self.glob(value, directories=True)
                        known = None if matches is None else bool(matches)
                    else:
                        known = self.exists(value)
                elif key == "defined":
                    value = self._batch_name(value)
                    known = None if value is None else bool(value)
                elif key == "errorlevel" and re.fullmatch(r"-?[0-9]{1,10}", value):
                    threshold = int(value)
                    if isinstance(self.status, range):
                        if threshold <= self.status.start or threshold >= self.status.stop:
                            known = threshold <= self.status.start
                    elif self.status is not None:
                        known = self.status >= threshold
                elif key == "cmdextversion" and re.fullmatch(r"[0-9]{1,10}", value):
                    known = False if self.extensions is False else (
                        CMD_EXTENSION_VERSION >= int(value) if self.extensions is True else None)
            elif compare:
                first, second, tail = compare.groups()
                first, second = operand(first), operand(second)
                if not (uncertain(first) or uncertain(second)):
                    known = first.casefold() == second.casefold() if head[1] else first == second
            elif other := re.fullmatch(r'("[^"]*"|\S+)\s+(equ|neq|lss|leq|gtr|geq)\s+("[^"]*"|\S+)\s+(.+)', test, re.I | re.S):
                first, op, second, tail = other.groups()
                first, second = operand(first), operand(second)
                if not (uncertain(first) or uncertain(second)):
                    if all(re.fullmatch(r"[+-]?[0-9]{1,10}", item) for item in (first, second)):
                        first, second = int(first), int(second)
                    elif head[1]:
                        first, second = first.casefold(), second.casefold()
                    known = COMPARISONS[op.casefold()](first, second)
            if known is not None and head[2]:
                known = not known
            yes, no = _branches(tail, "(", ")")
            if tail.startswith("(") and not no and BATCH_REDIRECT.match(_group(tail, "(", ")", ".bat")[1].lstrip()):
                yes = tail
            possible_flow = None
            for result, block in ((True, yes), (False, no)):
                if block and (known is None or known == result):
                    group = list(self.world.limit(_statements(block, ".bat"), self.max_lines))
                    flow = yield from self._batch_list(group, labels, doubtful or known is None, depth + 1, root=parts)
                    if flow:
                        possible_flow = flow if known is not None else (
                            "?" + flow.lstrip("?") if possible_flow in (None, "?" + flow.lstrip("?")) else "?")
                elif block and self.assumed:
                    self.aside(block, parts, labels, depth)
            return possible_flow
        if verb == "for":
            return (yield from self._batch_for(rest, doubtful, depth, parts, labels))
        if verb == "goto":
            if not rest and self.path:
                self.result(False, doubtful)
                self.left = self.left or (None if doubtful else True)
                return
            label = rest.casefold().lstrip(":")
            return ":eof" if rest.casefold() == ":eof" and self.extensions is True else label
        if verb == "rem":
            return
        if verb == "exit":
            local = re.match(r"(?i)/b(?:\s+|$)", rest)
            value = rest[local.end():].strip() if local else rest
            if value:
                self.status = int(value) if not doubtful and re.fullmatch(r"-?[0-9]{1,10}", value) else None
                self.ok = None if self.status is None else not self.status
            return ":eof" if local else ":exit"
        if verb == "call" and rest.startswith(":"):
            label, *arguments = _cmd_arguments(rest)
            if label[1:].casefold() in labels:
                previous = self.arguments, getattr(self, "parameters", (self.path, *self.arguments)), self.argument_tail
                self.arguments, self.parameters = tuple(arguments), (label, *arguments)
                self.argument_tail = rest[len(label):].lstrip()
                try:
                    flow = yield from self._batch_frame(parts, labels, doubtful, depth + 1, labels[label[1:].casefold()] + 1)
                    if flow in (":exit", "?:exit"):
                        return flow
                finally:
                    self.arguments, self.parameters, self.argument_tail = previous
            else:
                self.result(False, doubtful)
            return
        if verb == "call":  # CALL reads the %names% of its command once more.
            self.called = True
            try:
                return (yield from self._batch_statement(self._batch_expand(rest), doubtful, depth + 1, parts, labels))
            finally:
                self.called = False

        if verb == "shift":
            offset = re.fullmatch(r"(?:/([0-8]))?", rest)
            if offset and self.path:
                start = int(offset[1] or "0")
                params = getattr(self, "parameters", (self.path, *self.arguments))
                self.parameters = (*params[:start], *params[start + 1:]) if not doubtful else (
                    *params[:start], *(f"%{at}" for at in range(start, 10)))
            return
        if verb == "set":
            if prompt := re.fullmatch(r'/p\s+"?=([^"]*)"?\s*', rest, re.I):
                self._batch_output(prompt[1], doubtful or stdin != b"")
            self._batch_set(rest, doubtful, stdin, assignment_guard)
            return
        if verb in ("setlocal", "endlocal"):
            if not self.path:
                return
            if verb == "setlocal":
                if not self.world.within(len(self.scopes) - self.scope_base < MAX_SCOPES):
                    return
                options = rest.casefold().split()
                if set(options) - {"enableextensions", "disableextensions", "enabledelayedexpansion", "disabledelayedexpansion"}:
                    self.result(False, doubtful)
                    return
                self.scopes.append((self.extensions, self.names.copy(), self.delayed, self.cwd))
                for option in options:
                    if option in ("enabledelayedexpansion", "disabledelayedexpansion"):
                        self.delayed = None if doubtful else option.startswith("enable")
                    elif option in ("enableextensions", "disableextensions"):
                        self.extensions = None if doubtful else option.startswith("enable")
                self.result(bool(rest), doubtful)
            elif len(self.scopes) > self.scope_base:
                extensions, names, delayed, cwd = self.scopes.pop()
                if doubtful:
                    names = {name: value if self.names.get(name) == value else f"%{name}%"
                             for name, value in (self.names | names).items()}
                    delayed = delayed if delayed == self.delayed else None
                    extensions = extensions if extensions == self.extensions else None
                    cwd = cwd if cwd == self.cwd else None
                self.extensions = extensions
                self.scope(names, delayed, cwd)
            return
        if verb in ("cd", "chdir", "pushd", "popd"):
            path = re.sub(r"^/d\s+", "", rest, flags=re.I)
            drive = ntpath.splitdrive(path.strip('"'))[0]
            if verb in ("cd", "chdir") and not path:
                self._batch_output(self.cwd + "\r\n" if self.cwd else None, doubtful)
            elif verb in ("cd", "chdir") and drive and not rest.casefold().startswith("/d ") and (
                    self.cwd and drive.casefold() != self.cwd[:2].casefold()):
                self.result(self.exists(path, directory=True) if len(path) > 2 else True, doubtful)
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
        if verb in ("title", "cls", "color", "pause", "choice"):
            if verb == "pause":
                self._batch_output(None, doubtful)
            if verb == "choice":
                self._batch_output(None, doubtful)
                self.status = self.ok = None
            else:
                self.ok = None if doubtful else True
            return "?:eof" if verb == "pause" else None
        if verb == "chcp":
            rest = rest.strip()
            if rest in BATCH_CODEPAGES and not doubtful:
                self.batch_encoding = BATCH_CODEPAGES[rest]
            self._batch_output(None, doubtful)
            self.result(True if not rest or rest in BATCH_CODEPAGES else None, doubtful)
            return
        if verb in ("ver", "timeout") or verb == "ping" and re.search(r"\s(?:127\.0\.0\.1|localhost)\b", line, re.I):
            # Scripts ask VER whether they are on Windows 10 or later.
            self._batch_output("\r\nMicrosoft Windows [Version 10.0.19045.0]\r\n" if verb == "ver" else None, doubtful)
            self.result(True, doubtful)
            waiting = re.search(r"(?i)(?:^|\s)[/-]t(?:\s|$)", rest) if verb == "ping" else (
                verb == "timeout" and re.search(r"(?:^|\s)-1(?:\s|$)", rest))
            return "?:eof" if waiting else None
        if verb == "type" or _stem(verb) in ("findstr", "more"):
            self._batch_text(_stem(verb), rest, stdin, doubtful)
            return
        # FIND looks for one quoted string as it stands. Its other forms count or number lines.
        if _stem(verb) == "find" and (quoted := re.fullmatch(r'((?:/[iv]\s+)*)"([^"]+)"(.*)', rest, re.I | re.S)):
            self._batch_text("findstr", f'/l {quoted[1]}/c:"{quoted[2]}"{quoted[3]}', stdin, doubtful)
            return
        if verb == "dir":
            args = _cmd_arguments(rest)
            paths = [arg for arg in args if not arg.startswith("/")]
            switches = {arg.casefold() for arg in args if arg.startswith("/")}
            files_only = bool(switches & {"/a-d", "/a:-d"})
            dirs_only = bool(switches & {"/ad", "/a:d"})
            if "/b" in switches and switches <= {"/b", "/a-d", "/a:-d", "/ad", "/a:d"} and len(paths) <= 1:
                path = paths[0].strip('"') if paths else "."
                if self.exists(path, directory=True) is True:
                    path = ntpath.join(path, "*")
                items = (self.glob(path, directories=not files_only) if "*" in path or "?" in path
                         else (path,) if self.exists(path) is True else None)
                if dirs_only and items is not None:
                    items = tuple(item for item in items if self.exists(item, directory=True) is True)
                self._batch_output(None if items is None else "".join(ntpath.basename(item.strip('"')) + "\r\n"
                                                                     for item in self.world.limit(items, MAX_MENTIONS)), doubtful)
                self.result(bool(items) if items is not None else None, doubtful)
                return
        if _stem(split_command_line(line)[0]) == "certutil" and self.certutil(line, doubtful):
            self._batch_output(None, doubtful)
            return
        if verb != "xcopy" and self.batch_tool(line, doubtful):
            self._batch_output(None, doubtful)
            return
        if verb in FILE_VERBS or verb in ("attrib", "md", "mkdir", "rd", "rmdir"):
            self._batch_files(verb, rest, doubtful)
            if verb in ("copy", "xcopy", "move", "attrib"):
                self._batch_output(None, doubtful)
            return
        if stdin:
            self.world.unknown_command(line, self.cwd, stdin[:MAX_COMMAND_LINE].decode("cp1252", "replace"))
        self._batch_output(None, doubtful)
        if self.error_output is not None:
            self.error_output.add(None)
        unresolved = BATCH_UNRESOLVED.search(line)
        flow = yield from self._batch_start(line.rstrip(), verb, doubtful or bool(unresolved) or self.delayed is None and "!" in line)
        if flow:
            return flow
        if _stem(verb) == "waitfor" and not re.search(r"(?i)(?:^|\s)/s(?:i|t)\b|(?:^|\s)/t\b", rest):
            return "?:eof"

    def _batch_start(self, line, verb, doubtful):
        """Start a program. Another batch file goes on in the same cmd.exe and leaves its variables and its folder behind."""
        called, self.called = self.called, False
        if verb == "start":
            _, folder = start_target(line)
            if folder and self.exists(folder, directory=True) is False:
                self.result(False, doubtful)
                return
        program = split_command_line(line)[0]
        self.waits_for, self.returned = "" if verb == "start" else _stem(program), None
        try:
            yield line, doubtful, self.cwd
        finally:
            tool, other, self.waits_for, self.returned = self.waits_for, self.returned, None, None
        self.status = self.ok = None
        doubtful = doubtful or other is not None and other.doubtful
        if tool == "cmd":
            if other is not None and not doubtful:
                self.status = other.status
                self.ok = other.ok if isinstance(other.status, range) else None if other.status is None else not other.status
            return
        found = other is not None or tool and program.casefold().endswith((".bat", ".cmd")) and self.exists(program)
        if other is not None:
            self.batch_inherit(other, doubtful or bool(other.ended and other.ended.startswith("?")))
            if other.ended in (":exit", "?:exit"):
                return "?:exit" if doubtful else other.ended
        elif found is not False and tool or called and not program.casefold().endswith(".exe"):
            self.names_known = False
        # Without CALL, cmd.exe does not come back to the file that started the other one. It still runs what it has
        # read of that file by then, which is the rest of the line or block.
        if self.path and not called and tool and found is not False:
            self.left = self.left or (None if doubtful or found is None else True)

    def batch_state(self, state=None):
        """What each side of a pipe has for itself, as a cmd.exe of its own runs it. Given a state, go back to that."""
        if state is None:
            self.world.spend(len(self.names))
            return (self.names.copy(), self.names_known, self.cwd, list(self.locations), self.delayed, list(self.scopes),
                    self.left, self.extensions)
        self.names, self.names_known, self.cwd, self.locations, self.delayed, self.scopes, self.left, self.extensions = state
        return state

    def batch_inherit(self, other, doubtful=False):
        """Go on with what another batch file in the same cmd.exe left, or with what it may have left."""
        self.world.spend(len(other.names))
        if doubtful:
            self.names = {name: value if self.names.get(name) == other.names.get(name) else f"%{name}%"
                          for name, value in (self.names | other.names).items()}
            self.cwd = self.cwd if self.cwd == other.cwd else None
            self.extensions = self.extensions if self.extensions == other.extensions else None
        else:
            self.names, self.cwd, self.locations = dict(other.names), other.cwd, list(other.locations)
            self.status, self.ok, self.delayed = other.status, other.ok, other.delayed
            self.extensions = other.extensions
            self.batch_encoding = getattr(other, "batch_encoding", "cp1252")
        self.names_known = self.names_known and other.names_known

    def _batch_set(self, rest, doubtful, stdin, assignment_guard=None):
        conditional = doubtful if assignment_guard is None else assignment_guard
        flag = re.match(r"/([ap])\s*", rest, re.I)
        body = rest[flag.end():] if flag else rest
        if quoted := re.fullmatch(r'"(.*)"[^"]*', body):
            body = quoted[1]
        flag = flag[1].casefold() if flag else ""
        if flag == "a":
            result = True
            for expression in self.world.limit(body.split(","), MAX_MENTIONS):
                assignment = re.fullmatch(r"\s*([a-z_]\w*)\s*(<<|>>|[-+*/%&|^])?=(.*)", expression, re.I | re.S)
                name, sign, value = assignment.groups() if assignment else ("", None, expression)
                names = {}
                for key in re.findall(r"\b[a-z_]\w*\b", value, re.I) + ([name] if sign else []):
                    known = self._batch_name(key)
                    if known is not None:
                        names[key.casefold()] = known or "0"
                number = _arithmetic(f"{name}{sign}({value})" if sign else value, names)
                if name:
                    name = name.casefold()
                    self.names[name] = f"%{name}%" if conditional or number is None else str(number)
                if number is None:
                    result = None
            self.result(result, doubtful)
            return
        name, separator, value = body.partition("=")
        if not separator:
            return
        name = name.casefold()
        if flag == "p":
            if stdin is None:
                value = None
            else:
                line = bytes(stdin).partition(b"\n")[0].rstrip(b"\r")
                if not line:
                    self.result(False, doubtful)
                    return
                try:
                    value = line[:1023].decode(getattr(self, "batch_encoding", "cp1252"))
                except UnicodeError:
                    value = None
            self.result(None if value is None else True, doubtful)
        self.names[name] = f"%{name}%" if conditional or value is None else value
        if not doubtful and flag != "p":
            self.ok = True

    def _batch_name(self, key):
        reference = f"%{key}%"
        value = self.names.get(key.casefold(), self.expand(reference))
        if value.casefold() != reference.casefold():
            return value
        return "" if key.casefold() not in self.names and key.casefold() not in BATCH_DYNAMIC and self.names_known else None

    def _batch_output(self, text, doubtful):
        if self.output is not None:
            encoding = getattr(self, "batch_output_encoding", getattr(self, "batch_encoding", "cp1252"))
            data = text.encode(encoding, "replace") if isinstance(text, str) else text
            self.output.add(None if doubtful else data)

    def _flush_output(self, output):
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
        if verb == "more":
            offset = re.fullmatch(r'(?:\+(\d{1,9})(?:\s+|$))?("[^"]*"|\S+)?', rest.rstrip())
            data = (self.read_file(offset[2]) if offset[2] else stdin) if offset else None
            if data is None or not self.world.spend(len(data)):
                self._batch_output(None, doubtful)
                self.result(None, doubtful)
                return
            output = b"".join(islice(BytesIO(data), int(offset[1] or 0), None))
            self._batch_output(output, doubtful)
            self.result(True, doubtful)
            return
        args = split_command_line("findstr " + rest)[1:]
        opts = {arg.casefold() for arg in args if arg.startswith("/") and not arg.casefold().startswith("/c:")}
        operands = [arg[3:] if arg.casefold().startswith("/c:") else arg for arg in args
                    if not arg.startswith("/") or arg.casefold().startswith("/c:")]
        data = self.read_file(operands[1]) if len(operands) == 2 else stdin if len(operands) == 1 else None
        word = operands[0] if operands else ""
        literal = "/l" in opts or "/r" not in opts and any(arg.casefold().startswith("/c:") for arg in args)
        if not literal:
            if word.startswith("^"):
                opts.add("/b")
                word = word[1:]
            if word.endswith("$"):
                opts.add("/e")
                word = word[:-1]
        if not literal and len(word.split()) == 1:
            word = word.split()[0]  # Spaces part the search strings, so one with a space behind it is one string.
        if (data is None or not word or not literal and not re.fullmatch(r"[\w:/=%#'\x22-]+", word)
                or opts - {"/v", "/i", "/l", "/r", "/b", "/e", "/x"} or not self.world.spend(len(data))):
            self._batch_output(None, doubtful)
            self.status = self.ok = None
            return
        needle = word.encode(getattr(self, "batch_encoding", "cp1252"), "replace")
        if "/i" in opts:
            needle = needle.lower()
        inverse = "/v" in opts
        result = bytearray()
        for line in BytesIO(data):
            body = (line.lower() if "/i" in opts else line).rstrip(b"\r\n")
            matched = (body == needle if "/x" in opts or {"/b", "/e"} <= opts else
                       body.startswith(needle) if "/b" in opts else body.endswith(needle) if "/e" in opts else needle in body)
            if matched != inverse:
                result.extend(line)
        self._batch_output(result, doubtful)
        self.result(bool(result), doubtful)

    def certutil(self, line, doubtful):
        parts = split_command_line(line)
        flags = ("-decode", "-decodehex")
        mode = next((arg.casefold() for arg in parts[1:] if arg.casefold() in flags), "")
        operands = [arg for arg in parts[1:] if not arg.startswith("-")]
        if not mode:
            options = {arg.casefold() for arg in parts[1:] if arg.startswith("-")}
            if {"-urlcache", "-f"} <= options and operands and operands[-1].casefold() != "delete" and BATCH_URL.match(operands[0]):
                self.world.observation("download-url", operands[0], doubtful)
                if "-split" in options and len(operands) == 2:
                    self.write_file(operands[1], (None,), True)
                self.status = self.ok = None
                return True
            return False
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
                    if header := re.search(rb"(?m)^[ \t]*-----BEGIN ([A-Z0-9 ]{1,64})-----[ \t]*\r?$", data):
                        body, close, _ = data[header.end():].partition(b"-----END " + header[1] + b"-----")
                        if not close:
                            raise ValueError
                        data = body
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

    def batch_tool(self, line, doubtful):
        program, *args = split_command_line(line)
        verb = _stem(program)
        if verb not in BATCH_TOOLS:
            return False
        if verb == "xcopy":
            head = re.match(r'"[^"]*"|\S+', line)
            self._batch_files(verb, line[head.end():].lstrip(), doubtful)
            return True
        if verb == "robocopy":
            return self._robocopy(args, doubtful)
        if verb == "replace":
            return self._replace(args, doubtful)
        if verb == "makecab":
            paths = [arg for arg in args if not arg.startswith(("/", "-"))]
            if len(paths) == 2 and not any(arg.startswith("/") for arg in args):
                self.write_file(paths[1], (None,), doubtful)
            elif len(paths) == 1 and not any(arg.startswith("/") for arg in args):
                name = ntpath.basename(paths[0])
                self.write_file((name[:-1] if "." in name else name + ".") + "_", (None,), doubtful)
            self.result(None, doubtful)
            return True
        source, target, flatten, mask, password, overwrite = "", ".", False, "*", None, None
        if verb == "tar":
            mode = args[0].lstrip("-") if args else ""
            if re.fullmatch(r"[xzjJv]*f", mode) and "x" in mode and args[1:]:
                source, options = args[1], args[2:]
            elif args and args[0] in ("-x", "--extract") and len(args) >= 3 and args[1] in ("-f", "--file"):
                source, options = args[2], args[3:]
            else:
                options = ()
            if not options or len(options) == 2 and options[0] in ("-C", "--directory"):
                target = options[-1] if options else "."
                overwrite = True
            else:
                source = ""
        elif verb in ("expand", "extrac32"):
            flags = [arg.casefold() for arg in args if arg.startswith(("/", "-"))]
            files = [arg for arg in args if not arg.startswith(("/", "-"))]
            if verb == "expand" and len(files) == 2:
                source, target = files
                mask = next((flag[3:] for flag in flags if flag.startswith("-f:")), "")
                flatten = True
                overwrite = True
            elif verb == "extrac32" and "/e" in flags and "/a" not in flags:
                options = iter(args)
                positional = []
                for option in options:
                    if option.casefold() == "/l":
                        target = next(options, "")
                    elif not option.startswith("/"):
                        positional.append(option)
                if len(positional) in (1, 2):
                    source = positional[0]
                    mask = positional[1].casefold() if len(positional) == 2 else "*"
                overwrite = True if "/y" in flags else None
        elif args and args[0].casefold() in ("e", "x"):
            flatten = args[0].casefold() == "e"
            files = [arg for arg in args[1:] if not arg.startswith("-")]
            flags = [arg for arg in args[1:] if arg.startswith("-")]
            if len(files) in (1, 2) and all(re.match(r"^-(?:y$|o|p|ao|bd$|bb)", flag, re.I) for flag in flags):
                source = files[0]
                if verb == "unrar":
                    target = files[1] if len(files) == 2 else "."
                    overwrite = True if "-o+" in flags else False if "-o-" in flags else None
                elif len(files) == 1:
                    target = next((flag[2:] for flag in flags if flag.lower().startswith("-o") and
                                   not flag.lower().startswith(("-oa", "-os", "-ot"))), ".")
                    overwrite = False if "-aos" in flags else True if "-aoa" in flags or "-y" in flags else None
                else:
                    source = ""
                password = next((flag[2:].encode("utf-8") for flag in flags if flag.lower().startswith("-p") and flag[2:] != "-"), None)
        if not source:
            return False
        self._batch_extract(verb, source, target, flatten, mask, password, overwrite, doubtful)
        return True

    def observe_tool(self, verb, args, line, doubtful):
        if verb not in OBSERVED_TOOLS and not (verb in ("net", "net1") and args and args[0].casefold() == "use"):
            return False
        if verb == "bitsadmin" and args and args[0].casefold() in ("/transfer", "/addfile") and (
                args[0].casefold() != "/transfer" or "/upload" not in (arg.casefold() for arg in args[2:])):
            for url, path in self.world.limit(zip(args, args[1:]), MAX_MENTIONS):
                if BATCH_URL.match(url):
                    self.world.observation("download-url", url, doubtful)
                    self.write_file(path, (None,), True)
        elif verb == "curl":
            flag, outputs, urls = "", [], []
            folder = "."
            for arg in self.world.limit(args, MAX_MENTIONS):
                if flag:
                    if flag == "--output-dir":
                        folder = arg
                    elif flag in ("-o", "--output"):
                        outputs.append(arg)
                    elif flag == "--url" and BATCH_URL.match(arg):
                        urls.append(arg)
                        self.world.observation("download-url", arg, doubtful)
                    flag = ""
                elif arg in {"-o", "--output", "--output-dir", "--url"} | CURL_VALUES:
                    flag = arg
                elif arg in ("-O", "--remote-name"):
                    outputs.append(None)
                elif arg.startswith("--output="):
                    outputs.append(arg.partition("=")[2])
                elif arg.startswith("--output-dir="):
                    folder = arg.partition("=")[2]
                elif arg.startswith("--url=") and BATCH_URL.match(url := arg.partition("=")[2]):
                    urls.append(url)
                    self.world.observation("download-url", url, doubtful)
                elif short := re.fullmatch(r"-[fLskS#vg]*(o|O)(.*)", arg):
                    if short[1] == "o" and not short[2]:
                        flag = "-o"
                    elif short[1] == "o" or not short[2]:
                        outputs.append(short[2] if short[1] == "o" else None)
                elif BATCH_URL.match(arg):
                    urls.append(arg)
                    self.world.observation("download-url", arg, doubtful)
            for index, path in enumerate(outputs):
                if path is None and index < len(urls):
                    try:
                        path = ntpath.basename(urlsplit(urls[index]).path)
                    except ValueError:
                        continue
                if path and path != "-":
                    self.write_file(ntpath.join(folder, path), (None,), True)
        elif verb == "mklink":
            paths = [arg for arg in args if not arg.startswith("/")]
            if len(paths) == 2 and (path := shell_path(paths[0], self.cwd)):
                directory = any(arg.casefold() in ("/d", "/j") for arg in args)
                if self.exists(path) is not True:
                    self.world.affect(path, tree=directory)
        self.status = self.ok = None
        return True

    def _batch_extract(self, verb, source, target, flatten, mask, password, overwrite, doubtful):
        folder = shell_path(target, self.cwd) if mask else None
        data = self.read_file(source)
        if self.exists(source) is False:
            self.result(False, doubtful)
            return
        if (mask and not folder) or data is None or not self.world.spend(len(data)):
            if folder:
                self.world.affect(folder, tree=True)
            elif not mask:
                self.write_file(target, (None,), doubtful)
            self.result(None, doubtful)
            return
        kinds = {"7z": {"zip", "7z", "rar", "tar", "cab"}, "unrar": {"rar"},
                 "tar": {"tar", "zip", "cab"}, "expand": {"cab"}, "extrac32": {"cab"}}
        limit = min(MAX_FILE, max(0, self.world.work), self.world.write_room)
        lost, matches = [], 0
        status, incomplete = True, False
        try:
            kind = detect_format(data)
            if verb == "tar" and kind in ("gzip", "bzip2", "xz"):
                data = decode_stream(data, kind, limit)
                if not self.world.spend(len(data)):
                    raise FormatError("Archive exceeds the batch work budget")
                kind = detect_format(data)
            allowed = kinds.get(verb, kinds["7z"])
            if kind not in allowed:
                raise FormatError("Archive format is unsupported by this tool")
            cuts = self.world.cuts
            with closing(archive_members(data, kind, limit, password, [], lost=lost, beyond=False)) as members:
                for name, item in self.world.limit(members, MAX_MENTIONS):
                    name = name.replace("/", "\\")
                    if ntpath.splitdrive(name)[0] or name.startswith("\\") or ".." in name.split("\\") or ":" in name:
                        continue
                    name = ntpath.basename(name) if flatten else name
                    if mask and mask not in ("*", "*.*") and not fnmatchcase(name.casefold(), mask):
                        continue
                    if not mask and matches:
                        raise FormatError("An explicit output file requires one cabinet member")
                    matches += 1
                    if not self.world.spend(len(item)):
                        break
                    path = ntpath.join(folder, name) if mask else target
                    if mask:
                        self.mkdir(ntpath.dirname(path), doubtful, force=True)
                    found = self.exists(path)
                    if found and overwrite is False:
                        continue
                    wrote = self.write_file(path, (item,), doubtful or found is not False and overwrite is not True)
                    status = None if wrote is None or status is None else status and wrote
            incomplete = bool(lost) or cuts != self.world.cuts
        except DECODER_ERRORS:
            incomplete = True
        if incomplete:
            if folder:
                self.world.affect(folder, tree=True)
            elif not mask:
                self.write_file(target, (None,), doubtful)
            status = None
        self.result(status and bool(matches), doubtful)

    def _replace(self, args, doubtful):
        paths = [arg for arg in args if not arg.startswith("/")]
        flags = {arg.casefold() for arg in args if arg.startswith("/")}
        if len(paths) not in (1, 2) or flags - {"/a", "/r", "/s"} or {"/a", "/s"} <= flags:
            return False
        mask, *destination = paths
        folder = shell_path(destination[0] if destination else ".", self.cwd)
        if not folder:
            return False
        sources = self.glob(mask) if "*" in mask or "?" in mask else (mask,)
        if sources is None:
            self.world.affect(ntpath.join(folder, ntpath.basename(mask)), tree="/s" in flags)
            self.result(None, doubtful)
            return True
        status = False
        for source in self.world.limit(sources, MAX_MENTIONS):
            if self.exists(source) is False:
                continue
            name = ntpath.basename(source.strip('"'))
            found = (item for item, directory in self.entries(folder) if not directory and
                     ntpath.basename(item).casefold() == name.casefold()) if "/s" in flags else (ntpath.join(folder, name),)
            for target in self.world.limit(found, MAX_MENTIONS):
                exists = self.exists(target)
                if exists is None or exists != ("/a" in flags):
                    absolute = shell_path(source, self.cwd)
                    if absolute and absolute.casefold() == target.casefold():
                        continue
                    wrote = self.write_file(target, (self.read_file(source),), doubtful or exists is None)
                    status = None if wrote is None or status is None else status or wrote
        self.result(status, doubtful)
        return True

    def _robocopy(self, args, doubtful):
        paths = [arg for arg in args if not arg.startswith("/")]
        flags = {arg.casefold() for arg in args if arg.startswith("/")}
        supported = {"/s", "/e", "/is", "/it", "/njh", "/njs", "/np", "/ndl", "/nfl"}
        if len(paths) < 2 or any(not re.fullmatch(r"/[rw]:[0-9]{1,10}", flag) for flag in flags - supported):
            return False
        source, target, *masks = paths
        if self.exists(source, directory=True) is not True:
            return False
        src, dst = shell_path(source, self.cwd), shell_path(target, self.cwd)
        if not src or not dst or src.casefold() == dst.casefold():
            return False
        created = self.mkdir(dst, doubtful, force=True)
        if created is False:
            self.status, self.ok = (range(8, 17), False) if not doubtful else (None, None)
            return True
        copied, succeeded = False, created is True and not doubtful
        cuts = self.world.cuts
        for item, directory in self.entries(src):
            relative = ntpath.relpath(item, src)
            if not flags & {"/s", "/e"} and "\\" in relative:
                continue
            target = ntpath.join(dst, relative)
            if directory and "/e" in flags:
                succeeded &= self.mkdir(target, doubtful, force=True) is True
            elif not directory and any(mask in ("*", "*.*") or fnmatchcase(ntpath.basename(item).casefold(), mask.casefold())
                                       for mask in masks or ("*",)):
                succeeded &= self.mkdir(ntpath.dirname(target), doubtful, force=True) is True
                exists = self.exists(target)
                data, old = self.read_file(item), self.read_file(target)
                if data is not None and data == old:
                    continue
                ambiguous = exists is None or exists and (data is None or old is None or len(data) == len(old))
                wrote = self.write_file(target, (data,), doubtful or ambiguous)
                copied |= wrote is True
                succeeded &= wrote is True
        self.status = range(int(copied), 8) if succeeded and self.world.cuts == cuts else None
        self.ok = False if copied and not doubtful else None
        return True

    def _batch_files(self, verb, rest, doubtful):
        # Batch quotes don't escape a backslash at the end of a folder name.
        pattern = r'"[^"]*"|\+|[^\s"+]+' if verb == "copy" else r'"[^"]*"|[^\s"]+'
        tokens = re.findall(pattern, rest)
        options = {arg.casefold() for arg in tokens if arg.startswith("/")}
        args = [arg.strip('"') for arg in tokens if not arg.startswith("/")
                and not (verb == "attrib" and re.fullmatch(r"[+-][a-z]", arg, re.I))]
        if verb in FILE_VERBS:
            if verb == "xcopy" and "/l" in options:
                self.result(None, doubtful)
                return
            op = FILE_VERBS[verb]
            if verb == "copy" and "+" in args:
                args = [arg for arg in args if arg != "+"]
                op = "concat"
                tokens = [m[0] for m in re.finditer(pattern, rest) if not m[0].startswith("/")]
                if len(tokens) > 2 and tokens[-2] == "+":
                    args.append(args[0])  # With no destination, COPY concatenates into its first operand.
            modes = re.findall(r'"[^"]*"|(?<!\S)/([ab])(?=\s|$)', rest, re.I) if verb == "copy" else []
            mode = next((mode.casefold() for mode in reversed(modes) if mode), None)
            if verb in ("copy", "xcopy") and len(args) == 1:
                args.append(".")
            if verb == "xcopy" and len(args) >= 2 and self.exists(args[-1]) is not True:
                if not args[-1].endswith(("\\", "/")):
                    if "/i" in options and (self.exists(args[0], directory=True) is True or re.search(r"[?*]", args[0])):
                        args[-1] += "\\"
                    else:
                        doubtful = True
                        if target := shell_path(args[-1], self.cwd):
                            self.world.affect(target, tree=True)
            replace = None if "/-y" in options and op not in ("delete", "rename") else op != "rename"
            if (verb == "copy" and op == "copy" or verb == "xcopy" and not options & {"/s", "/e"}) and (
                    args and self.exists(args[0], directory=True) is True):
                args[0] = ntpath.join(args[0], "*")
            doubtful |= "/p" in options and (op == "delete" or verb == "xcopy") or verb == "xcopy" and "/w" in options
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
        if verb == "attrib" and any(re.fullmatch(r"\+[hs]", token, re.I) for token in tokens):
            for path in args:
                if (exists := self.exists(path)) is not False and (target := shell_path(path, self.cwd)):
                    self.world.observation("hide-file", target, doubtful or exists is None)
        results = [self.exists(path) if verb == "attrib" else self.mkdir(path, doubtful) for path in args]
        self.result(None if None in results or not args else all(results), doubtful)
