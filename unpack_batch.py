"""Batch files and the commands of cmd.exe, read without running them."""

import ast
import base64
from fnmatch import fnmatchcase
from io import BytesIO
import ntpath
import operator
import re

from unpack_shell import BATCH_DUP, FILE_VERBS, MAX_FILE, MAX_SCRIPT_LINES, _Output, _branches, _changed, _group
from unpack_shell import _statements
from unpack_start import MAX_COMMAND_LINE, MAX_MENTIONS, MAX_SHELLS, _stem, cmd_head, shell_path, split_command_line

MAX_SCOPES = 32  # SETLOCAL inside SETLOCAL, as in cmd.exe.
# What may stand in front of a command in cmd.exe.
CMD_RUNS = re.compile(r'(?:"[^"]*?\bcmd(?:\.exe)?"|(?:[^\s"]*[\\/])?cmd(?:\.exe)?)((?:\s*/(?![ckr])[a-z](?::\w+)?)*)\s*/[ckr]\s*', re.I)
BATCH_COMMENT = re.compile(r"\s*@?\s*(?:::|rem(?:\s|$))", re.I)
# cmd.exe reads %names% before it splits a line, and !names! when the command runs. One pass from left to right.
BATCH_PERCENT = re.compile(r"%(?:(?P<percent>%)|(?P<star>\*)|(?P<modifier>~[a-z]*)?(?P<digit>[0-9])"
                           r"|(?P<name>[^%:\n]+)(?::(?P<change>[^%\n]*))?%)", re.I)
BATCH_DYNAMIC = {"cd", "cmdcmdline", "cmdextversion", "date", "errorlevel", "highestnumanodenumber", "random", "time"}
BATCH_DELAYED = re.compile(r"!(?P<name>[^!:\n]+)(?::(?P<change>[^!\n]*))?!")
BATCH_CARET = re.compile(r'("[^"\n]*"?)|\^(.?)')
BATCH_REDIRECT = re.compile(r'"[^"\n]*"|\^.|(?:(?<![^\s)])([0-9]))?(' + BATCH_DUP
                            + r'|(>>?|<)\s*("[^"]*"|[^\s<>&|)]+))')
CMD_BUILTINS = FILE_VERBS.keys() | {"goto", "call", "exit", "cd", "chdir", "pushd", "popd", "echo", "set",
                                    "if", "for", "start", "md", "mkdir", "rd", "rmdir"}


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


class BatchFiles:
    """How cmd.exe reads its files and command lines."""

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
