"""PowerShell files and commands, read without running them."""

from collections import ChainMap
from contextlib import contextmanager
from itertools import islice
import ntpath
import re

from unpack_shell import MAX_NESTING, MAX_SCRIPT, MAX_SCRIPT_LINES, MAX_SCRIPT_STARTS, MODELED_TOOLS, READ_METHODS
from unpack_shell import _Unknown, _Value, _branches, _call_values, _commas, _group, _launcher, _method_command
from unpack_shell import _script_code, _script_string, _statements, _unknown_start, _unread_target, _value
from unpack_start import MAX_MENTIONS, MAX_SHELLS, PS_HERE, PS_REGISTRY, PS_START, PS_TOKEN, RUNNERS, SHELLS
from unpack_start import _ps_parameters, _ps_quote, _ps_start, _ps_value, _stem, ps_task_options, shell_path
from unpack_start import split_command_line

# The parameters of powershell.exe in the order in which it compares them: name, shortest form, another form, takes a value.
PS_PARAMETERS = (("noexit", "noe", "", False), ("noprofile", "nop", "", False), ("nologo", "nol", "", False),
                 ("noninteractive", "noni", "", False), ("command", "c", "", False), ("windowstyle", "w", "", True),
                 ("file", "f", "", False), ("executionpolicy", "ex", "ep", True), ("outputformat", "o", "of", True),
                 ("inputformat", "i", "if", True), ("encodedcommand", "e", "ec", False), ("encodedarguments", "encodeda", "ea", True),
                 ("sta", "s", "", False), ("mta", "m", "", False), ("version", "v", "", True), ("psconsolefile", "psc", "", True),
                 ("configurationname", "config", "", True), ("workingdirectory", "wo", "wd", True), ("login", "l", "", False))
PS_PARAMETER = re.compile(r"[-/\u2013-\u2015]{1,2}(\w+):?(?:\s+|$)")
PS_PARAMETER_VALUE = re.compile(r'(?:"[^"]*"|\S+)\s*')
PS_FILES = {alias: verb for verb, aliases in {
    "copy": "copy-item copy cp cpi", "move": "move-item move mv mi", "rename": "rename-item ren rni",
    "delete": "remove-item del erase rd ri rm rmdir", "mkdir": "md mkdir", "new": "new-item ni",
    "write": "set-content sc", "output": "out-file", "append": "add-content ac"}.items() for alias in aliases.split()}
PS_FILE_METHOD = re.compile(r"\[(?:system\.)?io\.file\]\s*::\s*(copy|move|delete|writeallbytes|writealltext)\s*(?=\()", re.I)
PS_VARIABLE = re.compile(r"\$(?:\{([\w:]+)\}|((?:(?:env|global|script|local):)?\w+))", re.I)
# A method that starts a program: of WScript.Shell, Shell.Application, WMI and .NET.
PS_METHOD = re.compile(r"(?:\.(run|exec|shellexecute|create|start)|::(start))\s*(?=\()", re.I)
# Another command that starts a program, given a value that was not written out.
PS_UNKNOWN_TARGET = re.compile(r"(?:invoke-item|ii)\s+(?:-(?:path|literalpath)\s+)?[$@(]", re.I)
PS_TASK_INPUT = re.compile(r"(?i)(?<!\S)-(?:action|inputobject)\s+(?=\(|\$\w)")
PS_JUMPS = {"exit", "return", "throw", "break"}
PS_TEXT_ENCODINGS = {"unicode": ("utf-16le", b"\xff\xfe"), "bigendianunicode": ("utf-16be", b"\xfe\xff"),
                     "utf8": ("utf-8", b"\xef\xbb\xbf"), "default": ("cp1252", b""), "ascii": ("ascii", b"")}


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


class PowerShell:
    """How PowerShell reads its files and command lines."""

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
        yield from self.follow(command, doubtful, folder)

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
