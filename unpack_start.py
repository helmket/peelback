"""How programs get started: which file a command line runs, and what a new process begins with.

A loader often works in a second start of its own file, with an argument, from another folder or after it left
a marker. Such starts are recorded here, and unpack_child follows them one after the other.
"""

from dataclasses import dataclass, field
from hashlib import sha256
from itertools import islice
import json
import ntpath
import re
from xml.etree import ElementTree

USER_HOME = "C:\\Users\\Alex"
WRITTEN_TO = "written to "  # How the origin of a payload begins that was a file. Its path follows.
MAX_SCRIPT = 64 * 1024
MAX_SCRIPT_LINES = 400
MAX_SCRIPT_STARTS = 8  # On one line.
MAX_COMMAND = 1024
MAX_COMMAND_LINE = 8191  # What cmd.exe reads.
MAX_PATH = 260
MAX_MENTIONS = 16  # Of a file or a variable in one command line.
RUN_RANK = {"started": 3, "scheduled": 2, "released": 1, None: 0}
MAX_WAYS = 4  # In which one file gets started.
MAX_SHELLS = 4  # One inside the other.

# Windows programs that run the file named in their arguments.
RUNNERS = {"autoit3", "cmstp", "conhost", "cscript", "explorer", "forfiles", "hh", "installutil", "java", "javaw", "msbuild",
           "mshta", "msiexec", "odbcconf", "powershell", "pwsh", "python", "pythonw", "regasm", "regsvcs", "regsvr32",
           "rundll32", "runas", "sc", "schtasks", "wmic", "wscript"}
SHELLS = {"call", "cmd"}
POWERSHELL = {"powershell", "pwsh"}
# What runs a file in PowerShell, right in front of it or earlier in the same statement.
POWERSHELL_STARTS = re.compile(r"^(?:start-process|saps|start|invoke-item|ii|import-module|ipmo|new-scheduledtaskaction|new-service)\b"
                               r"|^\[[\w.]+\]::start\s*\(|^\$\w+\.(?:run|exec|shellexecute|create)\s*\(", re.I)
# The folder that a text ends with, in front of a file name.
PATH_TAIL = re.compile(r"(?:(?<![^\s\"'(])[A-Za-z]:(?:(?!\.(?:exe|com)\s|\s[A-Za-z]:)[^\"'])*|[^\s\"']*)$")
POWERSHELL_VALUES = re.compile(r"(?<!\S)-(?:e[px]|w|v|inp|o|psc|conf)\w*\s+\S+", re.I)  # Options with a value.
POWERSHELL_ARGUMENTS = re.compile(r"-(?:argumentlist|args)\s+('[^']*'|\"[^\"]*\"|\S+)", re.I)
# What may stand in front of a command in cmd.exe.
CMD_RUNS = re.compile(r'(?:"[^"]*?\bcmd(?:\.exe)?"|(?:[^\s"]*[\\/])?cmd(?:\.exe)?)((?:\s*/(?![ckr])[a-z](?::\w+)?)*)\s*/[ckr]\s*', re.I)
# PowerShell with its options, and the quote that begins its code when all of that is in quotes.
POWERSHELL_RUNS = re.compile(r'(?:"[^"]*?\b(?:powershell|pwsh)(?:\.exe)?"|(?:[^\s"]*[\\/])?(?:powershell|pwsh)(?:\.exe)?)(?=\s|$)', re.I)
PS_OPTION = re.compile(r"^-(?:(?:nop\w*|noni\w*|nol\w*|sta|mta)\s+|"
                       r'(?:ep|exec\w*|w(?:indowstyle)?|inputf\w*|outputf\w*)\s+(?:"[^"]*"|\S+)\s+)', re.I)
SCRIPT_STARTS = re.compile(r"\.(run|exec|shellexecute|create)\b", re.I)  # Methods of WScript.Shell, Shell.Application and WMI.
SCRIPT_STRINGS = {".vbs": re.compile(r'"((?:[^"]|"")*)"'), ".js": re.compile(r"'((?:\\.|[^'\\])*)'|\"((?:\\.|[^\"\\])*)\"")}
SCRIPT_LEX = {
    ".ps1": re.compile(r"""(@"[ \t]*\r?\n(?:.*?\n)?(?:"@(?=\s|;|$)|\Z)"""
                       r"""|@'[ \t]*\r?\n(?:.*?\n)?(?:'@(?=\s|;|$)|\Z)|<#.*?(?:#>|\Z)|(?<![^\s;{}()|&])\#[^\n]*)"""
                       r"""|'(?:''|[^'])*'|"(?:`.|[^"`])*"|`.""", re.S),
    ".vbs": re.compile(r"""(?:"(?:[^"\n]|"")*")|('[^\n]*|(?<![^\s:])Rem(?=\s|:|$)[^\n]*)""", re.I),
    ".js": re.compile(r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|(//[^\n]*|/\*.*?(?:\*/|\Z))""", re.S),
}
BATCH_COMMENT = re.compile(r"\s*@?\s*(?:::|rem(?:\s|$))", re.I)


def split_command_line(text):
    """Split a command line like CommandLineToArgvW."""
    program = re.match(r'"([^"]*)"?|([^ \t]*)', text)
    arguments, position = [program[1] if program[1] is not None else program[2]], program.end()
    while position < len(text):
        if text[position] in " \t":
            position += 1
            continue
        value, quoted = "", False
        while position < len(text) and (quoted or text[position] not in " \t"):
            slashes = re.match(r"\\*", text[position:]).end()
            position += slashes
            if position < len(text) and text[position] == '"':
                value += "\\" * (slashes // 2)
                if slashes % 2:
                    value += '"'
                else:
                    quoted = not quoted
                position += 1
            else:
                value += "\\" * slashes
                if position < len(text) and (quoted or text[position] not in " \t"):
                    value += text[position]
                    position += 1
        arguments.append(value)
    return arguments


def with_program(application, command):
    """The command line of a process with its program in front, which a call may name apart from the command line."""
    given = command.lstrip('" ').casefold()
    if not application or given.startswith(application.casefold()) or (
            split_command_line(command)[0].casefold() in (ntpath.basename(application).casefold(), _stem(application))):
        return command
    return f'"{application}" {command}'.strip()


def process_candidates(command):
    """Yield the possible executable names in a CreateProcess command line, in search order."""
    command = command.lstrip()
    if command.startswith('"'):
        end = command.find('"', 1, MAX_PATH + 2)
        if end > 1:
            yield command[1:end], command[end + 1:]
        return
    # An unquoted name can include spaces. Windows tries the shortest prefix first.
    for match in re.finditer(r"[^ \t\r\n]+", command[:MAX_PATH + 1]):
        end = match.end()
        if end > MAX_PATH or '"' in match[0]:
            break
        yield command[:end], command[end:]


def _statements(text, kind):
    """Split command lists without splitting quotes or grouped statements."""
    batch = kind == ".bat"
    quotes = {
        ".bat": r'"[^"\n]*"?|\^.',
        ".ps1": r"""'(?:''|[^'])*'|"(?:`.|[^"`])*"|`.""",
        ".js": r"""'(?:\\.|[^'\\])*'""" r'|"(?:\\.|[^"\\])*"',
    }[kind]
    tokens = re.compile(quotes + r"|(&&|\|\||[&|;\n(){}])", re.S)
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
                    part.casefold().startswith("if") and part.endswith(")") and
                    (kind == ".js" or text[match.end():].lstrip().startswith("{"))
                    or part.endswith("}") and re.match(r"\s*else(?:if)?\b", text[match.end():], re.I)):
                continue
            if part or token != "\n":
                yield before, part
                before = token
            start = match.end()
    yield before, text[start:].strip()


def _group(text, left, right, kind=".ps1"):
    """The inside of the group that a text begins with, and what follows it. Nested groups stay whole."""
    masked = (_script_code(text, kind, mask_strings=True) if left == "{"
              else re.sub(r'"[^"]*"|\^.', lambda m: " " * len(m[0]), text))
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
    inside, rest = _group(text, left, right, kind)
    tail = re.match(r"\s*else\b\s*(.+)|\s*else(if\b.+)", rest, re.I | re.S)
    return inside, (tail[1] or tail[2]).strip() if tail else ""


class _Shell:
    """Bounded interpretation of local shell control flow. An unmodeled result is unknown."""

    def __init__(self, expand, exists, glob, path="", arguments=()):
        self.expand, self.exists, self.glob = expand, exists, glob
        self.path, self.arguments = path, arguments
        self.names = {}
        self.functions = {}
        self.status = 0
        self.steps = MAX_SCRIPT_LINES
        self.files_known = True

    def condition(self, expression, kind):
        """Return a known branch, or None when the model lacks its inputs."""
        expression, negated = expression.strip(), False
        while True:
            outer = re.fullmatch(r"(?:(-not\b|not\b|!)\s*(.+)|\((.*)\))", expression, re.I | re.S)
            if not outer:
                break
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
        path = test[1].strip('"\'') if kind == ".ps1" else _script_text(test[1], kind, self.names)[0]
        known = self.exists(path) if self.files_known and path is not None else None
        return None if known is None else known != negated

    def _batch_expand(self, text):
        def parameter(match):
            modifier, name = match.groups()
            if name == "*":
                return " ".join(f'"{arg}"' if " " in arg else arg for arg in self.arguments)
            value = self.path if name == "0" else (self.arguments[int(name) - 1:int(name)] or [""])[0]
            if modifier and modifier.casefold() == "~dp":
                return ntpath.dirname(value) + "\\" if value else ""
            return f'"{value}"' if not modifier and " " in value else value

        text = re.sub(r"(?<!%)%(~dp|~)?([0-9*])", parameter, text[:MAX_COMMAND_LINE], count=MAX_MENTIONS, flags=re.I)
        def variable(match):
            name = match[1].casefold()
            if name == "errorlevel" and name not in self.names and self.status is not None:
                return str(self.status)
            return self.names.get(name, self.expand(match[0]))

        text = re.sub(r"(?<!%)%([\w()]+)%", variable, text, count=MAX_MENTIONS)
        return text[:MAX_COMMAND_LINE]

    def _delayed(self, text):
        """!NAME! takes its value when the command runs, also inside a group."""
        return re.sub(r"!(\w+)!", lambda m: self.names.get(m[1].casefold(), m[0]), text, count=MAX_MENTIONS)[:MAX_COMMAND_LINE]

    def batch(self, code):
        """Follow labels and the common built-ins that govern execution."""
        code = re.sub(r"\^\r?\n", "", code)
        code = "\n".join("" if BATCH_COMMENT.match(line) else line for line in code.splitlines()[:MAX_SCRIPT_LINES])
        parts = list(islice(_statements(code, ".bat"), MAX_SCRIPT_LINES))
        labels = {part[1:].casefold(): index for index, (_, part) in enumerate(parts)
                  if re.fullmatch(r":[^\s:]+", part)}
        yield from self._batch_list(parts, labels, False, 0)

    def _batch_list(self, parts, labels, doubtful, depth, position=0, root=None):
        if depth > MAX_SHELLS * 2:
            return
        jumps, before_jump, meet = set(), doubtful, None
        while position < len(parts) and self.steps:
            if meet is not None and position >= meet:
                doubtful, meet = before_jump, None
            before, part = parts[position]
            position += 1
            self.steps -= 1
            part = part.lstrip("@ ")
            if not part or part.startswith(":") or BATCH_COMMENT.match(part):
                continue
            gated = before in ("&&", "||")
            if gated and self.status is not None and (self.status == 0) != (before == "&&"):
                continue
            guard = doubtful or gated and self.status is None
            line = part if root is not None else self._batch_expand(part)
            flow = yield from self._batch_statement(line, guard, depth, parts if root is None else root, labels)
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
        return "?" + (jumps.pop() if len(jumps) == 1 else "") if jumps else None

    def _batch_statement(self, line, doubtful, depth, parts, labels):
        if depth > MAX_SHELLS * 2:
            return
        if line.startswith("("):
            block, _ = _branches(line, "(", ")")
            group = list(islice(_statements(block, ".bat"), MAX_SCRIPT_LINES))
            return (yield from self._batch_list(group, labels, doubtful, depth + 1, root=parts))
        if not line:
            return
        if not re.match(r"(?:if|for)\b", line, re.I):
            line = self._delayed(line)
        word, *args = line.split(None, 1)
        verb, rest = word.casefold(), args[0] if args else ""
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
                    known = self.exists(value) if self.files_known else None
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
            possible_flow = None
            for result, block in ((True, yes), (False, no)):
                if block and (known is None or known == result):
                    group = list(islice(_statements(block, ".bat"), MAX_SCRIPT_LINES))
                    flow = yield from self._batch_list(group, labels, doubtful or known is None, depth + 1, root=parts)
                    if flow:
                        possible_flow = flow if known is not None else (
                            "?" + flow.lstrip("?") if possible_flow in (None, "?" + flow.lstrip("?")) else "?")
            return possible_flow
        if verb == "for":
            loop = re.fullmatch(r"(.*?)\s+%{1,2}([a-z])\s+in\s+\((.*?)\)\s+do\s+(.+)", " " + rest, re.I | re.S)
            if loop:
                options, variable, values, body = loop.groups()
                elements = list(islice((match[0] for match in re.finditer(r'"[^"]*"|[^\s,;]+', values)), MAX_MENTIONS))
                simple = not options.strip() and "%" not in values
                if simple and any("*" in value or "?" in value for value in elements):
                    if self.files_known:
                        found = [self.glob(value) if "*" in value or "?" in value else (value,) for value in elements]
                        simple = all(matches is not None for matches in found)
                        if simple:
                            elements = [match for matches in found for match in matches]
                    else:
                        simple = False
                for value in islice(elements if simple else ("",), MAX_MENTIONS):
                    if not self.steps:
                        break
                    self.steps -= 1
                    command = re.sub(rf"%{{1,2}}{variable}(?!\w)", lambda _: value, body) if simple else body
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
            return ":eof"
        if verb == "call" and rest.startswith(":"):
            label, *arguments = split_command_line(rest)
            if label[1:].casefold() in labels:
                previous, self.arguments = self.arguments, arguments
                try:
                    yield from self._batch_list(parts, labels, doubtful, depth + 1, labels[label[1:].casefold()] + 1)
                finally:
                    self.arguments = previous
            return
        assignment = re.fullmatch(r'set\s+"?(\w+)=([^"]*)"?', line, re.I)
        if assignment:
            if doubtful:
                self.names[assignment[1].casefold()] = "%" + assignment[1] + "%"
            else:
                self.names[assignment[1].casefold()] = assignment[2]
            return
        if verb in ("@echo", "echo", "echo.", "setlocal", "endlocal", "title", "cls", "color", "pause") and ">" not in line:
            return
        if verb in ("ver", "timeout", "chcp") or verb == "ping" and re.search(r"\s(?:127\.0\.0\.1|localhost)\b", line, re.I):
            self.status = None if doubtful else 0
            return
        if verb in ("copy", "del", "erase", "md", "mkdir", "move", "rd", "ren", "rename", "rmdir", "type", "xcopy") or (
                re.search(r">(?!>?\s*(?:nul\b|&))", line, re.I)):
            self.files_known = False
        self.status = None
        yield rest if verb == "call" else line, doubtful

    def powershell(self, code, doubtful=False, depth=0):
        """Follow conditions, blocks and functions. Returns how the code may have ended early."""
        if depth > MAX_SHELLS * 2:
            return
        leaving = None
        for before, part in islice(_statements(code, ".ps1"), MAX_SCRIPT_LINES):
            if part.startswith("}"):
                part = part.lstrip("} ")
            if not self.steps:
                break
            self.steps -= 1
            if not part:
                continue
            guard = doubtful or before in ("&&", "||")
            assignment = re.fullmatch(r"(\$\w+)\s*=(?!=)\s*(.*)", part, re.S)
            if assignment:
                key = assignment[1].casefold()
                literal = re.fullmatch(r"'(?:''|[^'])*'" r'|"(?:`.|[^"`])*"', assignment[2])
                self.names[key] = key if guard or not literal else assignment[2][:MAX_COMMAND]
                continue
            part = re.sub(r"'(?:''|[^'])*'|\$\w+", lambda m: self.names.get(m[0].casefold(), m[0]), part)[:MAX_COMMAND_LINE]
            condition = re.fullmatch(r"if\s*\((.*?)\)\s*(\{.+)", part, re.I | re.S)
            if condition:
                known = self.condition(condition[1], ".ps1")
                yes, no = _branches(condition[2], "{", "}")
                ended = (yield from self.powershell(yes, guard or known is None, depth + 1)) if known is not False else None
                if known is not True and no:
                    body, _ = _branches(no, "{", "}")
                    otherwise = yield from self.powershell(body, guard or known is None, depth + 1)
                    ended = ended or otherwise
                if ended in ("exit", "return"):
                    return ended
                leaving = leaving or ended
                doubtful = doubtful or bool(ended)
                continue
            word = re.match(r"[\w-]+", part)
            word = word[0].casefold() if word else ""
            if word in ("exit", "return"):
                return "maybe " + word if guard else word
            if re.match(r"(?i)^(?:remove|new|move|copy|set|add|rename)-(?:item|content)\b|^out-file\b", part):
                self.files_known = False
            if word in ("function", "filter", "class", "foreach", "for", "while", "switch", "try", "do"):
                block = re.search(r"\{", _script_code(part, ".ps1", mask_strings=True))
                if not block:
                    continue
                body, _ = _group(part[block.start():], "{", "}")
                name = re.match(r"(?:function|filter)\s+([\w-]+)", part, re.I)
                if name:
                    self.functions[name[1].casefold()] = [body, False]
                    continue
                certain = word in ("try", "do")
                ended = yield from self.powershell(body, guard or not certain, depth + 1)
                if ended in ("exit", "return"):
                    return ended
                leaving = leaving or ended
                doubtful = doubtful or bool(ended)
                continue
            if word in self.functions:
                self.functions[word][1] = True
                ended = yield from self.powershell(self.functions[word][0], guard, depth + 1)
                if ended == "exit":
                    return ended
                if ended == "maybe exit":
                    leaving, doubtful = ended, True
                continue
            if before == "&" or part.startswith("&"):
                part = part.removeprefix("&").lstrip()
                yield part, guard
            elif not part.startswith(("'", '"')):
                yield "powershell " + part, guard
        if not depth:
            for body, called in list(self.functions.values()):
                if not called:
                    yield from self.powershell(body, True, 1)
        return leaving


def command_steps(command, expand=str, exists=lambda _: None, glob=lambda _: None, depth=0):
    """Yield commands and whether their execution is uncertain."""
    command = command.strip()[:MAX_COMMAND_LINE]
    if not command or depth >= MAX_SHELLS:
        return
    shell = CMD_RUNS.match(command)
    if shell:
        rest = command[shell.end():].strip()
        plain = rest.count('"') == 2 and not re.search(r"[&<>()@^|]", rest) and "/s" not in shell[1].lower()
        if rest.startswith('"') and not plain:
            before, _, after = rest[1:].rpartition('"')
            rest = before + after
        for part, doubtful in _Shell(expand, exists, glob).batch(rest):
            for inner, uncertain in command_steps(part, expand, exists, glob, depth + 1):
                yield inner, doubtful or uncertain
        return
    shell = POWERSHELL_RUNS.match(command)
    if shell:
        code = command[shell.end():].strip()
        for _ in range(MAX_MENTIONS):
            option = PS_OPTION.match(code)
            if not option:
                break
            code = code[option.end():]
        code = re.sub(r"^-(?:c|co|com|comm|comma|comman|command)\s+", "", code, flags=re.I)
        if re.match(r"-(?:f|fi|fil|file)\s", code, re.I):
            yield "powershell " + code, False
        else:
            if len(code) >= 2 and code[0] == code[-1] == '"':
                code = code[1:-1]
            yield from _Shell(expand, exists, glob).powershell(_script_code(code, ".ps1"))
        return
    yield command, False


@dataclass(frozen=True)
class Launch:
    """One way a program was started. Launches travel in the order in which they happened."""
    path: str
    command: str
    cwd: str = USER_HOME + "\\Desktop"
    run: str = "started"
    service: bool = False
    order: int = field(default=0, compare=False)
    empty_files: tuple = ()
    dll_calls: tuple = ()
    mapped_dll: bool = False
    context: str = field(default="", repr=False)
    changes: str = ""
    program_digest: str = ""
    files: tuple = field(default=(), repr=False)
    named_changes: str = ""
    tick: int = field(default=0, compare=False)
    sleeps: int = field(default=0, compare=False)
    child_pid: int = 0
    disk_captured: bool = False
    uncertain: bool = False

    def __post_init__(self):
        if not isinstance(self.empty_files, tuple):
            object.__setattr__(self, "empty_files", tuple(self.empty_files))
        if isinstance(self.dll_calls, list):
            object.__setattr__(self, "dll_calls", tuple(map(tuple, self.dll_calls)))
        if isinstance(self.files, list):
            object.__setattr__(self, "files", tuple(map(tuple, self.files)))


def command_parts(command, exists=lambda _: None):
    """The shell commands whose execution can be established."""
    return tuple(part for part, doubtful in command_steps(command, exists=exists) if not doubtful)


def start_target(part):
    """Remove START's title and options, keeping its working directory."""
    start = re.match(r"start\s+", part, re.I)
    if not start:
        return part, ""
    tail, cwd, title = part[start.end():], "", False
    while tail:
        token = re.match(r'"([^"]*)"|\S+', tail)
        if not token:
            break
        rest = tail[token.end():].lstrip()
        if token[1] is not None and not title:
            title = True
        elif token[0].casefold() == "/d":
            folder = re.match(r'"([^"]*)"|\S+', rest)
            if not folder:
                return "", cwd
            cwd, rest = folder[1] or folder[0], rest[folder.end():].lstrip()
        elif not re.fullmatch(r"/[a-z][\w:]*", token[0], re.I):
            break
        tail = rest
    return tail, cwd


def dll_invocation(command):
    """The target and export calls requested by rundll32 or regsvr32."""
    program = re.match(r'\s*(?:"([^"]+)"|([^\s"]+))\s*', command)
    if not program:
        return None
    runner, rest = _stem(program[0].strip()), command[program.end():]
    if runner == "rundll32":
        rest = re.sub(r'^"([^"]+),([^,"\s]+)"(?=\s|$)', r'"\1",\2', rest)
        match = re.fullmatch(r'(?:"([^"]+)"|([^,"]+?))\s*,\s*([^\s,]+)(?:\s+(.*))?', rest, re.S)
        return ((match[1] or match[2]).strip(), (("rundll32", match[3].strip('"'), match[4] or ""),)) if match else None
    if runner != "regsvr32":
        return None
    args = split_command_line("regsvr32 " + rest)[1:]
    target = next((arg for arg in args if not arg.startswith(("/", "-"))), "")
    flags = [arg[1:] for arg in args if arg.startswith(("/", "-"))]
    uninstall = any(flag.casefold() == "u" for flag in flags)
    calls = [] if any(flag.casefold() == "n" for flag in flags) else [
        ("register", "DllUnregisterServer" if uninstall else "DllRegisterServer", "")]
    install = next((flag for flag in flags if flag.partition(":")[0].casefold() == "i"), None)
    if install is not None:
        calls.insert(0 if uninstall else len(calls), ("uninstall" if uninstall else "install", "DllInstall", install.partition(":")[2]))
    return (target, tuple(calls)) if target and calls else None


def started_as(part, path, cwd=None):
    """The command line and run kind for one shell command, if it runs this file."""
    part, _ = start_target(part)
    folder, name = ntpath.split(path)
    implicit = name.lower().endswith(".exe")
    if implicit:
        name = name[:-4]
    if not name or name.lower() not in part.lower():
        return None
    folder = folder.rstrip("\\").casefold()
    filename = re.escape(name) + (r"(?:\.exe)?" if implicit else "")
    for match in islice(re.finditer(rf"(?<![\w.-]){filename}(?![\w-])", part, re.I), MAX_MENTIONS):
        whole = part[:match.start()]
        start = _folder_start(whole)
        quoted = start > 0 and whole[start - 1] in "\"'"
        end = match.end()
        if quoted and (not implicit or match[0].casefold().endswith(".exe")):
            trim = re.match(r"[ .]+(?=[\"'])", part[end:])
            if trim:
                end += trim.end()
        if part[end:end + 1] == ".":
            continue
        # Take off the folder of the file. What is left is the program that gets the file as an argument.
        before = whole[:start - int(quoted)]
        named = whole[start:].replace("/", "\\")
        if re.search(r"[%$]", named):
            if cwd is not None:
                continue
        else:
            if named and cwd is None and not ntpath.isabs(named):
                continue  # A relative path needs a folder to resolve against.
            if (named or cwd is not None) and ntpath.normpath(ntpath.join(cwd or "", named)).rstrip("\\").casefold() != folder:
                continue  # Another file with the same name.
        words = [word for word in re.findall(r'"[^"]*"|[^\s"]+', before) if word.strip("\"'") and word[0] not in "/-"]
        program = next((stem for stem in map(_stem, words) if stem not in SHELLS), None)
        if quoted and part[end:end + 1] != whole[start - 1] and program not in ("schtasks", "sc"):
            continue  # The rest of a quoted path is not a command-line argument.
        if program is None:
            return f'"{path}"' + _arguments(part[end:], quoted), "started"
        if program in RUNNERS and (program not in POWERSHELL or _powershell_runs(whole)):
            if program in ("wscript", "cscript"):
                if any(not word.startswith("//") for word in split_command_line(before.strip())[1:]):
                    continue
                return f'"{path}"' + _arguments(part[end:], quoted), "started"
            if program in POWERSHELL and re.search(r"(?<!\S)-f(?:i|il|ile)?\s+$", before, re.I):
                return f'"{path}"' + _arguments(part[end:], quoted), "started"
            # What follows is for the runner, except after PowerShell's own option and inside the same quotes.
            given = POWERSHELL_ARGUMENTS.search(part, match.end())
            inside = part[match.end():].split('"')[0] if whole.count('"') % 2 else ""
            if program in POWERSHELL:
                inside = inside.lstrip("'").split(")")[0]
            line = " ".join(filter(None, (f'"{path}"', given[1].strip("'\"") if given else inside.strip())))
            scheduled = program in ("schtasks", "sc") or program in POWERSHELL and re.search(
                r"\b(?:new-scheduledtaskaction|new-service)\b", before, re.I)
            return line, "scheduled" if scheduled else "started"
    return None


def _folder_start(text):
    """Where the folder starts that a text ends with, in front of a file name."""
    for match in re.finditer(r'''"[^"]*("|$)|(?<![^\s(])'[^']*('|$)''', text):
        if not (match[1] or match[2]):
            return match.start() + 1
    return PATH_TAIL.search(text, max(0, len(text) - MAX_PATH)).start()


def _stem(word):
    """The program that a word of a command line names."""
    return re.sub(r"\.(?:exe|com)$", "", re.split(r"[\\/]", word.strip("\"'"))[-1].lower())


def _powershell_runs(before):
    """Whether a PowerShell command runs the file that is named after this text, and does not only read or change it."""
    statement = before[:_folder_start(before)].rstrip("\"'")
    if re.search(r"(?<!\S)-(?:argumentlist|args)\s", before, re.I):
        return False
    left = re.sub(r'^\s*"?[^\s"]*\b(?:powershell|pwsh)(?:\.exe)?"?\s*', "", statement, flags=re.I)
    left = POWERSHELL_VALUES.sub("", left).lstrip()
    if re.fullmatch(r"-(?:f|fi|fil|file)", left.strip(), re.I):
        return True
    if re.match(r"-(?:f|fi|fil|file)\s", left, re.I):
        return False
    if POWERSHELL_STARTS.match(left):
        return True
    return all(_stem(word) in RUNNERS | SHELLS for word in left.split() if word[0] not in "/-" and word.strip("\"'."))


def _arguments(rest, quoted):
    """What follows the file name in a command. quoted says that a quote was open before it."""
    if rest[:1] in ('"', "'"):
        rest = rest[1:]
    if quoted and rest.count('"') % 2 or rest.count('"') % 2 and rest.rstrip().endswith('"'):
        rest = rest.rstrip()[:-1]  # The end of a quote around the whole command.
    return " " + rest.strip() if rest.strip() else ""


def _script_text(expression, kind, names):
    """The text that a VBScript or JScript expression begins with and what follows it. The text is None if it is not known."""
    text = ""
    while True:
        expression = expression.lstrip(" (")
        literal, name = SCRIPT_STRINGS[kind].match(expression), re.match(r"[A-Za-z_]\w*(?![\w.(])", expression)
        if literal:
            part = literal[1] or literal[literal.lastindex or 1] or ""
            text += part.replace('""', '"') if kind == ".vbs" else re.sub(r"\\(.)", r"\1", part)
        elif name and name[0].lower() in names:
            text += names[name[0].lower()]
        else:
            return None, expression
        expression = expression[(literal or name).end():].lstrip(" )")
        if expression[:1] not in ("&", "+"):
            return text, expression
        expression = expression[1:]


def _script_string(data):
    raw = bytes(data[:MAX_SCRIPT])
    return raw.decode("utf-16", "replace") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig", "replace")


def _script_code(text, kind, mask_strings=False):
    """Blank comments and optionally literals without moving positions or line breaks."""
    def mask(match):
        return re.sub(r"[^\r\n]", " ", match[0]) if mask_strings or match.lastindex else match[0]
    return SCRIPT_LEX[kind].sub(mask, text)


def _js_statements(text, doubtful=False, depth=0, functions=None):
    """Yield statements in the order they run. A function runs where it is called."""
    if depth > MAX_SHELLS:
        return
    parts, top = [], functions is None
    functions = {} if top else functions
    for before, part in islice(_statements(text, ".js"), MAX_SCRIPT_LINES):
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
    for before, part in parts:
        guard = doubtful or before in ("&&", "||")
        condition = re.fullmatch(r"if\s*\((.*?)\)\s*(.+)", part, re.S)
        block = re.match(r"(else|for|while|switch|try|do)\b[^{]*(?=\{)|[(!+~-]*function\b[^{]*(?=\{)", part)
        if condition:
            test = condition[1].strip()
            yes, no = _branches(condition[2], "{", "}", ".js")
            if test != "false":
                yield from _js_statements(yes, guard or test != "true", depth + 1, functions)
            if test != "true" and no:
                body, _ = _branches(no, "{", "}", ".js")
                yield from _js_statements(body, guard or test != "false", depth + 1, functions)
        elif block:
            body, _ = _group(part[block.end():], "{", "}", ".js")
            yield from _js_statements(body, guard or block[1] not in (None, "try", "do"), depth + 1, functions)
        else:
            for name in re.findall(r"(?<![\w.$])(\w+)\s*\(", _script_code(part, ".js", mask_strings=True)):
                if name in functions and not functions[name][1]:
                    functions[name][1] = not guard
                    yield from _js_statements(functions[name][0], guard, depth + 1, functions)
            yield part, guard
    if top:
        for body, called in list(functions.values()):
            if not called:
                yield from _js_statements(body, True, 1, functions)


def _vbs_statements(text):
    """Yield lines in the order they run. A procedure runs where it is called."""
    main, procedures, inside = [], {}, None
    for line in islice((part.strip() for line in text.splitlines() for part in _vbs_parts(line)), MAX_SCRIPT_LINES):
        begin = re.match(r"(?:(?:public|private)\s+)?(?:default\s+)?(?:sub|function)\s+(\w+)", line, re.I)
        if begin:
            inside = procedures[begin[1].casefold()] = [[], False]
        elif re.fullmatch(r"end\s+(?:sub|function)", line, re.I):
            inside = None
        elif line:
            (main if inside is None else inside[0]).append(line)

    def follow(lines, depth):
        for line in lines:
            called = re.match(r"(?:call\s+)?(\w+)(?!\s*=)(?=[\s(]|$)|\w+\s*=\s*(\w+)\s*(?=\(|$)", line, re.I)
            name = (called[1] or called[2]).casefold() if called else ""
            if name in procedures and depth < MAX_SHELLS:
                procedures[name][1] = True
                yield from follow(procedures[name][0], depth + 1)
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


def task_commands(data):
    """Read executable actions from a bounded Task Scheduler XML definition."""
    if len(data) > MAX_SCRIPT:
        return ()
    text = _script_string(data)
    if "<!DOCTYPE" in text or "\0" in text:
        return ()
    try:
        task = ElementTree.fromstring(text)
    except (ElementTree.ParseError, ValueError):
        return ()
    commands = []
    for action in islice(task.iterfind("./{*}Actions/{*}Exec"), MAX_SCRIPT_STARTS):
        path = action.findtext("{*}Command", "").strip().strip('"')
        args = action.findtext("{*}Arguments", "").strip()
        if path:
            commands.append(f'"{path}" {args}'.rstrip())
    return tuple(commands)


def script_steps(path, data, expand, command="", exists=lambda _: None, glob=lambda _: None):
    """Yield a script's commands with their control-flow certainty."""
    kind = ntpath.splitext(path)[1].lower()
    if kind not in (".bat", ".cmd", ".ps1", ".vbs", ".js"):
        return
    arguments = split_command_line(command)[1:]
    text = _script_string(data)
    shell = _Shell(expand, exists, glob, path, arguments)
    if kind in (".bat", ".cmd"):
        yield from shell.batch(text)
        return
    text = _script_code(text, kind)
    if kind == ".ps1":
        params = re.match(r"\s*param\s*\(([^()]*)\)\s*;?", text, re.I)
        if params:
            for name, value in zip(re.findall(r"\$\w+", params[1]), arguments):
                shell.names[name.casefold()] = "'" + value.replace("'", "''") + "'"
            text = text[params.end():]
        yield from shell.powershell(text)
        return
    blocks, ended = [], False
    statements = _js_statements(text) if kind == ".js" else _vbs_statements(text)
    for line, doubtful in islice(statements, MAX_SCRIPT_LINES):
        if kind == ".vbs":
            line = line.strip()
            if re.fullmatch(r"end\s+if", line, re.I) and blocks:
                blocks.pop()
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
        assignment = re.match(r"\s*(?:(?:var|let|const|dim)\s+)?(\w+)\s*=(?!=)", line, re.I)
        if assignment:
            value = _script_text(line[assignment.end():], kind, shell.names)[0]
            if doubtful or value is None:
                shell.names.pop(assignment[1].lower(), None)
            else:
                shell.names[assignment[1].lower()] = value[:MAX_COMMAND]
        if line:
            doubtful = doubtful or ended
            code = _script_code(line, kind, mask_strings=True)
            if re.search(r"\bwscript\.quit\b", code, re.I):
                if not doubtful:
                    return
                ended = True
            for match in islice(SCRIPT_STARTS.finditer(code), MAX_SCRIPT_STARTS):
                command, rest = _script_text(line[match.end():match.end() + MAX_COMMAND], kind, shell.names)
                if command is None:
                    continue
                if match[1].lower() == "shellexecute" and rest.startswith(","):
                    command += " " + (_script_text(rest[1:], kind, shell.names)[0] or "")
                yield expand(command.strip()), doubtful


def script_commands(path, data, expand, command=""):
    """The commands a supported script reaches."""
    return (part for part, doubtful in script_steps(path, data, expand, command) if not doubtful)


class Start:
    """What one run of a program begins with: its file, its command line and what an earlier run left behind."""

    def __init__(self, data, launch, disk=None, registry=None, environment=None):
        self.data, self.launch = data, launch
        self.program, self.command, self.service = launch.path, launch.command, launch.service
        self.disk, self.registry, self.environment = disk or {}, registry, environment
        self.others = ()

    @classmethod
    def first(cls, data, filename, disk=None):
        path = f"{USER_HOME}\\Desktop\\{filename}"
        return cls(data, Launch(path, f'"{path}"', run=None), disk)

    @staticmethod
    def archive_path(name):
        """The guest path of an extracted member, if it stays inside the extraction directory."""
        relative = ntpath.normpath(name.replace("/", "\\"))
        if not any(char in relative for char in ':\0<>"|?*') and not relative.startswith(("\\", "..\\")) and relative not in (".", ".."):
            return ntpath.join(USER_HOME + "\\Desktop", relative)
        return ""

    @classmethod
    def archive_member(cls, data, path, disk):
        if path:
            launch = Launch(path, f'"{path}"', cwd=ntpath.dirname(path), run=None)
            return cls(data, launch, {key: item for key, item in disk.items() if key != path.casefold()})
        return None

    @staticmethod
    def archive_file(path, data):
        return {"path": path, "data": data, "known": data, "digest": sha256(data).digest()}

    def of(self, data):
        """The same start for another program in this file, such as the one a packer restored."""
        start = Start(data, self.launch, self.disk, self.registry, self.environment)
        start.others = tuple(other.of(data) for other in self.others)
        return start

    def disk_for_children(self):
        """A child can still open the file of the process that launched it."""
        parent = {"path": self.program, "data": self.data, "known": self.data, "readonly": True}
        return {**self.disk, self.program.casefold(): parent}

    def windows_state(self, environment, registry):
        """Apply the launch snapshot to the emulator profile."""
        if not self.launch.context:
            return (dict(environment if self.environment is None else self.environment),
                    {key: dict(values) for key, values in (registry if self.registry is None else self.registry).items()})
        snapshot = json.loads(self.launch.context)
        values = {} if snapshot.get("replace_environment") else dict(environment)
        changed = snapshot.get("environment", {})
        folded = {name.casefold() for name in changed}
        values = {name: value for name, value in values.items() if name.casefold() not in folded}
        values.update({name: value for name, value in changed.items() if value is not None})
        keys = {key: dict(values) for key, values in registry.items()}
        for key, entries in snapshot.get("registry", {}).items():
            if entries is None:
                keys.pop(key, None)
            else:
                keys[key] = {name: (kind, bytes.fromhex(value) if binary else value)
                             for name, kind, value, binary in entries}
        return values, keys

    @staticmethod
    def child_disk(disk, launch, versions):
        """Resolve captured file versions for one launch."""
        kept = {} if launch.disk_captured else dict(disk)
        for path, digest in launch.files:
            key = path.casefold()
            item = disk.get(key)
            data = versions.get((key, digest))
            if not digest and item is not None:
                kept[key] = {"path": path, "data": bytes(item["data"]), "known": bytes(item["data"]),
                             "readonly": item.get("readonly", False)}
            elif data is not None:
                kept[key] = {"path": path, "data": data, "known": data}
            elif item is not None and sha256(item["data"]).hexdigest() == digest:
                data = bytes(item["data"])
                kept[key] = {"path": path, "data": data, "known": data}
        kept.update({path.casefold(): {"path": path, "data": b"", "known": b""} for path in launch.empty_files})
        kept.pop(launch.path.casefold(), None)
        return kept

    @staticmethod
    def of_payloads(payloads, launches, copies=(), inherited=None):
        """Give each payload its launches, including those of identical copies, and the files around it."""
        def file_path(origin):
            path = origin[len(WRITTEN_TO):]
            return path if origin.startswith(WRITTEN_TO) and ntpath.splitdrive(path)[0] else ""

        files = [*copies, *((path, data) for origin, _, data in payloads if (path := file_path(origin)))]
        disk = dict(inherited or {})
        versions = {}
        for path, data in files:
            key, digest = path.casefold(), sha256(data).hexdigest()
            record = {"path": path, "data": data, "known": data}
            versions[key, digest] = data
            disk[key] = record
        ordered = sorted((Launch(**item) for item in launches), key=lambda launch: (-RUN_RANK[launch.run], launch.order))
        starts = []
        for origin, name, data in payloads:
            path = file_path(origin)
            if not path:
                starts.append(Start.first(data, name, disk))
                continue
            digest = sha256(data).hexdigest()
            ways = [launch for launch in ordered if (launch.program_digest == digest if launch.program_digest else
                                                     disk.get(launch.path.casefold(), {}).get("data") == data)][:MAX_WAYS]
            if not ways:
                ways = [Launch(path, f'"{path}"', run=None)]
            first, *others = [Start(data, launch, Start.child_disk(disk, launch, versions)) for launch in ways]
            first.others = tuple(others)
            starts.append(first)
        return starts

    @property
    def name(self):
        return ntpath.basename(self.program)

    def state(self):
        """What tells this start from another one. A program that only repeats itself changes none of it."""
        files = ((path, item.get("digest") if item["data"] is item.get("known") else None, item["data"])
                 for path, item in self.disk.items() if not item.get("readonly"))
        return (self.program.casefold(), self.command, self.launch.cwd.casefold(), self.service, sha256(self.data).digest(),
                tuple(sorted((path, digest or sha256(data).digest()) for path, digest, data in files)),
                self.launch.changes, self.launch.named_changes, self.launch.dll_calls, self.launch.mapped_dll)
