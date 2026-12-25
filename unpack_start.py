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
SHELLS = {"call", "cmd", "start"}
POWERSHELL = {"powershell", "pwsh"}
# What runs a file in PowerShell, right in front of it or earlier in the same statement.
POWERSHELL_STARTS = re.compile(r"\b(?:start-process|saps|start|invoke-item|ii|invoke-expression|iex|invoke-command|icm|start-job|import-module"
                               r"|ipmo|invoke-(?:wmi|cim)method|new-scheduledtaskaction|new-service|shellexecute)\b"
                               r"|::start\b|\.(?:run|exec|create)\b|(?<!\S)-f(?:i|il|ile)?\s+$", re.I)
# The folder that a text ends with, in front of a file name.
PATH_TAIL = re.compile(r"(?:(?<![^\s\"'(])[A-Za-z]:(?:(?!\.(?:exe|com)\s|\s[A-Za-z]:)[^\"'])*|[^\s\"']*)$")
POWERSHELL_VALUES = re.compile(r"(?<!\S)-(?:e[px]|w|v|inp|o|psc|conf)\w*\s+\S+", re.I)  # Options with a value.
POWERSHELL_ARGUMENTS = re.compile(r"-(?:argumentlist|args)\s+('[^']*'|\"[^\"]*\"|\S+)", re.I)
# What may stand in front of a command in cmd.exe.
CMD_PREFIX = re.compile(r"""\s*(?:[@(]\s*|if\s+(?:not\s+)?exist\s+(?:"[^"]*"|\S+)\s+|for\s.*?\sdo\s+|call\s+
                             |start\s+(?:/\w+\s+)*(?:"[^"]*"\s+)?(?:/d\s*(?:"[^"]*"|\S+)\s+|/\w+\s+)*)*""", re.I | re.X)
CMD_RUNS = re.compile(r'(?:"[^"]*?\bcmd(?:\.exe)?"|(?:[^\s"]*[\\/])?cmd(?:\.exe)?)((?:\s*/(?![ckr])[a-z](?::\w+)?)*)\s*/[ckr]\s*', re.I)
CMD_PARTS = re.compile(r'"[^"]*"?|\^.|([&|]+)', re.S)
# PowerShell with its options, and the quote that begins its code when all of that is in quotes.
POWERSHELL_RUNS = re.compile(r'(?:"[^"]*?\b(?:powershell|pwsh)(?:\.exe)?"|(?:[^\s"]*[\\/])?(?:powershell|pwsh)(?:\.exe)?)(?=\s|$)'
                             r'(?:(?:\s+-(?![cf])\w+(?:\s+[^\s"\'-][^\s"\']*)?)*(?:\s+-c\w*)?\s+")?', re.I)
POWERSHELL_PARTS = re.compile(r"""'[^']*'?|\\"(?:(?!\\").)*\\"|"[^"]*"|([&|;{}]+)""", re.S)
SCRIPT_STARTS = re.compile(r"\.(run|exec|shellexecute|create)\b", re.I)  # Methods of WScript.Shell, Shell.Application and WMI.
SCRIPT_STRINGS = {".vbs": re.compile(r'"((?:[^"]|"")*)"'), ".js": re.compile(r"'((?:\\.|[^'\\])*)'|\"((?:\\.|[^\"\\])*)\"")}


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


def _shell_commands(command, depth=0):
    """The commands that the shells in a command line run one after the other. Without a shell it is a single one."""
    start = CMD_PREFIX.match(command).end() if depth else 0
    shell = CMD_RUNS.match(command, start)
    if shell and depth < MAX_SHELLS:
        rest = command[shell.end():].strip()
        plain = rest.count('"') == 2 and not re.search(r"[&<>()@^|]", rest) and "/s" not in shell[1].lower()
        if rest[:1] == '"' and not plain:
            before, quote, after = rest[1:].rpartition('"')
            rest = before + after
        return tuple(inner for _, part in _split(rest, CMD_PARTS) for inner in _shell_commands(part, depth + 1))
    shell = POWERSHELL_RUNS.match(command, start)
    if not shell:
        return (command[start:],)
    # What follows & is a program with its arguments, as in cmd.exe. Other statements are commands of PowerShell.
    return tuple(part if before in ("", "&") else "powershell " + part
                 for before, part in _split(command[start:], POWERSHELL_PARTS, shell.end() - start))


def _split(text, pattern, position=0):
    """Cut a text where the group of a pattern matches. The rest of the pattern matches what must stay whole.

    Yields each part with the separator in front of it.
    """
    before, start = "", 0
    for match in pattern.finditer(text, position):
        if match[1]:
            yield before, text[start:match.start()]
            before, start = match[1], match.end()
    yield before, text[start:]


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

    def __post_init__(self):
        if not isinstance(self.empty_files, tuple):
            object.__setattr__(self, "empty_files", tuple(self.empty_files))
        if isinstance(self.dll_calls, list):
            object.__setattr__(self, "dll_calls", tuple(map(tuple, self.dll_calls)))
        if isinstance(self.files, list):
            object.__setattr__(self, "files", tuple(map(tuple, self.files)))


def command_parts(command):
    """Each command a shell runs, in order."""
    command = command[:MAX_COMMAND_LINE]
    for variable, value in re.findall(r"\$(\w+)\s*=\s*['\"]([^'\"]{1,260})['\"]", command)[:MAX_MENTIONS]:
        # A value can hold other variables, so every step could make the text much longer.
        command = re.sub(rf"\${variable}\b(?!\s*=)", lambda _: f"'{value}'", command)[:MAX_COMMAND_LINE]
    return _shell_commands(command)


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
    folder, name = ntpath.split(path)
    implicit = name.lower().endswith(".exe")
    if implicit:
        name = name[:-4]
    if not name or name.lower() not in part.lower():
        return None
    folder = folder.rstrip("\\").casefold()
    filename = re.escape(name) + (r"(?:\.exe)?" if implicit else "")
    for match in islice(re.finditer(rf"(?<![\w.-]){filename}(?![\w.-])", part, re.I), MAX_MENTIONS):
        before = whole = part[:match.start()]
        # Take off the folder of the file. What is left is the program that gets the file as an argument.
        if before.count('"') % 2:
            before = before[:before.rindex('"')]
        elif before.endswith(("\\", "/")):
            before = before[:_folder_start(before)]
        named = whole[_folder_start(whole):].replace("/", "\\")
        if not re.search(r"[~%$]", named):
            if named and cwd is None and not ntpath.isabs(named):
                continue  # A relative path needs a folder to resolve against.
            if (named or cwd is not None) and ntpath.normpath(ntpath.join(cwd or "", named)).rstrip("\\").casefold() != folder:
                continue  # Another file with the same name.
        words = [word for word in re.findall(r'"[^"]*"|[^\s"]+', before) if word.strip("\"'") and word[0] not in "/-"]
        program = next((stem for stem in map(_stem, words) if stem not in SHELLS), None)
        if program is None:
            return f'"{path}"' + _arguments(part[match.end():], whole.count('"') % 2), "started"
        if program in RUNNERS and (program not in POWERSHELL or _powershell_runs(whole)):
            if program in POWERSHELL and re.search(r"(?<!\S)-f(?:i|il|ile)?\s+$", before, re.I):
                return f'"{path}"' + _arguments(part[match.end():], whole.count('"') % 2), "started"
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
    return PATH_TAIL.search(text, max(0, len(text) - MAX_PATH)).start()


def _stem(word):
    """The program that a word of a command line names."""
    return re.sub(r"\.(?:exe|com)$", "", re.split(r"[\\/]", word.strip("\"'"))[-1].lower())


def _powershell_runs(before):
    """Whether a PowerShell command runs the file that is named after this text, and does not only read or change it."""
    statement = re.split(r"[;{}]", before[:_folder_start(before)])[-1].rstrip("\"'")
    if re.search(r"(?<!\S)-(?:argumentlist|args)\s", before, re.I):
        return False
    if POWERSHELL_STARTS.search(statement):
        return True
    left = POWERSHELL_VALUES.sub("", re.sub(r"^.*?\b(?:powershell|pwsh)(?:\.exe)?\b", "", statement, flags=re.I))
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


def script_commands(path, data, expand, command=""):
    """The command lines in a script that may start something. expand replaces %NAME%."""
    kind = ntpath.splitext(path)[1].lower()
    if kind not in (".bat", ".cmd", ".ps1", ".vbs", ".js"):
        return
    names = {}
    arguments = split_command_line(command)[1:]
    for line in _script_string(data).splitlines()[:MAX_SCRIPT_LINES]:
        if kind in (".bat", ".cmd"):
            line = line.strip().lstrip("@")[:MAX_COMMAND_LINE]
            line = re.sub(r"%([^%\s]+)%", lambda m: names.get(m[1].lower(), m[0]), line)[:MAX_COMMAND_LINE]
            line = expand(line.replace("%~dp0", ntpath.dirname(path) + "\\"))[:MAX_COMMAND_LINE]
            assignment = re.match(r'set\s+"?(\w+)=([^"]*)"?\s*$', line, re.I)
            if assignment:
                names[assignment[1].lower()] = assignment[2]
            else:
                yield f'cmd /s /c "{line}"'
        elif kind == ".ps1":
            params = re.fullmatch(r"\s*param\s*\(([^()]*)\)\s*;?\s*", line, re.I)
            if params:
                for name, value in zip(re.findall(r"\$\w+", params[1]), arguments):
                    names[name.lower()] = "'" + value.replace("'", "''") + "'"
                continue
            assignment = re.match(r"\s*(\$\w+)\s*=\s*['\"]([^'\"]+)['\"]\s*;?\s*$", line)
            if assignment:
                names[assignment[1].lower()] = assignment[2][:MAX_COMMAND]
            else:
                yield "powershell -Command " + re.sub(r"\$\w+", lambda m: names.get(m[0].lower(), m[0]), line[:MAX_COMMAND])
        else:
            assignment = re.match(r"\s*(?:(?:var|let|const|dim)\s+)?(\w+)\s*=(?!=)", line, re.I)
            value = assignment and _script_text(line[assignment.end():], kind, names)[0]
            if value is not None:
                names[assignment[1].lower()] = value[:MAX_COMMAND]
            for match in list(SCRIPT_STARTS.finditer(line))[:MAX_SCRIPT_STARTS]:
                command, rest = _script_text(line[match.end():match.end() + MAX_COMMAND], kind, names)
                if command is None:
                    command = rest.strip(" (\"'")
                elif match[1].lower() == "shellexecute" and rest.startswith(","):
                    command += " " + (_script_text(rest[1:], kind, names)[0] or "")
                yield expand(command.strip())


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
        kept = dict(disk)
        for path, digest in launch.files:
            key = path.casefold()
            data = versions.get((key, digest))
            if data is not None:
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
        return (self.program.casefold(), self.command, self.launch.cwd.casefold(), self.service, sha256(self.data).digest(),
                tuple(sorted((path, sha256(item["data"]).digest()) for path, item in self.disk.items() if not item.get("readonly"))),
                self.launch.changes, self.launch.named_changes, self.launch.dll_calls, self.launch.mapped_dll)
