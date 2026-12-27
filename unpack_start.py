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
import struct
from urllib.parse import unquote, urlsplit

from unpack_formats import MAX_NAME

USER_HOME = "C:\\Users\\Alex"
WRITTEN_TO = "written to "  # How the origin of a payload begins that was a file. Its path follows.
MAX_COMMAND_LINE = 8191  # What cmd.exe reads.
MAX_PATH = 260
MAX_MENTIONS = 16  # Of a file or a variable in one command line.
RUN_RANK = {"started": 3, "scheduled": 2, "released": 1, None: 0}
MAX_WAYS = 4  # In which one file gets started.
MAX_REPORTED_WAYS = 32
MAX_SHELLS = 4  # One inside the other.
SHORTCUTS = (".lnk", ".url")
ASSOCIATED = SHORTCUTS + (".cpl", ".msi", ".msp", ".msix", ".inf", ".reg", ".job", ".chm", ".iso", ".img",
                          ".vhd", ".vhdx", ".cab", ".zip", ".7z", ".library-ms", ".settingcontent-ms", ".jar")
CURRENT_VERSION = "software\\microsoft\\windows\\currentversion\\"
REGISTRY_STARTS = {
    r"software\microsoft\windows nt\currentversion\winlogon": {"shell", "userinit"},
    r"environment": {"userinitmprlogonscript"},
    r"control panel\desktop": {"scrnsave.exe"},
}
POTENTIAL_REGISTRY_STARTS = (
    (r"software\\microsoft\\windows nt\\currentversion\\image file execution options\\[^\\]+", "debugger"),
    (r"software\\microsoft\\windows nt\\currentversion\\silentprocessexit\\[^\\]+", "monitorprocess"),
    (r"software\\microsoft\\windows nt\\currentversion\\windows", "appinit_dlls"),
    (r"software\\classes\\.+\\shell\\open\\command", ""),
    (r"software\\classes\\clsid\\[^\\]+\\inprocserver32", ""),
    (r"system\\currentcontrolset\\services\\[^\\]+\\parameters", "servicedll"),
    (r"system\\currentcontrolset\\control\\print\\monitors\\[^\\]+", "driver"),
    (r"software\\microsoft\\netsh", None),
)


def registry_start(key, name):
    """Identify the type of deferred launch that a value describes."""
    root, _, path = key.partition("\\")
    path = path.replace("software\\wow6432node\\", "software\\", 1) if path.startswith("software\\wow6432node\\") else path
    if path.startswith(CURRENT_VERSION) and re.fullmatch(r"(?:policies\\explorer\\run|run(?:once|services(?:once)?)?)",
                                                       path[len(CURRENT_VERSION):]):
        return "command", False
    if name in REGISTRY_STARTS.get(path, ()) and (root == "hkcu" or path.startswith("software\\")):
        return "command", path.endswith("\\winlogon")
    if name == "stubpath" and re.fullmatch(r"software\\microsoft\\active setup\\installed components\\[^\\]+", path):
        return "command", False
    if any((value_name is None or value_name == name) and re.fullmatch(pattern, path)
           for pattern, value_name in POTENTIAL_REGISTRY_STARTS):
        return "potential", False
    return "", False


def registry_file(text):
    """Read value and key edits from a bounded Regedit export."""
    lines = iter(text.splitlines())
    if next(lines, "").strip().casefold() not in ("windows registry editor version 5.00", "regedit4"):
        return
    key = ""
    for line in lines:
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            key = line[1:-1]
            if key.startswith("-"):
                yield key[1:], "delete", "", "", True
                key = ""
            continue
        if not key or not (match := re.fullmatch(r'(@|"(?:[^"\\]|\\.)*")\s*=\s*(.*)', line)):
            continue
        name = re.sub(r'\\(["\\])', r"\1", match[1][1:-1]) if match[1] != "@" else ""
        value = match[2]
        if value == "-":
            yield key, "delete", name, "", False
        elif re.fullmatch(r'"(?:[^"\\]|\\.)*"', value):
            yield key, "create", name, re.sub(r'\\(["\\])', r"\1", value[1:-1]), False
        elif re.fullmatch(r"dword:[0-9a-fA-F]{8}", value):
            yield key, "create", name, str(int(value[6:], 16)), False
        elif value.startswith(("hex(2):", "hex(7):")):
            multi, payload = value.startswith("hex(7):"), value[7:]
            while payload.endswith("\\") and len(payload) <= 8191:
                payload = payload[:-1] + next(lines, "").strip()
            if len(payload) > 8191 or not re.fullmatch(r"[0-9a-fA-F]{2}(?:,\s*[0-9a-fA-F]{2})*", payload):
                continue
            try:
                decoded = bytes.fromhex(payload.replace(",", " ")).decode("utf-16le")
            except (ValueError, UnicodeError):
                continue
            yield key, "create", name, decoded.rstrip("\0").replace("\0", " | ") if multi else decoded.rstrip("\0"), False


def shortcut_data(target, arguments="", folder=""):
    """A shortcut file with these three, in the form that shortcut_target reads."""
    head = struct.pack("<I16sI", 0x4C, bytes.fromhex("0114020000000000c000000000000046"), 0xB8) + bytes(52)
    texts = (target[:MAX_COMMAND_LINE], folder[:MAX_PATH], arguments[:MAX_COMMAND_LINE])
    return head + b"".join(struct.pack("<H", len(data) // 2) + data
                           for data in (text.encode("utf-16le", "replace") for text in texts)) + bytes(4)


def shortcut_target(path, data):
    """Return a locally described shortcut target, arguments and working directory."""
    if len(data) > 64 << 10:
        return None
    if path.casefold().endswith(".url"):
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = data.decode("utf-16", "replace")
        else:
            text = data.decode("utf-8-sig", "replace")
        section = ""
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("["):
                section = line.casefold()
            key, _, value = line.partition("=")
            if section == "[internetshortcut]" and key.casefold() == "url":
                try:
                    url = urlsplit(value.strip())
                except ValueError:
                    return None
                target = unquote(url.path).lstrip("/").replace("/", "\\")
                if url.scheme == "file" and url.netloc.casefold() in ("", "localhost") and not (url.query or url.fragment):
                    if re.match(r"^[a-z]:\\", target, re.I) and not re.search(r'[\x00-\x1f"<>|?*]', target):
                        return target, "", ""
                return None
        return None
    if data[:20] != bytes.fromhex("4c0000000114020000000000c000000000000046") or len(data) < 76:
        return None

    def ztext(blob, offset, wide):
        width = 2 if wide else 1
        if not 0 < offset < len(blob):
            return ""
        for end in range(offset, len(blob) - width + 1, width):
            if blob[end:end + width] == bytes(width):
                return blob[offset:end].decode("utf-16le" if wide else "cp1252", "replace")
        return ""

    flags, = struct.unpack_from("<I", data, 20)
    pos, local, env = 76, "", ""
    try:
        if flags & 1:  # LinkTargetIDList
            pos += 2 + struct.unpack_from("<H", data, pos)[0]
        if flags & 2:  # LinkInfo
            length, header, locations = struct.unpack_from("<3I", data, pos)
            if not 28 <= header <= length <= len(data) - pos:
                return None
            if locations & 1 and not flags & 0x100:
                info = data[pos:pos + length]
                base, _, suffix = struct.unpack_from("<3I", info, 16)
                wide_base, wide_suffix = struct.unpack_from("<2I", info, 28) if header >= 36 else (0, 0)
                root = ztext(info, wide_base, True) or ztext(info, base, False)
                tail = ztext(info, wide_suffix, True) or ztext(info, suffix, False)
                if root:
                    local = ntpath.join(root, tail) if tail else root
            pos += length
        strings, width = {}, 2 if flags & 0x80 else 1
        for bit in (4, 8, 16, 32, 64):
            if flags & bit:
                length = struct.unpack_from("<H", data, pos)[0] * width
                pos += 2
                if pos + length > len(data):
                    return None
                strings[bit] = data[pos:pos + length].decode("utf-16le" if width == 2 else "cp1252", "replace")
                pos += length
        while pos + 4 <= len(data):
            length, = struct.unpack_from("<I", data, pos)
            if length == 0:
                break
            if not 8 <= length <= len(data) - pos:
                return None
            block = data[pos:pos + length]
            if flags & 0x200 and length == 0x314 and block[4:8] == b"\x01\x00\x00\xa0":
                env = ztext(block, 268, True) or ztext(block[:268], 8, False)
            pos += length
    except struct.error:
        return None
    target = (env if flags & 0x02000000 else "") or local or env or strings.get(8, "")
    if not target or re.search(r'[\x00-\x1f"<>|?*]', target) or any("\0" in value for value in strings.values()):
        return None
    return target, strings.get(32, ""), strings.get(16, "")

# Windows programs that run the file named in their arguments.
RUNNERS = {"autoit3", "cmstp", "conhost", "cscript", "explorer", "forfiles", "hh", "installutil", "java", "javaw", "msbuild",
           "mshta", "msiexec", "odbcconf", "pcalua", "powershell", "pwsh", "python", "pythonw", "regasm", "regsvcs", "regsvr32",
           "rundll32", "runas", "sc", "schtasks", "wmic", "wscript"}
SHELLS = {"call", "cmd"}
MSI_ACTIONS = {"/i", "/package", "/a", "/x", "/uninstall", "/update", "/patch", "/p", "/j", "/ju", "/jm", "/f"}
MANAGED_TARGET = {**{name: (".dll", ".exe") for name in ("installutil", "regasm", "regsvcs")},
                  "msbuild": (".proj", ".csproj", ".vbproj", ".fsproj", ".vcxproj", ".targets", ".sln", ".xml")}
# These run the first file on their line. What follows it are its arguments. The options here take a value.
FIRST_FILE = {"autoit3": (), "cmstp": (), "conhost": (), "explorer": (), "hh": (), "mshta": (), "pcalua": (), "runas": (),
              "python": ("-W", "-X"), "pythonw": ("-W", "-X")}
JAVA_FILE = ("-jar", "-cp", "-classpath", "--class-path")
# System libraries with functions that open the file behind them. Any other library only gets it as an argument.
OPENING_DLLS = {"advpack", "desk", "dfshim", "ieadvpack", "ieframe", "mshtml", "pcwutl", "setupapi", "shdocvw", "shell32",
                "syssetup", "url", "zipfldr"}
POWERSHELL = {"powershell", "pwsh"}
# What runs a file in PowerShell, right in front of it or earlier in the same statement.
POWERSHELL_STARTS = re.compile(r"^(?:invoke-item|ii|import-module|ipmo)\b", re.I)
# The folder that a text ends with, in front of a file name.
PATH_TAIL = re.compile(r"(?:(?<![^\s\"'(])[A-Za-z]:(?:(?!\.(?:exe|com)\s|\s[A-Za-z]:)[^\"'])*|[^\s\"']*)$")
POWERSHELL_VALUES = re.compile(r"(?<!\S)-(?:e[px]|w|v|inp|o|psc|conf)\w*\s+\S+", re.I)  # Options with a value.
POWERSHELL_ARGUMENTS = re.compile(r"-(?:argumentlist|args)\s+('[^']*'|\"[^\"]*\"|\S+)", re.I)
# PowerShell with its options, and the quote that begins its code when all of that is in quotes.
POWERSHELL_RUNS = re.compile(r'(?:"[^"]*?\b(?:powershell|pwsh)(?:\.exe)?"|(?:[^\s"]*[\\/])?(?:powershell|pwsh)(?:\.exe)?)(?=\s|$)', re.I)
PS_HERE = r"""@"[ \t]*\r?\n.*?(?:(?<=\n)"@|\Z)|@'[ \t]*\r?\n.*?(?:(?<=\n)'@|\Z)"""
PS_TOKEN = re.compile(PS_HERE + r"""|'[^']*(?:''[^']*)*'|"[^"\x60]*(?:\x60.[^"\x60]*)*"|\x60.|[^\s,'"]+""", re.S)
PS_START = re.compile(r"^(?:start-process|saps|start)(?=\s|$)", re.I)
PS_REGISTRY = {"sp": "set-itemproperty", "rp": "remove-itemproperty", "clp": "clear-itemproperty"}


def _ps_value(token):
    if token.startswith("'"):
        return token[1:-1].replace("''", "'")
    return re.sub(r"\x60(.)", r"\1", token.strip('"'))


def _ps_quote(value):
    return "'" + value.replace("'", "''") + "'"


def ps_task_options(text):
    position, options, _, _ = _ps_parameters(text, ("execute", "argument", "workingdirectory", "id"), ())
    for name in ("execute", "argument", "workingdirectory"):
        if name not in options and position:
            options[name] = position.pop(0)
    return options


def ps_task_invocation(text):
    _, marker, action = text.rpartition(" -Action (New-ScheduledTaskAction ")
    options = ps_task_options(action[:-2]) if marker and action.endswith(" )") else {}
    if execute := options.get("execute"):
        return f'"{execute}"' + (" " + options["argument"] if options.get("argument") else ""), options.get("workingdirectory", "")
    return None


# What every cmdlet takes next to its own parameters.
PS_COMMON = ("erroraction", "warningaction", "informationaction", "progressaction", "errorvariable", "warningvariable",
             "informationvariable", "outvariable", "outbuffer", "pipelinevariable")
PS_COMMON_SWITCHES = ("verbose", "debug", "whatif", "confirm")
PS_COMMON_ALIASES = {"ea": "erroraction", "wa": "warningaction", "infa": "informationaction", "proga": "progressaction",
                     "ev": "errorvariable", "wv": "warningvariable", "iv": "informationvariable", "ov": "outvariable",
                     "ob": "outbuffer", "pv": "pipelinevariable", "vb": "verbose", "db": "debug", "wi": "whatif", "cf": "confirm"}


def _ps_arguments(text):
    """Keep comma-separated arguments together for cmdlets that take path arrays."""
    values, end = [], 0
    for token in PS_TOKEN.finditer(text):
        if values and text[end:token.start()].strip() != ",":
            yield values[0] if len(values) == 1 else tuple(map(_ps_value, values))
            values = []
        values.append(token[0])
        end = token.end()
    if values:
        yield values[0] if len(values) == 1 else tuple(map(_ps_value, values))


def _ps_parameters(text, parameters, switches, aliases=(), arrays=False):
    position, values, enabled, unknown = [], {}, set(), False
    aliases = dict(aliases)
    tokens = _ps_arguments(text) if arrays else iter(PS_TOKEN.findall(text))
    def value(token):
        return _ps_value(token) if isinstance(token, str) else token

    for token in tokens:
        if not isinstance(token, str) or not token.startswith("-"):
            position.append(value(token))
            continue
        flag, sep, inline = token[1:].partition(":")
        flag = aliases.get(flag.casefold(), flag.casefold())
        options = [name for name in (*parameters, *switches) if name.startswith(flag)]
        if not options:
            flag = PS_COMMON_ALIASES.get(flag, flag)
            options = [name for name in (*PS_COMMON, *PS_COMMON_SWITCHES) if name.startswith(flag)]
        flag = flag if flag in options else options[0] if len(options) == 1 else ""
        if flag in parameters or flag in PS_COMMON:
            values[flag] = value(inline if sep and inline else next(tokens, "$unknown"))
        elif flag in switches or flag in PS_COMMON_SWITCHES:
            if inline.casefold() != "$false":
                enabled.add(flag)
        else:
            unknown = True
    return position, values, enabled, unknown


def _ps_start(text):
    """Bind Start-Process's two positional parameters and named options."""
    head = PS_START.match(text)
    if not head:
        return None
    switches = ("wait", "nonewwindow", "passthru", "usenewenvironment", "loaduserprofile")
    parameters = ("filepath", "argumentlist", "workingdirectory", "verb", "windowstyle", "credential", "environment",
                  "redirectstandardinput", "redirectstandardoutput", "redirectstandarderror")
    aliases = (("args", "argumentlist"), ("path", "filepath"), ("pspath", "filepath"), ("runas", "credential"),
               ("lup", "loaduserprofile"), ("nnw", "nonewwindow"), ("rse", "redirectstandarderror"),
               ("rsi", "redirectstandardinput"), ("rso", "redirectstandardoutput"))
    positional, values, enabled, unknown = _ps_parameters(text[head.end():], parameters, switches, aliases, arrays=True)
    if "whatif" in enabled:
        return "", ""
    if unknown:
        return text, "$unknown"
    target = values.get("filepath") or (positional.pop(0) if positional else "$unknown")
    folder = values.get("workingdirectory", "")
    # A list of arguments is joined with spaces. A list where one name belongs cannot be read.
    args = " ".join(" ".join(value) if isinstance(value, tuple) else value
                    for value in (values.get("argumentlist"), *positional) if value)
    target, folder = ("$unknown" if isinstance(value, tuple) else value for value in (target, folder))
    return f'"{target}"' + (" " + args if args else ""), folder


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
            plain = re.compile(r'[^\\" \t]*').match(text, position)  # What has no meaning of its own.
            slashes = re.compile(r"\\*").match(text, plain.end()).end() - plain.end()
            value, position = value + plain[0], plain.end() + slashes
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


def cmd_head(line, builtins):
    """Split a cmd built-in even when its punctuation touches its name."""
    attached = re.match(r"([A-Za-z]+)([:/\\.(),;=])", line)
    if attached and (verb := attached[1].casefold()) in builtins:
        word_end = attached.end(1)
        tail = line[word_end:]
        explicit = attached[2] in ("/", "\\", ".") and tail.split(None, 1)[0].casefold().endswith(
            (".exe", ".com", ".bat", ".cmd", ".scr"))
        if not explicit:
            return verb, tail.lstrip() if verb == "echo" else tail.lstrip("=,; \t")
    word, *args = line.split(None, 1)
    return word.casefold(), args[0] if args else ""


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


def shell_path(path, cwd):
    """Resolve paths whose drive and directory are known."""
    path = path.strip('"').replace("/", "\\")
    drive, rest = ntpath.splitdrive(path)
    if not path or re.search(r"[%$!]", path) or path.startswith("\\\\"):
        return None
    if drive and rest.startswith("\\"):
        return ntpath.normpath(path)
    if cwd is None or drive and drive.casefold() != ntpath.splitdrive(cwd)[0].casefold():
        return None
    return ntpath.normpath(ntpath.join(cwd, path))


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
    later: bool = False  # Whether Windows would start it later, which run no longer says once the launch is uncertain.
    registration: tuple = field(default=(), repr=False)
    how: str = ""

    def __post_init__(self):
        if not isinstance(self.empty_files, tuple):
            object.__setattr__(self, "empty_files", tuple(self.empty_files))
        if isinstance(self.dll_calls, list):
            object.__setattr__(self, "dll_calls", tuple(map(tuple, self.dll_calls)))
        if isinstance(self.files, list):
            object.__setattr__(self, "files", tuple(map(tuple, self.files)))
        if isinstance(self.registration, list):
            object.__setattr__(self, "registration", tuple(self.registration))


def start_target(part):
    """Get the target and optional working directory of START or Start-Process."""
    if ps := POWERSHELL_RUNS.match(part):
        result = _ps_start(part[ps.end():].lstrip())
        if result is not None:
            return result
    if part[:5].casefold() != "start":
        return part, ""
    verb, tail = cmd_head(part, ("start",))
    if verb != "start" or not tail:
        return part, ""
    cwd, title = "", False
    switches = {"/b", "/i", "/min", "/max", "/separate", "/shared", "/low", "/normal", "/high", "/realtime",
                "/abovenormal", "/belownormal", "/wait"}
    while tail:
        token = re.match(r'"([^"]*)"|\S+', tail)
        if not token:
            break
        rest = tail[token.end():].lstrip()
        if token[1] is not None and not title:
            title = True
        elif token[0].casefold() in ("/d", "/affinity", "/node", "/machine"):
            value = re.match(r'"([^"]*)"|\S+', rest)
            if not value:
                return "", cwd
            if token[0].casefold() == "/d":
                cwd = value[1] if value[1] is not None else value[0]
            rest = rest[value.end():].lstrip()
        elif token[0].casefold() not in switches:
            if token[0].startswith("/"):
                return "", cwd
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


def started_as(part, path, cwd=None, allow_relative=False):
    """The command line and run kind for one shell command, if it runs this file."""
    if consumer := re.match(r"powershell\s+register-wmiconsumer\s+", part, re.I):
        _, options, _, _ = _ps_parameters(part[consumer.end():], ("name", "command"), ())
        match = started_as(options.get("command", ""), path, cwd, allow_relative)
        return (match[0], "scheduled") if match else None
    if task := re.match(r"powershell\s+(?:register|set)-scheduledtask\s+", part, re.I):
        if action := ps_task_invocation(part[task.end():]):
            line, working = action
            folder = shell_path(working, cwd) if working else cwd
            match = started_as(line, path, folder, allow_relative)
            return (match[0], "scheduled") if match else None
        return None
    part, start_dir = start_target(part)
    if start_dir and cwd is not None:
        cwd = shell_path(start_dir, cwd)
    legacy = re.match(r'(?i)(?:"(?:[^"]*\\)?at(?:\.exe)?"|(?:[^\s"]*\\)?at(?:\.exe)?)\s+'
                      r'(?:[01]?\d|2[0-3]):[0-5]\d\s+(?:(?:/interactive|/(?:every|next):\S+)\s+)*(.*)', part)
    if legacy:
        args = legacy[1].strip()
        if args.startswith('"') and args.endswith('"') and args.count('"') == 2 and not args.lower().endswith(
                ('.exe"', '.com"', '.cmd"', '.bat"')):
            args = args[1:-1]
        part = args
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
        if named or cwd is not None:
            resolved = shell_path(named or ".", cwd)
            if resolved is None:
                if not allow_relative and (cwd is not None or not re.search(r"[%$]", named)):
                    continue
            elif resolved.rstrip("\\").casefold() != folder:
                continue
        words = [word for word in re.findall(r'"[^"]*"|[^\s"]+', before) if word.strip("\"'") and word[0] not in "/-"]
        program = next((stem for stem in map(_stem, words) if stem not in SHELLS), None)
        if quoted and part[end:end + 1] != whole[start - 1] and program not in ("schtasks", "sc"):
            continue  # The rest of a quoted path is not a command-line argument.
        if program is None:
            return f'"{path}"' + _arguments(part[end:], quoted), "scheduled" if legacy else "started"
        if program in RUNNERS and (program not in POWERSHELL or _powershell_runs(whole)):
            if program == "msiexec":
                options = split_command_line(before.strip())[1:]
                if (not options or options[-1].casefold() not in MSI_ACTIONS
                        or ntpath.splitext(path)[1].casefold() not in (".msi", ".msp")):
                    continue
            if not _runs_next(program, before):
                continue
            if program in MANAGED_TARGET:
                options = split_command_line(before.strip())[1:]
                if (not all(option.startswith(("/", "-")) for option in options)
                        or ntpath.splitext(path)[1].casefold() not in MANAGED_TARGET[program]
                        or program == "regasm" and re.search(r"(?i)(?:^|\s)[/-]regfile(?:[:\s]|$)", part)):
                    continue
            if program in ("wscript", "cscript"):
                options = split_command_line(before.strip())[1:]
                if not all(option.startswith("//") for option in options):
                    continue
                # The engine and the jobs decide what runs. The host also takes them after the file.
                chosen = "".join(f' "{option}"' if " " in option else " " + option for option in options
                                 if option.casefold().startswith(("//e:", "//job:")))
                return f'"{path}"' + chosen + _arguments(part[end:], quoted), "started"
            if program in POWERSHELL and re.search(r"(?<!\S)-f(?:i|il|ile)?\s+$", before, re.I):
                return (f'"{path}"' + _arguments(part[end:], quoted), "started") if path.casefold().endswith(".ps1") else None
            # What follows is for the runner, except after PowerShell's own option and inside the same quotes.
            given = POWERSHELL_ARGUMENTS.search(part, match.end())
            inside = part[match.end():].split('"')[0] if whole.count('"') % 2 else ""
            if program in POWERSHELL:
                inside = inside.lstrip("'").split(")")[0]
            line = " ".join(filter(None, (f'"{path}"', given[1].strip("'\"") if given else inside.strip())))
            scheduled = legacy or program in ("schtasks", "sc")
            return line, "scheduled" if scheduled else "started"
    return None


def _runs_next(program, before):
    """Whether one of the RUNNERS runs the file behind this text, and does not only hand it on to another one."""
    words = [word.strip('"') for word in re.findall(r'"[^"]*"|[^\s"]+', before)]
    at = next((index for index, word in enumerate(words) if _stem(word) == program), 0)
    # Where a script or a Python module is on the line. Only a runner before it takes it.
    script = max((index for index, word in enumerate(words)
                  if word.casefold().startswith(("vbscript:", "javascript:", "about:"))), default=-1)
    module = max((index for index, word in enumerate(words) if word in ("-m", "-c")), default=-1)
    while program in FIRST_FILE:
        if program == "mshta" and at < script:
            return True  # The script names the file.
        if program in ("python", "pythonw") and at < module:
            return False
        at = next((index for index in range(at + 1, len(words)) if words[index] and not words[index].startswith(("/", "-"))
                   and (index == at + 1 or words[index - 1] not in FIRST_FILE[program])), None)
        if at is None:
            return True
        program = _stem(words[at])
        if program not in RUNNERS:
            return program in SHELLS
    code, words = at < script, words[at + 1:]
    if program in ("java", "javaw"):
        return bool(words) and words[-1] in JAVA_FILE or all(word.startswith("-") for word in words)
    if program == "rundll32" and not code:
        library = next((word for word in words if not word.startswith(("/", "-"))), None)
        return library is None or re.sub(r"\.(?:dll|cpl)$", "", _stem(library.partition(",")[0])) in OPENING_DLLS
    return True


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


class Start:
    """What one run of a program begins with: its file, its command line and what an earlier run left behind."""

    def __init__(self, data, launch, disk=None, registry=None, environment=None):
        self.data, self.launch = data, launch
        self.program, self.command, self.service = launch.path, launch.command, launch.service
        self.disk, self.registry, self.environment = disk or {}, registry, environment
        self.others = ()
        self.recorded_launches = ()
        self.in_archive = False  # Whether the place in an archive decides which files lie around it.

    @classmethod
    def first(cls, data, filename, disk=None):
        path = f"{USER_HOME}\\Desktop\\{filename}"
        return cls(data, Launch(path, f'"{path}"', run=None), disk)

    @staticmethod
    def archive_path(name):
        """The guest path of an extracted member, if it stays inside the extraction directory.

        A name that was cut has none, because two files could then share it. Windows creates no files with such paths.
        """
        if len(name) >= MAX_NAME:
            return ""
        relative = ntpath.normpath(name.replace("/", "\\"))
        if not any(char in relative for char in ':\0<>"|?*') and not relative.startswith(("\\", "..\\")) and relative not in (".", ".."):
            return ntpath.join(USER_HOME + "\\Desktop", relative)
        return ""

    @classmethod
    def archive_member(cls, data, path, disk):
        if path:
            launch = Launch(path, f'"{path}"', cwd=ntpath.dirname(path), run=None)
            start = cls(data, launch, {key: item for key, item in disk.items() if key != path.casefold()})
            start.in_archive = True
            return start
        return None

    @staticmethod
    def archive_file(path, data):
        return {"path": path, "data": data, "known": data, "digest": sha256(data).digest()}

    def of(self, data):
        """The same start for another program in this file, such as the one a packer restored."""
        start = Start(data, self.launch, self.disk, self.registry, self.environment)
        start.others = tuple(other.of(data) for other in self.others)
        start.recorded_launches, start.in_archive = self.recorded_launches, self.in_archive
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
            ways = list(islice((launch for launch in ordered if (
                launch.program_digest == digest if launch.disk_captured or launch.program_digest
                else disk.get(launch.path.casefold(), {}).get("data") == data)), MAX_REPORTED_WAYS))
            if not ways:
                ways = [Launch(path, f'"{path}"', run=None)]
            first, *others = [Start(data, launch, Start.child_disk(disk, launch, versions)) for launch in ways[:MAX_WAYS]]
            first.others = tuple(others)
            first.recorded_launches = tuple(ways)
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
