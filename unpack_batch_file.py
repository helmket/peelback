"""A batch file that is the input itself: what it does, which code it hides and how it reads without the disguise.

unpack_batch follows the script as it does for a loader, on a PC about which nothing is known but the ordinary folders.
"""

import base64
import gzip
import ntpath
import re
import time

from unpack_batch import BATCH_CARET, BATCH_DYNAMIC, BATCH_PERCENT, BATCH_TOOLS, CMD_BUILTINS, CMD_RUNS, BatchFiles
from unpack_batch import _cmd_body
from unpack_desktop import ENVIRONMENT
from unpack_shell import FILE_VERBS, Shell, World, _changed, _script_string, _statements
from unpack_source import ENDINGS
from unpack_start import MAX_COMMAND_LINE, USER_HOME, _stem, cmd_head, registry_start, shell_path, split_command_line, start_target

MAX_DATA = 4 << 20
MAX_LINES = 60_000  # Disguised files carry thousands of lines that only set variables.
MAX_ROUNDS = 200  # Of one GOTO. A loop that goes on longer is left, and Peelback reads what comes after it.
MAX_ONE_FILE = 1 << 20
MAX_FILES = 64

ENV = {name.casefold(): value for name, value in ENVIRONMENT.items()}
FOLDERS = {folder.casefold() for folder in (
    "C:\\", "C:\\Users", USER_HOME, *(USER_HOME + "\\" + name for name in (
        "Desktop", "Documents", "Downloads", "AppData", "AppData\\Roaming", "AppData\\Local", "AppData\\Local\\Temp",
        "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup")),
    ENV["programdata"], ENV["public"], ENV["windir"], ENV["windir"] + "\\System32", ENV["windir"] + "\\Temp", ENV["programfiles"])}
QUIET = {"echo", "set", "if", "for", "goto", "call", "exit", "setlocal", "endlocal", "rem", "shift", "title", "cls", "color",
         "pause", "choice", "chcp", "ver", "cd", "chdir", "pushd", "popd", "md", "mkdir", "prompt", "verify", "more", "find",
         "findstr", "sort", "dir", "timeout", "type", "break", "path", "date", "time", "vol"}
BINARY = (b"MZ", b"\xd0\xcf\x11\xe0", b"PK\x03\x04", b"MSCF\0\0\0\0", b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c", b"\x1f\x8b\x08")
APPENDED = re.compile(rb"\n(PK\x03\x04|MSCF\0\0\0\0|Rar!\x1a\x07|7z\xbc\xaf\x27\x1c|MZ[\x90\x50]\0|\x1f\x8b\x08\0)")
CONTROL = rb"[\x00-\x08\x0e-\x19\x1c-\x1f]"
BINARY_LINE = re.compile(rb"(?m)^(?:[^\n]*?" + CONTROL + rb"){3}")
LAST_STEP = re.compile(rb"(?im)^[ \t]*@?(?:exit\b|goto[ \t]+:?eof\b)[^\n]*\n")
URL = re.compile(r"(?:https?|ftp)://[^\s\"'<>|^]+", re.I)
BASE64_LINE = re.compile(r"[ \t]*((?:::+|rem[ \t]|:\w{0,16}:)?)[ \t]*([A-Za-z0-9+/]+={0,2})[ \t]*\r?", re.I)
SUBSTRING = re.compile(r"([%!])(?!(?:date|time|random|cd)\b)[^%!:\n]+:~[^%!\n]*\1", re.I)
CARET_IN_WORD = re.compile(r"[A-Za-z]\^[A-Za-z]")
PIECES = re.compile(r"(?:%[^%\s=]+%|![^!\s=]+!){2}")  # Two variables with nothing between them.
GLUED = re.compile(r"(?<=[A-Za-z])%([A-Za-z_@#$][^%\s=:\\]*)%(?=[A-Za-z])")
ASSIGNED = re.compile(r"""(?<![\w%])set\s+(?:/[ap]\s+)?"?([^=\s"%!&|<>]+)\s*[-+*/]?=""", re.I)

# An argument that no person would type: the script gives it to its own second start, to tell the two apart.
COMPARED = re.compile(r"""(?i)\bif\s+(?:/i\s+)?(?:not\s+)?["\[]?%~?1["\]]?\s*==\s*["\[]?(\w{3,})["\]]?(?=[\s(])""")

# What the script fetches or joins itself is not there yet when it is started for the first time.
FETCHED = re.compile(r"""(?i)(?:\s-o|--output|-outfile|\bcopy[ \t]+/[by][ \t]+[^\s&|<>]+\+[^\s&|<>]+)[ \t]+"?([^\s"|&<>%!]+)""")

LOOPS = "The script repeats a part very often or without end. Peelback read it a limited number of times."
ADMIN = "It checks whether it runs with administrator rights."
ELEVATES = "It asks Windows for administrator rights."
ITSELF = "It starts itself again."
RIGHTS = ("What it does depends on administrator rights. Peelback follows the way it takes with them; "
          "the steps for a start without them are marked \"may\".")


class _Stop(Exception):
    """The time for this program is over."""


def _marks(text):
    """What stands in front of each line of a block of data, when the script names it to find the lines."""
    lines = text.split("\n")[:MAX_LINES]
    groups = {}
    for line in lines:
        if found := re.match(r"([A-Z_#@.\-]{4,32})(?=[A-Za-z0-9+/]{16,}={0,2}\r?$)", line):
            groups.setdefault(found[1][:4], []).append(line)
    marks = []
    for start, group in groups.items():
        if len(group) < 3:
            continue
        common = ntpath.commonprefix(group[:64])[:32]
        rest = "\n".join(line for line in lines if len(line) < 2000 and not line.startswith(start))
        # Capitals of the encoded text can look like a part of the mark: the longest part that the script names is the mark.
        if mark := next((common[:size] for size in range(len(common), 3, -1) if common[:size] in rest), None):
            marks.append(mark)
    return tuple(marks[:4])


def _marker(text):
    """The argument that only the script itself passes, to tell its second start from the first."""
    for found in COMPARED.finditer(text):
        word = re.escape(found[1])
        # Behind its own name, or too odd for a person to type.
        if re.search(rf"""(?i)%~?[a-z]*0["']?[ \t]+["']?{word}\b|-ArgumentList[ \t]+["']{word}["']""", text) or re.fullmatch(
                r"(?i)(?=[a-z_]*\d)(?=\d*[a-z_])\w{6,}|(?:am|is|got|run)_?(?:admin|elevated|hidden|minimized)", found[1]):
            return found[1]
    return None


class _Book:
    """What all readers of one file share: the shells that CMD /C and FOR /F open inside it too."""

    def __init__(self, events, deadline, path, data, text):
        self.events, self.deadline = events, deadline
        self.path, self.data = path, data
        self.assigned = {name.casefold() for name in ASSIGNED.findall(text)}
        glued = [name for name in GLUED.findall(text) if name.casefold() not in self.assigned and name.casefold() not in ENV]
        self.noise = len(glued) >= 3
        self.disguised = (self.noise or len(SUBSTRING.findall(text)) >= 5 or len(CARET_IN_WORD.findall(text)) >= 4
                          or len(PIECES.findall(text)) >= 4)
        self.files = {}  # Path by its folded form, contents or None.
        self.wrote = set()
        self.parts = self.labels = None
        self.forms, self.seen, self.rounds = {}, set(), {}
        self.copying = self.unsure = self.again = False
        self.before = set()
        self.aside, self.restart, self.passed = 0, None, ""
        self.fetched = {ntpath.basename(found).casefold() for found in FETCHED.findall(text)}
        self.marker, self.marks = _marker(text), _marks(text)
        self.asked = {name.casefold() for name in re.findall(r"(?i)\bdefined\s+([^\s()]+)", text)}
        self.loops = {}  # What each variable of FOR goes through, for those whose values nobody can tell.

    def expand(self, text):
        return re.sub(r"%([^%]+)%", lambda match: ENV.get(match[1].casefold(), match[0]), text)

    def read(self, path):
        key = path.casefold()
        if key == self.path.casefold():
            return self.data
        return self.files.get(key, (None, None))[1]

    def exists(self, path):
        key, windir = path.casefold(), ENV["windir"].casefold() + "\\"
        if key == self.path.casefold() or key in self.files or key.startswith((windir + "system32\\", windir + "syswow64\\")) and (
                key.endswith(".exe")):
            return True
        # Only a 32-bit program sees this folder, and the cmd.exe that opens a file with a double click is a 64-bit one.
        return False if key.startswith(windir + "sysnative\\") else None

    def note(self, text):
        self.events.note(text)

    def action(self, kind, detail, may):
        detail = re.sub("\u2039([A-Za-z])\u203a",
                        lambda m: f"\u2039each of {self.loops[m[1]]}\u203a" if m[1] in self.loops else m[0], detail)
        self.events.action(kind, detail, may or self.aside > 0)


def _shown(text):
    """A text of the script, with what nobody knows in the marks that the other languages use."""
    text = re.sub(r"%~?[a-z]*([1-9*])(?![\w%])", "\u2039argument \\1\u203a", text)
    text = re.sub(r"([%!])([A-Za-z_][\w()]*)(?::[^%!\n]*)?\1", "\u2039\\2\u203a", text)
    return re.sub(r"(?<![\w%])%([A-Za-z])(?![\w%])", "\u2039\\1\u203a", text).strip()


class _Reader(BatchFiles, Shell):
    max_lines = MAX_LINES

    def __init__(self, world, path="", arguments=(), cwd="", delayed=False, doubtful=False):
        super().__init__(world, path, arguments, cwd, delayed, doubtful)
        self.book, self.steps = world.book, MAX_LINES

    def step(self, text):
        if time.monotonic() > self.book.deadline:
            raise _Stop
        self.book.seen.add(text)
        if self.steps == 0:
            self.book.note(LOOPS)
        return super().step(text)

    # What a variable holds. A name that no line of the script sets is something of the PC that runs it.

    def _outside(self, name, match=None):
        key = name.casefold()
        # Windows gives no variable a name outside ASCII, so one that nothing sets is noise.
        if self.book.noise or not key.isascii() or key in self.names or key in ENV or key in BATCH_DYNAMIC or key in self.book.assigned:
            return False
        if match is None:
            return True
        around = match.string[max(0, match.start() - 1):match.start()] + match.string[match.end():match.end() + 1]
        return not any(char.isalpha() for char in around)

    def _batch_reference(self, match):
        found = match.groupdict()
        number = found.get("digit")
        opened = self.book.marker or self.book.disguised  # Nobody types arguments for such a file.
        if (found.get("star") or number not in (None, "0")) and self.path and not opened:
            # The arguments of the file are what the user types. Those of CALL :label are in the script.
            if not "".join(getattr(self, "parameters", ())[:1]).startswith(":"):
                return None
        elif found.get("name") and self._outside(found["name"], match):
            return None
        return super()._batch_reference(match)

    def _batch_name(self, key):
        return None if self._outside(key) else super()._batch_name(key)

    def redirect_path(self, name):
        return shell_path(_shown(name) if "%" in name else name, self.cwd)

    # What the script writes.

    def write_file(self, path, chunks, doubtful, append=False):
        path = path.strip('"') if path else ""
        if not path or path.casefold() in ("nul", "con"):
            return True
        full = shell_path(_shown(path), self.cwd) or _shown(path)
        may = bool(doubtful or self.doubtful or self.book.unsure or self.book.aside)
        parts, size = [], 0
        for chunk in chunks:
            if chunk is None or size + len(chunk) > MAX_ONE_FILE:
                parts = None
                break
            size += len(chunk)
            parts.append(bytes(chunk))
        data = None if parts is None else b"".join(parts)
        key = full.casefold()
        if key == self.book.path.casefold() or self.book.again and key in self.book.before:
            return True
        old = self.book.files.get(key)
        if append and old and old[1] is not None:
            data = old[1] if data is None else (old[1] + data)[:MAX_ONE_FILE]
        if old or len(self.book.files) < MAX_FILES:
            self.book.files[key] = full, data
        self.world.affect(full, True)
        if not self.book.copying:
            if not append or key not in self.book.wrote:
                self.book.action("append" if append else "write", full, may)
                self.book.events.used("cmd.write")
            self.book.wrote.add(key)
        return True

    def _batch_output(self, text, doubtful):
        output = self.output
        if output is not None and output.target is not None:
            if isinstance(text, str):
                output.add(text.encode(getattr(self, "batch_encoding", "cp1252"), "replace"))
            elif text is not None:
                output.add(text)
            return
        super()._batch_output(text, doubtful)

    def certutil(self, line, doubtful):
        # A decoding that only may happen still shows what is in the block.
        self.book.unsure = doubtful
        try:
            return super().certutil(line, False)
        finally:
            self.book.unsure = False

    # Each statement, after cmd.exe has put the variables into it.

    def _batch_frame(self, parts, labels, doubtful, depth, position=0):
        if self.book.parts is None and self.path:
            self.book.parts, self.book.labels = parts, labels
        return super()._batch_frame(parts, labels, doubtful, depth, position)

    def exists(self, path, directory=False):
        known = super().exists(path, directory)
        full = shell_path(path.strip('"'), self.cwd) if path and known is None and not directory else None
        if full and ntpath.basename(full).casefold() in self.book.fetched and self.world.state(full, "disk") == "disk":
            self.assumed = True
            return False
        return known

    def aside(self, code, parts, labels, depth, position=None):
        if depth > 8 or self.book.aside > 2:
            return
        child = self.__class__(self.world, self.path, self.arguments, self.cwd, self.delayed)
        child.names, child.names_known, child.output = self.names.copy(), self.names_known, self.output
        child.steps = 2000
        self.book.aside += 1
        try:
            if position is None:
                frame = child._batch_list(list(_statements(code, ".bat"))[:64], labels, False, depth + 1, root=parts)
            else:
                frame = child._batch_frame(parts, labels, False, depth + 1, position)
            for _ in frame:
                pass
        finally:
            self.book.aside -= 1

    def read_ahead(self, parts, index):
        if parts is self.book.parts and self.book.disguised:
            forms = self.book.forms.setdefault(index, set())
            if len(forms) < 2:
                forms.add(self._plain(parts[index][1]))

    def _plain(self, raw):
        """A statement with the variables of the script filled in, still as a batch file has to write it."""
        def value(match):
            if match["percent"]:
                return "%%"
            if not match["name"]:
                return match[0]
            key = match["name"].casefold()
            held = self.names.get(key)
            if held is None and key in ENV and match["change"]:
                held = ENV[key]
            if held is None:
                return match[0] if key in ENV or key in BATCH_DYNAMIC or self._outside(key, match) else ""
            if held.casefold() == f"%{key}%":
                return match[0]
            changed = _changed(held, match["change"])
            return match[0] if changed is None else changed.replace("%", "%%")

        text = BATCH_PERCENT.sub(value, raw[:MAX_COMMAND_LINE])
        if re.match(r"(?i)\s*@?\s*call\s+(?!:)", text) and "%%" in text:
            text = BATCH_PERCENT.sub(value, text.replace("%%", "%"))
        if self.delayed is True and "(" not in text:
            text = re.sub(r"!([^!:\n]+)(?::([^!\n]*))?!", lambda m: m[0] if m[1].casefold() not in self.names or
                          self.names[m[1].casefold()].startswith("%") else _changed(self.names[m[1].casefold()], m[2]) or "", text)
        return text

    def _batch_command(self, line, doubtful, depth, parts, labels, stdin, assignment_guard=None):
        verb, rest = cmd_head(line, CMD_BUILTINS)
        may = bool(doubtful or self.doubtful)
        if verb == "pause":  # Somebody presses a key.
            self.ok = True
            return None
        if verb == "goto":
            label = rest.casefold().lstrip(":")
            count = self.book.rounds[label] = self.book.rounds.get(label, 0) + 1
            if count > MAX_ROUNDS:
                self.book.note(LOOPS)
                return None
        if verb == "echo" or re.match(r"(?i)echo[.:(]", line):
            said = re.sub(r"(?i)^echo[ .:(=,;\\/]?", "", line).rstrip()
            if self.output is None and said.casefold() not in ("", "on", "off"):
                self.book.events.printed(_shown(said))
        else:
            self._look(line, verb, rest, may, stdin)
        if not rest and verb == "goto" and self.path:
            self.book.note("It ends itself with a GOTO that has no label, often just before it deletes its own file.")
        if verb == "for" and (loop := re.search(r"(?i)%{1,2}([a-z])\s+in\s*\((.*?)\)\s+do\b", rest)):
            self.book.loops[loop[1]] = _shown(loop[2])
        inner = self._inner(line, verb, stdin)
        if inner is not None:
            code, delayed = inner
            child = self.__class__(self.world, cwd=self.cwd, delayed=delayed, doubtful=may)
            child.names, child.names_known, child.output = self.names.copy(), self.names_known, self.output
            yield from child.batch(code, may, depth + 1)
        starter = verb == "start" or _stem(verb.strip('"')) in ("cmd", "conhost", "powershell", "explorer")
        if starter and not may and not self.book.aside and self._own(line):
            self.book.restart = self.names.copy()
            after = re.search(re.escape(ntpath.basename(self.book.path)) + r"""["'}]*[ \t,]+["']*(\w+)""", line.replace("%~f0", ""), re.I)
            self.book.passed = after[1] if after else self.book.passed
            self.book.note(ITSELF)
        copying = self.book.copying
        self.book.copying = verb in FILE_VERBS or _stem(verb) == "robocopy"
        try:
            flow = yield from super()._batch_command(line, doubtful, depth, parts, labels, stdin, assignment_guard)
        finally:
            self.book.copying = copying
        if self._asks_rights(line):
            # Somebody who wants the script to work gives it the rights, at once or when it asks.
            self.status, self.ok, self.assumed = 0, True, True
            self.book.note(RIGHTS)
        elif verb not in ("if", "rem", "set", "echo"):
            self.assumed = False
        return flow

    def _asks_rights(self, line):
        words = split_command_line(line)
        if not words:
            return False
        tool, low = _stem(words[0].replace('"', "")), [word.casefold() for word in words[1:]]
        return (tool in ("net", "net1") and low == ["session"] or tool == "fltmc" and low in ([], ["filters"]) or tool == "openfiles"
                or tool in ("cacls", "icacls") and len(low) == 1 and r"system32\config" in low[0] or tool == "fsutil" and low[:2] == [
                    "dirty", "query"])

    def _inner(self, line, verb, stdin):
        """The commands that another cmd.exe gets, on its line or through a pipe."""
        if verb == "start":
            line = start_target(line)[0]
        if found := CMD_RUNS.match(line):
            options = found[1].casefold()
            code = _cmd_body(line[found.end():].strip(), options, lambda path: True)
            return (code, options.rfind("/v:on") > options.rfind("/v:off")) if code else None
        words = split_command_line(line)
        if stdin and words and _stem(words[0]) == "cmd":
            return bytes(stdin[:MAX_COMMAND_LINE]).decode("cp1252", "replace"), False
        return None

    def _full(self, path):
        path = path.strip('"')
        return shell_path(path, self.cwd) or _shown(path)

    def _own(self, text):
        return self.book.path.casefold() in text.casefold().replace('"', "")

    def _look(self, line, verb, rest, may, stdin):
        """Say what one command does."""
        book, events = self.book, self.book.events
        if not line or not line.isprintable() and "\t" not in line or re.match(r"[<>:&|)(#=;,'*]|--|\*/|\ufffd", line):
            return
        paths = [word.strip('"') for word in re.findall(r'"[^"]*"|[^\s"]+', rest) if not word.startswith("/")]
        if verb in ("del", "erase", "rd", "rmdir"):
            for path in paths:
                book.action("delete", self._full(path), may)
                events.used("cmd.del")
            return
        if verb in FILE_VERBS or _stem(verb) == "robocopy":
            paths = [path for path in paths if path != "+"]
            if verb == "copy" and paths and paths[0].casefold() == "con":
                book.action("write", self._full(paths[-1]) + " (with what somebody types)", may)
            elif len(paths) >= 2:
                book.action("copy", f"{self._full(paths[0])} to {self._full(paths[1])}", may)
                events.used("cmd.copy")
            elif paths:
                book.action("copy", self._full(paths[0]), may)
            return
        if verb in ("type", "findstr", "more", "find"):
            for path in paths[-1:]:
                full = self._full(path)
                if full.casefold() != book.path.casefold() and full.casefold() not in book.files and re.search(r"[\\.]", path) and (
                        verb == "type" or len(paths) > 1):
                    book.action("read", full, may)
            return
        if verb == "start":
            target, _ = start_target(line)
            if not target or target == line:
                return
            if URL.match(target.strip('"')):
                book.action("navigate", _shown(target.strip('"')), may)
                return
            verb, rest = cmd_head(target, CMD_BUILTINS)
            if verb in QUIET:
                return
            self._look(target, verb, rest, may, stdin)
            return
        if verb in QUIET or re.fullmatch(r"[a-z]:", verb):
            return
        words = split_command_line(line)
        program, args = words[0], words[1:]
        tool = _stem(program.replace('"', ""))  # cmd.exe finds w""hoami as whoami.
        if '"' in program[1:-1] and line.startswith(program):
            line = program.replace('"', "") + line[len(program):]
        # Lines of a data block or of another language are no names of programs.
        if tool in ("\u00ff\u00fe", "\u00fe\u00ff"):
            book.note("Two bytes in front make editors show the file as nonsense. cmd.exe reads past them.")
            return
        if not re.search(r"\w", tool) or re.match(r"\$\w+\s*=|[\d,.+/=]+$", program):
            return
        # A program that nobody can name, given encoded text the way PowerShell is, is PowerShell.
        if "\u2039" in _shown(program) and any(re.fullmatch(r"(?i)[-/](?:e|ec|en|enc|encodedcommand)", arg) and len(value) >= 40
                                              and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value) for arg, value in zip(args, args[1:])):
            tool = "powershell"
        if book.marks and program.startswith(book.marks):
            return
        if not args and re.fullmatch(r"[A-Za-z0-9+/]{64,}|[A-Za-z0-9+/]{16,}={1,2}", program):
            return
        low = [arg.casefold() for arg in args]
        joined = " ".join(low)
        command = _shown(line)
        book.action("run", command, may)
        events.used(tool + ".exe" if re.fullmatch(r"[\w-]+", tool) and tool not in BATCH_TOOLS else "subprocess")
        if self._own(program) or ntpath.basename(program).casefold() == ntpath.basename(book.path).casefold():
            book.note(ITSELF)
        if re.search(r"\brunas\b", line, re.I):
            book.note(ELEVATES)
        self._tool(tool, args, low, joined, line, may, stdin)

    def _tool(self, tool, args, low, joined, line, may, stdin):
        book, events, command = self.book, self.book.events, _shown(line)

        def after(flag, default=""):
            return next((args[at + 1] for at, arg in enumerate(low[:-1]) if arg == flag), default)

        urls = [match[0] for arg in args for match in [URL.search(arg)] if match]
        if tool in ("curl", "wget"):
            self._fetch(tool, args, urls, may)
        elif tool == "bitsadmin":
            for at, arg in enumerate(args[:-1]):
                if URL.match(arg):
                    book.action("download", f"{_shown(arg)} to {self._full(args[at + 1])}", may)
                    events.used("bitsadmin.exe.download")
            if "/setnotifycmdline" in low:
                book.action("persist", command, may)
        elif tool == "certutil":
            if urls and any(arg.lstrip("-/") in ("urlcache", "verifyctl") for arg in low):
                target = args[-1] if not URL.search(args[-1]) and args[-1][:1] not in "-/" else ""
                if args[-1].casefold() != "delete":
                    book.action("download", _shown(urls[0]) + (f" to {self._full(target)}" if target else ""), may)
                    events.used("certutil.exe.download")
            elif any(arg.lstrip("-/") in ("decode", "decodehex") for arg in low):
                book.note("It uses certutil to turn encoded text into a file.")
        elif tool in ("powershell", "pwsh"):
            self._powershell(args, low, stdin)
        elif tool in ("mshta", "rundll32", "regsvr32", "msiexec", "wscript", "cscript"):
            self._host(tool, args, low, line, urls, may)
        elif tool == "schtasks":
            if "/create" in low or "/change" in low:
                book.action("persist", command, may)
                book.note("It adds a scheduled task, so that Windows starts something again later.")
            elif "/delete" in low:
                book.action("delete", "scheduled task " + _shown(after("/tn")), may)
        elif tool == "reg" and len(args) > 1:
            self._reg(args, low, after, may)
        elif tool == "regedit":
            for path in (arg for arg in args if not arg.startswith(("/", "-"))):
                book.action("registry", "takes in " + self._full(path), may)
        elif tool == "setx":
            values = [arg for arg in args if not arg.startswith("/")]
            if len(values) > 1:
                book.action("registry", f"environment variable {_shown(values[0])} = {_shown(values[1])}", may)
        elif tool == "sc" and args:
            if low[0] == "create" or low[0] == "config" and re.search(r"start= ?(?:auto|boot|system)", joined):
                book.action("persist", command, may)
            elif low[0] in ("stop", "delete", "config") and len(args) > 1:
                book.action("end-process", "service " + _shown(args[1]), may)
        elif tool in ("net", "net1") and args:
            if low[0] == "user" and len(args) > 2 and "/delete" not in low and "/add" in low:
                book.note("It creates a user account.")
            elif low[0] == "localgroup" and "/add" in low:
                book.note("It puts an account into a group, for example the administrators.")
            elif low[0] == "stop" and len(args) > 1:
                book.action("end-process", "service " + _shown(args[1]), may)
            elif low[0] == "session":
                book.action("checks", "whether it runs as administrator (net session)", may)
                book.note(ADMIN)
            elif low[0] == "use":
                book.action("connect", _shown(" ".join(args[1:])), may)
        elif tool in ("fltmc", "openfiles") or tool in ("cacls", "icacls") and r"system32\config" in joined and len(args) == 1 or (
                tool == "fsutil" and low[:2] == ["dirty", "query"]):
            book.action("checks", f"whether it runs as administrator ({tool})", may)
            book.note(ADMIN)
        elif tool == "netsh":
            if "key=clear" in low:
                book.action("secrets", "passwords of saved wireless networks", may)
            elif "advfirewall" in low and "off" in low or "opmode" in joined and "disable" in low:
                book.note("It turns off the Windows firewall.")
            elif "portproxy" in low and "add" in low:
                book.action("listen", command, may)
        elif tool == "taskkill":
            names = [args[at + 1] for at, arg in enumerate(low[:-1]) if arg in ("/im", "/pid", "-im", "-pid")]
            book.action("end-process", _shown(", ".join(names)) or command, may)
            events.used("taskkill.exe.end")
        elif (tool in ("vssadmin", "wbadmin", "diskshadow") and "delete" in low
              or tool == "wmic" and "shadowcopy" in low and "delete" in low):
            book.action("delete", "the copies that Windows keeps to restore files (shadow copies or backups)", may)
            book.note("It deletes the copies that Windows keeps to restore files.")
        elif tool == "wevtutil" and low[:1] in (["cl"], ["clear-log"]):
            book.action("delete", "the Windows event log " + _shown(" ".join(args[1:])), may)
            book.note("It clears Windows event logs.")
        elif tool == "bcdedit" and "/set" in low:
            book.note("It changes how Windows starts.")
        elif tool == "shutdown" and ("/s" in low or "/r" in low or "-s" in low or "-r" in low):
            book.note("It shuts the computer down or restarts it.")
        elif tool == "format" and args and re.fullmatch(r"[a-z]:", low[0]):
            book.action("delete", "everything on drive " + args[0], may)
        elif tool == "mklink":
            names = [arg for arg in args if not arg.startswith("/")]
            if len(names) == 2:
                book.action("copy", f"a link {self._full(names[0])} to {self._full(names[1])}", may)
        elif tool == "ping":
            host = next((arg for at, arg in enumerate(args)
                         if arg[:1] not in "/-" and (not at or low[at - 1] not in ("-n", "-w", "/n", "/w"))), "")
            if host and host.casefold() not in ("127.0.0.1", "localhost", "::1", "-t"):
                book.action("connect", _shown(host), may)
        elif tool == "ftp":
            book.action("connect", command, may)
        elif tool in ("tasklist", "systeminfo", "whoami", "netstat", "hostname", "qprocess", "getmac", "nltest") or (
                tool == "wmic" and "get" in low) or tool == "arp" and "-a" in low or tool == "ipconfig" and not set(low) & {
                "/flushdns", "/release", "/renew", "/registerdns"}:
            book.action("checks", command, may)

    def _fetch(self, tool, args, urls, may):
        book, events = self.book, self.book.events
        outputs, sends, flag = [], [], ""
        for arg in args:
            if flag:
                if flag in ("-o", "--output", "--output-document"):
                    outputs.append(arg)
                elif flag in ("-d", "-F", "-T", "--data", "--data-raw", "--data-binary", "--form", "--upload-file", "--post-file",
                              "--post-data"):
                    sends.append(arg)
                flag = ""
            elif arg in ("-o", "--output", "-d", "-F", "-T", "-H", "-A", "-u", "-x", "-X", "-e", "-b", "-c", "-K", "-m",
                         "--data", "--data-raw", "--data-binary", "--form", "--upload-file", "--header", "--user-agent", "--user",
                         "--proxy", "--request", "--url", "--output-document", "--post-file", "--post-data", "--connect-timeout"):
                flag = arg if arg != "--url" else ""
            elif arg.startswith(("--output=", "--output-document=")):
                outputs.append(arg.partition("=")[2])
            elif arg == "-O" and tool == "curl" or arg == "--remote-name":
                outputs.append(None)
            elif re.fullmatch(r"-[a-zA-Z]*o", arg) and tool == "curl" or arg == "-O":
                flag = "-o"
        if not urls:  # An address without a protocol is still an address.
            urls = [arg for arg in args if re.fullmatch(r"[\w-]+(?:\.[\w-]+)+(?::\d+)?/\S*", arg)]
        for at, url in enumerate(urls[:16]):
            if sends:
                book.action("send", f"{_shown(url)} ({_shown(' '.join(sends))})", may)
                events.used("curl.exe.download")
                continue
            path = outputs[at] if at < len(outputs) else ""
            if path is None:
                path = url.split("?")[0].rstrip("/").rpartition("/")[2]
            target = f" to {self._full(path)}" if path and path not in ("-", "nul", "NUL") else ""
            book.action("download" if target else "request", _shown(url) + target, may)
            events.used("curl.exe.download")
            if target:
                self.world.affect(self._full(path), True)

    def _reg(self, args, low, after, may):
        book, events = self.book, self.book.events
        verb, key = low[0], _shown(args[1])
        events.used("reg.exe.registry")
        name = "" if "/ve" in low else after("/v")
        where = key + ("\\" + _shown(name) if name else "")
        if verb == "add":
            value = after("/d")
            book.action("registry", f"{where} = {_shown(value)}" if "/d" in low else where, may)
            root, _, path = key.casefold().partition("\\")
            root = {"hkey_current_user": "hkcu", "hkey_local_machine": "hklm"}.get(root, root)
            if "/d" in low and registry_start(f"{root}\\{path}", name.casefold())[0] == "command":
                book.action("persist", f"{where} = {_shown(value)}", may)
                self.book.note("It sets a program to start again with Windows.")
            if re.search(r"disable(?:taskmgr|regedit|registrytools|antispyware|realtimemonitoring|cmd)|enablelua", name, re.I):
                self.book.note("It turns off a tool or a protection of Windows through the registry.")
        elif verb == "delete":
            book.action("registry", "removes " + where, may)
        elif verb in ("import", "load", "restore"):
            book.action("registry", "takes in " + self._full(args[1]), may)
        elif verb == "query":
            book.action("checks", "registry " + where, may)

    def _powershell(self, args, low, stdin):
        """The code that PowerShell is given, as a layer of its own."""
        events, code, at = self.book.events, "", 0
        while at < len(args):
            flag = low[at][1:] if low[at][:1] in ("-", "/") else ""
            if not flag:
                code = " ".join(args[at:])
                break
            if flag in ("e", "ec") or len(flag) > 1 and "encodedcommand".startswith(flag):
                try:
                    code = base64.b64decode("".join(args[at + 1:at + 2]), validate=True).decode("utf-16le")
                    self.book.note("It gives PowerShell a command as encoded text.")
                except (ValueError, UnicodeError):
                    pass
                break
            if "command".startswith(flag):
                code = " ".join(args[at + 1:])
                break
            if "file".startswith(flag):
                if self._own(" ".join(args[at + 1:at + 2])):
                    self._whole("script.ps1", "powershell")
                break
            at += 2 if flag in ("ex", "ep", "w", "v", "if", "of", "wd", "psconsolefile") or any(
                name.startswith(flag) for name in ("executionpolicy", "windowstyle", "version", "inputformat", "outputformat",
                                                   "workingdirectory", "configurationname")) else 1
        if code in ("", "-") and stdin:
            code = bytes(stdin[:MAX_ONE_FILE]).decode("cp1252", "replace")
        if not code.strip():
            return
        for variable, value in list(self.names.items()):
            events.variable(variable, value)
        events.layer("command.ps1", code.encode("utf-8", "replace"), "PowerShell command that the script starts", "powershell")
        if re.search(r"(?i)-verb\s+['\"]?runas", code):
            self.book.note(ELEVATES)
        self._variables(code, set())
        held = (name for name, value in self.names.items() if self.book.path.casefold() in value.casefold())
        reads = re.search(r"(?i)\b(?:get-content|gc|cat|type|select-string|readalltext|readalllines|readallbytes|readlines|openread)\b"
                          r"|\$\{[a-z]:", code)
        if reads and self._own(code) or reads and any(re.search(rf"(?i)env:{re.escape(name)}\b", code) for name in held):
            self.book.note("A PowerShell command reads code out of the batch file itself.")
            self._whole("script.ps1", "powershell")
            text = _script_string(self.book.data[:MAX_DATA])
            split = re.search(r"""(?i)-split\s*\(?\s*['"]([^'"]{2,80})['"]""", code)
            index = re.search(r"\[\s*(-1|\d)\s*\]", code)
            if split and index:
                try:
                    part = re.split(split[1], text, flags=re.I)[int(index[1])]
                except (re.error, IndexError):
                    return
                events.layer("part.ps1", part.encode("utf-8", "replace"), "part of the file that PowerShell runs", "powershell")

    def _variables(self, code, seen):
        """A variable can hold the code itself. PowerShell takes it from the environment that the script gives it."""
        for match in re.finditer(r"""(?i)\$\{?env:(\w+)|GetEnvironmentVariable\(\s*['"](\w+)['"]""", code):
            key = (match[1] or match[2]).casefold()
            value = self.names.get(key, "")
            if key in seen or key in ENV or len(value) < 40 or len(seen) >= 8 or self.book.path.casefold() in value.casefold():
                continue
            seen.add(key)
            if "frombase64string" in code.casefold() and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value):
                try:
                    value = base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")
                except (ValueError, UnicodeError):
                    pass
            runs = re.search(r"(?i)\b(?:iex|invoke-expression)\b|scriptblock\]?::|\.invoke\(", code)
            self.book.events.layer("variable.ps1" if runs else "variable.txt", value.encode("utf-8", "replace"),
                                   f"what the variable {match[1] or match[2]} holds, which PowerShell reads",
                                   "powershell" if runs else None)
            self._variables(value, seen)

    def _host(self, tool, args, low, line, urls, may):
        book, events = self.book, self.book.events
        tail = re.match(r'\s*(?:"[^"]*"|\S+)\s*(.*)', line, re.S)[1].strip()
        if tail[:1] == '"' and tail[-1:] == '"' and re.match(r"(?i)(?:vbscript|javascript):", tail[1:]):
            tail = tail[1:-1]
        inline = (re.search(r'(?i)(javascript):.*?RunHTMLApplication\s*"?\s*;(.*)', tail, re.S) if tool == "rundll32" else
                  re.match(r"(?i)(vbscript|javascript):(.*)", tail, re.S))
        if inline:
            kind = "vbscript" if inline[1].lower() == "vbscript" else "javascript"
            events.layer("inline" + (".vbs" if kind == "vbscript" else ".js"), inline[2].encode("utf-8", "replace"),
                         f"code on the line of {tool}", kind)
            if re.search(r"(?i)\brunas\b", inline[2]):
                self.book.note(ELEVATES)
            return
        if urls:
            if tool == "msiexec":
                book.action("download", _shown(urls[0]), may)
            else:
                book.action("unknown-code", _shown(urls[0]), may)
            return
        if tool in ("mshta", "wscript", "cscript") and self._own(" ".join(args)):
            engine = next((arg[4:] for arg in low if arg.startswith("//e:")), "")
            text = _script_string(self.book.data[:MAX_DATA]).casefold()
            if engine.startswith(("j", "ecma")) or not engine and "@if (@" in text:
                self._whole("script.js", "javascript", _without_batch(_script_string(self.book.data[:MAX_DATA])))
            else:
                self._whole("script.hta" if tool == "mshta" else "script.vbs" if engine else "script.wsf", "vbscript")

    def _whole(self, name, form, text=None):
        data = self.book.data[:MAX_DATA] if text is None else text.encode("utf-8", "replace")
        self.book.events.layer(name, data, "the same file, read as another language", form)


def _without_batch(text):
    """A file that is JScript and batch at once, as JScript reads it: conditional compilation skips the batch part."""
    return re.sub(r"(?s)@if\s*\(.*?@end\b", "", text, count=1)


def _polyglot(reader, text):
    """The part that cmd.exe runs of a file that is another language as well."""
    head = text[:2000]
    if re.match(r"\s*<#", head) and (end := re.search(r"(?m)^\s*#>", text)):
        reader._whole("script.ps1", "powershell")
        return text[:end.start()], "PowerShell"
    if re.match(r"\s*@if\s*\(", head, re.I) and (end := re.search(r"(?m)^\s*(?:\*/|@end\b)", text)):
        reader._whole("script.js", "javascript", _without_batch(text))
        return text[:end.start()], "JScript"
    if re.match(r"\s*<!--", head) and (end := re.search(r"-->", text)):
        rest = text[end.end():]
        name = "script.wsf" if re.search(r"(?i)<(?:job|package)\b", rest) else "script.hta"
        if re.search(r"(?i)<(?:job|package|script|hta:|html)\b", rest):
            reader._whole(name, "vbscript")
            return text[:end.start()], "a Windows script page"
    return text, ""


def _blocks(book, text):
    """Encoded blocks that stand in the file, in comments or behind the end of the batch part."""
    block, mark = [], None

    def close():
        joined = "".join(block)
        del block[:]
        if len(joined) < 40:
            return
        try:
            data = base64.b64decode(joined + "=" * (-len(joined) % 4), validate=True)
            if data[:3] == b"\x1f\x8b\x08":
                data = gzip.GzipFile(fileobj=__import__("io").BytesIO(data)).read(MAX_ONE_FILE)
        except (ValueError, OSError, EOFError):
            return
        form = None
        if not data.startswith(BINARY):
            wide = data[1::2].count(0) > len(data) // 3
            try:
                plain = data.decode("utf-16le" if wide else "utf-8-sig").removeprefix("\ufeff")
            except UnicodeError:
                return
            if not plain.replace("\r", "").replace("\n", "").replace("\t", "").isprintable():
                return
            if re.search(r"\$\w+\s*=|\b(?:Write-|Get-|Set-|New-|Invoke-|Start-|IEX\b)|\[\w+(?:\.\w+)*\]::", plain, re.I):
                form, data = "powershell", plain.encode("utf-8")
        book.note("The file carries an encoded block that Peelback decoded.")
        book.events.layer("block.ps1" if form else "block.bin", data, "encoded block inside the batch file", form)

    lines = text.split("\n")[:MAX_LINES]
    for line in lines:
        if mark_of := next((mark_of for mark_of in book.marks if line.startswith(mark_of)), ""):
            line = line[len(mark_of):]
        found = BASE64_LINE.fullmatch(line)
        if found and block and found[1].casefold() == mark:
            block.append(found[2])
            continue
        close()
        if found and len(found[2]) >= 40:
            mark = found[1].casefold()
            block.append(found[2])
    close()


def _readable(book):
    """The statements as cmd.exe saw them, without the lines that only held pieces of other lines."""
    if not book.disguised or not book.parts:
        return ""
    lines = []
    for index, (before, part) in enumerate(book.parts):
        forms = book.forms.get(index, ())
        text = next(iter(forms)) if len(forms) == 1 else part
        text = BATCH_CARET.sub(lambda m: m[1] or (m[2] if m[2] and m[2] not in "&|<>^()%!\"\n" else m[0]), text).strip()
        lines.append((before, text))
    assignment = re.compile(r"""(?i)@?\s*(?:call\s+)?set\s+(?!/p)(?:/a\s+)?"?([^=\s"%!^&|<>]+)\s*[-+*/]?=""")
    kept = [True] * len(lines)
    for _ in range(8):
        rest = "\n".join(text for index, (_, text) in enumerate(lines) if kept[index])
        used = {name.casefold() for name in re.findall(r"[%!]([^%!:=\n]+)(?=[%!]|:[~\w*])", rest)}
        used |= {name.casefold() for name in re.findall(r"(?i)\b(?:defined\s+|env:)([^\s)\"']+)", rest)}
        for match in re.finditer(r"(?im)\bset\s+/a\s+(.*)", rest):
            used |= {name.casefold() for name in re.findall(r"[=+\-*/%&|^(]\s*([A-Za-z_]\w*)", match[1])}
        changed = False
        for index, (_, text) in enumerate(lines):
            found = assignment.match(text)
            if kept[index] and found and (name := found[1].casefold()) not in used and name not in ENV:
                kept[index], changed = False, True
        if not changed:
            break
    result, lead = "", None
    for index, (before, text) in enumerate(lines):
        if not kept[index]:
            if before == "\n" or not before:
                lead = before
            continue
        if lead is not None:
            before, lead = lead, None
        if result:
            result += "\n" if before in ("", "\n") else f" {before} "
        result += text
    return result + "\n"


def _data_tail(script):
    """Where the commands end in a file that carries data which is not text behind them."""
    found = BINARY_LINE.search(script)
    if not found:
        return None
    rest = script[found.start():found.start() + 65536]
    if len(rest) < 512 or len(re.findall(CONTROL, rest)) < len(rest) // 50:
        return None
    last = None
    for last in LAST_STEP.finditer(script, max(0, found.start() - 4096), found.start()):
        pass
    return last.end() if last else found.start()


def analyze(data, name, events, deadline):
    data = data[:MAX_DATA]
    name = ntpath.basename(name.replace("/", "\\")) or "script.bat"
    name = re.sub(r'[<>:"|?*%!^&\x00-\x1f]', "_", name)
    if ntpath.splitext(name)[1].lower() not in (".bat", ".cmd"):
        name += ".bat"
    path = f"{USER_HOME}\\Desktop\\{name}"
    script = data
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        if b"\0" in data[2:200]:
            script = data.decode("utf-16", "replace").encode("utf-8")
        else:
            script = data[2:]
            events.note("Two bytes in front make editors show the file as nonsense. cmd.exe reads past them.")
    appended = APPENDED.search(script)
    end = appended.start(1) if appended else _data_tail(script)
    if end is not None:
        events.layer("appended.bin", script[end:], "data behind the batch file", None)
        events.note("Behind the commands the file carries data that is not text.")
        script = script[:end]
    text = _script_string(script)
    book = _Book(events, deadline - 2, path, data, text)
    world = World(book.expand, book.exists, directory=lambda folder: True if folder.casefold() in FOLDERS else None,
                  read=book.read)
    world.book, world.work = book, 64 << 20
    reader = _Reader(world, path, (), ntpath.dirname(path))
    context = getattr(events, "context", {})  # What the script that starts this one left for it.
    reader.names.update({key.casefold(): value for key, value in context.get("environment", {}).items()})
    reader.cwd = context.get("folder") or reader.cwd
    given = {full.casefold(): (full, content) for full, content in context.get("files", {}).items() if full.casefold() != path.casefold()}
    book.files.update(given)
    events.place(path, reader.cwd)
    if len(text) > 200 and sum(char > "\u2e80" for char in text[:400]) > 200:
        events.note("The file holds characters that cmd.exe cannot run, so it may be damaged or no batch file.")
    code, other = _polyglot(reader, text)
    if other:
        events.note(f"The file is a batch file and {other} at the same time.")
    try:
        _run(book, reader, script, code, path)
    except _Stop:
        events.note("Reading this script took too long and was stopped, so this list can be incomplete.")
    finally:
        for variable, value in list(reader.names.items()):
            events.variable(variable, value)
        for key, item in given.items():  # What was there before is not written by this script.
            if book.files.get(key) == item:
                del book.files[key]
        _finish(book, text)


def _run(book, reader, raw, code, path):
    for _ in reader.batch_source(raw[:MAX_DATA], code, f'"{path}"'):
        pass
    # The copy that the script starts has its variables, and often takes another way because of one of them.
    names = book.restart or {}
    argument = book.passed or book.marker or ""
    if argument or any(name in book.asked and name not in ENV for name in names):
        book.parts = None
        copy = reader.__class__(reader.world, path, (), ntpath.dirname(path))
        copy.names.update(names)
        for _ in copy.batch_source(raw[:MAX_DATA], code, f'"{path}" {argument}'):
            pass
        reader = copy
    parts, labels = book.parts, book.labels
    if not parts:
        return
    # What no GOTO with a fixed name reaches, as the entries of a menu, still is in the file.
    book.again, book.before = True, set(book.files)
    book.wrote = set(book.wrote)
    for label, at in sorted(labels.items(), key=lambda item: item[1]):
        block = [part for _, part in parts[at + 1:at + 6] if not part.startswith(":")][:3]
        if not block or all(part in book.seen for part in block) or re.match(r"-----|[A-Za-z0-9+/=]{24,}$", block[0]):
            continue
        reader.aside(None, parts, labels, 0, at + 1)
    if reader.world.cuts:
        book.note("Peelback did not follow every line of this script, so this list can be incomplete.")


def _finish(book, text):
    events = book.events
    for full, data in book.files.values():
        ending = ntpath.splitext(full)[1].lower()
        form = ENDINGS.get(ending)
        if data and data.strip() and (form or ending in (".reg", ".inf") or data.startswith(BINARY)):
            events.layer(ntpath.basename(full), data, "file that the script writes",
                         None if data.startswith(BINARY) else form, path=full)
    _blocks(book, text)
    if book.disguised:
        book.note("The commands are disguised. Peelback put the variables back in and left out the noise.")
    result = _readable(book)
    if result:
        events.readable("readable.bat", result.encode("utf-8", "replace"))
