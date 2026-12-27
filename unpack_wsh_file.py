"""VBScript files and the files that hold scripts for Windows (.vbs, .vbe, .wsf, .hta, .sct) as an input of their own.

The reader that follows loader launches (unpack_wsh) runs the script. Here each thing it does becomes an action with its
values, code and commands for other languages become layers, and the script is written out again without its disguise.
"""

import ntpath
import re
from subprocess import list2cmdline
import time

from unpack_batch import CMD_RUNS, _cmd_body
from unpack_powershell import _powershell_code
from unpack_shell import MAX_FILE, Shell, World
from unpack_source import language_of
from unpack_start import POWERSHELL_RUNS, split_command_line
from unpack_wsh import MAX_WARPS, MISSING, UNKNOWN, Obj, Runner, Scope, Signal, _Unknown, decode64, elements_of
from unpack_wsh_syntax import ENCODED_START, MAX_SOURCE, Parser, Tokens, _Bad, decode_script, open_tags, page_parts, wsf_jobs

MAX_DATA = 32 << 20  # Bytes of the script that are read. Junk comments can be large and cost little.
MAX_PRETTY = 1 << 20  # Characters of code that the readable version takes apart.
MAX_TURNS = 3_000_000  # Statements and loop turns. The deadline ends a slow script earlier.
MAX_FOLLOWED = 6  # Scripts that the script writes or passes to another program and that are run here too.
# Folders that are not the same on every PC stand under a mark, so that paths stay whole and reports name the variable.
MARK = "\u00a4"
FOLDERS = ("temp", "tmp", "appdata", "localappdata", "userprofile", "programdata", "programfiles", "programfiles(x86)",
           "windir", "systemroot", "public", "allusersprofile", "comspec")
HERE = "C:\\" + MARK + "HERE"
FOLDER = re.compile("C:\\\\" + MARK + r"([A-Z()0-9]+)")
NAMES = {"wscript.shell": "WScript.Shell", "shell.application": "Shell.Application",
         "scripting.filesystemobject": "Scripting.FileSystemObject", "adodb.stream": "ADODB.Stream",
         "msxml2.xmlhttp": "MSXML2.XMLHTTP", "microsoft.xmlhttp": "Microsoft.XMLHTTP",
         "msxml2.serverxmlhttp": "MSXML2.ServerXMLHTTP", "winhttp.winhttprequest": "WinHttp.WinHttpRequest",
         "msxml2.domdocument": "MSXML2.DOMDocument", "microsoft.xmldom": "Microsoft.XMLDOM",
         "wscript.network": "WScript.Network", "schedule.service": "Schedule.Service",
         "outlook.application": "Outlook.Application", "cdo.message": "CDO.Message", "excel.application": "Excel.Application",
         "word.application": "Word.Application", "internetexplorer.application": "InternetExplorer.Application",
         "scripting.dictionary": "Scripting.Dictionary"}
MORE_CLASSES = {"outlook.application": "outlook", "cdo.message": "mail", "excel.application": "office",
                "word.application": "office", "internetexplorer.application": "browser"}
METHODS = {"run": "Run", "exec": "Exec", "regwrite": "RegWrite", "regread": "RegRead", "regdelete": "RegDelete",
           "sendkeys": "SendKeys", "copyfile": "CopyFile", "movefile": "MoveFile", "deletefile": "DeleteFile",
           "copyfolder": "CopyFolder", "movefolder": "MoveFolder", "deletefolder": "DeleteFolder"}
# Constants that <reference> in a .wsf brings in, or that scripts expect from ADODB and Scripting.
CONSTANTS = {"adtypebinary": 1, "adtypetext": 2, "adsavecreatenotexist": 1, "adsavecreateoverwrite": 2,
             "adreadall": -1, "adreadline": -2, "forreading": 1, "forwriting": 2, "forappending": 8,
             "tristatetrue": -1, "tristatefalse": 0}
ABOUT = {
    "hta": "An HTA is a web page that Windows runs as a program (mshta.exe), with all the rights of the user.",
    "wsf": "A Windows Script File is an XML file with one or more jobs of VBScript and JScript, run by Windows Script Host.",
    "sct": "A scriptlet is an XML file that makes scripts into a COM component. Windows can load it from a web address.",
}
SCRIPT_ENDINGS = (".vbs", ".vbe", ".wsf", ".js", ".jse")
COMMENT_LINE = re.compile(r"(?im)^[ \t:]*(?:'|rem(?![\w.(=]))[^\n]*(?:\n|\Z)")
NUL_LINE = re.compile(r"(?m)^[^\n\x00]*\x00[^\n]*$")
VARIABLE = re.compile(r"%([\w.]+)%|!([\w.]+)!|\$env:(\w+)", re.I)
UNNAMED_POWERSHELL = re.compile(r'(?i)^"?[^"\s]*\u2039unknown\u203a[^"\s]*"?'
                                r'(?=\s+(?:.*\s)?-(?:NoProfile|EncodedCommand|ExecutionPolicy|NonInteractive)\b)')


class Hole(str):
    """Text in which a part is not known. No comparison or calculation with it can be told."""


class Reply(Hole):
    """What a server answered to a request."""

    def __new__(cls, url):
        made = super().__new__(cls, f"\u2039answer from {url}\u203a")
        made.url = url
        return made


GAP = Hole("\u2039unknown\u203a")


def shown(text):
    """A value for the report, with the names of the folders that the marks stand for."""
    text = re.sub("(?:\u2039unknown\u203a){2,}", "\u2039unknown\u203a", str(text))
    if MARK not in text:
        return text
    text = FOLDER.sub(lambda m: "\u2039folder of the script\u203a" if m[1] == "HERE" else f"%{m[1]}%", text)
    for word in ("USERNAME", "COMPUTERNAME", "USERDOMAIN"):
        text = text.replace(MARK + word, f"%{word}%")
    return text.replace(MARK + ":", "\u2039drive\u203a:")


class Files(Shell):
    """The files of the computer as far as the script makes them. Every change becomes an action."""

    def __init__(self, name, data, events):
        super().__init__(World(), path=HERE + "\\" + name, cwd=HERE)
        self.name, self.events = name, events
        self.files = {self.path.casefold(): (self.path, data)}
        self.made, self.gone, self.appending = set(), set(), set()
        self.reread = False  # Whether the script reads its own file.
        self.replies = {}  # Files by path that hold what a server answered.
        self.doubt = lambda: False

    def variable(self, name):
        low = name.casefold()
        if low not in self.names and low in FOLDERS:
            return "C:\\" + MARK + low.upper()
        return super().variable(name)

    def say(self, kind, detail, doubtful=False):
        own = shown(self.path)
        detail = shown(detail).replace(own, self.name)
        self.events.action(kind, detail, doubtful or self.doubt())

    def resolve(self, path):
        path = path.strip('"').replace("/", "\\")
        if not path or path.startswith(("\\\\", "%", "\u2039")) or ntpath.splitdrive(path)[0]:
            return ntpath.normpath(path) if path else path
        return ntpath.normpath(ntpath.join(self.cwd or HERE, path))

    def location(self, path, doubtful, push=False, pop=False):
        if isinstance(path, str) and path != "$unknown" and not doubtful:
            self.cwd = self.resolve(path)

    def exists(self, path, directory=False):
        if not isinstance(path, str):
            return None
        key = self.resolve(path).casefold()
        if key in self.gone:
            return False
        return True if key in (self.made if directory else self.files) else None

    def read_file(self, path):
        self.reread |= isinstance(path, str) and self.resolve(path).casefold() == self.path.casefold()
        found = self.files.get(self.resolve(path).casefold()) if isinstance(path, str) else None
        return found and found[1]

    def write_file(self, path, chunks, doubtful, append=False):
        parts, size, whole = [], 0, True
        for chunk in chunks:
            if chunk is None:
                whole = False
                break
            size += len(chunk)
            if size > MAX_FILE:
                whole = False
                break
            parts.append(bytes(chunk))
        if not isinstance(path, str) or not path.strip('"'):
            self.say("write", "a file whose name Peelback cannot tell", doubtful)
            return True
        path = self.resolve(path)
        key = path.casefold()
        url = self.replies.pop(key, None)
        data = b"".join(parts) if whole and not url else None
        self.gone.discard(key)
        if len(self.files) < 200:
            self.files[key] = path, data
        if url:
            self.say("download", f"{url} to {path}", doubtful)
        self.say("append" if key in self.appending else "write", path, doubtful)
        if "\\start menu\\programs\\startup\\" in key:
            self.say("persist", f"{path} in the Startup folder", doubtful)
        return True

    def mkdir(self, path, doubtful, force=False):
        if isinstance(path, str):
            self.made.add(self.resolve(path).casefold())
        return None

    def change_files(self, verb, paths, doubtful, **options):
        if not all(isinstance(path, str) for path in paths):
            self.say("delete" if verb == "delete" else "copy", "a file whose name Peelback cannot tell", doubtful)
            return None
        if verb == "delete":
            for path in paths:
                path = self.resolve(path)
                self.say("delete", path, doubtful)
                if not doubtful and not self.doubt():
                    self.files.pop(path.casefold(), None)
                    self.gone.add(path.casefold())
            return None
        source, target = self.resolve(paths[0]), self.resolve(paths[-1])
        if paths[-1].endswith(("\\", "/")) or target.casefold() in self.made:
            target = ntpath.join(target, ntpath.basename(source))
        self.say("copy", f"{source} to {target}", doubtful)
        found = self.files.get(source.casefold())
        if found and len(self.files) < 200:
            self.files[target.casefold()] = target, found[1]
            self.gone.discard(target.casefold())
        if "\\start menu\\programs\\startup\\" in target.casefold():
            self.say("persist", f"{target} in the Startup folder", doubtful)
        return None


class Reporter(Runner):
    """Runs the script and writes down what it does."""

    def __init__(self, files, events, deadline, report, **options):
        super().__init__(files, **options)
        self.events, self.deadline, self.report = events, deadline, report
        self.left = self.world.turns = MAX_TURNS
        self.ticks = 0
        files.doubt = self.doubtful
        self.other = None
        self.handed = False

    def step(self, size=1):
        self.ticks += 1
        if not self.ticks % 1024 and time.monotonic() > self.deadline:
            self.report.late = True
            raise Signal("cut")
        super().step(size)

    def say(self, kind, detail):
        self.shell.say(kind, detail)

    def note(self, text):
        self.events.note(shown(text))

    # Names that both languages of a page or job share

    def find(self, name, scope):
        found = super().find(name, scope)
        if found or scope is None:
            return found
        other = self.scopes["js" if scope.vbs else "vbs"]
        for key in other.vars:
            if isinstance(key, str) and key.casefold() == name.casefold():
                return _Alias(other, name, key)
        return None

    # Values that are partly known

    def concatenate(self, a, b):
        result = super().concatenate(a, b)
        return Hole(result) if isinstance(a, Hole) or isinstance(b, Hole) else result

    def operate(self, operator, a, b, vbs):
        if vbs and operator == "+":  # Empty and a text give the text.
            if a is None and isinstance(b, str):
                return b
            if b is None and isinstance(a, str):
                return a
        if operator == "&" and vbs or operator == "+" and (isinstance(a, str) or isinstance(b, str)):
            if a is UNKNOWN and b is not UNKNOWN:
                a = GAP
            elif b is UNKNOWN and a is not UNKNOWN:
                b = GAP
        elif operator in ("=", "==", "===", "<>", "!=", "!==", "<", ">", "<=", ">=") and (isinstance(a, Hole) or isinstance(b, Hole)):
            raise _Unknown
        return super().operate(operator, a, b, vbs)

    # Code that code runs

    def parse(self, code, kind, scope=None, hoist=True):
        statements, parser = super().parse(code, kind, scope, hoist)
        if parser.failed and not (kind == "js" and self.handed and len(code) > 200):  # The JavaScript engine reads those.
            self.note("Peelback could not read some statements as script code, so this list can be incomplete.")
        return statements, parser

    def builtin(self, name, values, scope):
        if scope.vbs:
            if name in ("execute", "executeglobal"):
                code = values[0] if values else UNKNOWN
                known = len(re.sub("\u2039[^\u203a]*\u203a", "", str(code)))
                if isinstance(code, Hole) and not isinstance(code, Reply) and known < len(code) // 2:
                    self.say("unknown-code", "a text that Peelback cannot tell, in: " + self.line[:200])
                    self.report.opaque = True
                    return UNKNOWN
                if isinstance(code, str) and not isinstance(code, Reply):
                    self.report.executed(self.line, str(code))
                    if len(code) > 120:  # Less is a lookup or a call, not a layer of its own.
                        self.events.layer(f"executed-{len(self.report.codes)}.vbs", shown(code).encode("utf-8", "replace"),
                                          "code that the program makes", "vbscript", self.evals)
            if name == "msgbox":
                if values and isinstance(values[0], str):
                    self.events.printed("message box: " + shown(values[0]))
                return UNKNOWN
            if name == "inputbox":
                return Hole("\u2039typed text\u203a")
            if name == "getobject" and values and isinstance(values[0], str) and values[0].casefold().startswith("script:"):
                self.say("unknown-code", "the answer from the web: " + values[0][7:])
                return UNKNOWN
            if name not in ("execute", "executeglobal", "eval", "createobject", "getobject", "getref") and any(
                    isinstance(value, Hole) for value in values):
                if name in ("replace", "trim", "ltrim", "rtrim", "lcase", "ucase", "cstr"):
                    result = yield from super().builtin(name, values, scope)
                    return Hole(result) if isinstance(result, str) else UNKNOWN
                return UNKNOWN
        return (yield from super().builtin(name, values, scope))

    def evaluate(self, code, kind, scope):
        if isinstance(code, Reply):
            self.say("unknown-code", "the answer from the web: " + code.url)
            self.report.opaque = True
            return UNKNOWN
        if not isinstance(code, str):
            self.say("unknown-code", "a text that Peelback cannot tell, in: " + self.line[:200])
            self.report.opaque = True
            return UNKNOWN
        if kind == "js" and len(code) > 20 and not isinstance(code, Hole):
            self.events.layer(f"executed-{self.evals + 1}.js", shown(code).encode("utf-8", "replace"), "code that the program makes",
                              "javascript")
        return (yield from super().evaluate(code, kind, scope))

    def call(self, function, nodes, scope, this=None, values=None):
        if values is None:
            values = yield from self.arguments(nodes, scope)
        result = yield from super().call(function, nodes, scope, this, values)
        if function.vbs and nodes is not None and this is None:
            self.report.returned(function, values, result)
        return result

    def loop(self, node, scope):
        if grown := _waited(node):  # Waiting for the clock while a text grows: what counts is that the text is long then.
            for statement in grown:
                yield from self.execute(statement, scope)
            return
        quit_before = "quit" in self.maybe
        yield from super().loop(node, scope)
        test = node[3]
        if not quit_before and "quit" in self.maybe and (not test or test[0] == "lit" and test[1]) and self.sleeps > MAX_WARPS:
            self.note("It repeats a part for ever, with pauses between the turns.")

    def too_long(self, node, scope, started):
        found = super().too_long(node, scope, started)
        if found:
            if node[0] == "loop" and (not node[3] or node[3][0] == "lit" and node[3][1]):
                self.maybe.add("quit")  # What follows a loop without end may never run.
            self.report.long = True
            self.note("A loop runs longer than Peelback follows it, so this list can be incomplete.")
        return found

    def each(self, node, scope):
        items = yield from self.value(node[3], scope)
        if isinstance(items, Obj) and items.kind in ("wmiset", "drives", "listing"):
            if items.kind == "wmiset":
                row = Obj("wmirow", items.name, query=items.props["query"])
            elif items.kind == "drives":
                row = Obj("drive", "drive")
            else:
                row = Obj("file", path=ntpath.join(items.props["path"], "\u2039file\u203a"))
            yield from self.store(node[2], row, scope)
            if items.kind == "wmiset" and "win32_service" in str(row.props["query"]).casefold() + str(row.name).casefold():
                yield from self.body(node[4], scope, repeat=True)  # There always are services.
            else:
                yield from self.either(scope, self.body(node[4], scope), iter(()))
            return
        yield from super().each((*node[:3], ("lit", items), *node[4:]), scope)

    # Objects

    def create(self, name):
        if not isinstance(name, str):
            return UNKNOWN
        key = re.sub(r"(\.\d+)+$", "", name.strip().casefold())
        self.events.used(NAMES.get(key, name.strip()))
        if key in MORE_CLASSES:
            return Obj(MORE_CLASSES[key], key, **{"@fields": {}, "@files": []})
        return super().create(name)

    def moniker(self, name, second=None):
        if isinstance(name, str) and name.casefold().startswith("winmgmts:"):
            self.events.used("WMI")
            if "securitycenter" in name.casefold():
                self.note("It asks Windows which security programs are installed.")
        return super().moniker(name, second)

    def method(self, owner, name, values, scope, node=None):
        if isinstance(owner, Obj) and owner.name in NAMES and name.casefold() in METHODS:
            self.events.used(f"{NAMES[owner.name]}.{METHODS[name.casefold()]}")
        return (yield from super().method(owner, name, values, scope, node))

    def get(self, owner, name, scope, node):
        low = name.casefold()
        if isinstance(owner, Obj):
            kind = owner.kind
            if kind == "http" and low in ("responsebody", "responsetext", "responsestream", "responsexml"):
                return Reply(owner.props.get("url", GAP))
            if kind == "network" and low in ("username", "computername", "userdomain"):
                return Hole(MARK + low.upper())
            if kind == "fso" and low == "drives":
                return Obj("drives")
            if kind == "drive":
                if low in ("path", "driveletter", "rootfolder"):
                    return MARK + (":" if low == "path" else "" if low == "driveletter" else ":\\")
                return UNKNOWN
            if kind == "folder" and low in ("files", "subfolders") and isinstance(owner.props.get("path"), str):
                return Obj("listing", path=owner.props["path"])
            if kind == "wmirow" and low not in ("terminate", "delete_", "delete"):
                if low == "displayname" and "win32_service" in str(owner.props.get("query", "")).casefold() + owner.name.casefold():
                    return "Windows Update"  # Every Windows has it, and scripts take letters from such names.
                return Hole(f"\u2039{owner.name} {name}\u203a")
            if kind == "exec" and low in ("stdout", "stderr"):
                return Obj("exec", output=True, command=owner.props.get("command", ""))
            if kind in ("outlook", "mail", "office", "browser") and low not in owner.props:
                return (yield from self.method(owner, name, [], scope, node))
        return (yield from super().get(owner, name, scope, node))

    def set_element(self, owner, keys, value):
        if isinstance(owner, Obj) and owner.kind == "mail" and keys and isinstance(keys[0], str):
            owner.props["@fields"][keys[0].casefold()] = value  # Configuration.Fields of a mail.
            return
        super().set_element(owner, keys, value)

    def set_property(self, owner, name, value, scope):
        if isinstance(owner, Obj) and owner.kind in ("outlook", "mail"):
            owner.props["@fields"][name.casefold()] = value
            return
        yield from super().set_property(owner, name, value, scope)

    # What the script asks of Windows

    def on_wscript(self, owner, name, values, scope):
        if name == "echo":
            if values and all(isinstance(value, str) for value in values):
                self.events.printed(shown(" ".join(values)))
            return None
        if name == "sleep" and values and isinstance(values[0], int):
            self.report.asleep += max(values[0], 0)
        return (yield from super().on_wscript(owner, name, values, scope))

    def on_wsh(self, owner, name, values, scope):
        first = values[0] if values else UNKNOWN
        if name == "popup":
            if isinstance(first, str):
                self.events.printed("message box: " + shown(first))
            return UNKNOWN
        if name == "sendkeys":
            self.say("input", f"keys {first!s}" if isinstance(first, str) else "keys")
            return None
        if name == "run" or name == "exec":
            made = yield from super().on_wsh(owner, name, values, scope)
            if name == "exec":
                made.props["command"] = first if isinstance(first, str) else GAP
            return made
        return (yield from super().on_wsh(owner, name, values, scope))

    def on_exec(self, owner, name, values, scope):
        command = str(owner.props.get("command", ""))
        if name in ("stdout", "stderr", "stdin"):
            return Obj("exec", command=command)
        if name in ("readall", "readline", "read"):
            # A host name whose last part has digits cannot exist, so what ping answers is known. Scripts take letters from it.
            if host := re.fullmatch(r'(?i)\s*ping(?:\.exe)?\s+(?:-\w\s+\d+\s+)*([\w.-]*\.\w*\d\w*[a-z]\w*)\s*', command):
                return f"Ping request could not find host {host[1]}. Please check the name and try again.\r\n"
            return Hole("\u2039output of a program\u203a")
        return (yield from super().on_exec(owner, name, values, scope))

    def registry_method(self, name, key, value_name, value=UNKNOWN, kind=None):
        full = f"{key}\\{value_name}" if value_name else key + "\\"
        if name == "regread":
            self.say("checks", "registry value " + full)
            found = self.registry.get((key.casefold(), value_name.casefold()), UNKNOWN)
            return Hole(f"\u2039registry {full}\u203a") if found is UNKNOWN else found
        if name == "regdelete":
            self.say("registry", "delete " + full)
        else:
            self.say("registry", f"{full} = {value if isinstance(value, (str, int)) else GAP}")
            self.registry[key.casefold(), value_name.casefold()] = value
        return None
        yield

    def scheduled(self, name, command, arguments=""):
        yield from self.flush()
        command = command.strip('"') if isinstance(command, str) else GAP
        run = f'"{command}"' if " " in command else command
        if isinstance(arguments, str) and arguments:
            run += " " + arguments
        self.say("persist", list2cmdline(["schtasks", "/create", "/tn", name if isinstance(name, str) else GAP, "/tr", run]))

    def on_network(self, owner, name, values, scope):
        if name in ("mapnetworkdrive", "addwindowsprinterconnection", "addprinterconnection"):
            self.say("connect", " ".join(str(value) for value in values[:2] if isinstance(value, str) and value) or GAP)
            return None
        if name in ("enumnetworkdrives", "enumprinterconnections"):
            return UNKNOWN
        return MISSING
        yield

    def on_shellapp(self, owner, name, values, scope):
        if name == "shellexecute" and len(values) > 3 and values[3] == "runas":
            self.note("It asks Windows to run a program as administrator.")
        return (yield from super().on_shellapp(owner, name, values, scope))

    def copy_here(self, source, target, scope):
        if isinstance(source, Obj) and isinstance(source.props.get("path"), str):
            where = source.props["path"]
            self.say("copy", f"the contents of {where} to {target if isinstance(target, str) else GAP}")
        yield from super().copy_here(source, target, scope)

    def on_shortcut(self, owner, name, values, scope):
        if name != "save":
            return MISSING
        yield from self.flush()
        props = owner.props
        path, target = props.get("path", GAP), props.get("targetpath", GAP)
        command = " ".join(value for value in (target, props.get("arguments", "")) if isinstance(value, str) and value)
        startup = isinstance(path, str) and "\\start menu\\programs\\startup\\" in path.casefold()
        self.say("persist" if startup else "write", f"{path} (shortcut that starts {command or GAP})")
        return None

    def on_http(self, owner, name, values, scope):
        props = owner.props
        if name == "open" and len(values) > 1:
            props["verb"] = values[0].upper() if isinstance(values[0], str) else "GET"
            props["url"] = values[1] if isinstance(values[1], str) else GAP
        elif name == "send":
            url = props.get("url", GAP)
            body = values[0] if values else None
            if isinstance(body, str) and body or isinstance(body, bytes):
                self.say("send", f"{url}: {body if isinstance(body, str) else f'{len(body)} bytes'}")
            else:
                self.say("send" if props.get("verb") in ("POST", "PUT") else "request", url)
        elif name == "setrequestheader" and len(values) > 1 and all(isinstance(value, str) for value in values[:2]):
            props.setdefault("headers", []).append(values[0])
        elif name in ("getresponseheader", "getallresponseheaders"):
            return Reply(props.get("url", GAP))
        return None
        yield

    def on_adodb(self, owner, name, values, scope):
        if name in ("write", "writetext") and values and isinstance(values[0], Reply):
            owner.props["reply"] = values[0].url
        elif name == "savetofile" and "reply" in owner.props and values and isinstance(values[0], str):
            self.shell.replies[self.shell.resolve(self.expand(values[0])).casefold()] = owner.props["reply"]
        return (yield from super().on_adodb(owner, name, values, scope))

    def on_textstream(self, owner, name, values, scope):
        if name in ("write", "writeline") and values:
            self.keep_text(owner.props["path"], values[0])
        if name in ("write", "writeline") and values and isinstance(values[0], Reply) and isinstance(owner.props["path"], str):
            self.shell.replies[owner.props["path"].casefold()] = values[0].url
        return (yield from super().on_textstream(owner, name, values, scope))

    def keep_text(self, path, value):
        """What is written under a condition that cannot be told is not the file for sure, but it is what the script holds."""
        if isinstance(path, str) and isinstance(value, str) and not isinstance(value, Hole) and self.report.room >= len(value):
            self.report.room -= len(value)
            parts = self.report.texts.setdefault(self.shell.resolve(path).casefold(), (self.shell.resolve(path), []))[1]
            if value not in parts:
                parts.append(value)

    def text_file(self, path, name, values, scope):
        if name == "opentextfile" and len(values) > 1 and values[1] == 8 and isinstance(path, str):
            self.shell.appending.add(self.shell.resolve(path).casefold())
        return super().text_file(path, name, values, scope)

    def on_wmi(self, owner, name, values, scope):
        if name in ("execquery", "instancesof") and values and isinstance(values[0], str):
            query = values[0]
            found = re.search(r"\bfrom\s+(\w+)", query, re.I)
            cls = found[1] if found else query
            self.say("checks", "WMI: " + query)
            if re.fullmatch(r"(?i)(?:antivirus|firewall|antispyware)product", cls):
                self.note("It asks Windows which security programs are installed.")
            return Obj("wmiset", cls, query=query)
        return (yield from super().on_wmi(owner, name, values, scope))

    def on_wmiset(self, owner, name, values, scope):
        if name == "count":
            return UNKNOWN
        return Obj("wmirow", owner.name, query=owner.props["query"]) if name in ("item", "itemindex", "") else MISSING
        yield

    def on_wmirow(self, owner, name, values, scope):
        query = owner.props["query"]
        named = re.search(r"(?i)\bname\s*(?:=|like)\s*'([^']*)'", query)
        if name == "terminate":
            self.say("end-process", named[1] if named else "processes that match: " + query)
        elif name in ("delete", "delete_"):
            self.say("delete", "what this query finds: " + query)
        return UNKNOWN
        yield

    def on_wmiclass(self, owner, name, values, scope):
        if name.startswith(("get", "enum")) and owner.name == "stdregprov":
            if len(values) > 1 and isinstance(values[1], str):
                self.say("checks", "registry key " + values[1])
            return UNKNOWN
        return (yield from super().on_wmiclass(owner, name, values, scope))

    def on_drives(self, owner, name, values, scope):
        return UNKNOWN
        yield

    # Mail, Office and the browser

    def on_outlook(self, owner, name, values, scope):
        if name == "createitem":
            return Obj("mail", owner.name, **{"@fields": {}, "@files": []})
        if name in ("getnamespace", "addresslists", "getdefaultfolder", "session"):
            self.say("contacts", "Outlook")
            return Obj("outlook", owner.name, **{"@fields": {}, "@files": []})
        return Obj("outlook", owner.name, **{"@fields": {}, "@files": []})
        yield

    def on_mail(self, owner, name, values, scope):
        fields, files = owner.props["@fields"], owner.props["@files"]
        first = values[0] if values else UNKNOWN
        if name in ("attachments", "recipients", "configuration", "fields"):
            return Obj("mail", name, **{"@fields": fields, "@files": files})
        if name in ("add", "addattachment"):
            if owner.name == "recipients":
                fields["to"] = first
            elif len(files) < 16:
                files.append(str(first) if isinstance(first, str) else GAP)
            return owner
        if name == "item" and values:
            return Obj("mail", str(first), **{"@fields": fields, "@files": files})
        if name == "send":
            words = [f"{word} {fields[key]}" for key, word in (("to", "to"), ("bcc", "hidden copies to"), ("subject", "subject"))
                     if isinstance(fields.get(key), str)]
            server = next((value for key, value in fields.items() if key.endswith("smtpserver")), None)
            if isinstance(server, str):
                words.append("through " + server)
            if files:
                words.append("with " + ", ".join(files))
            self.say("send-mail", "; ".join(words) or "a mail")
            return None
        if name in ("display", "update", "close", "save"):
            return None
        return owner
        yield

    def on_office(self, owner, name, values, scope):
        first = values[0] if values else UNKNOWN
        app = owner.name.partition(".")[0].title()
        if name in ("executeexcel4macro", "addfromstring") and isinstance(first, str):
            self.events.layer("macro.vba", shown(first).encode("utf-8", "replace"), "macro that the program gives " + app, None)
            self.say("inject", f"a macro into {app}")
            return UNKNOWN
        if name == "run" and isinstance(first, str):
            self.say("run", f"the macro {first} in {app}")
            return UNKNOWN
        if name in ("open", "openxml") and isinstance(first, str):
            self.say("download" if re.match(r"(?i)https?://", first) else "read", first)
        if name in ("saveas", "save") and isinstance(first, str):
            self.say("write", first)
        return Obj("office", owner.name, **{"@fields": {}, "@files": []})
        yield

    def on_browser(self, owner, name, values, scope):
        if name in ("navigate", "navigate2") and values and isinstance(values[0], str):
            self.say("navigate", values[0])
            return None
        return UNKNOWN
        yield

    # A whole script

    def set_constants(self):
        for name, value in CONSTANTS.items():
            self.scopes["vbs"].vars.setdefault(name, value)

    def follow(self, steps):
        """Run the script, and take what it starts as it comes."""
        try:
            for command, doubtful, _ in steps:
                self.ran(command, doubtful)
        except RecursionError:
            self.report.late = True

    def ran(self, command, doubtful):
        if command.startswith("$unknown "):
            self.say("run", "a command that Peelback cannot tell, in: " + command[9:209])
            return
        command = UNNAMED_POWERSHELL.sub("powershell.exe", command)  # The options name the program that the script hides.
        self.shell.say("run", command, doubtful)
        for variable, value in list(self.shell.names.items()):
            self.events.variable(variable, shown(value.replace(HERE, ".")) if isinstance(value, str) else value)
        self.report.commands(self, command, doubtful)


class _Alias:
    """A name of the other language of a page, which this one spells its own way."""

    def __init__(self, scope, name, key):
        self.vars = _Renamed(scope.vars, name, key)


class _Renamed(dict):
    def __init__(self, names, name, key):
        super().__init__({name: names[key]})
        self.names, self.name, self.key = names, name, key

    def __setitem__(self, name, value):
        super().__setitem__(name, value)
        self.names[self.key] = value


def _waited(node):
    """The body of a loop that only appends to texts until a time has come, with all its turns taken at once."""
    if not re.search(r"'(?:now|timer)'", repr(node[3])) or not node[5]:
        return None
    grown = []
    for statement in node[5]:
        kind, source, value = statement[:3]
        if not (kind == "expr" and value[0] == "assign" and value[2] == "=" and value[3][0] == "chain" and value[3][1] == value[1]):
            return None
        joined = value[3][2]
        if len(joined) != 1 or joined[0][0] not in ("&", "+") or joined[0][1][0] != "lit" or not isinstance(joined[0][1][1], str):
            return None
        longer = [(joined[0][0], ("lit", joined[0][1][1] * 32768))]
        grown.append((kind, source, ("assign", value[1], "=", ("chain", value[1], longer))))
    return grown


class Report:
    """What is shared between the runs of all parts of one script."""

    def __init__(self, files, events, deadline):
        self.shell, self.events, self.deadline = files, events, deadline
        self.codes, self.runs = [], {}  # Code that was executed, and by the statement that ran it.
        self.results, self.functions = {}, {}
        self.followed, self.asleep = 0, 0
        self.late = self.opaque = False
        self.long = False
        self.texts, self.room = {}, MAX_FILE  # Text that is written to files, by their path.
        self.code, self.restarts = None, set()  # The script itself, when it is one VBScript.

    def executed(self, line, code):
        self.codes.append(code)
        self.runs.setdefault(_key(line), set()).add(code)

    def returned(self, function, values, result):
        if len(self.results) < 4000 and isinstance(result, str) and not isinstance(result, Hole) and all(
                isinstance(value, (str, int)) and not isinstance(value, Hole) for value in values):
            key = function.name, tuple(values)
            self.results[key] = None if self.results.get(key, result) != result else result
            self.functions[function.name] = function.body

    def commands(self, runner, command, doubtful):
        """Commands for another language become layers, and scripts that are started are run here as well."""
        self.variables(command)
        program = split_command_line(command)[0] if command else ""
        stem = ntpath.splitext(ntpath.basename(shown(program)))[0].casefold()
        rest = re.sub(r'^\s*(?:"[^"]*"|\S+)\s*', "", command)
        if found := CMD_RUNS.match(command) or (stem == "%comspec%" and re.match(r'(?:"[^"]*"|\S+)\s*/[ck]\s*', command, re.I)):
            body = _cmd_body(command[found.end():].strip(), "", lambda path: False)
            if body:
                self.events.layer("command.cmd", shown(body).encode("utf-8", "replace"), "command that the program runs", "batch")
        elif stem in ("powershell", "pwsh") or POWERSHELL_RUNS.match(command):
            kind, code = _powershell_code(rest)
            if kind == "encodedcommand":
                try:
                    code = decode64(code.split()[0].strip("\"'")).decode("utf-16le")
                except (_Unknown, ValueError, IndexError):
                    return
            if kind != "file" and code.strip():
                code = code.strip()
                code = code[1:-1] if len(code) > 1 and code[0] == code[-1] == '"' else code
                self.events.layer("command.ps1", shown(code).encode("utf-8", "replace"), "command that the program runs", "powershell")
        elif stem == "mshta":
            if inline := re.match(r'"?(vbscript|javascript):(.*?)"?$', rest, re.I | re.S):
                form = "vbscript" if inline[1].casefold() == "vbscript" else "javascript"
                code = inline[2]
                ending = ".vbs" if form == "vbscript" else ".js"
                self.events.layer("mshta" + ending, shown(code).encode("utf-8", "replace"), "command that the program runs", form)
                if form == "vbscript":
                    self.follow_code(runner, code, doubtful)
            elif re.match(r'(?i)"?https?://', rest):
                runner.say("unknown-code", "the answer from the web: " + rest.strip('"'))
        words = split_command_line(command)[:24]
        for at, word in enumerate(words[:8]):
            if self.code is not None and self.shell.resolve(word).casefold() == self.shell.path.casefold():
                self.again(runner, tuple(value for value in words[at + 1:] if not value.startswith("//")), doubtful)
                break
            found = self.shell.files.get(self.shell.resolve(word).casefold()) if word.casefold().endswith(SCRIPT_ENDINGS[:3]) else None
            if found and found[1] and found[0].casefold() != self.shell.path.casefold():
                self.follow_code(runner, _text(found[1]), doubtful)

    def variables(self, command):
        """Text that a command takes from a variable of the environment, which the script filled for it."""
        names = [a or b or c for a, b, c in VARIABLE.findall(command.replace("^", ""))]
        values = {name: self.shell.names.get(name.casefold()) for name in names[:12]}
        values = {name: value for name, value in values.items() if isinstance(value, str)}
        powershell = any("powershell" in text.casefold() or "pwsh" in text.casefold() for text in (command, *values.values()))
        for name, value in values.items():
            if len(value) > 60:
                self.events.layer(f"variable-{name}.{'ps1' if powershell else 'txt'}", shown(value).encode("utf-8", "replace"),
                                  "text that the command takes from a variable of the environment",
                                  "powershell" if powershell else None)

    def again(self, runner, arguments, doubtful):
        """A script that starts itself again, mostly to get the rights of an administrator, goes on in that run."""
        if arguments in self.restarts or len(self.restarts) >= 3 or not arguments:
            return
        self.restarts.add(arguments)
        self.events.note(f"It starts itself again with {shown(' '.join(arguments))}, and Peelback follows that run too.")
        before = self.shell.arguments
        self.shell.arguments = arguments
        try:
            self.follow_code(runner, self.code, doubtful)
        finally:
            self.shell.arguments = before

    def follow_code(self, runner, code, doubtful):
        if self.followed >= MAX_FOLLOWED or time.monotonic() > self.deadline:
            return
        self.followed += 1
        inner = Reporter(self.shell, self.events, self.deadline, self)
        inner.doubt = int(doubtful or runner.doubtful())
        inner.set_constants()
        inner.follow(_run(inner, [("vbs", decode_script(code), True)]))
        self.shell.doubt = runner.doubtful


def _key(line):
    return re.sub(r"[\s_]", "", line).casefold()[:600]


def _run(runner, parts):
    yield from runner.run(parts)


def _text(data):
    """The characters of a script file."""
    raw = bytes(data[:MAX_DATA])
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if len(raw) > 3 and raw[1] == 0 == raw[3]:
        return raw.decode("utf-16le", "replace")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def _kind(text, name):
    ending = ntpath.splitext(name)[1].casefold()
    if ending in (".wsf", ".hta"):
        return ending[1:]
    if ending in (".sct", ".wsc"):
        return "sct"
    head = text[:100_000].casefold()
    if ending not in (".vbs", ".vbe"):
        if "<hta:application" in head:
            return "hta"
        if "<scriptlet" in head or "<component" in head:
            return "sct"
        if "<job" in head or "<package" in head:
            return "wsf"
        if "<script" in head:
            return "hta"
    return "vbs"


def _shorten(code):
    """A VBScript without its comment lines, which junk can fill with many MiB."""
    return NUL_LINE.sub("", COMMENT_LINE.sub("", code))  # Binary junk after the end of a script holds NUL.


def analyze(data, name, events, deadline):
    name = name or "script.vbs"
    original = _text(data)
    encoded = bool(ENCODED_START.search(original))
    text = decode_script(original)
    kind = _kind(text, name)
    if kind == "vbs":
        text = _shorten(text)
    if len(text) > MAX_SOURCE:
        events.note("The script is very long, so Peelback read only its beginning.")
        text = text[:MAX_SOURCE]
    if kind in ABOUT:
        events.note(ABOUT[kind])
    if encoded:
        events.note("The script is encoded with Microsoft's Script Encoder, which only hides the text.")
        events.layer("decoded.vbs" if kind == "vbs" else "decoded.txt", text.encode("utf-8", "replace"), "decoded script code",
                     "vbscript")
    files = Files(name, bytes(data), events)
    files.wmi = "win32_process" in text.casefold()
    context = getattr(events, "context", {})
    files.arguments = list(context.get("arguments", ()))
    files.names.update({key.casefold(): value for key, value in context.get("environment", {}).items()})
    files.cwd = context.get("folder") or files.cwd
    given = {full.casefold(): (full, content) for full, content in context.get("files", {}).items()
             if full.casefold() != files.path.casefold()}
    files.files.update(given)
    events.place(files.path, files.cwd)
    report = Report(files, events, deadline - 1.5)
    finished = _execute(kind, text, files, events, report)
    if report.late or not finished:
        events.note("Peelback stopped following the script at a limit of time or work, so this list can be incomplete.")
    if files.reread and (report.long or report.late or not finished):
        events.note("The script takes a part of its own file and unpacks it with a calculation that is too long for Peelback, "
                    "so what that part does is not in this report.")
    if report.asleep >= 10_000:
        events.note(f"The script pauses with WScript.Sleep, {report.asleep // 1000} seconds or more in all.")
    for key, item in given.items():  # What was there before is not written by this script.
        if files.files.get(key) == item:
            del files.files[key]
    _written(files, events, report)
    readable(kind, text, encoded or len(original) - len(text) > 2000, report, events)


def _execute(kind, text, files, events, report):
    deadline = report.deadline
    if kind == "vbs":
        report.code = text
        runner = Reporter(files, events, deadline, report)
        runner.set_constants()
        runner.follow(_run(runner, [("vbs", text, True)]))
        return runner.left >= 0
    if kind == "wsf":
        jobs = list(wsf_jobs(text))[:32]
        if len(jobs) > 1:
            events.note("It holds several jobs. Windows runs the first unless the command line names another.")
        finished = True
        for index, (job, scripts, resources, objects) in enumerate(jobs):
            runner = Reporter(files, events, deadline, report, resources=resources)
            runner.doubt = int(index > 0)
            parts = [(language, code, True) for language, code, source, _ in scripts if not _external(runner, source)]
            _declare(runner, objects, text)
            runner.handed = True
            _javascript(events, parts)
            runner.follow(_run(runner, parts))
            finished &= runner.left >= 0
        return finished
    runner = Reporter(files, events, deadline, report, elements=elements_of(text), page=kind == "hta")
    parts = []
    for language, code, source, runs in page_parts(text, kind == "sct", "js"):
        if not _external(runner, source):
            parts.append((language, _shorten(code) if language == "vbs" else code, runs))
    objects = {given["id"]: given.get("progid") or ("new:" + re.sub(r"(?i)^clsid:", "", given["classid"]) if "classid" in given else "")
               for _, given, _, _ in open_tags(text, re.compile(r"<object\b", re.I), skip_comments=True) if "id" in given}
    _declare(runner, objects, text)
    runner.handed = True
    _javascript(events, parts)
    runner.follow(_run(runner, parts))
    return runner.left >= 0


def _javascript(events, parts):
    """JScript of a page or job goes to the JavaScript engine too, which sees through more of its disguises."""
    for number, code in enumerate([code for language, code, _ in parts if language == "js" and len(code) > 200][:8], 1):
        events.layer(f"script-{number}.js", code.encode("utf-8", "replace"), "JScript of the program", "javascript")


def _external(runner, source):
    """A script element that names another file holds no code of its own."""
    source = (source or "").strip()
    if not source:
        return False
    if re.match(r"(?i)https?://", source):
        runner.say("unknown-code", "the answer from the web: " + source)
    else:
        runner.note(f"It loads a script from {source}, which is not part of this file.")
    return True


def _declare(runner, objects, text):
    runner.set_constants()
    for name, progid in objects.items():
        made = runner.create(progid)
        runner.scopes["vbs"].vars[name.casefold()] = runner.scopes["js"].vars[name] = made


def _written(files, events, report):
    """The files that the script makes, as layers."""
    texts = {key: (path, "\r\n".join(parts).encode("utf-8", "replace")) for key, (path, parts) in report.texts.items()}
    for key, (path, data) in {**texts, **{key: made for key, made in files.files.items() if made[1]}}.items():
        if not data or data == files.files[files.path.casefold()][1]:  # A copy of the script is the script.
            continue
        data = _plain(data[:MAX_FILE])
        base = ntpath.basename(shown(path)) or "written"
        events.layer(base, data, "file that the script writes", None if base.casefold().endswith((".vbs", ".vbe", ".wsf", ".hta"))
                     else language_of(data, base), path=shown(path))


def _plain(data):
    """A written file with the names of the folders in place of the marks."""
    if data[:2] == b"\xff\xfe":
        return data[:2] + shown(data[2:].decode("utf-16le", "replace")).encode("utf-16le", "replace")
    for encoding in ("cp1252", "utf-8"):
        mark = MARK.encode(encoding)
        if mark in data:
            here = HERE.encode(encoding)
            data = data.replace(here, b".")
            data = re.sub(re.escape("C:\\".encode() + mark) + rb"([A-Z()0-9]+)", rb"%\1%", data)
            data = re.sub(re.escape(mark) + rb"(USERNAME|COMPUTERNAME|USERDOMAIN)", rb"%\1%", data)
    return data


# The readable version

PURE = {"chr", "chrw", "chrb", "strreverse", "replace", "join", "split", "array", "ucase", "lcase", "trim", "ltrim", "rtrim",
        "mid", "left", "right", "cstr", "cint", "clng", "hex", "string", "space", "asc", "ascw", "len", "instr", "int"}
OPERATORS = {"&", "+", "-", "*", "/", "\\", "mod", "^", "xor"}
# Words after which a new expression may begin, so that folding one cannot change what binds to what.
BEFORE = {"=", "(", ",", "&", "<>", "<", ">", "<=", ">=", "then", "else", "case", "execute", "executeglobal", "if", "elseif", "return"}


class _Folder:
    """Replaces what is constant in a statement with its text."""

    def __init__(self, report, files, events):
        self.report = report
        self.runner = Reporter(files, events, time.monotonic() + 3, report)
        self.runner.left = 200_000
        self.changed = False
        self.decoders = {name for name, body in report.functions.items() if _harmless(body)}

    def constant(self, node, depth=0):
        kind = node[0]
        if depth > 30:
            return False
        if kind == "lit":
            return True
        if kind == "chain":
            return all(self.constant(part, depth + 1) for part in (node[1], *(operand for _, operand in node[2]))) and all(
                operator in OPERATORS for operator, _ in node[2])
        if kind == "unary":
            return node[1] == "-" and self.constant(node[2], depth + 1)
        if kind == "call":
            callee = node[1]
            known = callee[0] == "name" and (callee[1] in PURE or callee[1] in self.decoders) or callee[0] == "call" and \
                self.constant(callee, depth + 1)
            return known and all(self.constant(part, depth + 1) for part in node[2])
        return False

    def value(self, node):
        runner = self.runner
        if node[0] == "call" and node[1][0] == "name" and node[1][1] in self.decoders:
            values = [self.value(part) for part in node[2]]
            if any(value is UNKNOWN for value in values):
                return UNKNOWN
            found = self.report.results.get((node[1][1], tuple(values)))
            return UNKNOWN if found is None else found
        if node[0] == "chain" and any(_calls(part, self.decoders) for part in (node[1], *(o for _, o in node[2]))):
            value = self.value(node[1])
            for operator, operand in node[2]:
                value = runner.binary(operator, value, self.value(operand), True)
            return value
        steps = runner.value(node, Scope(True, runner.scopes["vbs"]))
        try:
            while True:
                next(steps)
        except StopIteration as stop:
            return stop.value
        except Exception:  # A value that cannot be worked out stays as it was written.
            return UNKNOWN

    def fold(self, text):
        parser = Parser(text, True)
        items = parser.tokens.items
        out, copied, at = [], 0, 0
        while at < len(items) - 1:
            previous = items[at - 1] if at else None
            kind, word = items[at][0], items[at][1]
            starts = previous is None or previous[1].casefold() in BEFORE or previous[0] == "name" and previous[3] < items[at][2]
            if not starts or kind not in ("name", "string", "number") and word != "(":
                at += 1
                continue
            parser.tokens.at, parser.depth = at, 0
            try:
                node = parser.expression()
            except (_Bad, RecursionError, ValueError):
                at += 1
                continue
            end = parser.tokens.at
            if end > at and node[0] in ("chain", "call") and self.constant(node) and (value := self.value(node)) is not UNKNOWN:
                value = shown(value) if isinstance(value, str) and not isinstance(value, Hole) else None
                if value is not None and len(value) <= 200_000 and all(c >= " " or c == "\t" for c in value):
                    out += text[copied:items[at][2]], '"' + value.replace('"', '""') + '"'
                    copied = items[end - 1][3]
                    at = end
                    self.changed = True
                    continue
            at += 1
        return "".join(out) + text[copied:]


def _calls(node, names):
    return node[0] == "call" and node[1][0] == "name" and node[1][1] in names or node[0] == "chain" and any(
        _calls(part, names) for part in (node[1], *(operand for _, operand in node[2])))


def _harmless(body):
    """Whether a function only calculates."""
    stack, seen = list(body), 0
    while stack and seen < 3000:
        item = stack.pop()
        seen += 1
        if isinstance(item, tuple) and item:
            if item[0] == "member" or item[0] == "name" and item[1] in ("execute", "executeglobal", "createobject", "getobject",
                                                                        "wscript", "msgbox"):
                return False
            stack.extend(part for part in item if isinstance(part, (tuple, list)))
        elif isinstance(item, list):
            stack.extend(item)
    return seen < 3000


def statements(code):
    """The statements of a VBScript as token lists, one line each. A one-line If becomes a block."""
    tokens = Tokens(code, True)
    lines, line = [], []
    for item in tokens.items[:-1]:
        if item[1] == "\n":
            lines.append(line)
            line = []
        else:
            line.append(item)
    lines.append(line)
    for line in lines:
        yield from _split(line)


def _words(items):
    return [item[1].casefold() for item in items]


def _split(line):
    words = _words(line)
    if not line:
        return
    for at, word in enumerate(words):
        if word == "if" and (at == 0 or words[at - 1] == ":"):
            if "then" not in words[at:]:
                break
            then = words.index("then", at)
            if then == len(words) - 1 or words[then + 1] == ":" and then + 2 == len(words):
                break
            rest = line[then + 1:]
            inner = _words(rest)
            if "if" in inner:  # Nested one-line forms stay as they were written.
                if at:
                    yield from _split(line[:at - 1])
                yield line[at:]
                return
            if at:
                yield from _split(line[:at - 1])
            if inner[-2:] == ["end", "if"]:
                rest, inner = rest[:-2], inner[:-2]
            cut = inner.index("else") if "else" in inner else len(inner)
            yield line[at:then + 1]
            yield from _split(rest[:cut])
            if cut < len(inner):
                yield [("name", "Else", -1, -1, False)]
                yield from _split(rest[cut + 1:])
            yield [("name", "End", -1, -1, False), ("name", "If", -2, -2, False)]
            return
    part = []
    for item in line:
        if item[1] == ":":
            if part:
                yield part
            part = []
        else:
            part.append(item)
    if part:
        yield part


def _join(items):
    out, end = [], None
    for item in items:
        if end is not None and item[2] != end:
            out.append(" ")
        out.append(item[1])
        end = item[3]
    return "".join(out)


def indented(lines):
    depth, out = 0, []
    for line in lines:
        words = re.findall(r"[\w']+", line.casefold())
        if words[:1] in (["public"], ["private"]):
            words = words[1:]
        first, second = (words + ["", ""])[:2]
        if first == "end":
            depth -= 2 if second == "select" else 1
        elif first in ("next", "loop", "wend", "else", "elseif", "case"):
            depth -= 1
        out.append("    " * max(depth, 0) + line)
        if first == "select":
            depth += 2
        elif first in ("for", "do", "while", "sub", "function", "class", "property", "with", "else", "case"):
            depth += 1
        elif first in ("if", "elseif") and re.search(r"(?i)\bthen\s*$", line):
            depth += 1
    return out


def _broken(code):
    parser = Parser(code, True)
    parser.program()
    return parser.failed


def formatted(code, folder, depth=0):
    lines = []
    for items in statements(code):
        line = _join(items)
        runs = folder.report.runs.get(_key(line))
        if items[0][1].casefold() in ("execute", "executeglobal") and runs and len(runs) == 1 and depth < 6:
            code_run = next(iter(runs))
            if len(code_run) <= MAX_PRETTY and not _broken(code_run):
                folder.changed = True
                lines += formatted(_shorten(code_run), folder, depth + 1)
                continue
        lines.append(folder.fold(line))
    return lines


EMPTY_FOR = re.compile(r"(?i)^for +(?!each\b)([a-z_]\w*) *=")
PROCEDURE = re.compile(r"(?i)^(?:public |private )?(sub|function) +(\w+)")
ASSIGNS = re.compile(r"(?i)^(?:(?:set|let) +)?([a-z_]\w*) *=(.*)$")
EFFECTS = re.compile(r"(?i)\.\s*\w|\b(?:createobject|getobject|execute|executeglobal|eval|msgbox|inputbox|wscript|new)\b")
TEXTS = re.compile(r'"(?:""|[^"\n])*"')


def without_junk(lines, codes, deadline):
    """Without procedures that nothing names and that only calculate, and without variables that nothing reads."""
    changed = False
    for _ in range(6):
        if time.monotonic() > deadline:
            break
        uses = {}
        for text in (*lines, *codes):
            for word in re.findall(r"[a-z_]\w*", text.casefold()):
                uses[word] = uses.get(word, 0) + 1
        # Procedures and their parameters. Reading a procedure's name can run it, and a parameter can hand back a value.
        named = set()
        for line in lines:
            if found := PROCEDURE.match(line.strip()):
                named.add(found[2].casefold())
                named.update(re.findall(r"\w+", line.strip()[found.end():].casefold()))
        written = {}  # How often a name stands where it is only filled: before "=", in its own value and after Dim.
        for line in map(str.strip, lines):
            if hit := ASSIGNS.match(line):
                name = hit[1].casefold()
                written[name] = written.get(name, 0) + 1 + sum(word == name for word in re.findall(r"\w+", hit[2].casefold()))
            elif re.match(r"(?i)dim\b", line):
                for name in set(re.findall(r"\w+", line[3:].casefold())):
                    written[name] = written.get(name, 0) + 1
        kept, at, removed = [], 0, False
        while at < len(lines):
            line = lines[at].strip()
            if (found := EMPTY_FOR.match(line)) and at + 1 < len(lines) and re.match(r"(?i)next\b", lines[at + 1].strip()) \
                    and uses.get(found[1].casefold(), 0) <= 3 and not EFFECTS.search(TEXTS.sub('""', line)):
                at, removed = at + 2, True
                continue
            if found := PROCEDURE.match(line):
                name = found[2].casefold()
                end = next((i for i in range(at + 1, len(lines)) if re.match(rf"(?i)end +{found[1]}\b", lines[i].strip())), None)
                if end is not None and uses.get(name) == 1 + sum(len(re.findall(rf"(?i)\b{name}\b", part)) for part in lines[at + 1:end]) \
                        and "_" not in name and not any(EFFECTS.search(TEXTS.sub('""', part)) for part in lines[at:end]):
                    at, removed = end + 1, True
                    continue
            elif (found := ASSIGNS.match(line)) and found[1].casefold() not in named and not EFFECTS.search(
                    value := TEXTS.sub('""', found[2])) and not named.intersection(re.findall(r"\w+", value.casefold())):
                name = found[1].casefold()
                reads = uses.get(name, 0) - written.get(name, 0)
                if reads <= 0:
                    at, removed = at + 1, True
                    continue
            elif re.match(r"(?i)dim\s", line) and "(" not in line:
                names = [part.strip() for part in line[4:].split(",")]
                left = [part for part in names if uses.get(part.casefold(), 0) > 1]
                if len(left) < len(names):
                    removed = True
                    if left:
                        kept.append(lines[at].partition(line)[0] + "Dim " + ", ".join(left))
                    at += 1
                    continue
            kept.append(lines[at])
            at += 1
        lines = kept
        changed |= removed
        if not removed:
            break
    return lines, changed


def pretty(code, report, files, events):
    """The code without its disguise, and whether that changed more than the layout."""
    folder = _Folder(report, files, events)
    lines = formatted(code, folder)
    junk = False
    if not report.opaque:
        lines, junk = without_junk(lines, [text for text in report.codes if len(text) < MAX_PRETTY][:50], report.deadline)
    return "\n".join(indented(lines)) + "\n", folder.changed or junk


def readable(kind, text, hidden, report, events):
    if len(text) > MAX_PRETTY or time.monotonic() > report.deadline:
        if hidden and len(text) <= 4 * MAX_PRETTY:
            events.readable("readable.vbs" if kind == "vbs" else "readable.txt", text.encode("utf-8", "replace"))
        return
    files = Files(report.shell.name, b"", _Silent())
    silent = _Silent()
    if kind == "vbs":
        result, changed = pretty(text, report, files, silent)
        dense = any(len(line) > 200 or re.search(r"^[^\"'\n]*(?:\"[^\"\n]*\"[^\"'\n]*)*:", line) for line in text.splitlines())
        if changed or hidden or dense:
            events.readable("readable.vbs", result.encode("utf-8", "replace"))
        return
    if kind == "wsf":
        scripts = [(job, language, code) for job, parts, _, _ in list(wsf_jobs(text))[:32] for language, code, _, _ in parts]
    else:
        scripts = [("", language, code) for language, code, _, _ in page_parts(text, kind == "sct", "js")]
    out, changed = [], hidden
    for index, (job, language, code) in enumerate(scripts, 1):
        if language == "vbs":
            code, more = pretty(_shorten(code), report, files, silent)
            changed |= more
        mark = "'" if language == "vbs" else "//"
        place = f", job {job}" if job else ""
        out.append(f"{mark} Part {index} of {len(scripts)}: {'VBScript' if language == 'vbs' else 'JScript'}{place}\n{code.strip()}\n")
    if out and (changed or len(out) > 1):
        events.readable("readable.txt", "\n".join(out).encode("utf-8", "replace"))


class _Silent:
    """For the second look at the code, which only asks for values."""

    def __getattr__(self, name):
        return lambda *args, **kwargs: None
