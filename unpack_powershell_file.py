"""A PowerShell script or module that is the input itself: what it does and which code it hides.

The reader for loader launches (unpack_powershell.py) follows the control flow, the variables and the decoding. This module
watches it statement by statement, names each step with its values and keeps every piece of code and file as a layer.
"""

import base64
from contextlib import contextmanager
import ntpath
import re
import time

from unpack_powershell import PowerShell
from unpack_shell import MAX_SCRIPT, MAX_VALUE, PS_TYPOGRAPHY, UTF16_BOM, Shell, World, _Unknown, _Value, _group, _script_code
from unpack_start import PS_HERE, _ps_quote, _stem, shell_path, split_command_line

HOME = "C:\\Users\\Alex"
# What the variables of the environment stand for while the script is read, and back again for the report.
ENVIRONMENT = {
    "allusersprofile": "C:\\ProgramData", "appdata": HOME + "\\AppData\\Roaming", "commonprogramfiles": "C:\\Program Files\\Common Files",
    "comspec": "C:\\Windows\\system32\\cmd.exe", "homedrive": "C:", "homepath": "\\Users\\Alex",
    "localappdata": HOME + "\\AppData\\Local", "os": "Windows_NT", "pathext": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
    "programdata": "C:\\ProgramData", "programfiles": "C:\\Program Files", "programfiles(x86)": "C:\\Program Files (x86)",
    "psmodulepath": HOME + "\\Documents\\WindowsPowerShell\\Modules;C:\\Program Files\\WindowsPowerShell\\Modules",
    "public": "C:\\Users\\Public", "systemdrive": "C:", "systemroot": "C:\\Windows", "temp": HOME + "\\AppData\\Local\\Temp",
    "tmp": HOME + "\\AppData\\Local\\Temp", "userprofile": HOME, "windir": "C:\\Windows",
}
SHORTER = sorted(((ENVIRONMENT[name], f"%{name.upper()}%") for name in
                  ("temp", "appdata", "localappdata", "userprofile", "programdata", "public")), key=lambda item: -len(item[0]))
SECRETS = re.compile(r"(?i)\\(?:login data|cookies|web data|logins\.json|key4\.db|local state)\b|cookies\.sqlite|"
                     r"\\discord\\local storage|wallet\.dat|\\\.ssh\\|\\microsoft\\credentials\\|\\ntds\.dit|\\config\\sam\b")
VM_CLASSES = re.compile(r"(?i)win32_(?:computersystem(?:product)?|bios|baseboard|videocontroller|diskdrive|physicalmemory|"
                        r"pointingdevice|fan|cachememory)\b|antivirusproduct|msacpi_thermalzonetemperature")
# Programs of Windows that a script runs for a purpose of their own, and what they do then.
TOOL_ACTIONS = (
    ("persist", re.compile(r"(?i)^schtasks(?:\.exe)?\b.*\s/create\b|^sc(?:\.exe)?\s+create\b|^at\s+\d")),
    ("registry", re.compile(r"(?i)^reg(?:\.exe)?\s+(?:add|delete|import)\b")),
    ("end-process", re.compile(r"(?i)^taskkill\b")),
    ("secrets", re.compile(r"(?i)^netsh\b.*\bkey\s*=\s*clear\b|^cmdkey\b.*/list|^vaultcmd\b")),
)
LAUNCHERS = {"cmd", "powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "schtasks", "reg", "net", "netsh",
             "sc", "bitsadmin", "certutil", "wmic", "vssadmin", "wevtutil", "taskkill", "bcdedit", "attrib", "icacls", "curl",
             "msiexec", "shutdown", "schtasks", "cmdkey", "vaultcmd", "installutil", "msbuild", "regasm", "python", "node"}
WEB_PARAMETERS = ("uri", "outfile", "method", "headers", "body", "contenttype", "useragent", "credential", "infile", "form",
                  "timeoutsec", "proxy", "websession", "sessionvariable", "maximumredirection")
# Parameters that take no value, in any command.
SWITCHES = ("usebasicparsing", "usedefaultcredentials", "skipcertificatecheck", "asynchronous", "passthru", "nonewwindow", "wait",
            "force", "recurse", "append", "nonewline", "notypeinformation", "noclobber", "usessl", "bodyashtml", "quiet",
            "asbytestream", "raw", "permanent", "asjob", "noprofile", "confirm", "whatif", "verbose", "update")
FETCHERS = {"downloadstring", "downloaddata", "downloadfile", "downloadstringtaskasync", "downloaddatataskasync",
            "downloadfiletaskasync", "downloadfileasync", "downloadstringasync", "downloaddataasync", "openread",
            "getstringasync", "getbytearrayasync", "getstreamasync", "getasync"}
SENDERS = {"uploadstring", "uploaddata", "uploadfile", "uploadvalues", "uploadstringtaskasync", "postasync", "putasync",
           "uploadfileasync", "uploaddataasync", "openwrite"}
NETWORK_TYPES = re.compile(r"(?i)(?:system\.)?net\.sockets\.(tcpclient|tcplistener|udpclient)$")
# What a C# source declares, and what a call of it is for.
C_IMPORT = re.compile(r'(?is)\[\s*DllImport\s*\(\s*"([^"]+)"[^\]]*\]'
                      r'\s*(?:\[[^\]]*\]\s*)*(?:(?:public|private|internal|static|extern|unsafe)\s+)*'
                      r'[\w.\[\]<>*]+\s+(\w+)\s*\(')
NATIVE_USES = (
    ("shellcode", re.compile(r"(?i)^(?:nt|zw)?(?:virtualalloc|virtualprotect|heapcreate|allocatevirtualmemory)")),
    ("inject", re.compile(r"(?i)^(?:writeprocessmemory|createremotethread|queueuserapc|virtualallocex|setthreadcontext|ntmapviewofsection|"
                          r"ntunmapviewofsection|rtlcreateuserthread)")),
    ("keys", re.compile(r"(?i)^(?:getasynckeystate|getkeystate|setwindowshookex|registerrawinputdevices|getkeyboardstate)")),
    ("input", re.compile(r"(?i)^(?:sendinput|keybd_event|mouse_event|setcursorpos)")),
    ("screen", re.compile(r"(?i)^(?:bitblt|printwindow)")),
    ("clipboard", re.compile(r"(?i)clipboard")),
    ("checks", re.compile(r"(?i)^(?:isdebuggerpresent|checkremotedebuggerpresent)")),
    ("camera", re.compile(r"(?i)^capcreatecapturewindow")),
    ("microphone", re.compile(r"(?i)^(?:mcisendstring|waveinopen)")),
)

# Functions of Windows that fetch from an address.
FETCH_FUNCTIONS = re.compile(r"(?i)^(?:internetopenurl|internetconnect|internetreadfile|urldownloadtofile|urldownloadtocachefile|"
                             r"winhttpconnect|winhttpreaddata|httpsendrequest)(?:ex)?[aw]?$")
# A word that may be the name of a command.
COMMAND_WORD = re.compile(r"(?<![\w.$:\\\-\[])((?:[A-Za-z][\w.]*(?:-\w+)+)|%|\?|(?<![\w.])[A-Za-z_][\w.]*)(?![\w:\\/=]|\s*=(?!=))")
# A script that asks Windows for a function by its name and then calls it.
BY_NAME = re.compile(r"(?i)getprocaddress|getdelegateforfunctionpointer")


# The aliases that Windows PowerShell has from the start, and curl and wget, which are aliases there too.
ALIASES = {
    alias: line.split(":")[0].casefold() for line in """
Add-Content:ac
Clear-Content:clc
Compare-Object:compare diff
Copy-Item:copy cp cpi
ForEach-Object:foreach %
Format-List:fl
Format-Table:ft
Get-Alias:gal
Get-ChildItem:gci ls dir
Get-Command:gcm
Get-Content:gc cat type
Get-Item:gi
Get-ItemProperty:gp
Get-Location:gl pwd
Get-Member:gm
Get-Process:gps ps
Get-Service:gsv
Get-Variable:gv
Get-WmiObject:gwmi
Group-Object:group
Import-Module:ipmo
Invoke-Command:icm
Invoke-Expression:iex
Invoke-Item:ii
Invoke-RestMethod:irm
Invoke-WebRequest:iwr curl wget
Invoke-WmiMethod:iwmi
Measure-Object:measure
Move-Item:move mv mi
New-Alias:nal
New-Item:ni
New-Variable:nv
Pop-Location:popd
Push-Location:pushd
Receive-Job:rcjb
Remove-Item:del erase rd ri rm rmdir
Remove-ItemProperty:rp
Rename-Item:ren rni
Resolve-Path:rvpa
Select-Object:select
Select-String:sls
Set-Alias:sal
Set-Content:sc
Set-Item:si
Set-ItemProperty:sp
Set-Location:cd chdir sl
Set-Variable:set sv
Sort-Object:sort
Start-Job:sajb
Start-Process:saps start
Start-Service:sasv
Start-Sleep:sleep
Stop-Process:kill spps
Stop-Service:spsv
Tee-Object:tee
Wait-Job:wjb
Where-Object:where ?
Write-Output:echo write
""".split("\n") if line for alias in line.split(":")[1].split()}

# How names are written. PowerShell takes any case, so the readable script gets these back.
NAMES = """Add-Content Add-LocalGroupMember Add-MpPreference Add-Type Clear-Content Clear-EventLog Clear-ItemProperty Compare-Object
Compress-Archive ConvertFrom-Json ConvertFrom-SecureString ConvertTo-Json ConvertTo-SecureString Copy-Item Copy-ItemProperty
Disable-NetFirewallRule Expand-Archive Export-Clixml Export-Csv ForEach-Object Format-List Format-Table Get-Alias Get-ChildItem
Get-CimInstance Get-Clipboard Get-Command Get-Content Get-Credential Get-Date Get-EventLog Get-Item Get-ItemProperty Get-Location
Get-Member Get-Process Get-Random Get-Service Get-Variable Get-WmiObject Group-Object Import-Clixml Import-Csv Import-Module
Invoke-CimMethod Invoke-Command Invoke-Expression Invoke-Item Invoke-RestMethod Invoke-WebRequest Invoke-WmiMethod Join-Path
Measure-Object Move-Item New-Alias New-CimInstance New-Item New-ItemProperty New-NetFirewallRule New-Object New-ScheduledTaskAction
New-ScheduledTaskTrigger New-Service New-Variable Out-File Out-Null Out-String Read-Host Register-CimIndicationEvent
Register-EngineEvent Register-ObjectEvent Register-ScheduledTask Register-WmiEvent Remove-EventLog Remove-Item Remove-ItemProperty
Rename-Item Resolve-Path Restart-Computer Select-Object Select-String Send-MailMessage Set-Alias Set-CimInstance Set-Clipboard
Set-Content Set-ExecutionPolicy Set-Item Set-ItemProperty Set-Location Set-MpPreference Set-Service Set-StrictMode Set-Variable
Set-WmiInstance Sort-Object Split-Path Start-BitsTransfer Start-Job Start-Process Start-Service Start-Sleep Stop-Computer
Stop-Process Stop-Service Tee-Object Test-Connection Test-NetConnection Test-Path Unblock-File Wait-Job Where-Object Write-Debug
Write-Error Write-Host Write-Output Write-Progress Write-Verbose Write-Warning""".split()
TYPES = """System Convert Text Encoding UTF8 Unicode ASCII IO MemoryStream FileStream StreamReader StreamWriter File Directory Path
Compression GzipStream DeflateStream CompressionMode Security Cryptography Aes AesManaged RijndaelManaged TripleDES CipherMode
PaddingMode Net WebClient WebRequest Sockets TcpClient TcpListener UdpClient Http HttpClient Reflection Assembly Runtime
InteropServices Marshal Environment Math Array String Char Byte Int Int32 Int64 Bool Void Ref Diagnostics Process ProcessStartInfo
Management Automation ScriptBlock Windows Forms Clipboard Screen Drawing Bitmap Graphics Registry Win32 PSObject PSCustomObject
Hashtable Guid DateTime TimeSpan Regex Uri FromBase64String ToBase64String GetString GetBytes DownloadString DownloadFile
DownloadData UploadString UploadFile UploadData ReadToEnd ToCharArray Reverse Join Split Replace Substring ReadAllText ReadAllBytes
WriteAllText WriteAllBytes Load Invoke EntryPoint GetType GetMethod GetField SetValue Create CreateDecryptor TransformFinalBlock
FromBase64 ToInt32 ToByte ToString Length Count Decompress Compress Key IV Mode Padding InvokeCommand InvokeScript ExecutionContext
PSHome PSScriptRoot PSCommandPath MyInvocation
Uri OutFile UseBasicParsing Method Body InFile WindowStyle Hidden ExecutionPolicy Bypass NoProfile EncodedCommand ArgumentList
FilePath Value Name Force Recurse Destination Source Verb Wait PassThru NoNewWindow TypeDefinition AssemblyName DisplayName
ComputerName Port Class Arguments Action Trigger TaskName BinaryPathName StartupType Scope ExclusionPath ExclusionProcess
ExclusionExtension DisableRealtimeMonitoring PropertyType ItemType ErrorAction SilentlyContinue Stop Seconds Milliseconds
DestinationPath SmtpServer To From Subject Attachments LiteralPath Filter Include Exclude Append Command NonInteractive""".split()
CASED = {name.casefold(): name for name in (*TYPES, *NAMES)}
OPERATORS = frozenset("join split replace f eq ne lt le gt ge like notlike match notmatch contains notcontains in notin and or not xor "
                      "bxor band bor bnot shl shr is isnot as".split())
KEYWORDS = frozenset("if else elseif for foreach while do until switch function filter param begin process end try catch finally "
                     "return break continue throw exit trap class enum in using".split())


def canonical(name):
    return CASED.get(name.casefold(), name)


def _weird(word):
    """Letters in a case that nobody writes by hand, as tools make it that pick the case of each letter by chance."""
    changes = len(re.findall(r"[a-z][A-Z]", word))
    return changes > 1 and not re.fullmatch(r"(?:[A-Z]{0,3}[a-z0-9]{2,}[-_]?)+[A-Z]*", word)


TOKEN = re.compile("(?P<comment><#.*?(?:#>|\\Z)|(?<![^\\s;{}()|&])#[^\\n]*)|(?P<here>" + PS_HERE + ")"
                   r"""|(?P<single>'(?:''|[^'])*'?)|(?P<double>"(?:`.|""|[^"`])*"?)|(?P<continued>`\r?\n)"""
                   r"""|(?P<variable>\$\{[^}]*\}|\$(?:\w+:)?[\w?^$]+)"""
                   r"""|(?P<word>(?:[A-Za-z_]|`[^\r\n])(?:[\w-]|`[^\r\n])*)|(?P<space>\s+)|(?P<other>.)""", re.S)


class _Constants(Shell, PowerShell):
    """Works out expressions that hold no variable of the script, so that writing the result changes nothing."""

    ps_default_encoding = "cp1252"

    def __init__(self):
        world = World(lambda value: re.sub(r"%([^%\s]+)%", lambda m: ENVIRONMENT.get(m[1].casefold(), m[0]), value))
        world.work = 16 * 1024 * 1024
        super().__init__(world)

    def follow(self, command, doubtful, folder):
        return iter(())


def _literal(value):
    value = re.sub("['\u2018-\u201b]", lambda m: m[0] * 2, value)
    return "'" + value + "'"


MAX_FILE = MAX_VALUE
LOOP_SECONDS = 6  # How long after its start the reader still follows loops round by round.
BEHIND = 300  # How far back the readable version looks to tell what a word is.


def _fold(text, deadline):
    """The script with each expression of constants written as what it stands for."""
    shell = _Constants()
    masked = _script_code(text, ".ps1", mask_strings=True)
    pieces, done = [], 0
    starts = re.compile(r"""(?i)@?['"]|\(|\[(?:system\.)?(?:char|string|text\.encoding|convert)\b|\$(?:env:\w+|pshome)\s*\[|-join\b""")
    for found in TOKEN.finditer(text):
        at = found.start()
        if at < done or found.lastgroup == "comment" or not starts.match(text, at) or time.monotonic() > deadline:
            continue
        window = text[max(0, at - BEHIND):at]  # Never the whole text before: that grows with the square.
        before = window.rstrip(" \t")
        # In the place of an argument only a group stands for a value; elsewhere a whole expression begins here.
        expression = not before or before[-1] in "=({;|\n" or before.endswith(("&&", "||"))
        command = bool(re.search(r"(?:^|[;{(|\n=]|^\s*)\s*[&.]$", before))
        if not expression and not command and found[0][0] not in "(" and found.lastgroup not in ("single", "double", "here"):
            if not re.match(r"(?i)\[", found[0]):
                continue
        if found[0] == "(" and before and (before[-1].isalnum() or before[-1] in "_]") and before == window:
            continue  # The arguments of a method.
        segment = text[at:at + 40_000]
        try:
            reader = _Value(segment, ".ps1", shell)
            reader.tokens = reader.tokens[:400] if not reader.complete else reader.tokens
            value = reader.expression() if expression else reader.term()
            end = at + reader.tokens[reader.at - 1].end()
        except (_Unknown, IndexError, TypeError, ValueError, OverflowError, RecursionError):
            continue
        source = text[at:end]
        if isinstance(value, tuple) and value and value[0] == "command" and command:
            written = _literal(value[1])
        elif not isinstance(value, str) or len(value) > 100_000 or "\0" in value:
            continue
        elif found.lastgroup in ("single", "here") and end == found.end():
            continue
        elif found.lastgroup == "double" and end == found.end() and ("`" not in source or re.search(r"[\r\n\t\x00-\x1f]", value)):
            continue
        elif any(ord(char) < 32 and char not in "\r\n\t" for char in value):
            continue
        else:
            written = _literal(value)
        if re.search(r"(?<!`)\$(?!env:|pshome|shellid|verbosepreference)[\w{(]", masked[at:end], re.I):
            continue
        pieces += text[done:at], written
        done = end
    return "".join(pieces) + text[done:]


def _plain_words(text):
    """Backticks and odd case out of the names, and each alias written as the name it stands for."""
    pieces, command = [], True
    variables = {}
    for found in TOKEN.finditer(text):
        kind, token = found.lastgroup, found[0]
        window = text[max(0, found.start() - BEHIND):found.start()]
        before = window.rstrip(" \t")
        starts = not before or before[-1] in ";|{(=\n" or before.endswith("&&")
        if kind == "word":
            word = re.sub(r"`(?!u\{)([^0abefnrtv])", r"\1", token)
            token = word
            if "`" not in word:
                after = text[found.end():found.end() + 1]
                name = ALIASES.get(word.casefold())
                # A name may be rewritten where it cannot be a part of an address, a path or a text given to a program.
                parameter = bool(re.search(r"(?:^|[\s(])-$", window))
                member = bool(re.search(r"(?:[\])]|::|\$\w+|\$\{[^}]*\})\.?$", before) and before.endswith((".", "::")))
                if before.endswith("-") and word.casefold() in OPERATORS:
                    token = word.casefold()
                elif starts and name and after not in ("=", ":", "\\", "/", ".") and not (
                        word.casefold() == "foreach" and re.match(r"\s*\(", text[found.end():])) and not (
                        word.casefold() in ("curl", "wget") and re.search(r"^[^|;\n]*\s-[a-zA-Z]\s", text[found.end():])):
                    token = canonical(name)
                elif word.casefold() in KEYWORDS and (starts or before.endswith("}")):
                    token = word.casefold()
                elif starts or parameter or member or before.endswith("["):
                    if word.casefold() in CASED:
                        token = CASED[word.casefold()]
                    elif _weird(word):
                        token = word.lower()
        elif token in ("%", "?") and starts and re.match(r"\s*\{", text[found.end():]):
            token = canonical(ALIASES[token]) + ("" if text[found.end():found.end() + 1].isspace() else " ")
        elif kind == "variable":
            token = variables.setdefault(token.casefold(), token.lower() if _weird(token[1:].strip("{}")) else token)
        pieces.append(token)
    text = "".join(pieces)
    # A name in quotes after & or . is the command itself.
    def called(match):
        name = match[2]
        name = ALIASES.get(name.casefold(), name)
        return match[1] + canonical(name) if name.casefold() in COMMANDS else match[0]

    return re.sub(r"(?m)(^[ \t]*|[;{(|=][ \t]*)(?:&|\.)[ \t]*\(?[ \t]*'([\w-]+|%|\?)'(?:[ \t]*\))?(?![\w.\[])", called, text)


def _layout(text):
    """One statement to a line, indented by the blocks around it."""
    lines, line, groups = [], "", []
    indent = 0

    def end():
        nonlocal line, indent
        if line.strip():
            lines.append("    " * indent + line.strip())
        line = ""
        # What is still open and ends this line indents the next ones.
        for group in groups:
            group[1] = True
        indent = sum(group[1] for group in groups)

    for found in TOKEN.finditer(text):
        kind, token = found.lastgroup, found[0]
        inner = groups[-1][0] if groups else ""
        if kind == "space":
            if "\n" in token:
                end()
                if token.count("\n") > 1 and lines and lines[-1]:
                    lines.append("")
            elif line:
                line += " "
        elif kind == "continued":
            line += token.rstrip("\r\n") + "\n"
        elif token == "{" and text[found.start() - 1:found.start()] != "$":
            line += "{"
            groups.append(["table" if line.rstrip("{").rstrip().endswith("@") else "block", False])
            end()
        elif token == "}" and inner in ("block", "table"):
            end()
            groups.pop()
            indent = sum(group[1] for group in groups)
            line = "}"
            rest = text[found.end():]
            if not re.match(r"[ \t]*(?:[|).,;\]-]|-\w)|\s*(?:else|elseif|catch|finally|while|until)\b", rest, re.I):
                end()
        elif token in ("(", "["):
            opened = bool(re.search(r"(?i)\bparam\s*$", line))
            line += token
            groups.append([("param" if opened else token), False])
        elif token in (")", "]") and inner in ("(", "[", "param"):
            closed, indented = groups.pop()
            if indented and not line.strip():
                indent = sum(group[1] for group in groups)
            elif indented:
                end()
            line += token
            if closed == "param" and re.match(r"[ \t]*[^\s;#]", text[found.end():]):
                end()
        elif token == ";" and inner in ("", "block", "table"):
            end()
        else:
            line += token
    end()
    return "\n".join(lines) + "\n"


def readable(text, deadline):
    """The script with its disguise removed, still a script that does the same."""
    if len(text) > MAX_SCRIPT:
        return None
    try:
        # Writing constants out is for the eye only, so it never takes the time of a whole reading.
        plain = _plain_words(_fold(_plain_words(text), min(deadline, time.monotonic() + 3)))
        return _layout(plain)
    except (RecursionError, ValueError, IndexError):
        return None


class _Reader(PowerShell, Shell):
    ps_size = MAX_FILE
    ps_depth_limit = 32  # A script nests its blocks deeper than a command line does.

    def __init__(self, world, events, deadline, path, data):
        super().__init__(world, path, (), ntpath.dirname(path))
        self.events, self.deadline, self.ps_source = events, deadline, data
        self.name = ntpath.basename(path)
        self.shown_names = {}  # How a variable reads in the report when its value cannot be told.
        self.addresses = {}  # From which addresses a variable comes.
        self.made_by = {}  # The expression that made a variable whose value cannot be told.
        self.objects = {}  # The type of an object that a variable holds.
        self.later = []  # Code that the walk does not reach by itself: (code, level, always a may).
        self.levels, self.level_now = {}, 0
        self.seen_code, self.quiet, self.endless, self.visits = set(), False, False, {}
        self.blocks_run = set()
        self.previous = self.feeding = ""
        self.ps_loop_limit, self.steps = 65536, 200_000
        self.started = time.monotonic()
        self.kept_blocks = []
        self.by_name = self.fetches = False
        self.reached = []  # Addresses that go to a function of Windows.

    # What the walker asks for.

    def follow(self, command, doubtful, folder):
        return iter(())

    def step(self, text):
        if time.monotonic() > self.deadline:
            raise TimeoutError
        return super().step(text)

    def powershell(self, code, doubtful=False, depth=0):
        level = self.levels.get(code.strip())
        previous = self.level_now
        self.by_name = self.by_name or bool(BY_NAME.search(code))
        if level is not None:
            self.level_now = level
        try:
            return (yield from super().powershell(code, doubtful, depth))
        finally:
            self.level_now = previous

    def ps_loop(self, word, head, body, tail, guard, depth):
        if self.quiet and not body.strip():  # A block that was blanked to look at what stands around it.
            return None
        return (yield from super().ps_loop(word, head, body, tail, guard, depth))

    def ps_worth(self, rounds):
        # A loop over a large payload costs much for every round. What stands behind it matters more.
        return rounds < 2 or time.monotonic() - self.started < LOOP_SECONDS

    def ps_decode_loop(self, variable, count, body, guard):
        # What a payload decodes to is worth reading also where it is not sure that the loop runs.
        return super().ps_decode_loop(variable, count, body, False)

    def ps_emitting_loop(self, variable, count, body, guard):
        return super().ps_emitting_loop(variable, count, body, False)

    def ps_emitted(self, value, guard, piped=False):
        super().ps_emitted(value, guard and value in (None, ""), piped)

    def ps_result_value(self, items):
        # What a function gives back where all goes well is what matters: "return $null" for a failure does not.
        told = [item for item in items if not (item is None or isinstance(item, str) and not item)]
        return super().ps_result_value(told or items)

    def ps_never_set(self, name):
        written = re.escape(name[1:])
        return name.casefold() == "$null" or name.casefold() not in self.names and not re.search(
            rf"(?i)\${written}\s*[-+*/]?=(?!=)|(?:foreach|param)\s*\([^)]*\${written}\b|variable\b[^\n;|]*\b{written}\b", self.ps_code)

    def ps_rounds(self, test, body):
        if test.strip().casefold() in ("", "$true", "1") and not re.search(r"(?i)\b(?:break|return|exit|throw)\b", body):
            return 2, True
        return self.ps_loop_limit, False

    def ps_invoke(self, part, word, called, piped, pipe_value):
        found = super().ps_invoke(part, word, called, piped, pipe_value)
        if found:
            source = found[0]
            from_text = (word in ("invoke-expression", "iex") or ".invokescript" in part.casefold())
            if source is not None and from_text:
                self.hidden(source, "code that the script runs with Invoke-Expression")
            elif source is None and from_text:
                self.unseen(part, piped)
        return found

    def ps_quiet(self):
        return self.quiet

    def ps_stream(self, stream):
        # The reader works out one expression more than once, so reading does not use a stream up.
        position = getattr(stream, "position", None)
        data = super().ps_stream(stream)
        if position is not None:
            stream.position = position
        return data

    def ps_method(self, value, chain, name, args):
        if value == ("invoke-command",) and name == "newscriptblock" and len(args) == 1 and isinstance(args[0], str):
            self.hidden(args[0], "code that the script makes into a script block")
        return super().ps_method(value, chain, name, args)

    def ps_static(self, kind, member, arguments):
        if kind in ("scriptblock", "management.automation.scriptblock") and member == "create" and arguments and len(arguments) == 1:
            if isinstance(arguments[0], str):
                self.hidden(arguments[0], "code that the script makes into a script block")
        return super().ps_static(kind, member, arguments)

    def write_file(self, path, chunks, doubtful, append=False):
        chunks = list(chunks)
        known = path and "$unknown" not in path and not path.startswith("(")
        if known and chunks and all(isinstance(chunk, (bytes, bytearray)) for chunk in chunks):
            data = b"".join(chunks)
            if data:
                where = self.pretty(shell_path(path, self.cwd) or path)
                self.events.layer(ntpath.basename(where) or "file", data, "file that the script writes", None, self.level_now, where)
        return super().write_file(path, iter(chunks), doubtful, append=append)

    def observed(self, kind, value, doubtful):
        if kind == "assembly-bytes" or kind == "marshal-copy-bytes":
            what = (".NET program that the script loads from memory" if kind == "assembly-bytes"
                    else "bytes that the script copies into memory")
            self.events.layer("assembly.dll" if kind == "assembly-bytes" else "memory.bin", value, what, None, self.level_now)
            if kind == "marshal-copy-bytes":
                self.act("shellcode", f"{len(value)} bytes copied into memory", doubtful)
        elif kind == "add-type-source":
            self.csharp(value, doubtful)

    # Layers.

    def hidden(self, source, what, form="powershell"):
        if not source.strip() or (form, source) in self.seen_code:
            return
        self.seen_code.add((form, source))
        level = self.level_now
        if form == "powershell":
            self.levels[_script_code(source, ".ps1").strip()] = level + 1
        ending = {"powershell": "ps1", "batch": "cmd", "vbscript": "vbs", "javascript": "js", "shell": "sh"}[form]
        self.events.layer(f"decoded-{len(self.seen_code)}.{ending}", source.encode("utf-8", "replace"), what, form, level)

    def unseen(self, part, piped):
        """Code that runs and that cannot be read: say where it comes from."""
        found = self.sources(part + " " + (piped or self.feeding))
        for address in found:
            self.act("unknown-code", f"the answer from the web: {address}")
        if not found:
            told = self.short(part, 120)
            # Follow the variables back a few steps, so that the reader sees where the code would come from.
            waiting, seen = [part], set()
            while waiting and len(seen) < 4:
                for name in reversed(re.findall(r"\$(\w+)", waiting.pop(0))):
                    origin = self.made_by.get(name.casefold())
                    if origin and name.casefold() not in seen and len(seen) < 4:
                        seen.add(name.casefold())
                        waiting.append(origin)
                        told += f", where ${name} = {self.short(origin, 160)}"
            self.act("unknown-code", "a value that Peelback could not work out: " + told)
            # What a function of Windows fetches cannot be followed, so this is only likely.
            for address in self.reached[-3:]:
                self.act("unknown-code", f"perhaps made from the answer from the web: {address}", True)

    def sources(self, text):
        text = re.sub(r"(?i)\$\{?env:([\w()]+)\}?", lambda m: f"%{m[1].upper()}%", text)
        addresses = re.findall(r"(?i)(?:https?|ftp)://[^\s'\"`)|;,]+", self.ps_expand(text) if "$" in text else text)
        for name in re.findall(r"\$\{?([\w:]+)", text):
            addresses += self.addresses.get(name.casefold(), ())
        return list(dict.fromkeys(addresses))

    # Values as the report shows them.

    def pretty(self, text):
        for long, short in SHORTER:
            if long.casefold() in text.casefold():
                text = re.sub(re.escape(long) + r"(?=$|[\\;'\"\s,)])", short.replace("\\", "\\\\"), text, flags=re.I)
        return text

    def short(self, text, limit=200):
        text = " ".join(text.split())
        return text if len(text) <= limit else text[:limit - 3] + "..."

    @contextmanager
    def silence(self):
        previous, self.quiet = self.quiet, True
        try:
            yield
        finally:
            self.quiet = previous

    def value(self, expression):
        with self.silence():
            result = self.ps_assigned(expression)
        return result

    def shown(self, expression, depth=0):
        """The value of an expression, or how it reads when parts of it cannot be told."""
        expression = expression.strip()
        if not expression or depth > 6:
            return ""
        if expression.casefold() in ("$true", "$false", "$null"):
            return expression.casefold()
        if "$" in expression and re.fullmatch(r"[^\s'\"()\[\]{},;+]+[\\/][^\s'\"()\[\]{},;+]*", expression):
            expression = '"' + expression + '"'
        if re.fullmatch(r"[^\s'\"$()@\[\]{},;+][^\s'\"$()\[\]{},;+]*", expression) and not re.fullmatch(r"\d+", expression):
            return expression
        value = self.value(expression)
        if type(value) in (str, int) and not isinstance(value, bool):
            return self.pretty(str(value))
        if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
            return self.pretty(", ".join(value))
        if len(expression) >= 2 and expression[0] == expression[-1] == '"':
            return self.pretty(re.sub(r"`(.)", r"\1", re.sub(r"\$\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)|\$\{[^}]*\}|\$(?:\w+:)?\w+",
                                                             lambda m: self.shown(m[0].removeprefix("$(").removesuffix(")")
                                                                                  if m[0].startswith("$(") else m[0], depth + 1),
                                                             expression[1:-1])))
        if expression.startswith("(") and not _group(expression, "(", ")")[1].strip():
            return self.shown(_group(expression, "(", ")")[0], depth + 1)
        parts = self.pieces(expression, "+")
        if len(parts) > 1:
            return "".join(self.shown(part, depth + 1) for part in parts)
        if match := re.fullmatch(r"(?i)join-path\s+(.+)", expression, re.S):
            words = [word for word in self.words(match[1]) if not word.startswith("-")]
            return "\\".join(self.shown(word, depth + 1).rstrip("\\") for word in words)
        if match := re.fullmatch(r"(?i)\$\{?env:([\w()]+)\}?", expression):
            return f"%{match[1].upper()}%"
        if match := re.fullmatch(r"\$\{?((?:\w+:)?\w+)\}?((?:\.\w+)*)", expression):
            name, rest = match[1].casefold().split(":")[-1], match[2]
            if not rest and name in self.shown_names:
                return self.shown_names[name]
            if name in ("pscommandpath",) or name == "myinvocation" and rest.casefold() == ".mycommand.path":
                return self.name
            if name == "profile":
                return "$PROFILE"
            if name in ("_", "psitem") and rest:
                return f"‹item{rest}›"
            return f"‹{match[1]}{rest}›"
        return "‹" + self.short(expression, 60) + "›"

    def pieces(self, expression, sign):
        """The parts that this sign separates outside of strings and groups."""
        masked = _script_code(expression, ".ps1", mask_strings=True)
        depth, start, found = 0, 0, []
        for at, char in enumerate(masked):
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            elif char == sign and not depth:
                found.append(expression[start:at])
                start = at + 1
        return [*found, expression[start:]]

    def words(self, text):
        """The arguments of a command, each as it is written. Lists that commas separate stay together."""
        words, at, joined = [], 0, False
        masked = _script_code(text, ".ps1", mask_strings=True)
        while at < len(text):
            if text[at].isspace():
                at += 1
                continue
            if text[at] == ",":
                joined, at = True, at + 1
                continue
            start, depth = at, 0
            while at < len(text) and (depth or not text[at].isspace() and text[at] != ","):
                if masked[at] in "([{":
                    depth += 1
                elif masked[at] in ")]}":
                    depth -= 1
                    if depth < 0:
                        break
                elif text[at] in "'\"" and not depth:
                    string = re.compile(PS_HERE + r"""|'(?:''|[^'])*'?|"(?:`.|""|[^"`])*"?""", re.S).match(text, at)
                    at = string.end()
                    continue
                at += 1
            if at == start:
                break
            if joined and words:
                words[-1] += "," + text[start:at]
            else:
                words.append(text[start:at])
            joined = False
        return words

    def bound(self, text, known=()):
        """Named and positional arguments of a command, with a splatted table filled in."""
        named, position, words = {}, [], self.words(text)
        at = 0
        while at < len(words):
            word = words[at]
            at += 1
            if flag := re.fullmatch(r"-([A-Za-z]\w*)(?::(.*))?", word, re.S):
                key = flag[1].casefold()
                fits = [name for name in known if name.startswith(key)]
                key = key if key in known else fits[0] if len(fits) == 1 else key
                if flag[2]:
                    named[key] = flag[2]
                elif key not in known and len(key) > 2 and any(switch.startswith(key) for switch in SWITCHES):
                    named[key] = "$true"
                elif at < len(words) and not re.match(r"-[A-Za-z]", words[at]):
                    named[key] = words[at]
                    at += 1
                else:
                    named[key] = "$true"
            elif splat := re.fullmatch(r"@(\w+)", word):
                table = self.names.get("$" + splat[1].casefold())
                for key, value in table.items() if isinstance(table, dict) else ():
                    if isinstance(value, list) and all(isinstance(item, str) for item in value):
                        named[key] = ",".join(map(_ps_quote, value))
                    else:
                        named[key] = _ps_quote(str(value)) if isinstance(value, (str, int)) else "$" + key
                if not isinstance(table, dict):
                    position.append(word)
            else:
                position.append(word)
        return named, position

    # Watching the walk.

    def act(self, kind, detail="", may=None):
        if not self.quiet:
            may = self.ps_guard or not self.world.active if may is None else may or not self.world.active
            self.events.action(kind, self.pretty(detail), may)

    def ps_see(self, part, before, piped):
        if self.quiet:
            return
        self.feeding, self.previous = self.previous if before == "|" else "", part
        self.visits[part] = visit = self.visits.get(part, 0) + 1
        if visit > 24:  # A statement of a long loop has nothing new to show, and looking costs as much as running it.
            return
        if before == "&" and not part.startswith("&"):
            part = "& " + part
        assignment = re.match(r"\s*(?:\[[\w.\[\]]+\]\s*)?\$\{?((?:\w+:)?\w+)\}?\s*(\+?=)(?!=)\s*", part)
        self.watch_blocks(part)
        self.scan(part, piped)
        if assignment:
            name, rest = assignment[1].casefold(), part[assignment.end():]
            name = name.split(":")[-1]
            found = self.sources(rest)
            if found:
                self.addresses[name] = found
            if self.value(rest) is None:
                self.made_by[name] = rest
            else:
                self.made_by.pop(name, None)
            if "{" not in rest:
                described = self.shown(rest) if self.value(rest) is None else ""
                if assignment[2] == "+=" and described:
                    described = self.shown_names.get(name, "") + described
                if described and len(described) < 300 and not described.startswith("‹"):
                    self.shown_names[name] = described
                else:
                    self.shown_names.pop(name, None)
            if match := re.match(r"(?i)\(?\s*(?:new-object\s+(?:-typename\s+)?['\"]?([\w.]+)|\[([\w.]+)\]::new\()", rest):
                self.objects[name] = (match[1] or match[2]).casefold().removeprefix("system.")

    def watch_blocks(self, part):
        """Blocks that the walker leaves alone, and loops that do not end."""
        masked = _script_code(part, ".ps1", mask_strings=True)
        if re.match(r"(?i)\s*(?:while\s*\(\s*(?:\$true|1)\s*\)|for\s*\(\s*;\s*;\s*\)|do\s*\{)", masked) and not self.endless:
            condition = re.search(r"(?i)\}\s*(?:while\s*\(\s*(?:\$true|1)\s*\)|until\s*\(\s*(?:\$false|0)\s*\))", masked)
            leaves = re.search(r"(?i)\b(?:break|return|exit|throw)\b", masked)
            if (not masked.lstrip().casefold().startswith("do") or condition) and not leaves:
                self.endless = True
                self.events.note("A loop in it has no end, so the script keeps running until something stops it.")
        for match in re.finditer(r"(?i)\b(?:catch(?:\s*\[[^{]*\])?|trap(?:\s*\[[^\]]*\])?)\s*(?=\{)|(?:=\s*|-action\s+)(?=\{)", masked):
            body = _group(part[match.end():], "{", "}")[0]
            if body.strip() and body not in self.blocks_run:
                self.blocks_run.add(body)
                if match[0].lstrip().startswith(("=", "-")):
                    self.kept_blocks.append((body, self.level_now))
                else:
                    self.later.append((body, self.level_now, True))

    def scan(self, part, piped):
        text = part
        if not text.isascii():
            text = PS_TYPOGRAPHY.sub(lambda m: m[0], text)
        masked = _script_code(text, ".ps1", mask_strings=True)
        # A block is read statement by statement, so only what stands outside of blocks counts here.
        chars, braces = list(masked), []
        for at, char in enumerate(masked):
            if char == "{":
                braces.append(at)
            elif char == "}" and braces:
                start = braces.pop()
                if not braces and masked[start - 1:start] not in ("$", "@"):
                    chars[start + 1:at] = " " * (at - start - 1)
                    text = text[:start + 1] + " " * (at - start - 1) + text[at:]
        masked = "".join(chars)
        self.paths(text)
        self.members(text, masked, piped)
        for match in COMMAND_WORD.finditer(masked):
            name = match[1].casefold()
            if name not in ALIASES and name not in COMMANDS and name.removesuffix(".exe") not in LAUNCHERS and not name.endswith(".exe"):
                continue
            # A command stands at the start, or behind a separator. Looking back from the word stays linear.
            before = match.start() - 1
            while before >= 0 and masked[before] in " \t\r\f\v":
                before -= 1
            if not (before < 0 or masked[before] in ";|=({&\n" or before == 0 and masked[0] == "." and match.start() > 1):
                continue
            end, depth = match.end(), 0
            while end < len(masked):
                if masked[end] in "([{":
                    depth += 1
                elif masked[end] in ")]}":
                    depth -= 1
                    if depth < 0:
                        break
                elif not depth and masked[end] in "|;\n":
                    break
                end += 1
            self.command(ALIASES.get(name, name).casefold(), text[match.end():end], text[match.start():end], piped)
        if match := re.match(r"\s*(?:&|\.(?=\s))\s*", text):
            self.invoked(text[match.end():], piped)
        elif match := re.match(r"""\s*((?:[A-Za-z]:|\.{1,2}|%\w+%)\\[^\s'"|;]*)(.*)""", text, re.S):
            self.act("run", self.short(match[1] + " " + match[2].strip(), 500).strip())

    def invoked(self, text, piped):
        """A program or script file that the call operator starts."""
        words = self.words(text)
        if not words or words[0].startswith("{"):
            return
        head = words[0]
        if re.fullmatch(r"\$\w+", head):
            value = self.names.get(head.casefold())
            if isinstance(value, tuple):
                return
            for body, level in list(self.kept_blocks):
                if isinstance(value, str) and value == body:
                    return
        if head.startswith("(") and isinstance(self.value(head), tuple):
            return
        target = self.shown(head)
        name = _stem(target)
        if name in ("invoke-expression", "iex") or target.casefold() in COMMANDS or target.casefold() in ALIASES:
            return
        if not re.search(r"[\\/.]", target) and name not in LAUNCHERS and not target.startswith("‹"):
            return
        line = " ".join([target, *(self.shown(word) if word[:1] in "'\"$(" else word for word in words[1:])])
        self.launch(line)

    def launch(self, line, extra=""):
        """A command line that the script starts."""
        line = self.short(line, 1000)
        if not line:
            return
        self.act("run", line + extra)
        program = split_command_line(line)[0]
        tool = _stem(program)
        rest = line[len(program):].lstrip('" ')
        for kind, pattern in TOOL_ACTIONS:
            if pattern.match((tool + " " + rest).strip()):
                self.act(kind, line)
        if tool == "reg" and re.search(r"(?i)\\currentversion\\run", line) and re.match(r"(?i)add\b", rest):
            self.act("persist", line)
        if tool in ("powershell", "pwsh"):
            if encoded := re.search(r"(?i)(?:^|\s)[-/]e(?:c|n\w*)?\s+['\"]?([A-Za-z0-9+/=]{8,})", line):
                try:
                    code = base64.b64decode(encoded[1], validate=True).decode("utf-16le")
                except ValueError:
                    return
                self.queue(code, "code of an encoded command")
            elif command := re.search(r"(?i)(?:^|\s)[-/]c(?:ommand)?\s+(.+)", line):
                code = command[1].strip()
                if len(code) > 1 and code[0] == code[-1] == '"':
                    code = code[1:-1]
                self.queue(code, "code that another PowerShell is given")
        elif tool == "cmd" and (command := re.match(r"(?i)(?:/\w\s+)*/[ck]\s*(.+)", rest)):
            code = command[1]
            if len(code) > 1 and code[0] == code[-1] == '"':
                code = code[1:-1]
            self.hidden(code, "commands that cmd.exe is given", "batch")
        elif tool == "mshta" and (inline := re.match(r"(?i)['\"]?(vbscript|javascript|about):(.+)", rest)):
            self.hidden(inline[2], "script that mshta is given", "vbscript" if inline[1].casefold() == "vbscript" else "javascript")

    def queue(self, code, what):
        if (("powershell", code) not in self.seen_code) and code.strip():
            self.hidden(code, what)
            self.later.append((code, self.level_now + 1, self.ps_guard))

    def paths(self, text):
        if self.by_name:  # The name of a function is often cut in two to hide it.
            text = re.sub(r"'\s*\+\s*'", "", text)
        for string in re.findall(r"""'((?:''|[^'])*)'|"((?:`.|[^"`])*)\"""", text):
            value = self.shown(f'"{string[1]}"') if "$" in string[1] else self.pretty(string[0] or string[1])
            if SECRETS.search(value):
                self.act("secrets", self.short(value, 300))
            if self.by_name and 5 < len(value) < 64 and re.fullmatch(r"[A-Z]\w+", value):
                self.windows_function(value)

    def windows_function(self, name):
        """A function of Windows that the script looks up by its name."""
        fetches = bool(FETCH_FUNCTIONS.match(name))
        self.fetches = self.fetches or fetches
        uses = [kind for kind, pattern in NATIVE_USES if kind != "clipboard" and pattern.search(name)]
        if fetches or uses:
            self.act("native", name)
            for kind in uses:
                self.act(kind, name)

    def members(self, text, masked, piped):
        """Calls of .NET methods."""
        with self.silence():
            plain = text + " " + self.ps_literals(text) if re.search(r"(?i)\.gettype|\.getfield|\.getmethod|::", text) else text
        for match in re.finditer(r"(\[([\w.]+)(?:\[\])?\]\s*::\s*|(\$(?:\w+:)?\w+)\s*::\s*|\.\s*)(\w+)\s*(?=\()", masked):
            kind = (match[2] or "").casefold().removeprefix("system.")
            if match[3]:  # A type that a variable holds.
                held_type = self.value(match[3])
                kind = held_type[1] if isinstance(held_type, tuple) and held_type[0] == "type" else ""
            method = match[4].casefold()
            inside, _ = _group(text[match.end():], "(", ")")
            given = [part.strip() for part in self.pieces(inside, ",")] if inside.strip() else []
            owner = text[:match.start()].rstrip()
            variable = re.search(r"\$\{?(?:\w+:)?(\w+)\}?$", owner)
            held = self.objects.get(variable[1].casefold(), "") if variable else ""
            first = self.shown(given[0]) if given else ""
            if method == "invoke" and (urls := [value for item in given if isinstance(value := self.value(item), str)
                                                and re.match(r"(?i)(?:https?|ftp)://", value)]):
                for url in urls:
                    self.act("download" if self.fetches else "request", url)
                    if self.by_name:
                        self.reached.append(url)
            elif method in FETCHERS and given:
                if method.startswith("downloadfile") and len(given) > 1:
                    self.act("download", f"{first} to {self.shown(given[1])}")
                else:
                    self.act("request", first)
            elif method in SENDERS and given:
                self.act("send", first + (f" (data: {self.shown(given[-1])})" if len(given) > 1 else ""))
            elif method == "create" and kind.endswith("webrequest") and given:
                self.act("request", first)
            elif kind == "net.dns" and method.startswith("get") and given:
                self.act("request", f"the name server for {first}")
            elif method == "connect" and given and (held.endswith(("tcpclient", "udpclient", "socket")) or len(given) == 2):
                self.act("connect", ":".join(self.shown(item) for item in given[:2]))
            elif method == "new" and (net := NETWORK_TYPES.match(kind)):
                self.network(net[1], given)
            elif method == "send" and held.endswith("smtpclient"):
                self.act("send-mail", " ".join(self.shown(item) for item in given) or "a mail")
            elif method == "copyfromscreen":
                self.act("screen", "a picture of the screen")
            elif method == "sendwait" or method == "sendkeys":
                self.act("input", "keys: " + first)
            elif method in ("regwrite", "setvalue") and given and (method == "regwrite" or "registry" in kind or held.startswith("regkey")
                                                                  or isinstance(self.value(owner), tuple)):
                key = self.value(owner)
                where = key[1] + "\\" if isinstance(key, tuple) and key[0] == "regkey" else ""
                self.registry(where + first, self.shown(given[1]) if len(given) > 1 else "")
            elif method in ("deletevalue", "deletesubkey", "deletesubkeytree") and given:
                self.act("registry", f"removes {first}")
            elif method in ("run", "exec", "shellexecute") and given and (held.startswith(("wscript", "shell"))
                                                                         or isinstance(self.value(owner), tuple)):
                self.launch(" ".join([first, *(self.shown(item) for item in given[1:2] if method == "shellexecute")]))
            elif method == "start" and kind == "diagnostics.process" and given:
                self.launch(" ".join(self.shown(item) for item in given[:2]))
            elif kind.endswith("clipboard") and method.startswith(("get", "set")):
                self.act("clipboard", ("reads the text" if method.startswith("get") else "replaces it with " + first))
            elif method == "create" and kind.endswith("scriptblock") and given and not isinstance(self.value(given[0]), str):
                self.unseen(text, piped)
            elif method == "unprotect" and "protecteddata" in kind:
                self.act("secrets", "data that Windows protects for the user (ProtectedData.Unprotect)")
            elif kind.endswith("reflection.assembly") and method in ("load", "loadfile", "loadfrom", "loadwithpartialname"):
                value = self.value(given[0]) if given else None
                if method == "load" and not isinstance(value, str):
                    if not isinstance(value, (bytes, bytearray, list)):
                        self.act("unknown-code", "a .NET program in memory that Peelback could not work out: " + first)
                    self.act("assembly", "a .NET program from memory")
                elif method in ("loadfile", "loadfrom"):
                    self.act("assembly", first)
            elif method == "getdelegateforfunctionpointer":
                self.act("shellcode", "a function at an address in memory, called as a delegate")
            elif kind.endswith("marshal") and method in ("allochglobal", "alloccotaskmem", "copy") and method != "copy":
                pass
            elif method == "readallbytes" or method == "readalltext" or method == "readalllines":
                if kind == "io.file" and given:
                    self.act("read", first)
            elif kind == "io.file" and method in ("writeallbytes", "writealltext", "writealllines") and given:
                self.written("write", first)
            elif kind == "io.file" and method in ("appendalltext", "appendalllines") and given:
                self.written("append", first)
            elif kind in ("io.file", "io.directory") and method == "delete" and given:
                self.deleted(first)
            elif kind in ("io.file", "io.directory") and method in ("copy", "move") and len(given) > 1:
                self.copied(first, self.shown(given[1]))
            elif kind == "io.compression.zipfile" and method in ("createfromdirectory", "extracttodirectory") and len(given) > 1:
                self.act("write", f"{self.shown(given[1])} (archive of {first})" if method == "createfromdirectory"
                         else f"files into {self.shown(given[1])} (from {first})")
            elif method == "kill" and not given:
                self.act("end-process", "a process")
            elif (method == "setenvironmentvariable" and len(given) == 3
                  and self.shown(given[2]).casefold() in ("user", "machine", "1", "2")):
                self.act("registry", f"the variable {first} of the {self.shown(given[2]).casefold()} environment = {self.shown(given[1])}")
        if re.search(r"(?i)amsi(?:utils|initfailed|scanbuffer|context|session)|etweventwrite|m_enabled.*etw|etwprovider",
                     plain) and re.search(r"(?i)setvalue|getfield|getmethod|virtualprotect|getprocaddress|writebyte|::copy", plain):
            self.act("protection", "the check of scripts by antivirus programs or the event log: " + self.short(text, 200))

    def network(self, kind, given):
        shown = [self.shown(item) for item in given]
        if kind == "tcplistener":
            self.act("listen", ":".join(shown) if shown else "a port")
        elif len(shown) >= 2:
            self.act("connect", ":".join(shown[:2]))

    def registry(self, key, value):
        detail = f"{key} = {value}" if value else key
        self.act("registry", detail)
        if re.search(r"(?i)\\currentversion\\(?:policies\\explorer\\)?run(?:once)?(?:\\|$)|\\winlogon\\(?:shell|userinit)|"
                     r"\\image file execution options\\|\\userinitmprlogonscript|\\shell\\open\\command", key):
            self.act("persist", detail)

    def written(self, kind, path, note=""):
        if not path or path.casefold() in ("$null", "nul", "‹null›"):
            return
        self.act(kind, path + note)
        if re.search(r"(?i)\\start menu\\programs\\startup\\", path):
            self.act("persist", f"{path} (a file in the folder of programs that start at logon)")
        elif re.search(r"(?i)^\$PROFILE\b|(?:microsoft\.)?(?:windows)?powershell(?:ise)?_profile\.ps1$|\\profile\.ps1$", path):
            self.act("persist", f"{path} (a script that PowerShell runs when it starts)")

    def copied(self, source, target):
        self.act("copy", f"{source} to {target}")
        if SECRETS.search(source):
            self.act("secrets", source)
        if re.search(r"(?i)\\start menu\\programs\\startup", target):
            self.act("persist", f"{source} to {target} (a folder of programs that start at logon)")

    def deleted(self, path):
        if path.casefold() in (self.path.casefold(), self.pretty(self.path).casefold(), self.name.casefold()) or re.search(
                r"(?i)pscommandpath|myinvocation", path):
            self.act("delete", self.name)
        else:
            self.act("delete", path)

    def csharp(self, source, doubtful):
        if "{" not in source and ";" not in source and "DllImport" not in source:
            return  # The name of an assembly and no code.
        self.events.layer(f"added-{len(self.seen_code) + 1}.cs", source.encode("utf-8", "replace"), "C# code that Add-Type compiles",
                          None, self.level_now)
        found = [(library, function) for library, function in C_IMPORT.findall(source)]
        for library, function in found[:40]:
            self.act("native", f"{library}: {function}", doubtful)
            for kind, pattern in NATIVE_USES:
                if pattern.search(function):
                    self.act(kind, f"{function} of {library}", doubtful)
        if "amsiscanbuffer" in source.casefold() or "etweventwrite" in source.casefold():
            self.act("protection", "the check of scripts by antivirus programs or the event log (in C# code)", doubtful)
        for url in re.findall(r"(?i)https?://[^\s\"']+", source):
            self.act("request", url, True)
        # An address is often handed to the C# code in a variable of the environment.
        fetches = re.search(r"(?i)webclient|httpclient|webrequest|urldownloadtofile|internetopenurl|winhttp", source)
        # The name of the variable may be disguised too, so every address that the script put there for it counts.
        if "GetEnvironmentVariable" in source:
            for name, value in list(self.names.items()):
                if str(name).startswith("$env:") and isinstance(value, str) and re.match(r"(?i)(?:https?|ftp)://", value):
                    self.act("download" if fetches else "request", value, True)

    def command(self, name, rest, whole, piped):
        """One cmdlet or program with its arguments."""
        if name.removesuffix(".exe") in LAUNCHERS or name.endswith(".exe"):
            line = " ".join([name, *(self.shown(word) if word[:1] in "'\"$(" else word for word in self.words(rest))])
            self.launch(line)
            return
        canonical_name = canonical(name)
        self.events.used(canonical_name)
        if name in ("invoke-webrequest", "invoke-restmethod"):
            named, position = self.bound(rest, WEB_PARAMETERS)
            url = self.shown(named.get("uri", position[0] if position else "")) or self.short(piped, 100)
            method = self.shown(named.get("method", "")).upper()
            body = next((named[key] for key in ("body", "infile", "form") if key in named), None)
            if "outfile" in named:
                self.act("download", f"{url} to {self.shown(named['outfile'])}")
            elif body is not None or method in ("POST", "PUT", "PATCH"):
                self.act("send", url + (f" (data: {self.shown(body)})" if body is not None else ""))
            else:
                self.act("request", url)
            if body is not None and "outfile" in named:
                self.act("send", url)
        elif name == "start-bitstransfer":
            named, position = self.bound(rest, ("source", "destination", "transfertype"))
            source = self.shown(named.get("source", position[0] if position else ""))
            target = self.shown(named.get("destination", position[1] if len(position) > 1 else ""))
            if self.shown(named.get("transfertype", "")).casefold().startswith("upload"):
                self.act("send", f"{target} (file {source})")
            else:
                self.act("download", f"{source} to {target}")
        elif name == "new-object":
            if made := re.match(r"(?i)\s*(?:-typename\s+)?['\"]?([\w.]+)['\"]?\s*(.*)", rest, re.S):
                if net := NETWORK_TYPES.match(made[1]):
                    inside = re.sub(r"(?i)^-argumentlist\s+", "", made[2].strip())
                    inside = _group(inside, "(", ")")[0] if inside.startswith("(") else inside
                    self.network(net[1].casefold(), [item for item in self.pieces(inside, ",") if item.strip()])
        elif name in ("start-process", "invoke-item"):
            named, position = self.bound(rest, ("filepath", "argumentlist", "workingdirectory", "verb", "windowstyle", "path",
                                                "literalpath"))
            target = named.get("filepath", named.get("path", named.get("literalpath")))
            if target is None and position:
                target = position.pop(0)
            if target is None:
                target = piped
            args = named.get("argumentlist", position[0] if position else "")
            items = [self.shown(item) for item in self.pieces(args.strip().removeprefix("@").removeprefix("(").removesuffix(")"), ",")
                     if item.strip()] if args else []
            extra = " (as administrator)" if self.shown(named.get("verb", "")).casefold() == "runas" else ""
            self.launch(" ".join([self.shown(target), *items]), extra)
        elif name in ("register-scheduledtask", "set-scheduledtask", "new-scheduledtaskaction", "new-scheduledtasktrigger"):
            named, position = self.bound(rest, ("taskname", "action", "trigger", "execute", "argument", "xml", "user", "runlevel"))
            if name == "new-scheduledtaskaction":
                self.task_action = " ".join(filter(None, (self.shown(named.get("execute", position[0] if position else "")),
                                                          self.shown(named.get("argument", position[1] if len(position) > 1 else "")))))
            elif name != "new-scheduledtasktrigger":
                task = self.shown(named.get("taskname", position[0] if position else ""))
                described = " (" + self.short(self.shown(named["xml"]), 200) + ")" if "xml" in named else ""
                self.act("persist", f"scheduled task {task}" + (f": {self.task_action}" if self.task_action else described))
        elif name in ("new-service", "set-service"):
            named, position = self.bound(rest, ("name", "binarypathname", "startuptype", "displayname", "status", "description"))
            service = self.shown(named.get("name", position[0] if position else ""))
            if name == "new-service":
                program = self.shown(named.get("binarypathname", position[1] if len(position) > 1 else ""))
                self.act("persist", f"service {service}: {program}")
            elif "startuptype" in named or "status" in named:
                start, status = self.shown(named.get("startuptype", "")), self.shown(named.get("status", ""))
                stopped = "disabled" in (start + status).casefold()
                self.act("end-process" if stopped else "persist" if "automatic" in start.casefold() else "registry",
                         f"service {service}: " + " ".join(f"{key} {self.shown(named[key])}" for key in ("startuptype", "status")
                                                             if key in named))
        elif name in ("new-itemproperty", "set-itemproperty", "new-item", "set-item", "remove-itemproperty", "clear-itemproperty",
                      "copy-itemproperty", "rename-itemproperty"):
            self.item(name, rest)
        elif name in ("set-mppreference", "add-mppreference", "remove-mppreference", "set-netfirewallprofile", "new-netfirewallrule",
                      "disable-netfirewallrule", "set-netfirewallrule", "disable-windowsoptionalfeature", "clear-eventlog",
                      "remove-eventlog", "limit-eventlog", "disable-computerrestore", "remove-computersnapshot", "uninstall-windowsfeature",
                      "add-windowscapability", "add-localgroupmember", "new-localuser", "set-localuser", "enable-localuser",
                      "disable-bitlocker", "unblock-file", "enable-psremoting", "set-wsmanquickconfig", "restart-computer",
                      "stop-computer", "remove-partition", "format-volume", "clear-disk"):
            self.act("run", " ".join([canonical_name, *(word if word.startswith("-") else self.shown(word) for word in self.words(rest))]))
        elif name == "set-executionpolicy":
            named, position = self.bound(rest, ("executionpolicy", "scope", "force"))
            policy = self.shown(named.get("executionpolicy", position[0] if position else ""))
            self.act("registry", f"execution policy of PowerShell = {policy} ({canonical_name}"
                                 f"{' -Scope ' + self.shown(named['scope']) if 'scope' in named else ''})")
        elif name in ("register-wmievent", "register-ciminstanceevent", "register-objectevent", "register-engineevent"):
            if name != "register-objectevent" and re.search(r"(?i)-(?:action|permanent|supportevent)", rest):
                self.act("persist" if "permanent" in rest.casefold() else "checks",
                         self.short(canonical_name + " " + rest, 200))
        elif (name in ("set-wmiinstance", "new-ciminstance", "set-ciminstance")
              and re.search(r"(?i)eventfilter|eventconsumer|filtertoconsumer", rest)):
            self.act("persist", "WMI event subscription: " + self.short(self.ps_expand(rest), 200))
        elif name in ("get-wmiobject", "get-ciminstance"):
            named, position = self.bound(rest, ("class", "classname", "namespace", "query", "filter"))
            wanted = self.shown(named.get("class", named.get("classname", named.get("query", position[0] if position else ""))))
            if VM_CLASSES.search(wanted):
                self.act("checks", wanted)
        elif name in ("invoke-wmimethod", "invoke-cimmethod"):
            if re.search(r"(?i)win32_process", self.ps_literals(rest)) and re.search(r"(?i)\bcreate\b", self.ps_literals(rest)):
                named, position = self.bound(rest, ("class", "classname", "name", "methodname", "argumentlist", "arguments"))
                value = named.get("argumentlist", named.get("arguments", position[-1] if position else ""))
                table = re.search(r"(?i)commandline\s*=\s*('[^']*'|\"[^\"]*\"|\$\w+)", value)
                if table is None and re.fullmatch(r"\$\w+", value) and isinstance(self.names.get(value.casefold()), dict):
                    value = "'" + str(self.names[value.casefold()].get("commandline", "")).replace("'", "''") + "'"
                self.launch(self.shown(table[1] if table else value), " (through WMI)")
        elif name in ("get-clipboard", "set-clipboard"):
            named, position = self.bound(rest, ("value",))
            given = named.get("value", position[0] if position else piped)
            self.act("clipboard", "reads the text" if name == "get-clipboard" else "replaces it with " + self.shown(given))
        elif name in ("add-type",):
            named, position = self.bound(rest, ("typedefinition", "memberdefinition", "assemblyname", "path", "name", "language"))
            if "path" in named:
                self.act("assembly", self.shown(named["path"]))
            if re.search(r"(?i)DllImport|GetAsyncKeyState", rest) and not ("typedefinition" in named or "memberdefinition" in named):
                self.act("native", self.short(rest, 200))
        elif name in ("compress-archive",):
            named, position = self.bound(rest, ("path", "literalpath", "destinationpath", "compressionlevel", "update", "force"))
            source = self.shown(named.get("path", named.get("literalpath", position[0] if position else piped)))
            target = self.shown(named.get("destinationpath", position[-1] if len(position) > ("path" not in named) else ""))
            self.act("write", f"{target} (archive of {source})")
            if SECRETS.search(source):
                self.act("secrets", source)
        elif name == "expand-archive":
            named, position = self.bound(rest, ("path", "literalpath", "destinationpath"))
            source = self.shown(named.get("path", named.get("literalpath", position[0] if position else piped)))
            target = self.shown(named.get("destinationpath", position[1] if len(position) > 1 else ""))
            self.act("write", f"files into {target or ntpath.splitext(source)[0]} (from {source})")
        elif name == "send-mailmessage":
            named, position = self.bound(rest, ("to", "from", "subject", "body", "attachments", "smtpserver", "credential",
                                                    "port", "usessl"))
            detail = f"to {self.shown(named.get('to', position[0] if position else ''))}"
            for key, word in (("smtpserver", "through"), ("attachments", "with the file")):
                if key in named:
                    detail += f" {word} {self.shown(named[key])}"
            self.act("send-mail", detail)
        elif name in ("test-connection", "test-netconnection"):
            named, position = self.bound(rest, ("computername", "targetname", "port", "count", "quiet"))
            host = self.shown(named.get("computername", named.get("targetname", position[0] if position else "")))
            if host:
                self.act("connect", host + (":" + self.shown(named["port"]) if "port" in named else ""))
        elif name in ("stop-process", "stop-service", "suspend-service"):
            named, position = self.bound(rest, ("name", "id", "processname", "force", "inputobject"))
            which = named.get("name", named.get("processname", named.get("id", position[0] if position else piped)))
            self.act("end-process", ("service " if name != "stop-process" else "") + self.shown(which))
        elif name in ("get-content", "import-csv", "import-clixml", "select-string"):
            named, position = self.bound(rest, ("path", "literalpath", "raw", "encoding", "pattern", "totalcount", "tail"))
            source = named.get("path", named.get("literalpath", position[-1 if name == "select-string" and "pattern" not in named else 0]
                                                 if position else None))
            if source is not None:
                self.act("read", self.shown(source))
        elif name in ("set-content", "add-content", "out-file", "tee-object", "export-csv", "export-clixml"):
            named, position = self.bound(rest, ("path", "literalpath", "filepath", "value", "encoding", "append", "force",
                                                    "nonewline", "notypeinformation", "delimiter", "width"))
            target = named.get("path", named.get("literalpath", named.get("filepath", position[0] if position else None)))
            if target is not None:
                if target == "$true" and position:
                    target = position[0]
                append = name == "add-content" or "append" in named
                self.written("append" if append else "write", self.shown(target))
        elif name in ("remove-item",):
            named, position = self.bound(rest, ("path", "literalpath", "recurse", "force", "filter", "include", "exclude"))
            target = named.get("path", named.get("literalpath", position[0] if position else piped))
            shown = self.shown(target)
            if re.match(r"(?i)hk(?:lm|cu|cr|u|cc):|registry::", shown):
                self.act("registry", f"removes {shown}")
            else:
                self.deleted(shown)
        elif name in ("copy-item", "move-item", "rename-item"):
            named, position = self.bound(rest, ("path", "literalpath", "destination", "newname", "recurse", "force", "passthru"))
            values = position
            source = named.get("path", named.get("literalpath"))
            if source is None:
                source = values.pop(0) if values else piped
            target = named.get("destination", named.get("newname", values[0] if values else ""))
            self.copied(self.shown(source), self.shown(target))
        elif name in ("mkdir", "md"):
            named, position = self.bound(rest, ("path", "force"))
            if target := named.get("path", position[0] if position else None):
                self.written("write", self.shown(target), " (a folder)")
        elif name == "set-itemproperty" or name == "set-location":
            pass

    task_action = ""

    def item(self, name, rest):
        named, position = self.bound(rest, ("path", "literalpath", "name", "value", "itemtype", "propertytype", "type", "force"))
        path = named.get("path", named.get("literalpath", position.pop(0) if position else None))
        if path is None:
            return
        path = self.shown(path)
        registry = re.match(r"(?i)hk(?:lm|cu|cr|u|cc):|registry::|hkey_", path) or self.ps_key
        if not registry:
            if name in ("new-item", "set-item"):
                if re.match(r"(?i)(?:env|variable|function|alias):", path):
                    return
                folder = self.shown(named.get("itemtype", "")).casefold() in ("directory", "container")
                extra = self.shown(named["name"]) if "name" in named else ""
                self.written("write", ntpath.join(path, extra) if extra else path, " (a folder)" if folder else "")
            return
        if name in ("remove-itemproperty", "clear-itemproperty"):
            self.act("registry", f"removes {path}\\{self.shown(named.get('name', position[0] if position else ''))}")
            return
        if name == "new-item":
            value = named.get("value")
            self.registry(path, self.shown(value) if value else "")
            return
        key = self.shown(named.get("name", position.pop(0) if position else ""))
        value = self.shown(named.get("value", position.pop(0) if position else ""))
        self.registry(path + ("\\" + key if key else ""), value)


COMMANDS = frozenset(ALIASES.values()) | {name.casefold() for name in (
    "invoke-webrequest invoke-restmethod start-bitstransfer start-process invoke-item register-scheduledtask set-scheduledtask "
    "new-scheduledtaskaction new-scheduledtasktrigger new-service set-service new-itemproperty set-itemproperty new-item set-item "
    "remove-itemproperty clear-itemproperty copy-itemproperty rename-itemproperty set-mppreference add-mppreference "
    "remove-mppreference set-netfirewallprofile new-netfirewallrule disable-netfirewallrule set-netfirewallrule "
    "disable-windowsoptionalfeature clear-eventlog remove-eventlog limit-eventlog disable-computerrestore remove-computersnapshot "
    "uninstall-windowsfeature add-windowscapability add-localgroupmember new-localuser set-localuser enable-localuser "
    "disable-bitlocker unblock-file enable-psremoting set-wsmanquickconfig restart-computer stop-computer remove-partition "
    "format-volume clear-disk set-executionpolicy register-wmievent register-ciminstanceevent register-objectevent "
    "register-engineevent set-wmiinstance new-ciminstance set-ciminstance get-wmiobject get-ciminstance invoke-wmimethod "
    "invoke-cimmethod get-clipboard set-clipboard add-type compress-archive expand-archive send-mailmessage test-connection "
    "test-netconnection stop-process stop-service suspend-service get-content import-csv import-clixml select-string set-content "
    "add-content out-file tee-object export-csv export-clixml remove-item copy-item move-item rename-item mkdir "
    "invoke-expression invoke-command get-process get-service new-object write-host write-output set-location").split()}


def _plain_names(code):
    """A variable may be called anything inside ${...}. The reader knows names made of letters and digits."""
    found = {}

    def name(match):
        if match[1] is None or re.fullmatch(r"(?:\w+:)?\w+|env:.*", match[1], re.I):
            return match[0]
        return "$" + found.setdefault(match[1].casefold(), f"odd_name_{len(found) + 1}")

    return re.sub(r"""<#(?:[^#]|#(?!>))*#>|(?<![^\s;{}()|&])#[^\n]*|'(?:''|[^'])*'|\$\{((?:`.|[^}`])+)\}""", name, code, flags=0)


def _drive(reader, code):
    """Walk the code to its end. What it yields, the starts, is reported where it is seen."""
    for _ in reader.powershell(code):
        pass


def analyze(data, name, events, deadline):
    # Payloads that droppers decode are often larger than a command line, and the walk stays linear over them.
    raw = bytes(data[:MAX_FILE])
    text = raw.decode("utf-16" if raw[:2] in UTF16_BOM else "utf-8-sig", "replace")
    cut = len(data) > MAX_FILE
    if cut:
        text = text[:text.rfind("\n") + 1]
    store = {}

    def expand(value):
        return re.sub(r"%([^%\s]+)%", lambda m: ENVIRONMENT.get(m[1].casefold(), m[0]), value)

    def write(path, payload):
        store[path.casefold()] = payload
        return True

    reader = None
    world = World(expand, lambda path: True if path.casefold() in store else None, lambda path: None, lambda path: True,
                  lambda path: store.get(path.casefold()), write, observe=lambda *entry: reader.observed(*entry))
    world.work = 256 * 1024 * 1024
    stem = ntpath.basename(name.replace("/", "\\")) or "script.ps1"
    reader = _Reader(world, events, deadline, HOME + "\\Desktop\\" + stem, data)
    code = _script_code(_plain_names(text), ".ps1")
    context = getattr(events, "context", {})  # What the script that starts this one gave to it.
    for variable, value in context.get("environment", {}).items():
        reader.names["$env:" + variable.casefold()] = value
    store.update({path.casefold(): content for path, content in context.get("files", {}).items()})
    reader.cwd = context.get("folder") or reader.cwd
    events.place(HOME + "\\Desktop\\" + stem, reader.cwd)
    try:
        reader.ps_code = code
        _drive(reader, reader.ps_params(code, tuple(context.get("arguments", ()))))
        done = 0
        while done < len(reader.later) and done < 40:
            body, level, may = reader.later[done]
            done += 1
            reader.level_now = level
            with reader.ps_scope(True), world.forecasting(may, later=False):
                _drive(reader, _script_code(body, ".ps1"))
        # Blocks that were kept in a variable and that nothing ran.
        for body, level in reader.kept_blocks[:20]:
            reader.level_now = level
            with reader.ps_scope(True), world.forecasting(True, later=False):
                _drive(reader, _script_code(body, ".ps1"))
    except TimeoutError:
        events.note("The script takes longer to follow than Peelback allows, so this list can be incomplete.")
    for variable, value in list(reader.names.items()):
        if str(variable).startswith("$env:"):
            events.variable(variable[5:], value)
    if world.faults:
        events.note("Peelback failed on a part of this script, so this list can be incomplete.")
    elif cut or world.cuts or reader.steps <= 0:
        events.note("The script is larger or runs longer than Peelback follows, so this list can be incomplete.")
    result = readable(text, deadline)
    if result and result.split() != text.split():
        events.readable("readable.ps1", result.encode("utf-8", "replace"))
