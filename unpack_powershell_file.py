"""A PowerShell script or module that is the input itself: what it does and which code it hides.

The reader for loader launches (unpack_powershell.py) follows the control flow, the variables and the decoding. This module
watches it statement by statement, names each step with its values and keeps every piece of code and file as a layer.
"""

import base64
from collections import Counter
from contextlib import contextmanager
from fnmatch import fnmatchcase
from functools import lru_cache
import ntpath
import re
import time

from unpack_powershell import PS_BARE_ADDRESS, PS_GIVES, PS_INNER_CALL, PS_MAYBE_ASKED, PS_SECOND_RUNS
from unpack_powershell import PowerShell, _powershell_code, _ps_unticked
from unpack_powershell_objects import _Results, _Table, _told
from unpack_shell import MAX_SCRIPT, MAX_VALUE, PS_TYPOGRAPHY, UTF16_BOM, Shell, World, _Guess, _GuessChar, _GuessText, _Unknown, _Value
from unpack_shell import _group, _group_ends, _ps_join_flag, _script_code, _script_string, _text_parts, fetches
from unpack_start import MAX_SHELLS, PS_HERE, _ps_quote, _ps_value, _stem, shell_path, split_command_line

HOME = "C:\\Users\\Alex"
PROFILE = HOME + "\\Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1"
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
SHORTER.insert(0, (PROFILE, "$PROFILE"))
SECRETS = re.compile(r"(?i)\\(?:login data|cookies|web data|logins\.json|key4\.db|local state)\b|cookies\.sqlite|"
                     r"\\discord\\local storage|wallet\.dat|\\\.ssh\\|\\microsoft\\credentials\\|\\ntds\.dit|\\config\\sam\b")
VM_CLASSES = re.compile(r"(?i)win32_(?:computersystem(?:product)?|bios|baseboard|videocontroller|diskdrive|physicalmemory|"
                        r"pointingdevice|fan|cachememory)\b|antivirusproduct|msacpi_thermalzonetemperature")
# Programs of Windows that a script runs for a purpose of their own, and what they do then.
TOOL_ACTIONS = (
    ("persist", re.compile(r"(?i)^schtasks(?:\.exe)?\b.*\s/create\b|^sc(?:\.exe)?\s+create\b|^at\s+\d")),
    ("registry", re.compile(r"(?i)^reg(?:\.exe)?\s+(?:add|delete|import)\b")),
    ("end-process", re.compile(r"(?i)^taskkill\b")),
    ("copies", re.compile(r"(?i)^(?:(?:vssadmin|diskshadow|wbadmin)\b.*\bdelete\b|wmic\b.*\bshadowcopy\b.*\bdelete\b)")),
    ("secrets", re.compile(r"(?i)^netsh\b.*\bkey\s*=\s*clear\b|^cmdkey\b.*/list|^vaultcmd\b")),
)
COPIES = "the copies that Windows keeps to restore files (shadow copies or backups)"
LAUNCHERS = {"cmd", "powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "schtasks", "reg", "net", "netsh",
             "sc", "bitsadmin", "certutil", "wmic", "vssadmin", "wevtutil", "taskkill", "bcdedit", "attrib", "icacls", "curl",
             "msiexec", "shutdown", "schtasks", "cmdkey", "vaultcmd", "installutil", "msbuild", "regasm", "python", "node",
             *"""bash cacls choco cipher cmstp conhost control diskpart diskshadow dism driverquery esentutl expand explorer extrac32 finger
             fltmc fodhelper forfiles fsutil ftp git gpresult gpupdate hh hostname icacls ieexec ipconfig java javaw logoff makecab mmc mode
             mpcmdrun msdt msg net1 netstat nltest notepad npm nslookup nssm pcalua ping pip pnputil psexec py regsvcs robocopy route scp sdbinst
             setx ssh subst syncappvpublishingserver systeminfo takeown tar tasklist tscon wbadmin whoami winget winrm winrs wsl wuauclt
             xcopy w32tm powercfg tzutil dotnet docker 7z 7za 7zr""".split()}
WEB_PARAMETERS = ("uri", "outfile", "method", "headers", "body", "contenttype", "useragent", "credential", "infile", "form",
                  "timeoutsec", "proxy", "websession", "sessionvariable", "maximumredirection")
# Parameters that take no value, in any command.
SWITCHES = ("usebasicparsing", "usedefaultcredentials", "skipcertificatecheck", "asynchronous", "passthru", "nonewwindow", "wait",
            "force", "recurse", "append", "nonewline", "notypeinformation", "noclobber", "usessl", "bodyashtml", "quiet",
            "asbytestream", "raw", "permanent", "asjob", "noprofile", "confirm", "whatif", "verbose", "update", "global", "persist",
            "simplematch", "disablekeepalive", "loaduserprofile", "newwindow")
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
# The address that a reported request goes to. The name server of an address is no source of anything.
ASKED = re.compile(r"(?i)(‹?(?:(?:https?|ftp)://|(?!the )[\w-]+(?:\.[\w-]+)+(?=[:/ ]|$)).*?)(?: to | \(data: |$)", re.S)
# An address in a script, up to the first part that is worked out, and the ones that only name a format.
NAMED = re.compile(r"(?i)(?:https?|ftp)://(?:(?!(?:https?|ftp)://)[^\s'\"`|;,<>(){}$\x00-\x1f])+")
FORMATS = re.compile(r"(?i)https?://(?:www\.w3\.org|docs\.oasis-open\.org|"
                     r"schemas\.(?:microsoft\.com|xmlsoap\.org|openxmlformats\.org|dmtf\.org))(?:[/:]|$)")
# Statements that only show a text.
SAYS = re.compile(r"(?i)\s*(?:write-(?:host|warning|verbose|error|debug|information|progress)|throw)\b[^()|;]*$")
FILE_FIELD = re.compile(r"(?is)\s*(\$\w+|\((?:[^()]|\([^()]*\))*\))\.(attributes|isreadonly|(?:creation|lastaccess|lastwrite)time(?:utc)?)\s*[+-]?=(?!=)\s*(\S.*)")
START_FIELD = re.compile(r"(?i)\.(?:filename|path|arguments|verb|startinfo)$")
# A shell that the pipeline feeds, with its parameters.
FED_SHELL = re.compile(r"""(?i)\s*(?:[&.]\s*)?['"]?(?:[^\s'"|;(){}]*\\)?(powershell|pwsh|cmd)(?:\.exe)?['"]?(?=\s|$)([^|;]*)$""")
# A word that may be the name of a command.
COMMAND_WORD = re.compile(r"(?<![\w.$:\\\-\[])((?:[A-Za-z][\w.]*(?:-\w+)+)|%|\?|(?<![\w.])(?:[A-Za-z_]|7(?=z))[\w.]*)(?![\w:\\/=]|\s*=(?!=))")
# Where a program can stand in a statement: at its start, or behind what keeps or tests its output.
CALL_PLACE = re.compile(r"(?i)(?:^\s*(?:(?:(?:\[[\w.\[\]]+\]\s*)?\$[\w:.{}]+\s*\+?=(?!=)|return\b)\s*)?|[({;|]\s*)"
                        r"(?:(?P<sign>&(?!&)|\.(?=\s))|(?=(?:[A-Za-z]:|\.{1,2}|~|%\w+%)[\\/]|\\\\\w))")
# The same anywhere in a whole script, where each line begins a statement.
CALL_PLACES = re.compile(CALL_PLACE.pattern.replace(r"(?i)(?:^\s*", r"(?im)(?:^[ \t]*").replace(r"return\b)\s*", r"return\b)[ \t]*"))
# A list whose items are plain words, texts and variables, as an argument takes it.
PLAIN_ITEM = re.compile(r"""\s*(?:'[^']*'|"[^"]*"|\$\w+(?:\.\w+)*|[^\s'"$()@\[\]{},;+]+)\s*""")
# A word that goes on with quotes, as a path in $env:TEMP"\\a b.txt".
WORD_PARTS = re.compile(r"""\$\{[\w:]+\}|\$[\w:]+(?![\w:.\[(])|'[^']*(?:''[^']*)*'|"[^"`]*(?:`.[^"`]*)*"|[^\s'"$()@\[\]{},;+|&<>=`]+""", re.S)
# Quotes inside a bare word mean nothing: i''ex is iex.
QUOTES_INSIDE = r"""(?<=[a-z])(?:'[a-z]*'|"[a-z]*")(?=[a-z])"""
# Another PowerShell in what cmd.exe is given.
POWERSHELL_INSIDE = re.compile(r"""(?i)[\s@(]*(?:start\s+(?:"[^"]*"\s+)?(?:/\w+\s+)*)?(?=[^\s&|]*(?:powershell|pwsh)(?:\.exe)?["\s])""")
# The method in $x.Run.Invoke(...), [Type]::('Start').Invoke(...) and $x.PSObject.Methods['Run'].Invoke(...).
METHOD_ITSELF = re.compile(r"""(?i)\.psobject\.methods\s*(?:\[|\.item\()\s*('\w+'|"\w+"|\$\w+)\s*[\])]$|(\.|::)\s*(?:(\w+)|('\w+'|"\w+"|\$\w+|\([^()]*\)))$""")
COM_OBJECT = re.compile(r"(?i)(?:gettypefromprogid\s*\(\s*|new-object\s+-com\w*\s+)['\"]?([\w.]+)")
# A name without any path that can be a command, and what stands before a word that is none: [Parameter(Mandatory)], ${name}, -q=txt.
# The real cmdlet, also where the script has a function of its name.
QUALIFIED = re.compile(r"(?i)(?<![\w\\.$:/-])(?:microsoft\.(?:powershell|wsman)(?:\.\w+)+|cimcmdlets|bitstransfer|scheduledtasks|defender)"
                       r"\\(\w+-\w+)")
USING_FILE = re.compile(r"(?i)\s*using\s+(module|assembly)\s+(\S.*)")
MODULE_FILE = re.compile(r"(?i)[\\/]|\.(?:ps[dm]?1|dll)$")
REQUIRES = re.compile(r"(?im)^[ \t]*#requires(?=[ \t])([^\r\n]*)")
NEEDED = re.compile(r"(?i)[ \t]-modules?[ \t]+(?=\S)(.*)")
LABELLED = re.compile(r"(?i)(?<![^\s;{}()|&]):\w+(?=\s+switch\b)")
MADE_FUNCTION = re.compile(r"(?i)(?:function|filter)\s+(?:(?:global|script|local|private):)?([\w-]+)")
ENUM = re.compile(r"(?i)(?<![\w$.-])enum\s+\w+\s*(?::\s*[\w.]+\s*)?\{([^{}]*)\}")
COMPARES = re.compile(r"(?i)\s+-[ci]?(?:eq|ne|gt|ge|lt|le|(?:not)?(?:like|match|contains))\s")
STATIC_NAMED = re.compile(r"""(::\s*)(?:(\$\w+)|'(\w+)'|"(\w+)")(?=\s*\()""")
PLAIN_COMMAND = re.compile(r"[a-z_][\w-]*(?:\.(?:bat|cmd|com|cpl|js|msc|ps1|scr|vbs))?")
NO_PLACE = re.compile(r"\[[\w.]+\($|\$\{$|(?<!\S)[-/]\w+=$|[^\s;{(|&][ \t]+[A-Za-z]\w*=[ \t]*$")
# Commands that have no -WhatIf, so $WhatIfPreference does not hold them back.
ALWAYS_RUN = re.compile(r"(?i)(?:get|test|invoke|send|import|select|write|out-(?:null|string|host)|start-(?:process|sleep|job)|new-object|"
                        r"new-scheduledtask|add-type|expand|compress)")
# A field, not a property, of a type that was looked up in the program of PowerShell itself.
OWN_FIELD = re.compile(r"(?is)(?=.*\bgetfields?\b).*\[(?:system\.)?(?:management\.automation\.)?"
                       r"(?:ref|psobject|powershell|psreference|scriptblock|runspaces\.\w+)\]\s*\.\s*assembly\b")
# A script that asks Windows for a function by its name and then calls it.
BY_NAME = re.compile(r"(?i)getprocaddress|getdelegateforfunctionpointer")


# The aliases that Windows PowerShell has from the start, and curl and wget, which are aliases there too.
ALIASES = {
    alias: line.split(":")[0].casefold() for line in """
Add-Content:ac
Clear-Content:clc
Clear-Host:clear cls
Clear-ItemProperty:clp
Clear-Variable:clv
Compare-Object:compare diff
Convert-Path:cvpa
Copy-Item:copy cp cpi
Copy-ItemProperty:cpp
Export-Csv:epcsv
ForEach-Object:foreach %
Format-List:fl
Format-Table:ft
Get-Alias:gal
Get-ChildItem:gci ls dir
Get-CimInstance:gcim
Get-Clipboard:gcb
Get-Command:gcm
Get-Content:gc cat type
Get-Item:gi
Get-Job:gjb
Get-Module:gmo
Get-ItemProperty:gp
Get-Location:gl pwd
Get-Member:gm
Get-PSDrive:gdr
Get-Process:gps ps
Get-Service:gsv
Get-Variable:gv
Get-WmiObject:gwmi
Group-Object:group
Import-Csv:ipcsv
Import-Module:ipmo
Invoke-CimMethod:icim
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
Remove-CimInstance:rcim
Remove-Job:rjb
Remove-Module:rmo
Remove-Variable:rv
Remove-WmiObject:rwmi
Rename-Item:ren rni
Rename-ItemProperty:rnp
Resolve-Path:rvpa
Select-Object:select
Select-String:sls
Set-Alias:sal
Set-Clipboard:scb
Set-Content:sc
Set-Item:si
Set-ItemProperty:sp
Set-Location:cd chdir sl
Set-Variable:set sv
Set-WmiInstance:swmi
Sort-Object:sort
Start-Job:sajb
Start-Process:saps start
Start-Service:sasv
Start-Sleep:sleep
Stop-Job:spjb
Stop-Process:kill spps
Stop-Service:spsv
Tee-Object:tee
Wait-Job:wjb
Where-Object:where ?
Write-Output:echo write
""".split("\n") if line for alias in line.split(":")[1].split()}

# How names are written. PowerShell takes any case, so the readable script gets these back.
NAMES = """Add-Content Add-LocalGroupMember Add-MpPreference Add-Type Clear-Content Clear-EventLog Clear-ItemProperty Compare-Object
Disable-ScheduledTask Enable-ScheduledTask Remove-Service Start-ScheduledTask Unregister-ScheduledTask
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
Set-WmiInstance Mount-DiskImage New-PSSession Enter-PSSession Remove-WmiObject Remove-CimInstance Restart-Service Resume-Service
Suspend-Service Sort-Object Split-Path Start-BitsTransfer Start-Job Start-Process Start-Service Start-Sleep Stop-Computer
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


SET_NEXT = re.compile(r"(?:\s|<#[^#]*(?:#(?!>)[^#]*)*#>)*=(?!=)")
SHORT_WORD = "(?:A[dstz]|By|D[bo]|I[defnpst]|My|No|O[fnrs]|P[cs]|To|U[ip]|Vm|[A-Z]{2,4}s)"
USUAL_CASE = re.compile(rf"(?:[a-z](?=[A-Z][a-z0-9]{{2}}|[A-Z]{{2,4}}s[A-Z])|[A-Z]{{0,3}}[a-z0-9]{{2,}}|{SHORT_WORD}(?![a-z]))"
                        rf"(?:(?:[-_][A-Z]{{0,3}}|[A-Z]{{1,3}})[a-z0-9]{{2,}}|[-_]?{SHORT_WORD}(?![a-z]))*[-_]?[A-Z]*")


def _weird(word):
    """Letters in a case that nobody writes by hand, as tools make it that pick the case of each letter by chance."""
    changes = len(re.findall(r"[a-z][A-Z]", word))
    return changes > 1 and not USUAL_CASE.fullmatch(word)


TOKEN = re.compile("(?P<comment><#.*?(?:#>|\\Z)|(?<![^\\s;{}()|&])#[^\\n]*)|(?P<here>" + PS_HERE + ")"
                   r"""|(?P<single>'[^']*(?:''[^']*)*'?)|(?P<double>"(?:`.|""|[^"`])*"?)|(?P<continued>`\r?\n)"""
                   r"""|(?P<variable>\$\{[^{}]*\}|\$(?:\w+:)?[\w?^$]+)"""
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
MAX_COMMAND = 32_767  # What Windows takes as one command line.
LOOP_SECONDS = 6  # How long after its start the reader still follows loops round by round.
KEPT_STEPS, KEPT_WORK = 20_000, 32 * 1024 * 1024  # What loops leave of the statements and the work that the reader takes on, for what stands behind them.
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


def _data_words(text):
    """Where words stand that are data and no commands: in front of a "=", as the keys of a table, labels of a switch and names in an enum."""
    places, groups, coming = set(), [], ""  # coming is what the next brace at this depth opens.
    for found in TOKEN.finditer(text):
        kind, token, at = found.lastgroup, found[0], found.start()
        inside = groups[-1][0] if groups else ""
        if kind == "word":
            word, before = token.casefold(), text[max(0, at - 1):at]
            if inside in ("switch", "enum") or SET_NEXT.match(text, found.end()):
                places.add(at)
            elif before not in tuple("-$.:[") and (word == "switch" and re.compile(r"\s*(?:\(|-\w)").match(text, found.end())
                                                   or word == "enum" and re.compile(r"\s+\w").match(text, found.end())):
                coming = word
        elif kind != "other":
            continue
        elif token in "([{":
            sign = coming if token == "{" else token
            groups.append((sign or ("@" if text[at - 1:at] == "@" else token), "" if token == "{" else coming))
            coming = ""
        elif token in ")]}" and groups:
            coming = groups.pop()[1]
        elif token == ";":
            coming = ""
    return places


def _plain_words(text, own=()):
    """Backticks and odd case out of the names, and each alias written as the name it stands for, but not the script's own names."""
    pieces, command = [], True
    aliases = {name: meaning for name, meaning in ALIASES.items() if name not in own}
    variables, data = {}, _data_words(text)
    for found in TOKEN.finditer(text):
        kind, token = found.lastgroup, found[0]
        if found.start() in data:
            pieces.append(token)
            continue
        window = text[max(0, found.start() - BEHIND):found.start()]
        before = window.rstrip(" \t")
        starts = not before or before[-1] in ";|{(=\n" or before.endswith("&&")
        if kind == "word":
            word = re.sub(r"`(?!u\{)([^0abefnrtv])", r"\1", token)
            token = word
            if "`" not in word:
                after = text[found.end():found.end() + 1]
                name = aliases.get(word.casefold())
                # A name may be rewritten where it cannot be a part of an address, a path or a text given to a program.
                parameter = bool(re.search(r"(?:^|[\s(])-$", window))
                member = bool(re.search(r"(?:[\])]|::|\$\w+|\$\{[^{}]*\})\.?$", before) and before.endswith((".", "::")))
                if before.endswith("-") and word.casefold() in OPERATORS:
                    token = word.casefold()
                elif member and re.match(r"\s*[-+*/%]?=(?!=)", text[found.end():found.end() + 20]):
                    pass  # It can make a new key of a table, and the case of that is data.
                elif starts and name and after not in ("=", ":", "\\", "/", ".") and not (
                        word.casefold() == "foreach" and re.compile(r"\s*\(").match(text, found.end())) and not (
                        word.casefold() in ("curl", "wget") and re.match(r"[^|;\n]*\s-[a-zA-Z]\s", text[found.end():found.end() + 2000])):
                    token = canonical(name)
                elif word.casefold() in KEYWORDS and (starts or before.endswith("}")):
                    token = word.casefold()
                elif starts or parameter or member or before.endswith("["):
                    if word.casefold() in CASED:
                        token = CASED[word.casefold()]
                    elif _weird(word):
                        token = word.lower()
        elif token in ("%", "?") and token in aliases and starts and re.compile(r"\s*\{").match(text, found.end()):
            token = canonical(ALIASES[token]) + ("" if text[found.end():found.end() + 1].isspace() else " ")
        elif kind == "variable":
            token = variables.setdefault(token.casefold(), token.lower() if _weird(token[1:].strip("{}")) else token)
        pieces.append(token)
    text = "".join(pieces)
    # A name in quotes after & or . is the command itself. A sum or a call around it keeps the line as it was.
    def called(match):
        name = match[2] or match[3]
        name = aliases.get(name.casefold(), name)
        return match[1] + canonical(name) + " " * bool(match[4]) if name.casefold() in COMMANDS else match[0]

    name = r"'([\w-]+|%|\?)'"
    return re.sub(rf"(?m)(^[ \t]*|[;{{(|=][ \t]*)[&.][ \t]*(?:{name}|\([ \t]*{name}[ \t]*\))(?:(?=([(${{@\"']))|(?=[\s;|)}}&]|$))", called, text)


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
            if not re.compile(r"[ \t]*(?:[|).,;\]-]|-\w)|\s*(?:else|elseif|catch|finally|while|until)\b", re.I).match(text, found.end()):
                end()
        elif token in ("(", "["):
            opened = bool(re.search(r"(?i)\bparam\s*$", line[-20:]))
            line += token
            groups.append([("param" if opened else token), False])
        elif token in (")", "]") and inner in ("(", "[", "param"):
            closed, indented = groups.pop()
            if indented and not line.strip():
                indent = sum(group[1] for group in groups)
            elif indented:
                end()
            line += token
            if closed == "param" and re.compile(r"[ \t]*[^\s;#]").match(text, found.end()):
                end()
        elif token == ";" and inner in ("", "block", "table"):
            end()
        else:
            line += token
    end()
    return "\n".join(lines) + "\n"


def readable(text, deadline, own=()):
    """The script with its disguise removed, still a script that does the same. own: names that it gives another meaning, or removes."""
    if len(text) > MAX_SCRIPT:
        return None
    try:
        # Writing constants out is for the eye only, so it never takes the time of a whole reading.
        plain = _plain_words(_fold(_plain_words(_plain_names(text), own), min(deadline, time.monotonic() + 3)), own)
        return _layout(plain)
    except (RecursionError, ValueError, IndexError):
        return None


MORE_LOOKS = 2000  # How often in all the reader looks again at statements that ran many times already.
REPEATS = "The script repeats some steps very often. Peelback stopped looking at their values, so this list can be incomplete."
CHANCE = "It picks a value at random. Where the report shows one, it is only an example."


class _Unclear(str):
    """A call that hardly hides a step, such as Delete() of something that is no file. The note names it, and the score does not fall."""


class _Reader(PowerShell, Shell):
    ps_size = MAX_FILE
    ps_depth_limit = 32  # A script nests its blocks deeper than a command line does.

    def __init__(self, world, events, deadline, path, data):
        super().__init__(world, path, (), ntpath.dirname(path))
        self.events, self.deadline, self.ps_source = events, deadline, data
        self.name = ntpath.basename(path)
        self.can_be = {}  # How a call of a function reads in the report that gives one of several values.
        self.shown_names = {}  # How a variable reads in the report when its value cannot be told.
        self.addresses = {}  # From which addresses a variable comes.
        self.asked, self.nesting = [], 0  # The addresses that were asked for, in order, and how deep the walk is in blocks.
        self.marks, self.began = {}, {}  # Where in that list the statement and the pipeline of each depth began.
        self.filling = []  # Variables whose statement is still running: (depth, name, where its requests begin).
        self.fields = set()  # Fields of starts that the script set, like s.arguments.
        self.texts = [{}]  # What they read as, for each block that the walk is in: in an uncertain block the walker keeps none.
        self.told = []  # What was reported or shown, to tell which addresses were not.
        self.made_by = {}  # The expression that made a variable whose value cannot be told.
        self.sources_of = {}  # The expression that made any variable.
        self.objects = {}  # The type of an object that a variable holds.
        self.later = []  # Code that the walk does not reach by itself: (code, level, always a may, for another PowerShell).
        self.levels, self.level_now = {}, 0
        self.seen_code, self.quiet, self.endless, self.visits = {}, False, False, {}
        self.blocks_run, self.ran = set(), set()  # Blocks that are kept already, and the code of all that ran.
        self.previous = self.feeding = ""
        self.ps_loop_limit, self.steps = 65536, 200_000
        self.started = time.monotonic()
        self.kept_blocks = []
        self.by_name = self.fetches = False
        self.reached = []  # Addresses that go to a function of Windows.
        self.perhaps = {}  # What a variable may hold after the branches of the script: (names, name) to values.
        self.blocks = self.block = 0  # The number of blocks that the walk began, and the one that it is in.
        self.left = {}  # In which block an uncertain variable got its value.
        self.item_from = ""  # What gives the items of ForEach-Object.
        self.heads = {}  # The first command of the pipeline of each depth.
        self.receiving = {}  # The variable that takes what the statement of each depth gives.
        self.task_programs = {}  # What a variable with an action of a scheduled task runs.
        self.own_names = None  # The functions of the script.
        self.unsure = set()  # Functions that only an uncertain block defines or removes.
        self.now, self.silent, self.loud = [], {}, set()  # The statements that are being read, and those from which no step came.
        self.acts, self.telling, self.looks = 0, set(), 0  # How many steps were told, by which statements, and the looks past the first.
        self.stages = {}  # The commands of the pipeline of each depth so far.
        self.tables = {}  # The blocks inside the tables of the statement of each depth.
        self.odd_names = {}
        self.run, self.came = Counter(), {}  # The commands that the walk came to: in this block, and in each piece of code.
        self.drives = {}  # Drives of the script that lead into the registry.
        self.unfollowed = {}  # Commands that it came to and that nothing here knows.
        self.settings, self.in_settings = None, False  # The block of a configuration, in which "node" names a computer.

    def code(self, text):
        return _full_types(_script_code(self.plain(text), ".ps1"))

    def plain(self, text):
        """The code with plain names, without the words of an enum, which are no commands, and without the module in front of a cmdlet.
        The module stays where the script has a function of that name: it says that the function is not meant."""
        text = _plain_names(text, self.odd_names)
        if "enum" in text.casefold() and (found := list(ENUM.finditer(_script_code(text, ".ps1", mask_strings=True)))):
            for match in reversed(found):
                text = text[:match.start(1)] + re.sub(r"\S", " ", match[1]) + text[match.end(1):]
        if ":" in text and "switch" in text.casefold():  # The label of a switch says nothing about what it does.
            for match in LABELLED.finditer(_script_code(text, ".ps1", mask_strings=True)):
                text = text[:match.start()] + " " * len(match[0]) + text[match.end():]
        if "\\" in text:
            own = {name.casefold() for name in MADE_FUNCTION.findall(text)} | self.functions.keys()
            text = QUALIFIED.sub(lambda m: m[0] if m[1].casefold() in own else m[1], text)
        return text

    # What the walker asks for.

    def follow(self, command, doubtful, folder):
        return iter(())

    @property
    def ps_cmdlets(self):
        return COMMANDS

    def ps_cmdlet(self, name):
        return name in ALIASES or name in COMMANDS or super().ps_cmdlet(name)

    def ps_named(self, name):
        return name in LAUNCHERS or name in ALIASES or super().ps_named(name)

    def step(self, text):
        if time.monotonic() > self.deadline:
            raise TimeoutError
        if self.put_away:
            functions, name, entry = self.put_away
            for known in (functions, self.functions):
                known.setdefault(name, entry)
            self.put_away = None
        return super().step(text)

    def powershell(self, code, doubtful=False, depth=0):
        if code.strip() in self.tables.get(self.nesting, ()):  # A table only keeps the block.
            if code not in self.blocks_run:
                self.blocks_run.add(code)
                self.kept_blocks.append((code, self.level_now))
            return None
        if not self.quiet:
            self.ran.add(code.strip())
        level = self.levels.get(code.strip())
        previous = self.level_now
        self.by_name = self.by_name or bool(BY_NAME.search(code))
        if level is not None:
            self.level_now = level
        guard, block = self.ps_guard, self.block
        self.nesting += 1
        self.blocks += 1
        self.block = self.blocks
        self.texts.append({})
        outer, self.run = self.run, Counter()
        around, self.in_settings, self.settings = self.in_settings, code == self.settings, None
        said, self.ps_said_ran = self.ps_said_ran, ()
        try:
            return (yield from super().powershell(code, doubtful, depth))
        finally:
            self.in_settings, self.ps_said_ran = around, said
            for key, times in self.run.items():
                known = self.came.setdefault(key, {})
                known[code] = max(times, known.get(code, 0))
            self.run = outer
            self.level_now = previous
            self.nesting -= 1
            self.texts.pop()
            self.ps_guard, self.block = guard, block

    put_away = None  # A function that this statement does not mean, because it names the module of the real cmdlet.

    def ps_head(self, text, uncertainty=None):
        if not self.put_away and "\\" in text and (match := QUALIFIED.match(text.lstrip("&. '\""))) and (
                entry := self.functions.pop(name := match[1].casefold(), None)):
            self.put_away = self.functions, name, entry
        return super().ps_head(text, uncertainty)

    def ps_class_calls(self, part, guard, depth):
        self.marks[self.nesting] = len(self.asked)  # The first thing that a statement does.
        return (yield from super().ps_class_calls(part, guard, depth))

    def ps_keep(self, body):
        if body.strip() and not self.quiet and body not in self.blocks_run:
            self.blocks_run.add(body)
            self.kept_blocks.append((body, self.level_now))

    def ps_default(self, code):
        spilled = [*self.ps_spilled]
        if self.quiet or not any((call[1] or "").casefold() in self.functions for call in PS_INNER_CALL.finditer(code)):  # Such a call says it itself.
            with self.silence():
                value = super().ps_default(code)
        else:
            value = None
        if self.quiet:
            return value
        if self.nesting > MAX_SHELLS * 2:  # Too deep to run it right here.
            self.later.append((self.ps_expand(code), self.level_now, self.ps_guard, False))
            return value
        self.ps_spilled = spilled  # What it changes is known once it ran.
        with self.ps_result() as result:
            for _ in self.aside(self.powershell(code, self.ps_guard, self.nesting)):
                pass
        return value if value is not None else self.ps_result_value(result) if result else None

    def ps_value_of(self, code, args=None):
        if args is None and code.strip() in self.ps_said_ran:
            spilled = [*self.ps_spilled]
            with self.silence():
                value = super().ps_value_of(code)
            self.ps_spilled = spilled
            return value
        return super().ps_value_of(code, args)

    def ps_loop(self, word, head, body, tail, guard, depth):
        if self.quiet and not body.strip():  # A block that was blanked to look at what stands around it.
            return None
        return (yield from super().ps_loop(word, head, body, tail, guard, depth))

    def ps_worth(self, rounds):
        # A loop over a large payload costs much for every round. What stands behind it matters more.
        return rounds < 2 or self.steps > KEPT_STEPS and self.world.work > KEPT_WORK and time.monotonic() - self.started < LOOP_SECONDS

    def ps_decode_loop(self, variable, count, body, guard):
        # What a payload decodes to is worth reading also where it is not sure that the loop runs.
        return super().ps_decode_loop(variable, count, body, False)

    def ps_emitting_loop(self, variable, count, body, guard):
        return super().ps_emitting_loop(variable, count, body, False)

    def ps_emitted(self, value, guard, piped=False):
        if guard and not self.ps_results_guard and isinstance(self.ps_results, _Results) and not piped:
            self.ps_results.chancy = True
        if isinstance(self.ps_results, _Results) and not piped and (not guard or isinstance(value, (list, range))):
            self.ps_results.several = True
        super().ps_emitted(value, guard and value in (None, ""), piped)

    def ps_can_give(self, call, result, ended):
        told = [*list.__iter__(result)] if ended in ("return", "maybe return") or not getattr(result, "several", True) else ()
        if len(told) > 1 and all(item is None or type(item) in (str, int) for item in told) and len({*told}) > 1:
            self.can_be[call.strip()] = self.either(told)
        else:
            self.can_be.pop(call.strip(), None)

    def ps_hand_on(self, result):
        super().ps_hand_on(result)
        if getattr(result, "chancy", False) and isinstance(self.ps_results, _Results):
            self.ps_results.chancy = True

    ps_results_guard = False  # Whether the statement that takes the results was uncertain already.

    @contextmanager
    def ps_result(self):
        before, name = (self.ps_results, self.ps_results_guard), self.receiving.get(self.nesting)
        self.ps_results, self.ps_results_guard = result, _ = _Results(), self.ps_guard
        try:
            yield result
        finally:
            self.ps_results, self.ps_results_guard = before
            if result.chancy and name and (text := self.either(_told(result))):
                self.shown_names[name] = text

    def aside(self, steps):
        """Steps for the arguments of a statement: what they give is not what the variable of the statement gets."""
        name = self.receiving.pop(self.nesting, None)
        result = yield from steps
        if name:
            self.receiving[self.nesting] = name
        return result

    def ps_inner_calls(self, rest, guard, depth, runners=False):
        return self.aside(super().ps_inner_calls(rest, guard, depth, runners))

    def ps_text_steps(self, part, ran, guard, depth):
        return self.aside(super().ps_text_steps(part, ran, guard, depth))

    def ps_result_value(self, items):
        if isinstance(items, _Results) and items.chancy:
            told = _told(items)
            if len(told) > 1:
                return None
            if told and isinstance(told[0], str):  # Each way out of the function gives the same.
                return told[0]
        # What a function gives back where all goes well is what matters: "return $null" for a failure does not.
        told = [item for item in items if not (item is None or isinstance(item, str) and not item)]
        return super().ps_result_value(told or list(items))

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
            if source:  # Now the block of a table does more than stand in it.
                self.tables[self.nesting] = ()
            run = PS_SECOND_RUNS.match(part)
            second = ".addscript" in part.casefold() or run and any(kind == "addscript" for kind, _ in self.names.get(("$second", run[1].casefold())) or ())
            from_text = word in ("invoke-expression", "iex") or ".invokescript" in part.casefold() or second
            if source and from_text:
                self.hidden(source, "code that the script runs in a second PowerShell" if second
                            else "code that the script runs with Invoke-Expression")
                found = (self.plain(source), *found[1:])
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

    def ps_was(self, name, value):
        given = re.findall(rf"(?i){re.escape(name)}\s*=(?!=)\s*('[^']*'|\"[^\"]*\")", self.handler)
        if text := self.either([value, *map(self.value, given), None]):
            self.shown_names[name[1:]] = text

    handler = ""  # The block that may have run, such as the one behind catch.

    def ps_perhaps(self, code):
        self.handler = code
        super().ps_perhaps(code)
        self.handler = ""

    def either(self, values):
        """The values that something can have here, at most three. What is no short text or number counts as another value."""
        known = list(dict.fromkeys(str(value) for value in values
                                   if type(value) is int or isinstance(value, str) and 0 < len(value) <= 200))
        more = len(known) not in (2, 3) or any(str(value) not in known for value in values)
        return known and "‹" + " or ".join(known[:3] + ["another value"] * more) + "›" or ""

    @contextmanager
    def ps_scope(self, local):
        with super().ps_scope(local):
            try:
                yield
            finally:
                if local and self.perhaps:
                    self.perhaps = {key: values for key, values in self.perhaps.items() if key[0] != id(self.names)}

    def ps_doubt(self, holder, key=None):
        place = id(holder), key
        if isinstance(key, str) and key[:1] == "$":
            old = holder.get(key)
            if place not in (self.ps_doubted or {}):
                if old is not None:
                    self.perhaps[place] = [old]
            elif self.left.get(place) != self.block and key[1:] == self.replaced:  # Another branch inside this one.
                self.perhaps.setdefault(place, []).append(old)
            self.left[place] = self.block
            if self.ps_repeats and key[1:] != self.steady:  # The next round can make another value of it.
                self.perhaps.setdefault(place, []).append(None)
        super().ps_doubt(holder, key)

    replaced = ""  # The variable that the statement gives a new value, not one made from the old.
    steady = ""  # The variable that the statement gives a value which other variables have no part in.

    def ps_end_doubt(self):
        for holder, key in (self.ps_doubted or {}).values():
            if isinstance(key, str) and key[:1] == "$":
                self.ps_left(holder, key, holder.get(key))
        self.left = {}
        super().ps_end_doubt()

    def ps_left(self, holder, key, value):
        """One more value that a variable may have behind an uncertain block."""
        values = self.perhaps[id(holder), key] = self.perhaps.get((id(holder), key), [])[:9]
        values.append(self.shown_names.pop(key[1:], None) if value is None else value)
        if text := self.either(values):
            self.shown_names[key[1:]] = text

    def ps_store(self, assignment, value, guard, block=False):
        key = re.sub(r"^\$(?:script|global|local):", "$", assignment[2].casefold().replace("{", "").replace("}", ""))
        names = self.ps_names(assignment[2].casefold().replace("{", "").replace("}", ""))
        old = names.get(key) if guard and value is None and not assignment[3] and re.fullmatch(r"\$\w+", key) else None
        super().ps_store(assignment, value, guard, block)
        if old is not None:
            self.perhaps[id(names), key] = [old]
            self.ps_left(names, key, None)

    def ps_drawn(self, value):  # A name made up by chance, such as a new GUID or a temporary file.
        self.events.note(CHANCE)
        return super().ps_drawn(value)

    def ps_random(self, rest, incoming=None):
        self.events.note(CHANCE)
        return super().ps_random(rest, incoming)

    def ps_static(self, kind, member, arguments):
        if kind in ("scriptblock", "management.automation.scriptblock") and member == "create" and arguments and len(arguments) == 1:
            if isinstance(arguments[0], str):
                self.hidden(arguments[0], "code that the script makes into a script block")
        return super().ps_static(kind, member, arguments)

    def write_file(self, path, chunks, doubtful, append=False):
        chunks = list(chunks)
        # A file is looked at by itself, so its addresses are not lost.
        self.told += [bytes(chunk).replace(b"\0", b"").decode("latin-1") for chunk in chunks if isinstance(chunk, (bytes, bytearray))]
        known = path and "$unknown" not in path and not path.startswith("(")
        if known and chunks and all(isinstance(chunk, (bytes, bytearray)) for chunk in chunks):
            data = b"".join(chunks)
            if data:
                where = shell_path(path, self.cwd) or path
                self.events.layer(ntpath.basename(where) or "file", data, "file that the script writes", None, self.level_now,
                                  self.pretty(where))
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
        self.seen_code[form, source] = None
        if form != "powershell":  # The reader of that format says what it does.
            self.told.append(source)
        level = self.level_now
        if form == "powershell":
            self.levels[self.code(source).strip()] = level + 1
        ending = {"powershell": "ps1", "batch": "cmd", "vbscript": "vbs", "javascript": "js", "shell": "sh"}[form]
        self.events.layer(f"decoded-{len(self.seen_code)}.{ending}", source.encode("utf-8", "replace"), what, form, level)

    def unseen(self, part, piped):
        """Code that runs and that cannot be read: say where it comes from."""
        found = list(dict.fromkeys(self.asked[self.began.get(self.nesting, len(self.asked)):]
                                   + self.sources(part + " " + (piped or self.feeding))))
        for address in found:
            self.act("unknown-code", f"the answer from the web: {address}")
        if not found:
            told = re.sub(r"(?<!\s)\s+[\d*]?>$", "", self.short(part, 120).strip())  # The walk cuts "2>&1" in two.
            if " " not in told and (fed := piped or self.feeding):
                told, part = f"{self.short(fed, 120)} | {told}", fed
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

    def behind(self, text):
        """The text with the expressions that made its variables, and what made those, at most twelve."""
        waiting, seen, found = [text], set(), []
        while waiting and len(found) < 12:
            found.append(waiting.pop(0))
            for name in map(str.casefold, re.findall(r"\$(\w+)", found[-1])):
                if name not in seen and name in self.sources_of:
                    seen.add(name)
                    waiting.append(self.sources_of[name])
        self.world.within(not waiting)
        return "\n".join(found)

    def sources(self, text):
        """The addresses that the script asked for to get what the variables of this text hold."""
        return list(dict.fromkeys(address for name in re.findall(r"\$\{?([\w:]+)", text)
                                  for address in self.addresses.get(name.casefold().split(":")[-1], ())))

    def unnamed(self, code):
        """Addresses in the script and in the code it hid that no step names. Comments are blank already."""
        told, found = "\n".join(self.told).casefold(), {}
        for text in (code, *(_script_code(source, ".ps1") for form, source in self.seen_code if form == "powershell")):
            for match in NAMED.finditer(re.sub(r"(?i)\bhelpuri\s*=\s*(?:'[^']*'|\"[^\"]*\")", "", text)):
                address = re.sub(r"[^\w/]+$", "", match[0])
                if re.search(r"//.*\w", address) and not FORMATS.match(address):
                    found.setdefault(address.casefold(), address)
                if len(found) >= 500:
                    break
        return [self.short(address) for key, address in found.items() if key not in told]

    # Values as the report shows them.

    def pretty(self, text):
        if "ps_answer" in text:
            text = re.sub(r"(?<!\()\$(ps_answer\d+_\d+)", r"(\1)", text)
            text = re.sub(r"\$?\b(ps_answer\d+_\d+)", lambda match: self.short(self.ps_answers.get("$" + match[1], "..."), 60), text)
        if self.can_be and "\u2039" in text:
            text = re.sub(r"\u2039(\$\()?([^\u2039\u203a]+?)(?(1)\))\u203a", lambda match: self.can_be.get(match[2].strip()) or match[0], text)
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
        if type(result) is list:
            return [str(item) if isinstance(item, (_GuessText, _GuessChar)) else item for item in result]
        return str(result) if isinstance(result, (_GuessText, _GuessChar)) else int(result) if type(result) is _Guess else result

    @staticmethod
    def whole_word(word):
        """One text in double quotes for a word that goes on with quotes. Anything else stays as it is."""
        parts, at = [], 0
        while at < len(word):
            if not (match := WORD_PARTS.match(word, at)):
                return word
            part, at = match[0], match.end()
            if part[0] == "'":
                part = re.sub(r'([`$"])', r"`\1", part[1:-1].replace("''", "'"))
            elif part[0] == '"':
                part = part[1:-1]
            elif part[0] == "$" and part[1] != "{":
                part = "${" + part[1:] + "}"
            parts.append(part)
        return '"' + "".join(parts) + '"'

    def shown(self, expression, depth=0):
        """The value of an expression, or how it reads when parts of it cannot be told."""
        expression = expression.strip()
        if not expression or depth > 6:
            return ""
        if expression.casefold() in ("$true", "$false", "$null"):
            return expression.casefold()
        if expression[0] not in "'\"-([{@" and ("'" in expression or '"' in expression):
            expression = self.whole_word(expression)
        if "$" in expression and (PS_BARE_ADDRESS.fullmatch(expression)
                                  or re.fullmatch(r"[^\s'\"()\[\]{},;+]+[\\/][^\s'\"()\[\]{},;+]*", expression)):
            expression = '"' + expression + '"'
        if re.fullmatch(r"[^\s'\"$()@\[\]{},;+][^\s'\"$()\[\]{},;+]*", expression) and not re.fullmatch(r"\d+", expression):
            return expression
        value = self.value(expression)
        if value in (None, "") and (given := re.fullmatch(r"(?i)\$(args\[\d+\])", expression)):
            return f"‹{given[1]}›"
        if type(value) in (str, int) and not isinstance(value, bool):
            return self.pretty(str(value))
        if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
            return self.pretty(", ".join(value))
        if "," in expression and len(parts := self.pieces(expression, ",")) > 1 and all(map(PLAIN_ITEM.fullmatch, parts)):
            return ", ".join(self.shown(part, depth + 1) for part in parts)
        if len(expression) >= 2 and expression[0] == expression[-1] == '"':
            parts = [*self.world.limit(_text_parts(expression[1:-1]), 5000)]
            return self.pretty("".join(re.sub(r"`(.)", r"\1", part) if at % 2 == 0 or part[0] == "`" else self.within(part[2:-1], depth + 1)
                                       if part.startswith("$(") else self.shown(part, depth + 1) for at, part in enumerate(parts)))
        if expression.startswith("(") and not _group(expression, "(", ")")[1].strip():
            return self.within(_group(expression, "(", ")")[0], depth + 1)
        parts = self.pieces(expression, "+")
        if len(parts) > 1 and self.joins(parts):
            return "".join(self.shown(part, depth + 1) for part in parts)
        if match := re.fullmatch(r"(?i)join-path\s+(.+)", expression, re.S):
            words, given = [], iter(self.words(match[1]))
            for word in given:
                if flag := re.match(r"(?s)-([A-Za-z]\w*)(:?)(.*)", word):
                    extra = _ps_join_flag(flag[1].casefold(), flag[2])
                    word = flag[3] or (next(given, "") if extra else "")
                    word = "" if extra else word
                words += [word] if word else []
            return "\\".join(self.shown(word, depth + 1).rstrip("\\") for word in words)
        if match := re.fullmatch(r"(?i)\$\{?env:([\w()]+)\}?", expression):
            return f"%{match[1].upper()}%"
        if match := re.fullmatch(r"\$\{?((?:\w+:)?\w+)\}?((?:\.\w+)*)", expression):
            name, rest = match[1].casefold().split(":")[-1], match[2]
            if not rest and name in self.shown_names:
                return self.shown_names[name]
            if text := self.text_of(name + rest.casefold()):
                return text
            if name in ("pscommandpath",) or name == "myinvocation" and rest.casefold() == ".mycommand.path":
                return self.name
            if name == "profile":
                return "$PROFILE"
            if name in ("_", "psitem") and rest:
                return f"‹item{rest}›"
            return f"‹{match[1]}{rest}›"
        return "‹" + (self.short(self.filled(expression), 160) if "|" in expression else self.short(expression, 60)) + "›"

    def joins(self, parts):
        """Whether a sum puts texts together: its first part is a text, or not known and in front of a text that is no number."""
        first = self.value(parts[0])
        if first is None and not re.match(r"\s*(?:['\"]|\[string\])", parts[0], re.I):
            first = self.value(parts[1])
            return isinstance(first, str) and not re.fullmatch(r"\s*(?:[-+]?[\d.]+(?:e[-+]?\d+)?|0x[\da-f]+)?\s*", first, re.I)
        return first is None or isinstance(first, str)

    def listed(self, expression):
        """The items of an argument that can be a list, each as the report shows it."""
        expression = expression.strip()
        value = self.value(expression) if expression[:1] in tuple("'\"$(@[") else None
        if isinstance(value, list) and value and all(type(item) in (str, int) for item in value):
            return [self.pretty(str(item)) for item in value]
        if type(value) in (str, int):
            return [self.pretty(str(value))]
        inner = expression.removeprefix("@")
        if inner.startswith("(") and not (group := _group(inner, "(", ")"))[1].strip():
            return self.listed(group[0]) if len(self.pieces(group[0], ",")) > 1 else [self.shown(expression)]
        return [self.shown(item) for item in self.pieces(expression, ",") if item.strip()]

    def origin(self, source, depth=0):
        """The command that made what an expression holds, followed back through variables, groups and the pipeline."""
        source = source.strip()
        match = _last_item(source)
        if match and not re.match(r"(?i)(?:(?:get|new)-\w|(?:gwmi|gcim|gps|gsv|nsn|ps)\s|\[[\w.]+\]\s*::\s*new\s*\()", source):
            name = (match[1] or "").casefold()
            inner = self.feeding or self.item_from if name in ("_", "psitem") else self.made_by.get(name, "") if name else match[0][1:-1]
            inner = re.sub(r"^\s*(?:\[[\w.\[\]]+\]\s*)?\$[\w:]+\s*\+?=(?!=)", "", inner) if name in ("_", "psitem") else inner  # "$x = gci a | % ..."
            if inner.strip() == source or name and depth >= 4:  # "$_ | ..." and "$a = $a | ..." lead back to themselves.
                return ""
            return self.origin(inner, depth + 1) if self.world.within(depth < 12) else ""
        return source

    def file_object(self, owner):
        """The path of the file or folder that an object stands for, or how the script finds it. Empty for any other object."""
        source = self.origin(re.sub(r"\[[^\[\]]*\]$", "", owner))
        if "$_" in owner and re.match(r"(?i)(?:\?|(?:where|sort|select)(?:-object)?)\s", source):
            source = next((stages[0] for stages in reversed(self.stages.values()) if FILE_OBJECT.match(stages[0])), "")
        if not (made := FILE_OBJECT.match(source)):
            return ""
        if made[1]:
            named, position = self.bound(source[made.end():], ("path", "literalpath", "filter", "include", "exclude", "depth", "erroraction"))
            path = self.shown(named.get("path", named.get("literalpath", position[0] if position else "")))
            return path if path and made[1].casefold() in ("get-item", "gi") else f"‹{self.short(self.filled(source), 160)}›"
        return self.shown(re.sub(r"(?i)^-argumentlist\s+", "", source[made.end():].strip()).strip("()"))

    def fed_by(self):
        """The pipeline that feeds this command, as the report shows it."""
        return f"‹{self.short(self.filled(self.pipeline() or self.feeding), 160)}›"

    def filled(self, text):
        """The text with the values of the variables that hold one short text or number."""
        def value(match):
            known = self.shown(match[0])
            return match[0] if not known or "‹" in known or len(known) > 100 or match[0].casefold() in ("$_", "$null") else known

        return re.sub(r"\$(?:env:)?\w+(?![\w:(\[]|\.\w)", value, text[:2000])

    def pipeline(self, depth=None):
        return " | ".join(re.sub(r"[\w-]+", lambda m: canonical(ALIASES.get(m[0].casefold(), m[0])), stage, count=1)
                          for stage in self.stages.get(self.nesting if depth is None else depth, ())[:-1])

    def feeds(self, owner):
        """How the pipeline that gives $_ reads. Empty for any other object."""
        depth = next((depth for depth in range(self.nesting, -1, -1) if len(self.stages.get(depth, ())) > 1), None)
        return self.pipeline(depth) if depth is not None and re.fullmatch(r"(?i)\$(?:_|psitem)", owner) else ""

    def served(self, source):
        """The processes or the service that an expression with Get-Process or Get-Service gives."""
        made = self.origin(source)
        if FILTER.match(made):  # What stands in front of the filter says what comes.
            made = self.feeds(source) or made
        first, *filters = self.pieces(made, "|")
        if not (match := SERVED.match(first)):
            return ""
        named, position = self.bound(match[3] or "", ("name", "id", "displayname", "computername", "erroraction"))
        which = next((named[key] for key in ("name", "id", "displayname") if key in named), position[0] if position else "")
        service = "service " if match[2] or (match[1] or "").casefold() == "service" else ""
        if not which and (service or filters):  # A variable can hold less: "$s = Get-Service | Where-Object ...".
            made = source.strip() if re.fullmatch(r"\$(?!_$)\w+", source.strip()) and not filters else re.sub(r"{ +}", "{...}", self.filled(made))
            return f"{service}‹{self.short(made, 160)}›"
        return which and service + ", ".join(self.listed(which))

    def unrelated(self, owner, method):
        """Whether an object whose Stop or SetValue is called is known to be no service and no registry key: a timer, or a field of a type."""
        for _ in range(4):
            name = re.fullmatch(r"\$(?:\w+:)?(\w+)", owner.strip())
            owner = self.sources_of.get(name[1].casefold(), "") if name else owner
        return _other_kind(owner, method)

    def wmi_class(self, source):
        """The class of the WMI objects that an expression gives, and the name that its filter asks for."""
        outside = (0, 1) if re.search(r"(?i)\$(?:_|psitem)\b", source) else (0,)
        for given in (source, *(self.heads.get(self.nesting - out, "") for out in outside)):  # Filters may stand in between.
            made = self.ps_literals(self.origin(given))
            if match := re.match(r"(?i)(?:get-(?:wmiobject|ciminstance)|gwmi|gcim)\b.*?\b(win32_\w+)", made, re.S):
                named = re.search(r"(?i)\bname\s*(?:=|like)\s*[\\'\"]*([^'\"\\]+)", made)
                return match[1].casefold(), named[1] if named else ""
        return "", ""

    def within(self, code, depth):
        """What $(...) puts into a text. A word that stands there alone is a command, and a sum is no text."""
        if type(value := self.value(code)) is int:
            return str(value)
        text = self.shown(code, depth)
        if not text or text != code.strip(" \t\r\n()") or self.value(code) is not None:
            return text
        return "‹...›" if re.fullmatch(r"[\d\s.+*/%-]*", text) else f"‹{text}›"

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
        return list(self.each_word(text, _script_code(text, ".ps1", mask_strings=True)))

    def bound(self, text, known=()):
        """Named and positional arguments of a command, with a splatted table filled in."""
        named, position, words, at = {}, [], self.splatted(text, tables=False), 0
        while at < len(words):
            word = words[at]
            at += 1
            if flag := re.fullmatch(r"-([A-Za-z]\w*)(?::(.*))?", word, re.S):
                key = flag[1].casefold()
                fits = [name for name in known if name.startswith(key)]
                key = key if key in known else fits[0] if len(fits) == 1 else key
                if flag[2]:
                    named[key] = flag[2]
                elif key in SWITCHES or not fits and len(key) > 2 and any(switch.startswith(key) for switch in SWITCHES):
                    named[key] = "$true"
                elif at < len(words) and not re.match(r"-[A-Za-z]", words[at]):
                    named[key] = words[at]
                    at += 1
                else:
                    named[key] = "$true"
            elif re.fullmatch(r"@(?:\w+:)?\w+", word):
                table = self.ps_splat(word[1:])
                for key, value in table.items() if isinstance(table, dict) else ():
                    if isinstance(value, list) and all(isinstance(item, str) for item in value):
                        named[key] = ",".join(map(_ps_quote, value))
                    elif isinstance(value, tuple) and value[0] == "task-action":
                        named[key] = "(New-ScheduledTaskAction " + " ".join(
                            f"-{word} {_ps_quote(value[1][word])}" for word in ("execute", "argument") if value[1].get(word)) + ")"
                    else:
                        named[key] = _ps_quote(str(value)) if isinstance(value, (str, int)) else "$" + key
                if not isinstance(table, dict):
                    position.append(word)
            else:
                position.append(word)
        return named, position

    def splatted(self, text, tables=True):
        """The words of a command with what a list, or also a table, hands on to it in place of "@name"."""
        words = []
        for word in self.words(text):  # A list hands on each of its items by itself.
            items = self.ps_splat(word[1:]) if re.fullmatch(r"@(?:\w+:)?\w+", word) else None
            if isinstance(items, list) and all(type(item) is int or isinstance(item, str) for item in items):
                words += (item if word.casefold() == "@args" and re.fullmatch(r"-[A-Za-z]\w*:?", str(item)) else _ps_quote(str(item)) for item in items)
            elif tables and isinstance(items, dict):
                for key, item in items.items():
                    words += [f"-{key}"] if item is True else [f"-{key}", _ps_quote(str(item)) if isinstance(item, (str, int)) else "$" + key]
            else:
                words.append(word)
        return words

    # Watching the walk.

    def act(self, kind, detail="", may=None):
        if not self.quiet:
            may = self.ps_guard or not self.world.active if may is None else may or not self.world.active
            self.events.action(kind, shown := self.pretty(detail), may)
            self.told += dict.fromkeys((detail, shown))
            self.acts += 1
            if kind in ("request", "download", "send") and (asked := ASKED.match(detail)):
                self.asked.append(asked[1])

    def ps_see(self, part, before, piped):
        if self.quiet:
            return
        if before == "&" and not part.startswith("&"):
            part = "& " + part
        # A block in the stage before leaves its own statements behind it, so the stage itself counts.
        self.feeding = (self.stages.get(self.nesting) or [self.previous])[-1] if before == "|" else ""
        self.previous = part
        stages = self.stages[self.nesting] = [*(self.stages.get(self.nesting, ())[-8:] if before == "|" else ()), part]
        if len(stages) > 1 and re.match(r"(?i)(?:\?|(?:where|select|sort)-object)\s", piped):  # The filter alone says too little.
            piped = self.pipeline()
        start = self.marks.get(self.nesting, len(self.asked))
        if before != "|":
            self.began[self.nesting], self.heads[self.nesting] = start, part
            for depth, name, since in self.filling:  # The statements before this one are done.
                if depth >= self.nesting:
                    self.addresses[name] = list(dict.fromkeys([*self.addresses.get(name, ()), *self.asked[since:start]]))
            self.filling = [entry for entry in self.filling if entry[0] < self.nesting]
        elif "{" in part:
            self.item_from = self.feeding
            self.addresses["_"] = self.asked[self.began.get(self.nesting, start):] + self.sources(self.feeding)
        if SAYS.match(_script_code(part, ".ps1", mask_strings=True)):
            self.told.append(part)
        self.visits[part] = visit = self.visits.get(part, 0) + 1
        self.tables[self.nesting] = self.table_blocks(part) if "@{" in part else ()
        if made := MADE_FUNCTION.match(part):
            name = made[1].casefold()
            if not self.ps_guard:
                self.unsure.discard(name)
            elif name not in self.functions:
                self.unsure.add(name)
        if visit > 24:  # A statement of a long loop has seldom new things to show, and looking costs as much as running it.
            if part not in self.telling or "$" not in part:
                return
            self.looks += 1
            if self.looks > MORE_LOOKS or not self.ps_worth(visit):
                self.events.note(REPEATS)
                return
        if (receiver := self.receiving.pop(self.nesting, None)) and before == "|":
            self.shown_names.pop(receiver, None)  # The pipeline makes something else of it.
        assignment = re.match(r"\s*(?:\[[\w.\[\]]+\]\s*)?\$\{?((?:\w+:)?\w+)\}?\s*(\+?=)(?!=)\s*", part)
        self.replaced = self.steady = ""
        if loop := re.match(r"(?i)\s*foreach\s*\(\s*(?:\[[\w.\[\]]+\]\s*)?\$(\w+)\s+in\b", part):
            source = _group(part[part.index("("):], "(", ")")[0][loop.end() - part.index("(") - 1:]
            self.made_by[loop[1].casefold()] = self.sources_of[loop[1].casefold()] = source
        self.watch_blocks(part)
        told = self.acts
        self.scan(part, piped)
        if self.acts > told:
            self.telling.add(part)
        if change := FILE_FIELD.match(part):
            self.file_changed(*change.groups())
        if field := re.match(r"\s*\$(\w+)((?:\.\w+)+)\s*=(?!=)\s*", part):
            name, rest = field[1].casefold(), part[field.end():]
            self.filling.append((self.nesting, name, start))
            self.addresses[name] = self.addresses.get(name, []) + self.sources(rest)
            if START_FIELD.search(field[2]):
                self.start_field(name + field[2].casefold(), rest, before in ("&&", "||"))
        if assignment:
            name, rest = assignment[1].casefold(), part[assignment.end():]
            name = name.split(":")[-1]
            self.filling.append((self.nesting, name, start))
            self.addresses[name] = (self.addresses.get(name, []) if self.ps_guard or assignment[2] == "+=" else []) + self.sources(rest)
            if re.match(r"(?i)(?!(?:for|foreach|while|do)\b)[\w-]+(?=[\s(]|$)|[&.]\s*\{", rest):
                self.receiving[self.nesting] = name
            self.replaced = name if assignment[2] == "=" and not re.search(rf"(?i)\$\{{?{name}\b", rest) else ""
            self.steady = name if assignment[2] == "=" and "$" not in rest else ""
            if not self.ps_guard:
                self.perhaps = {key: values for key, values in self.perhaps.items() if key[1] != "$" + name}
            self.sources_of[name] = rest
            if cast := re.match(r"(?i)\[(?:system\.)?io\.(?:file|directory)info\]\s*(?=\$)", part):
                self.made_by[name] = cast[0] + rest
            elif self.value(rest) is None:
                self.made_by[name] = rest
            else:
                self.made_by.pop(name, None)
            if "{" not in rest:
                described = self.within(rest, 0) if self.value(rest) is None else ""
                if assignment[2] == "+=" and described:
                    described = self.shown_names.get(name, "") + described
                if described and len(described) < 300 and (" or " in described or not re.fullmatch("‹[^›]*›", described)):
                    self.shown_names[name] = described
                else:
                    self.shown_names.pop(name, None)
            if match := re.match(r"(?i)\(?\s*(?:new-object\s+(?:-typename\s+)?['\"]?([\w.]+)|\[([\w.]+)\]::new\()", rest):
                self.objects[name] = (match[1] or match[2]).casefold().removeprefix("system.")
                if self.objects[name] == "diagnostics.processstartinfo":
                    self.fields -= {field for field in self.fields if field.startswith(name + ".")}
                    if isinstance(made := self.value(rest), tuple) and len(made) == 3 and made[2] is None:
                        self.fields.add(name + ".arguments")
            elif match := COM_OBJECT.search(rest):
                self.objects[name] = match[1].casefold()
            elif match := re.match(r"(?i)\s*\[(?:system\.)?activator\]::createinstance\(\s*\$(\w+)\s*\)", rest):
                self.objects[name] = self.objects.get(match[1].casefold(), "")
            if re.match(r"(?i)[@(\s]*new-scheduledtask(?:action)?\s|\$\w+\s*$", rest):
                old, new = self.task_programs.get(name, ""), self.task_program(rest)
                self.task_programs[name] = self.either([old, new]) if self.ps_guard and old and new and old != new else new

    def table_blocks(self, part):
        """The blocks that are values of a table in this statement."""
        masked, open_at, found = _script_code(part, ".ps1", mask_strings=True), [], set()
        for match in re.finditer(r"@?\{|\}", masked):
            if match[0] != "}":
                open_at.append((match[0], match.end()))
            elif open_at:
                sign, start = open_at.pop()
                if sign == "{" and open_at and open_at[-1][0] == "@{" and masked[start - 2:start - 1] != "$":
                    found.add(part[start:match.start()].strip())
        return found - {""}

    def start_field(self, key, source, chancy):
        """A field of a ProcessStartInfo object, or the whole object, that the script sets."""
        given = {key: "" if "{" in source or chancy else self.within(source, 0)}
        if key.endswith(".startinfo"):
            owner = source.strip().casefold().removeprefix("$") + "."
            given = {key + known[len(owner) - 1:]: self.text_of(known) for known in self.fields if known.startswith(owner)}
        for known, text in given.items():
            self.fields.add(known)
            for texts in self.texts:
                texts.pop(known, None)
            if text and not text.startswith("‹"):
                self.texts[-1][known] = text

    def text_of(self, field):
        return next((texts[field] for texts in reversed(self.texts) if field in texts), "")

    def watch_blocks(self, part):
        """Blocks that the walker leaves alone, and loops that do not end."""
        masked = _script_code(part, ".ps1", mask_strings=True)
        settings = re.match(r"(?i)\s*configuration\s+[\w-]+\s*(?=\{)", masked)
        self.settings = _group(part[settings.end():], "{", "}")[0] if settings else None
        if re.match(r"(?i)\s*(?:while\s*\(\s*(?:\$true|1)\s*\)|for\s*\(\s*;\s*;\s*\)|do\s*\{)", masked) and not self.endless:
            condition = re.search(r"(?i)\}\s*(?:while\s*\(\s*(?:\$true|1)\s*\)|until\s*\(\s*(?:\$false|0)\s*\))", masked)
            leaves = re.search(r"(?i)\b(?:break|return|exit|throw)\b", masked)
            if (not masked.lstrip().casefold().startswith("do") or condition) and not leaves:
                self.endless = True
                self.events.note("A loop in it has no end, so the script keeps running until something stops it.")
        for match in re.finditer(r"(?i)\b(?:catch(?:\s*\[[^{]*\])?|trap(?:\s*\[[^\]]*\])?)\s*(?=\{)|(?:=|-action\b)(?:[(\s]|\[[\w.]+(?:\[[\w.,\s]*\])?\])*(?=\{)", masked):
            body = _group(part[match.end():], "{", "}")[0]
            if body.strip() and body not in self.blocks_run:
                self.blocks_run.add(body)
                if re.match(r"(?i)\$\{?function:", part):
                    continue  # A function, which is read where something calls it.
                if match[0].lstrip().startswith(("=", "-")):
                    self.kept_blocks.append((body, self.level_now))
                else:
                    self.later.append((body, self.level_now, True, False))

    @staticmethod
    def outside(text, masked):
        """A block is read statement by statement, so only what stands outside of blocks counts for the statement that holds it."""
        chars, braces = list(masked), []
        if "\n" in masked:  # A line that ends inside of a text ends no command.
            for string in re.finditer(PS_HERE + r"""|'[^']*'|"[^"`]*(?:`.[^"`]*)*\"""", text, re.S):
                chars[string.start():string.end()] = [" " if char == "\n" else char for char in chars[string.start():string.end()]]
        for at, char in enumerate(masked):
            if char == "{":
                braces.append(at)
            elif char == "}" and braces:
                start = braces.pop()
                if masked[start - 1:start] not in ("$", "@") and all(masked[outer - 1:outer] == "@" for outer in braces):
                    chars[start + 1:at] = " " * (at - start - 1)
                    text = text[:start + 1] + " " * (at - start - 1) + text[at:]
        return text, "".join(chars)

    def scan(self, part, piped):
        text = part
        if not text.isascii():
            text = PS_TYPOGRAPHY.sub(lambda m: m[0], text)
        if "::" in text:
            text = self.static_types(STATIC_NAMED.sub(self.static_name, text))
        text, masked = self.outside(text, _script_code(text, ".ps1", mask_strings=True))
        self.gets_files = self.gets_files or GETS_FILES.search(text) is not None
        self.paths(text)
        if using := USING_FILE.match(text):
            self.modules(using[2], using[1].casefold())
        if (calls := self.each_calls(text, masked)) != text:
            guard, self.ps_guard = self.ps_guard, True
            self.members(calls, _script_code(calls, ".ps1", mask_strings=True), piped)
            self.ps_guard = guard
        else:
            self.members(text, masked, piped)
        if ">" in masked:
            self.redirected(text, masked)
        around = []
        for match, name, known, own in self.named(text, masked):
            if not known:
                if name not in HARMLESS and own is False and not self.of_script(name):
                    self.unfollowed.setdefault(name, self.short(match[1], 40))
                continue
            end = self.command_end(masked, match.end())
            if self.too_deep(around, match.start(), end):
                continue
            self.run[_place(name, text[match.end():end])] += 1
            if own is not True and not (self.in_settings and name == "node" and "{" in masked[match.end():end]):
                guard, self.ps_guard = self.ps_guard, self.ps_guard or own is None
                self.command(name, text[match.end():end], text[match.start():end], piped)
                self.ps_guard = guard
        if self.unmade:
            self.unmade = False
            self.unseen(text, piped)
        if (piped or self.feeding) and (match := FED_SHELL.match(text)):
            self.fed_shell(match[1].casefold(), match[2].strip(), piped or self.feeding)
        around = []
        for match in CALL_PLACE.finditer(masked):
            end = self.command_end(masked, match.end())
            if self.too_deep(around, match.start(), end):
                continue
            told = text[match.end():end].strip()
            self.run[_place("&", told)] += 1
            self.invoked(told, piped)

    def each_calls(self, text, masked=None):
        """The code with "$_.Name()" in place of "ForEach-Object Name", which calls that method of each object."""
        masked = masked or _script_code(text, ".ps1", mask_strings=True)
        for match in reversed([*EACH_NAME.finditer(masked)]):
            end = self.command_end(masked, match.end())
            rest = text[match.end():end]
            named, position = self.bound(rest, ("membername", "argumentlist", "inputobject", "begin", "process", "end", "parallel"))
            name = named.get("membername", position.pop(0) if position else "")
            name = self.value(name) if name[:1] in ("$", "(", "'", '"') else name
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z]\w*", name) or NO_CHANGE.search(rest):
                continue
            item, start = f"({named['inputobject']})" if "inputobject" in named else "$_", match.start(1)
            if item == "$_" and (fed := re.search(r"(?:^|[(=])([^(=]+)$", text[:match.start()])):  # In a group, or behind "$x =".
                item, start = f"({fed[1].strip()})", fed.start(1)
            given = self.pieces(named["argumentlist"], ",") if "argumentlist" in named else position
            given = ", ".join(word if word[:1] in ("$", "(", "'", '"', "[", "@") or word.isdigit() else _ps_quote(word) for word in map(str.strip, given))
            text = f"{text[:start]}{item}.{name}({given}){text[end:]}"
        return text

    def modules(self, names, kind="module"):
        """Files that the script loads before its first step. A module by its name alone is one of the PC."""
        table = re.search(r"(?i)\bmodulename\s*=\s*('[^']*'|\"[^\"]*\"|[^\s;}]+)", names)
        for name in [table[1]] if table else self.pieces(names, ","):
            if MODULE_FILE.search(name := self.pretty(_ps_value(name.strip()))):
                self.act("run", f"Import-Module {name}") if kind == "module" else self.act("assembly", name)

    def static_name(self, match):
        """The plain name of a static member that a variable or a text gives."""
        name = self.value(match[2]) if match[2] else match[3] or match[4]
        return match[1] + name if isinstance(name, str) and re.fullmatch(r"[A-Za-z_]\w*", name) else match[0]

    def static_types(self, text):
        """The code with [Name]:: in place of an expression that gives a type: ([type]'Name')::, [Type]::GetType('Name')::."""
        masked = _script_code(text, ".ps1", mask_strings=True)
        for end in reversed([match.start() for match in self.world.limit(re.finditer(r"\)\s*::", masked), 50)]):
            depth, start = 0, end
            while start >= 0 and (depth := depth + (masked[start] == ")") - (masked[start] == "(")):
                start -= 1
            call = re.search(r"(?i)\[(?:system\.)?type\]\s*::\s*gettype\s*$", masked[:max(start, 0)])
            held = self.value(text[start + (1 if call else 0):end + (0 if call else 1)]) if start >= 0 else None
            if call and isinstance(held, str) and re.fullmatch(r"[\w.]+(?:,.*)?", held):
                held = "type", held.split(",")[0]
            if isinstance(held, tuple) and len(held) == 2 and held[0] == "type":
                text = f"{text[:call.start() if call else start]}[{held[1]}]{text[end + 1:]}"
        return text

    def own(self, name):
        """Whether a function of the script stands in for this command where the walk is. None: only perhaps."""
        if name not in self.functions or self.ps_aliased(name):
            return False
        return None if name in self.unsure or self.functions[name][0].startswith("if ($ps_maybe)") else True

    def ps_own(self, name):
        return self.own(name) is True

    ps_windows_aliases = ALIASES

    def named(self, text, masked, whole=False):
        """The names at the place of a command: where each stands, the full name in small letters, whether Peelback knows it, and
        whether a function of the script takes its place."""
        masked = re.sub(r"\$\{[^{}]*\}", lambda m: "$" + "_" * (len(m[0]) - 1), masked)
        found = [*COMMAND_WORD.finditer(masked)]
        if "\\" in masked and (real := {match.start(): match for match in QUALIFIED.finditer(masked)}):
            found = sorted([*found, *real.values()], key=lambda match: match.start())
        params = [match.end() - 1 for match in PARAM_LIST.finditer(masked)] if whole else ()
        ends = {ends.get(at, 0) - 1 for ends in (_group_ends(masked, "(", ")"),) for at in params} if params else ()  # "param(...) command".
        for match in found:
            name = match[1].casefold()
            real = match.start() != match.start(1)
            if alias := self.names.get(("$alias", name)):
                name = alias.casefold()
            elif self.names.get(("$gone", name)) and name in LAUNCHERS and name not in self.functions:
                name += ".exe"  # Windows has a program of this name as well.
            plain = name.removesuffix(".exe")
            own = not real and self.own(name if name in self.functions else ALIASES.get(name, name).casefold())
            if own is False and plain in LAUNCHERS - {"powershell", "pwsh"} and name not in ALIASES and masked[match.end():].lstrip()[:1] == "{":
                continue
            known = name in ALIASES or name in COMMANDS or plain in LAUNCHERS or name.endswith(".exe")
            if not known and (name in WORDS or not PLAIN_COMMAND.fullmatch(name)):
                continue
            # A command stands at the start, or behind a separator. Looking back from the word stays linear.
            before = match.start() - 1
            while before >= 0 and text[before] in " \t\r\f\v":
                before -= 1
            if not (before < 0 or masked[before] in ";|=({&\n" or before == 0 and masked[0] == "." and match.start() > 1 or known and before in ends
                    or masked[max(before - 5, 0):before + 1].casefold() == "return"):
                continue
            if masked[before:before + 1] == "=" and NO_PLACE.search(masked[max(before - 60, 0):before + 1]) or not known and (
                    NO_PLACE.search(masked[max(before - 60, 0):before + 1]) or COMPARES.match(masked, match.end())
                    or masked[before:before + 1] == "&" and "-" not in name):  # A program, which invoked reports.
                continue
            yield match, ALIASES.get(name, name).casefold(), known, own

    def ps_renamed(self, text):
        if self.quiet:
            return
        text = text[:self.command_end(_script_code(text[:400], ".ps1", mask_strings=True), 0)]
        word = re.match(r"(?:&|\.\s)?\s*([\w-]*)", text)
        if alias := self.names.get(("$alias", word[1].casefold())):
            self.run[_place(ALIASES.get(alias.casefold(), alias.casefold()), text[word.end():])] += 1
        elif text[0] in "&.":
            self.run[_place("&", text[1:])] += 1

    def ps_silences(self, code):
        """Statements that hold a command that should make a step, and from which none came, are named in a note."""
        inner = code.strip()
        around = self.now[-1][0].partition(inner)[0].rstrip() if self.now and inner and inner in self.now[-1][0] else ""
        body = around[-1:] == "{" and OWN_BODY.search(around[:-1])  # What a loop or a condition holds says nothing of its head.
        acts, held = self.acts, ["", 0, 0]
        self.now.append(held)

        def told(part, before=""):
            if part is not None and before == "|":
                held[0] += " | " + part
                return
            left = [*self.starts(held[0])] if held[0] and not self.quiet else []
            if left and self.acts > held[1]:  # One of several can still have made none: one of whose words no step says anything.
                said = " ".join(self.told[held[2]:]).casefold() if self.acts - held[1] < len(left) else None
                left = [] if said is None else [name for name in left if not any(
                    word.casefold() in said for word in re.findall(r"[\w.-]{3,}", name)[1:])]
            if left:
                if held[0] not in self.silent and self.world.within(len(self.silent) < 10000):
                    self.silent[held[0]] = left
            elif held[0] and len(self.loud) < 10000:
                self.loud.add(held[0])
            if part is None:
                self.now.pop()
                self.acts = acts if body else self.acts + (not self.quiet)
            else:
                held[:] = part, self.acts, len(self.told)

        return told

    def ps_make_alias(self, name, target, *rest):
        super().ps_make_alias(name, target, *rest)
        if target == "$unknown" and not self.quiet:
            self.silent["alias " + name] = [f"{name} (an alias of a command that is not known)"]

    def calm(self, value):
        """Whether this is a block in which nothing should make a step, or a list of such blocks."""
        if isinstance(value, list) and value:
            return all(map(self.calm, value))
        return isinstance(value, tuple) and value[0] == "scriptblock" and all(isinstance(name, _Unclear) for name in self.starts(value[1], whole=True))

    def weighed(self, method, owner, inside):
        """How much a call that made no step says: str that it can hide one, _Unclear that it hardly does, None that it does not."""
        given = self.pieces(inside, ",") if inside.strip() else []
        if method in ("copyto", "moveto"):  # Streams and arrays have the first as well.
            return str if given and isinstance(self.value(given[0]), str) or FILE_OBJECT.match(self.origin(re.sub(r"\[[^\[\]]*\]$", "", owner))) else None
        if method == "delete":  # A function or a method can hand on any object that the script gets.
            return str if self.gets_files and not self.of_office(owner) or SYSTEM_OBJECT.match(self.origin(re.sub(r"\[[^\[\]]*\]$", "", owner))) else _Unclear
        if "invoke" in method:
            if any(re.match(r"\s*(?:\[[\w.\[\]]+\]\s*)?\{", each) for each in given):
                return None  # The walk reads the block.
            made = self.sources_of.get(owner[1:].casefold(), "") if re.fullmatch(r"\$\w+", owner) else owner
            call = _last_call(made) if PLAIN_METHOD.match(made) else None  # Nothing but this one call, and not a list that holds it.
            return _Unclear if call and PLAIN_METHOD.fullmatch(call[0] + "(") else str
        if method in ("stop", "setvalue"):  # Timers, arrays and the fields of a type have them as well as services and registry keys.
            served = method == "setvalue" or _has_service(self.ps_code)  # Without a service in the script, it is a player or a timer.
            return None if self.value(owner) is not None or self.unrelated(owner, method) else str if served else _Unclear
        return str

    def of_office(self, owner):
        """Whether an object plainly comes from Excel, another Office program or a table of .NET, whose rows have a Delete() too."""
        for _ in range(8):
            root = re.match(r"\$(\w+)", owner)
            owner = self.sources_of.get(root[1].casefold(), "") if root else ""
            if OFFICE.match(owner):
                return True
        return False

    def starts(self, part, whole=False):
        """The commands and calls of a statement, outside of its blocks, that should make a step."""
        part = self.each_calls(part)
        if not STARTS.search(part) or self.names.get("$whatifpreference") is True or not self.world.spend(len(part)):
            return
        text, masked = part, _script_code(part, ".ps1", mask_strings=True)
        text, masked = (text, masked) if whole else self.outside(text, masked)
        for match, name, known, own in self.world.limit(self.named(text, masked, whole=whole), 60):
            rest = text[match.end():self.command_end(masked, match.end())]
            if known and own is False and name in STEPS and name != "add-type" and name not in self.unfollowed and not NO_STEP.match(name + rest) and not NO_CHANGE.search(rest):
                yield self.short(match[1] + rest, 60).strip()
        for match in self.world.limit(ANY_CALL.finditer(masked), 60):
            told = text[match.end():self.command_end(masked, match.end())].strip()
            if re.match(r"[A-Za-z][\w-]*(?![\w:.\\/-])", told) and self.ps_cmdlet(re.match(r"[\w-]+", told)[0].casefold()):
                continue  # Found by its name already.
            word = self.words(told)[0].casefold() if told and told[0] != "{" else ""
            if word[:1] in ("(", "'", '"', "$"):
                with self.silence():
                    word = "" if self.calm(self.ps_assigned(word)) else (self.words(self.ps_head("& " + told).removeprefix("& ")) or [word])[0].casefold()
            word = ALIASES.get(word, word).casefold().strip("'\"")
            if word and not (self.ps_cmdlet(word) and word not in STEPS or self.of_script(word) or word in self.ps_own_aliases):
                yield self.short("& " + told, 60)
        begins = self.begins(masked) if START_CALLS.search(masked) else {}
        ends = {first: last for last, first in begins.items()}
        calls = (match for match in START_CALLS.finditer(masked) if not masked.startswith(".", ends.get(match.end() - 1, len(masked))))
        for match in self.world.limit(calls, 60):
            inside = text[match.end():ends.get(match.end() - 1, len(text) + 1) - 1]
            owner = self.before_call(text, masked, match.start(), begins)
            with self.silence():
                value = self.ps_assigned(owner)
            if value != ("assembly-method",) and not self.calm(value) and not (
                    not inside.strip() and (not match[1] or self.ps_seconds and "invoke" in match[1].casefold()) or match[2] and not self.wmi and not ANY_CLASS.search(self.ps_code)):
                if kind := self.weighed(re.search(r"\w+", match[0])[0].casefold(), owner, inside):
                    yield kind(self.short(owner + text[match.start():match.end()] + inside + ")", 60))

    def missed(self, code):
        """Commands of the script and of the code it hid that the walk never came to, each name once."""
        sources = [code, *(self.code(source) for form, source in self.seen_code if form == "powershell")]
        present, shown, renamed = Counter(), {}, set()
        for text in sources:
            text = _ps_unticked(re.sub(r"`\r?\n", " ", text))
            masked = _script_code(text, ".ps1", mask_strings=True)

            def given(at):  # The first arguments are enough, and looking for the end of each would take long.
                return text[at:at + self.command_end(masked[at:at + 400], 0)]

            data = _data_words(text)
            for match, name, known, _ in self.named(text, masked, whole=True):
                if match.start(1) in data:
                    continue
                rest = given(match.end())
                if known and "\\" not in name and (name in STEPS or name not in COMMANDS) and not NO_STEP.match(name + rest):
                    key = _place(name, rest)
                    present[key] += 1
                    renamed |= {key} if match[1].casefold() in self.ps_own_aliases else set()  # Another PowerShell gives it another meaning.
                    shown.setdefault(key, self.short(canonical(name) + " " + rest.partition("{")[0].partition("\n")[0], 60).strip())
            for match in CALL_PLACES.finditer(masked):
                told = given(match.end()).strip()
                if told and told[0] != "{" and (words := self.words(told)) and not (
                        self.ps_cmdlet(word := words[0].casefold()) or self.of_script(word) or word in self.ps_own_aliases):
                    key = _place("&", told)
                    present[key] += 1
                    sign = "& " if told[0] in "$(" else ""
                    shown.setdefault(key, self.short(" ".join([sign + words[0].strip("'\""), *words[1:]]), 60))
        lacking, spare, written = {}, Counter(), {}
        for key in self.came:
            if key not in present:  # The walk writes some statements in another way, such as an alias as its name.
                spare[key[0]] += 1
        for key, times in present.items():
            came = self.came.get(key, {})
            missing = times - sum(came.values())
            if missing > 0 and key in renamed and any(other[1] == key[1] for other in self.came):
                continue
            for block, count in came.items() if missing > 0 else ():  # A block can stand in the script more than once.
                if block not in written and len(written) < 1000:
                    written[block] = sum(text.count(block.strip() or "\0") for text in sources)
                missing -= count * max(0, written.get(block, 1) - 1)
            for _ in range(missing):
                if not spare[key[0]]:
                    lacking[shown[key]] = None
                    break
                spare[key[0]] -= 1
        return list(lacking)

    def command_end(self, masked, at):
        """Where the command that begins here ends."""
        while sign := re.compile(r"[()\[\]{}|;\n]").search(masked, at):
            if sign[0] not in "([{":
                return sign.start()
            at = _group_ends(masked, sign[0], ")]}"["([{".index(sign[0])]).get(sign.start()) or len(masked)
        return len(masked)

    def too_deep(self, around, start, end):
        """Whether this stands inside of so many others that reading each with all that it holds takes too long. around holds their ends."""
        while around and around[-1] <= start:
            around.pop()
        around.append(end)
        return not self.world.within(len(around) <= 40 or end - start < 1_000)

    def of_script(self, name):
        """Whether the script has a function of this name anywhere, so that a note need not name it."""
        if self.own_names is None:
            found = re.findall(r"(?i)(?<![\w$.-])(?:function|filter|workflow)\s+(?:\w+:)?([\w-]+)",
                               _script_code(self.ps_code, ".ps1", mask_strings=True))
            self.own_names = set(map(str.casefold, found))
        return name in self.functions or name in self.own_names

    def redirected(self, text, masked):
        """Files that > and >> write."""
        around = []
        for match in re.finditer(r"(>>?)(?!&)", masked):
            # A quoted path is blank in masked, so what stands in front of it is told by the text itself.
            at = re.compile(r"(?:[^\S\n]|`\r?\n)*").match(text, match.end()).end()
            word = next(self.each_word(text, masked, at, "|;\n>"), None)
            if word and not self.too_deep(around, match.start(), at + len(word)):
                self.written("append" if match[1] == ">>" else "write", self.shown(word))

    gets_files = False  # Whether the script has something that gives files or folders as objects.
    unmade = False  # Whether the statement makes a block of code that is not known.

    def fed_shell(self, shell, arguments, piped):
        """A shell that reads its commands from the pipeline."""
        given = r"(?:^|\s)/[ck]" if shell == "cmd" else r"(?:^|\s)[-/](?:e(?:c|n\w*)?|f(?:ile)?|c(?:ommand)?)\s+(?!-\s*$)"
        if re.search(given, arguments, re.I):
            return
        code = self.value(piped)
        if isinstance(code, list) and code and all(isinstance(line, str) for line in code):
            code = "\n".join(code)
        if not isinstance(code, str):
            self.unseen(piped, "")
        elif shell == "cmd":
            self.hidden(code, "commands that cmd.exe is given", "batch")
        else:
            self.queue(code, "code that another PowerShell is given")

    def invoked(self, text, piped):
        """A program or script file that the call operator starts."""
        words = self.words(text)
        if not words or words[0].startswith("{"):
            return
        head = words[0]
        if head[0] in "($" and isinstance(value := self.value(head), tuple) and value[0] == "command":  # What Get-Command gave.
            text, head = value[1] + text[len(head):], _ps_quote(value[1])
        if re.fullmatch(r"\$\w+", head):
            value = self.names.get(head.casefold())
            if isinstance(value, tuple):
                return
            for body, level in list(self.kept_blocks):
                if isinstance(value, str) and value == body:
                    return
        if head[0] in "($" and isinstance(self.value(head), tuple):
            if len(words) > 1 and self.ps_called_block("& " + text.strip()) is None and self.value(head)[0] == "scriptblock":
                self.act("unknown-code", f"the script runs the block {self.short(head, 160)}, which Peelback did not follow")
            return
        target = self.shown(head)
        if head[0] in "$\"" and "$" in head and not self.value(head) and (
                not re.search(r"[\\/.‹]", target) or re.match(r"(?i)\"?\$(?:\{?env:[\w()]+\}?|args\b[^\\/.]*)\"?$", head)):
            self.act("unknown-code", f"the script runs what {self.short(head, 160)} names, and Peelback does not know what that is")
            return
        name = _stem(target)
        if name in ("invoke-expression", "iex"):
            return
        if (known := ALIASES.get(target.casefold(), target.casefold())) in COMMANDS:
            if not re.fullmatch(r"[\w%?-]+", head):  # A plain name was reported as one.
                self.command(known, text[len(words[0]):] if text.startswith(words[0]) else text[len(target):], text, piped)
            return
        if real := QUALIFIED.fullmatch(target):
            rest = text[len(head):]
            self.command(real[1].casefold(), rest, f"{real[1]} {rest}", piped)
            return
        if self.own(target.casefold()) or re.fullmatch(r"\w+-\w+|[%?]|\d+", target):  # A function or cmdlet, of the script or not.
            if "-" in target and not self.of_script(target.casefold()) and target.casefold() not in HARMLESS:
                self.unfollowed.setdefault(target.casefold(), target)
            return
        line, args = self.given(words[1:])
        self.launch(f"{target} {line}".strip(), args=args or None)

    def given(self, words):
        """The arguments that a program gets, as one line and one by one: the items of a list in a variable each count as one."""
        line, args = [], []
        for word in words:
            if len(parts := self.pieces(word, ",")) > 1 and all(parts):  # A list that is written out goes there with its commas.
                args.append(",".join(self.shown(part) if part[:1] in "'\"$(" else part for part in parts))
                line.append(f'"{args[-1]}"' if re.search(r"\s", args[-1]) else args[-1])
                continue
            value = self.value(re.sub(r"^@(?=\w)", "$", word)) if word[:1] in "'\"$(@" else None
            if isinstance(value, list) and all(type(item) in (str, int) for item in value):
                args += map(str, value)
                line += [f'"{item}"' if re.search(r"\s", str(item)) else str(item) for item in value]
            else:
                args.append(self.shown(word) if word[:1] in "'\"$(" else word)
                line.append(args[-1])
        return " ".join(line), args

    def launch(self, line, extra="", args=None, inside=False):
        """A command line that the script starts, or one inside a command line that is told already."""
        # Whole, because the code is taken out of it: an encoded command is often long. The report cuts what it shows.
        line = re.sub(r"(?<!\s)\s+[\d*]?>$", "", self.short(line, MAX_COMMAND))  # The walk cuts "2>&1" in two.
        if not line:
            return
        if not inside:
            self.act("run", line + extra)
        program, *words = split_command_line(line)
        tool = _stem(program)
        rest = line[len(program):].lstrip('" ')
        words = words if args is None else args
        for kind, pattern in TOOL_ACTIONS:
            if pattern.match((tool + " " + rest).strip()):
                self.act("delete", COPIES) if kind == "copies" else self.act(kind, line)
        if tool == "finger" and (asked := re.search(r"(?<![^\s@\"'])([^\s@\"']*)@([\w.-]+)", rest)):
            self.act("request", f"{asked[2]} (finger, for {asked[1] or 'all users'})")
        if tool in ("curl", "wget", "certutil", "bitsadmin"):
            for kind, url, target, _ in fetches(tool, words):
                self.act(kind, url + (f" to {target}" if target and kind != "send" else ""))
        if tool == "reg" and re.search(r"(?i)\\currentversion\\run", line) and re.match(r"(?i)add\b", rest):
            self.act("persist", line)
            self.stored(_after(words, "/d"))
        elif tool == "schtasks":
            self.stored(_after(words, "/tr"))
        elif tool == "sc":
            self.stored(_after(words, "binpath="))
        if tool in ("powershell", "pwsh"):
            if encoded := re.search(r"(?i)(?:^|\s)[-/]e(?:c|n\w*)?\s+['\"]?([A-Za-z0-9+/=]{8,})", line):
                try:
                    code = base64.b64decode(encoded[1], validate=True).decode("utf-16le")
                except ValueError:
                    return
                self.queue(code, "code of an encoded command")
            elif script := re.search(r"""(?i)(?:^|\s)[-/]f(?:ile)?\s+(?:"([^"]+)"|([^\s"']+))""", line):
                if data := self.read_file(self.expand(script[1] or script[2])):  # The script wrote it itself.
                    self.queue(_script_string(data), "script that another PowerShell runs")
            elif command := re.search(r"(?i)(?:^|\s)[-/]c(?:ommand)?\s+(.+)", line):
                code = command[1].strip()
                if len(code) > 1 and code[0] == code[-1] == '"':
                    code = code[1:-1]
                self.queue(code, "code that another PowerShell is given")
            elif (given := _powershell_code(rest))[0] == "command" and given[1].strip(" -\"'"):
                self.queue(given[1].strip().strip('"'), "code that another PowerShell is given")
        elif tool == "cmd" and (command := re.match(r"(?i)(?:/\w\s+)*/[ck]\s*(.+)", rest)):
            code = command[1]
            if len(code) > 1 and code[0] == code[-1] == '"':
                code = code[1:-1]
            self.hidden(code, "commands that cmd.exe is given", "batch")
            guard = self.ps_guard
            for sign, piece in re.findall(r"""(?<![&|])([&|]*)((?:"[^"]*"|[^&|"])+)""", code):
                self.ps_guard = guard or len(sign) > 1  # After && and || it depends on the step before.
                if start := POWERSHELL_INSIDE.match(piece):
                    self.launch(piece[start.end():].strip(), inside=True)
            self.ps_guard = guard
        elif tool == "mshta" and (inline := re.match(r"(?i)['\"]?(vbscript|javascript|about):(.+)", rest)):
            self.hidden(inline[2], "script that mshta is given", "vbscript" if inline[1].casefold() == "vbscript" else "javascript")

    def stored(self, line):
        """A command line that Windows starts later: the code in it is a layer, and what it does may happen."""
        guard, self.ps_guard = self.ps_guard, True
        try:
            self.launch(line, inside=True)
            self.events.command(line, True)
        finally:
            self.ps_guard = guard

    def queue(self, code, what):
        for at, (held, level, may, _) in enumerate(self.later):
            if held == code and may and not self.ps_guard:  # It was only stored before, and now it runs.
                self.later[at] = held, level, False, True
        if (("powershell", code) not in self.seen_code) and code.strip():
            self.hidden(code, what)
            self.later.append((code, self.level_now + 1, self.ps_guard, True))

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

    @staticmethod
    def begins(masked):
        """Where each group begins, by the place it ends."""
        return {last: first for left, right in ("()", "[]", "{}") for first, last in _group_ends(masked, left, right).items()}

    @staticmethod
    def before_call(text, masked, end, begins):
        """What a method is called on: the names and groups right in front of its dot."""
        at = end
        while at > end - 600 and at and (masked[at - 1] in "$.:" or masked[at - 1].isalnum() or masked[at - 1] == "_" or at in begins):
            at = begins.get(at, at - 1)
        plain = re.sub(r"(?i)^\[void\]\s*", "", text[at:end].strip())
        return plain if plain[:1] in ("$", "(", "[") and masked[at - 1:at] not in ("'", '"') else re.sub(
            r"(?i)^\s*(?:\[void\]|\$[\w:]+\s*=(?!=))\s*", "", text[:end]).rstrip()

    def members(self, text, masked, piped, only=None):
        """Calls of .NET methods. only: the place of the one that counts, in code that Peelback wrote for a call by reflection."""
        with self.silence():
            plain = text + " " + self.ps_literals(text) if re.search(r"(?i)\.gettype|\.getfield|\.getmethod|::", text) else text
        around = []
        begins, ends = (self.begins(masked), _group_ends(masked, "(", ")")) if "(" in masked else ({}, {})
        guarded, maybe = self.ps_guard, PS_MAYBE_ASKED.search(masked)
        by_name, hidden_field = 0, False  # A private field of PowerShell itself that gets a value, whatever its name is made of.
        for match in re.finditer(r"(\[([\w.]+)(?:\[\])?\]\s*::\s*|(\$(?:\w+:)?\w+)\s*::\s*|\.\s*)(\w+)\s*(?=\()", masked):
            self.ps_guard = guarded
            kind = (match[2] or "").casefold().removeprefix("system.")
            if match[3]:  # A type that a variable holds.
                held_type = self.value(match[3])
                kind = held_type[1] if isinstance(held_type, tuple) and held_type[0] == "type" else ""
                if held_type is None and (given := re.fullmatch(r"\s*\[([\w.]+)\]\s*",
                                                                self.sources_of.get(match[3][1:].casefold().split(":")[-1], ""))):
                    kind = given[1].casefold().removeprefix("system.")
            if only is not None and match.start(4) != only:
                continue
            method = match[4].casefold()
            end = ends.get(match.end(), 0)
            if self.too_deep(around, match.start(), end or len(text)):
                continue
            inside = text[match.end() + 1:end - 1] if end else ""
            given = [part.strip() for part in self.pieces(inside, ",")] if inside.strip() else []
            owner = self.before_call(text, masked, match.start(), begins)
            if method in ("create", "start", "run", "exec") and match[0][0] == ".":
                self.ps_guard = guarded or maybe is not None and maybe.end() <= match.start()
            variable = re.search(r"\$\{?(?:\w+:)?(\w+)\}?$", owner)
            held = self.objects.get(variable[1].casefold(), "") if variable else ""
            first = self.shown(given[0]) if given else ""
            if only is None and method in ("invoke", "invokemember", "invokemethod", "callbyname"):
                by_name += 1
                if by_name > 40:  # Only a chain that is made to take time has so many in one statement.
                    self.unfollowed.setdefault("." + method, f"$x.{match[4]}")
                elif self.reflected(owner, match[4], given, kind):
                    continue
            if method == "setvalue" and len(given) > 1 and given[0].casefold() == "$null" and OWN_FIELD.search(self.behind(owner)):
                hidden_field = True
            elif method == "invoke" and (urls := [value for item in given if isinstance(value := self.value(item), str)
                                                and re.match(r"(?i)(?:https?|ftp)://", value)]):
                for url in urls:
                    self.act("download" if self.fetches else "request", url)
                    if self.by_name:
                        self.reached.append(url)
            elif method in FETCHERS and given and kind.rpartition(".")[2] not in ("file", "zipfile"):
                if method.startswith("downloadfile") and len(given) > 1:
                    self.act("download", f"{first} to {self.shown(given[1])}")
                else:
                    self.act("request", first)
            elif method in SENDERS and given and kind != "io.file":
                self.act("send", first + (f" (data: {self.shown(given[-1])})" if len(given) > 1 else ""))
            elif method in ("create", "createhttp") and kind.endswith("webrequest") and given:
                self.act("request", first)
            elif kind == "net.dns" and method.startswith("get") and given:
                self.act("request", f"the name server for {first}")
            elif method == "create" and given and self.value(owner) == ("win32-process",):
                self.launch(first, " (through WMI)")
            elif method == "open" and len(given) > 1 and (re.fullmatch(r"(?i)get|post|put|head", first)  # XMLHTTP and its kin.
                                                          or re.match(r"(?i)https?://", self.shown(given[1]))):
                self.act("send" if first.casefold() in ("post", "put") else "request", self.shown(given[1]))
                if variable:  # The object keeps the answer.
                    self.filling.append((self.nesting, variable[1].casefold(), self.marks.get(self.nesting, len(self.asked))))
            elif method in ("open", "invokeverb", "invokeverbex") and self.shell_item(owner, held, match[4], given):
                pass
            elif given and method in ("executestatement", "addcode", "eval") and "scriptcontrol" in held:
                language = "javascript" if str(self.names.get(f"${variable[1].casefold()}.language")).casefold() == "jscript" else "vbscript"
                code = self.value(given[0])
                self.hidden(code, "code that the script control runs", language) if isinstance(code, str) else self.unseen(given[0], "")
            elif given and (method in ("savetofile", "saveas", "saveas2")
                            or method == "save" and (sure := self.saves(held, owner, given[0], first)) is not False):
                guard, self.ps_guard = self.ps_guard, self.ps_guard or method == "save" and sure is None
                self.written("write", first)
                self.ps_guard = guard
            elif method == "save" and not given and variable and (made := re.search(
                    r"(?i)\.createshortcut\((.*)\)\s*$", self.sources_of.get(variable[1].casefold(), ""))):
                link = self.value("$" + variable[1])
                fields = link[2] if isinstance(link, tuple) and link[0] == "shortcut" else {}
                target = " ".join(str(fields[key]) for key in ("targetpath", "arguments") if fields.get(key))
                self.written("write", self.shown(made[1]), f" (a shortcut to {self.short(target, 300)})" if target else " (a shortcut)")
                self.stored(target)
            elif method in ("navigate", "navigate2") and re.match(r"(?i)‹?https?://", first):
                self.act("request", first)
            elif method in ("beginconnect", "connectasync") and given and (held.endswith(("tcpclient", "udpclient", "socket")) or len(given) > 1):
                alone = "://" in first or method == "beginconnect" and len(given) < 4  # An address and its port in one object.
                self.act("connect", ":".join(self.shown(item) for item in given[:1 if alone else 2]))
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
            elif method == "setvalue" and kind.endswith("win32.registry") and len(given) > 2:
                self.registry(first + "\\" + self.shown(given[1]), self.shown(given[2]))
            elif method in ("regwrite", "setvalue") and given and (method == "regwrite" or "registry" in kind or held.startswith("regkey")
                                                                  or isinstance(self.value(owner), tuple)):
                key = self.value(owner)
                where = key[1] + "\\" if isinstance(key, tuple) and key[0] == "regkey" else ""
                self.registry(where + first, self.shown(given[1]) if len(given) > 1 else "")
            elif method in ("deletevalue", "deletesubkey", "deletesubkeytree") and given:
                key = self.value(owner)
                self.act("registry", f"removes {key[1] if isinstance(key, tuple) and key[0] == 'regkey' else '‹' + self.short(owner, 60) + '›'}\\{first}")
            elif method == "shell" and kind.endswith("visualbasic.interaction") and given:
                self.launch(first)
            elif method in ("shellexecute", "executeshellcommand") and given:
                self.launch(" ".join([first, *(self.shown(item) for item in given[1 if method == "shellexecute" else 2:][:1])]))
            elif method in ("run", "exec") and given and (
                    held.startswith("wscript") or isinstance(self.value(owner), tuple)
                    or (made := COM_OBJECT.search(owner)) and made[1].casefold().startswith("wscript")):
                self.launch(first)
            elif method == "start" and kind == "diagnostics.process" and given:
                self.process(given[0]) if len(given) == 1 else self.launch(" ".join(self.shown(item) for item in given[:2]))
            elif method == "start" and not given and match[0].startswith(".") and (
                    held == "diagnostics.process" or owner.casefold() + ".startinfo.filename" in self.names):
                self.process(owner + ".StartInfo")
            elif kind.endswith("clipboard") and method.startswith(("get", "set")):
                self.act("clipboard", ("reads the text" if method.startswith("get") else "replaces it with " + first))
            elif method == "create" and kind.endswith("scriptblock") and given and not isinstance(self.value(given[0]), str):
                self.unmade = True  # Said once the requests of the statement are known.
            elif method == "unprotect" and "protecteddata" in kind:
                self.act("secrets", "data that Windows protects for the user (ProtectedData.Unprotect)")
            elif method == "load" and given and re.search(r"(?i)\[(?:system\.)?appdomain\]\s*::\s*currentdomain\s*\)?$",
                                                          self.made_by.get(variable[1].casefold(), "") if variable else owner):
                value = self.value(given[0])
                if isinstance(value, (bytes, bytearray)):
                    self.observed("assembly-bytes", bytes(value), self.ps_guard)
                if not isinstance(value, str):
                    self.loaded(value, first)
            elif kind.endswith("reflection.assembly") and method in ("load", "loadfile", "loadfrom", "loadwithpartialname"):
                value = self.value(given[0]) if given else None
                if method == "load" and not isinstance(value, str):
                    self.loaded(value, first)
                elif method in ("loadfile", "loadfrom"):
                    self.act("assembly", first)
            elif method == "getdelegateforfunctionpointer":
                self.act("shellcode", "a function at an address in memory, called as a delegate")
            elif kind.endswith("marshal") and method in ("allochglobal", "alloccotaskmem", "copy") and method != "copy":
                pass
            elif method == "readallbytes" or method in ("readalltext", "readalllines", "opentext", "openread"):
                if kind == "io.file" and given:
                    self.act("read", first)
            elif kind == "io.directory" and method == "createdirectory" and given:
                self.written("write", first, " (a folder)")
            elif kind == "io.file" and method in ("writeallbytes", "writealltext", "writealllines", "createtext", "openwrite", "create", "appendtext") and given:
                self.written("write", first)
            elif kind == "io.file" and method in ("appendalltext", "appendalllines") and given:
                self.written("append", first)
            elif kind in ("io.file", "io.directory") and len(given) == 2 and re.fullmatch(r"set(?:attributes|\w+time(?:utc)?)", method):
                self.written("write", first, f" (changes its {match[4][3:]} to {self.shown(given[1])})")
            elif kind in ("io.file", "io.directory") and method == "delete" and given:
                self.deleted(first)
            elif kind in ("io.file", "io.directory") and method in ("copy", "move") and len(given) > 1:
                self.copied(first, self.shown(given[1]))
            elif kind == "io.compression.zipfile" and method in ("createfromdirectory", "extracttodirectory") and len(given) > 1:
                self.act("write", f"{self.shown(given[1])} (archive of {first})" if method == "createfromdirectory"
                         else f"files into {self.shown(given[1])} (from {first})")
            elif method == "delete" and not given and self.wmi_class(owner)[0] == "win32_shadowcopy":
                self.act("delete", COPIES)
            elif method == "terminate" and not given and self.wmi_class(owner)[0] == "win32_process":
                self.act("end-process", self.wmi_class(owner)[1] or "a process")
            elif method in ("registertaskdefinition", "registertask") and len(given) > 1:
                runs = " and ".join(" ".join(filter(None, (self.shown(f"${name}.{field}") for field in ("Path", "Arguments")
                                                           if f"${name}.{field}".casefold() in self.names)))
                                    for name, made in self.sources_of.items()
                                    if made.casefold().startswith(given[1].casefold() + ".actions.create"))
                self.act("persist", f"scheduled task {first}: " + (runs or self.shown(given[1])))
            elif method == "executeassembly" and given:
                self.launch(first, " (a .NET program, inside this PowerShell)")
            elif method in ("delete", "moveto", "copyto") and match[0].startswith(".") and (path := self.file_object(owner)):
                self.deleted(path) if method == "delete" else self.act("copy", f"{path} to {first}")
            elif method in ("deletefile", "deletefolder") and match[0].startswith(".") and given:
                self.deleted(first)
            elif method == "new" and kind in ("io.streamwriter", "io.filestream") and given or kind == "io.file" and method == "open" and len(given) > 1:
                self.opened(given[0], given[1:] if kind != "io.streamwriter" else ["'create'"])
            elif method == "kill" and [item.casefold() for item in given] in ([], ["$true"], ["$false"]):
                self.act("end-process", self.served(owner) or "a process")
            elif method == "stopservice" and not given:
                self.act("end-process", "service " + (self.wmi_class(owner)[1] or f"‹{self.short(self.feeds(owner) or owner, 160)}›"))
            elif method == "stop" and not given and self.served(owner).startswith("service "):
                self.act("end-process", self.served(owner))
            elif (method == "setenvironmentvariable" and len(given) == 3
                  and self.shown(given[2]).casefold() in ("user", "machine", "1", "2")):
                self.act("registry", f"the variable {first} of the {self.shown(given[2]).casefold()} environment = {self.shown(given[1])}")
        self.ps_guard = guarded
        if only is None and (hidden_field or re.search(r"(?i)amsi(?:utils|initfailed|scanbuffer|context|session)|etweventwrite|m_enabled.*etw|etwprovider",
                     plain) and re.search(r"(?i)setvalue|getfield|getmethod|virtualprotect|getprocaddress|writebyte|::copy", plain)):
            self.act("protection", "the check of scripts by antivirus programs or the event log: " + self.short(text, 200))

    def reflected(self, owner, called, given, kind):
        """A method that is called by its name in a text: the step of the plain call, or a note when the name is not known."""
        self.world.within(len(owner) <= 1500)
        owner = owner[-1500:]
        maker, method = re.fullmatch(r"\$(?:\w+:)?(\w+)(?:\[\d+\])?", owner), called.casefold()
        made = (self.sources_of.get(maker[1].casefold(), "") if maker else owner).strip()
        self.world.within(len(made) <= 1500)
        made = made[-1500:]
        on, name, items, by_name = "", None, given[1:], True
        if method == "invoke" and (call := _last_call(made)) and call[0].casefold().endswith((".getmethod", ".getmethods")):
            name = self.value(self.pieces(call[1], ",")[0]) if call[1].strip() else None
            on = given[0] + "." if given and given[0].casefold() != "$null" else call[0].rpartition(".")[0] + "::"
        elif method == "invoke" and (part := METHOD_ITSELF.search(made)):
            on, name, items, by_name = made[:part.start()] + (part[2] or "."), part[3] or self.value(part[1] or part[4]), given, False
        elif method == "invokemember" and len(given) > 3:
            on = given[3] + "." if given[3].casefold() != "$null" else owner + "::"
            name, items = self.value(given[0]), given[4:5]
        elif method == "invokemethod" and given:
            on, name = made + ".", self.value(given[0])
            if re.search(r"(?i)win32_process['\"]?\s*\)*$", made):
                on = "([wmiclass]'Win32_Process')."
        elif method == "callbyname" and kind.endswith("visualbasic.interaction") and len(given) > 2:
            on, name, items = given[0] + ".", self.value(given[1]), given[3:]
        elif not re.search(r"(?i)\.getmethods\(", made):
            return False
        if not isinstance(name, str) or not re.fullmatch(r"\w+", name):
            self.unfollowed.setdefault((owner + method).casefold(), self.short(owner, 60) + "." + called)
            return False
        start = self.static_types(re.sub(r"(?i)^.*\.gettype\(\s*(['\"])([\w.]+)\1\s*\)::$", r"[\2]::", on)) + name
        code = f"{start}({', '.join(map(self.spread, items) if by_name else items)})"
        before = self.acts
        self.members(code, _script_code(code, ".ps1", mask_strings=True), "", len(start) - len(name))
        return self.acts > before

    def spread(self, item):
        """The arguments that a method gets in one list."""
        item = re.sub(r"^\s*(?:\[[\w.]+(?:\[\])?\]\s*)+(?=[@($])", "", item).strip()
        value = self.value(item)
        if isinstance(value, list) and value and all(type(one) in (str, int) for one in value):
            return ", ".join(_literal(one) if isinstance(one, str) else str(one) for one in value)
        inner = item.removeprefix("@")
        return group[0] if inner.startswith("(") and not (group := _group(inner, "(", ")"))[1].strip() else item

    def shell_item(self, owner, held, called, given):
        """What Explorer opens for the script, through Shell.Application."""
        owner = owner[-2000:]
        told = self.short(owner, 60) + "." + called
        if called.casefold() == "open":
            made = COM_OBJECT.search(owner)
            if len(given) != 1 or isinstance(self.value(given[0]), int) or "shell.application" not in (held, made and made[1].casefold()):
                return False
            self.launch(self.shown(given[0]))
            return True
        for _ in range(3):  # $item, made by $folder, made by $shell.
            if (name := re.match(r"\$(\w+)", owner)) and (made := self.sources_of.get(name[1].casefold())):
                owner = made.strip() + owner[name.end():]
        verb = self.value(given[0]) if given else "open"
        if not isinstance(verb, str):
            self.unfollowed.setdefault(told.casefold(), told)
        elif verb.casefold() in ("", "open", "runas", "runasuser"):
            found = re.search(r"(?i)\.namespace\((.+)\)\s*\.parsename\((.+)\)$", owner)
            path = self.shown(found[1]).rstrip("\\") + "\\" + self.shown(found[2]) if found else "‹" + self.short(owner, 60) + "›"
            self.launch(path, " (as administrator)" if verb.casefold() == "runas" else "")
        return True

    def saves(self, held, owner, target, shown):
        """Whether Save() of this object writes the file that it is given, and not a stream or a setting. None: perhaps."""
        if re.search(r"(?i)stream", held + self.objects.get(target[1:].casefold(), "") + shown):
            return False
        made = held + " " + self.sources_of.get(owner[1:].casefold(), "") + " " + owner
        value = self.value(target)
        if re.search(r"[\\/]|\.\w{1,8}$", shown) or not isinstance(value, (bool, int)) and re.search(
                r"(?i)\bxml\b|xmldocument|xdocument|bitmap|drawing\.image", made):
            return True
        return None if value is None and target.startswith("$") and target.casefold() not in ("$true", "$false", "$null") else False

    def loaded(self, value, shown):
        if not isinstance(value, (bytes, bytearray, list)):
            self.act("unknown-code", "a .NET program in memory that Peelback could not work out: " + shown)
        self.act("assembly", "a .NET program from memory")

    def process(self, info):
        """A start through the fields of a ProcessStartInfo object, or of a file alone."""
        value, key = self.value(info), info.casefold()
        if isinstance(value, tuple) and len(value) == 3:  # The object was made in place.
            fields = [str(item) if type(item) in (str, int) else "‹...›" for item in value[1:]]
        elif not isinstance(value, str) and info.startswith("$") and (
                self.objects.get(key[1:]) == "diagnostics.processstartinfo" or key + ".filename" in self.names
                or key.endswith(".startinfo")):
            fields = []
            for field in ("FileName", "Arguments"):
                known = self.names.get(f"{key}.{field}".casefold())
                if known is not None or field == "FileName" or f"{key[1:]}.arguments" in self.fields:  # Else it was never set.
                    fields.append(self.pretty(str(known)) if type(known) in (str, int) else self.shown(f"{info}.{field}"))
        else:
            fields = [self.shown(info)]
        runas = self.text_of(key[1:] + ".verb").casefold() == "runas"
        self.launch(" ".join(filter(None, fields)), " (as administrator)" if runas else "")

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
            self.stored(value)

    def opened(self, target, how):
        """A file that is opened for a stream, with the mode and the access that the script gives. Nothing when it only reads, or when the
        target is another stream."""
        mode, access = [*(str(self.value(item) or item) for item in how), "", ""][:2]
        if re.search(r"(?i)(?:\bopen|\b3)$", mode) and not re.search(r"(?i)write|\b[23]$", access) or re.search(r"(?i)(?:\bread|\b1)$", access):
            return
        value, made = self.value(target), self.behind(target)
        if not isinstance(value, str) and (value is not None or re.search(r"(?i)stream|\bpipes?\b", re.sub(r"'[^']*'|\"[^\"]*\"", "", made))):
            return
        guard = self.ps_guard  # A name that nothing says more about can hold a stream as well as a path.
        self.ps_guard = guard or value is None and not re.search(r"(?i)['\"\\/]|path|temp", made)
        self.written("write", self.shown(target))
        self.ps_guard = guard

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
        if re.search(r"\)\s*\{\s*[^\s}]", source):  # A method with a body, and not only imports of Windows functions.
            self.act("assembly", "C# code that the script compiles, in which Peelback only looks for addresses, imports and starts", doubtful)
        for program in re.findall(r"""\bProcess\.Start\(\s*@?"([^"]+)\"""", source):
            self.act("run", program, True)
        for library, function in self.world.limit(found, 40):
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
        told = self.acts
        if self.reported(name, rest, whole, piped) or self.acts > told or self.quiet or name == "invoke-expression" or name not in STEPS | SELDOM:
            return
        # What is piped to Set-Content is the text to write, unless it has one of its own.
        if name in FED and (self.feeding or piped).strip() and not (name in ("set-content", "add-content") and not re.search(r"(?i)\s-v", " " + rest)):
            known, guard = self.value(self.feeding or piped), self.ps_guard
            self.ps_guard = guard or isinstance(known, (str, list)) and name not in FED_TEXTS
            for target in self.world.limit(self.fed(piped), 20):
                self.reported(name, f" {_ps_quote(target)} {rest}", whole, "")
            self.ps_guard = guard
        if self.acts == told:  # Peelback follows only a part of what it can do.
            self.unfollowed.setdefault(name, canonical(name))

    def fed(self, piped):
        """What the pipeline gives to a command as its target: texts, the path that Get-Item got, or how the pipeline reads."""
        source = self.feeding or piped
        if isinstance(key := self.value(source), tuple) and key[0] == "regkey":
            return [key[1]]
        if path := self.got_item(self.origin(re.sub(r"(?i)\.pspath$", "", source))):
            return [path]
        return self.listed(source) if self.value(source) is not None or not self.feeding else [self.fed_by()]

    def got_item(self, source):
        """The one path that Get-Item got."""
        if not (match := re.fullmatch(r"(?i)(?:get-item|gi)\s+([^|]+)", source.strip())):
            return ""
        named, position = self.bound(match[1], ("path", "literalpath", "force", "erroraction"))
        path = self.shown(named.get("path", named.get("literalpath", position[0] if position else "")))
        return "" if re.search(r"[*?‹,]", path) else path

    def reported(self, name, rest, whole, piped):
        if name.removesuffix(".exe") in LAUNCHERS or name.endswith(".exe"):
            line, args = self.given(self.words(rest))
            self.launch(f"{name} {line}".strip(), args=args)
            return
        canonical_name = canonical(name)
        self.events.used(canonical_name)
        given = re.search(r"(?i)(?<!\S)-wh(?:a(?:t(?:if?)?)?)?(?::(\S+))?(?=\s|$)", _script_code(rest, ".ps1", mask_strings=True))
        if (self.value(given[1] or "$true") if given else self.names.get("$whatifpreference") is True and not ALWAYS_RUN.match(name)):
            self.events.note("Commands with -WhatIf only say what they would do, so the list leaves them out.")
            return True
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
                inside = re.sub(r"(?i)^-arg\w*\s+", "", made[2].strip())
                bare = inside.removeprefix("@")
                inside = group[0] if bare.startswith("(") and not (group := _group(bare, "(", ")"))[1].strip() else inside
                given = [item.strip() for item in self.pieces(inside, ",") if item.strip()]
                kind = made[1].casefold().removeprefix("system.")
                if net := NETWORK_TYPES.match(made[1]):
                    self.network(net[1].casefold(), given)
                elif kind in ("io.streamwriter", "io.filestream") and given:
                    self.opened(given[0], given[1:] if kind == "io.filestream" else ["'create'"])
        elif name in ("start-process", "invoke-item"):
            named, position = self.bound(rest, ("filepath", "argumentlist", "workingdirectory", "verb", "windowstyle", "path",
                                                "literalpath"))
            target = named.get("filepath", named.get("path", named.get("literalpath")))
            if target is None and position:
                target = position.pop(0)
            if target is None:
                target = piped
            args = named.get("argumentlist", named.get("args", position[0] if position else ""))
            items = self.listed(args) if args else []
            extra = " (as administrator)" if self.shown(named.get("verb", "")).casefold() == "runas" else ""
            self.launch(" ".join([self.shown(target), *items]), extra)
        elif name in ("register-scheduledtask", "set-scheduledtask", "register-scheduledjob"):
            named, position = self.bound(rest, ("taskname", "action", "trigger", "xml", "user", "runlevel", "inputobject", "settings"))
            task = self.shown(named.get("taskname", named.get("name", position[0] if position else "")))
            described = " (" + self.short(self.shown(named["xml"]), 200) + ")" if "xml" in named else ""
            action = self.task_program(named.get("action", named.get("inputobject", piped)))
            self.act("persist", f"scheduled task {task}" + (f": {action}" if action else described))
            for program in re.split(r"(?i) and (?=\S*(?:powershell|pwsh|cmd|mshta)(?:\.exe)?\"?\s+[-/])", action):
                self.stored(program)
        elif name in ("new-service", "set-service"):
            named, position = self.bound(rest, ("name", "binarypathname", "startuptype", "displayname", "status", "description"))
            service = self.shown(named.get("name", position[0] if position else "")) or self.served(self.feeding).removeprefix("service ") or (
                ", ".join(self.fed(piped)) if (self.feeding or piped).strip() else "")
            if name == "new-service":
                program = self.shown(named.get("binarypathname", position[1] if len(position) > 1 else ""))
                self.act("persist", f"service {service}: {program}")
                self.stored(program)
            elif any(key in named for key in ("startuptype", "status", "displayname", "description")):
                start, status = self.shown(named.get("startuptype", "")), self.shown(named.get("status", ""))
                stopped = "disabled" in (start + status).casefold()
                self.act("end-process" if stopped else "persist" if "automatic" in start.casefold() else "registry",
                         f"service {service}: " + " ".join(f"{key} {self.shown(named[key])}" for key in ("startuptype", "status", "displayname", "description")
                                                             if key in named))
        elif name in ("new-itemproperty", "set-itemproperty", "new-item", "set-item", "remove-itemproperty", "clear-itemproperty",
                      "copy-itemproperty", "move-itemproperty", "rename-itemproperty"):
            return self.item(name, rest)
        elif name in ("set-mppreference", "add-mppreference", "remove-mppreference", "set-netfirewallprofile", "new-netfirewallrule",
                      "disable-netfirewallrule", "set-netfirewallrule", "disable-windowsoptionalfeature", "clear-eventlog",
                      "remove-eventlog", "limit-eventlog", "disable-computerrestore", "remove-computersnapshot", "uninstall-windowsfeature",
                      "add-windowscapability", "add-localgroupmember", "new-localuser", "set-localuser", "enable-localuser",
                      "disable-bitlocker", "unblock-file", "enable-psremoting", "set-wsmanquickconfig", "restart-computer",
                      "stop-computer", "mount-diskimage", "start-service", "restart-service", "resume-service", "remove-partition",
                      "format-volume", "clear-disk", "unregister-scheduledtask",
                      "disable-scheduledtask", "enable-scheduledtask", "start-scheduledtask", "remove-service"):
            words = [word if word.startswith("-") else self.shown(word) for word in self.splatted(rest)]
            if self.feeding and all(word.startswith("-") for word in words):  # The pipeline says for what.
                known = self.value(self.feeding) is not None
                words.insert(0, self.served(self.feeding).removeprefix("service ")
                             or (", ".join(self.listed(self.feeding)) if known else self.fed_by()))
            self.act("run", " ".join([canonical_name, *words]))
        elif name == "set-executionpolicy":
            named, position = self.bound(rest, ("executionpolicy", "scope", "force"))
            policy = self.shown(named.get("executionpolicy", position[0] if position else ""))
            self.act("registry", f"execution policy of PowerShell = {policy} ({canonical_name}"
                                 f"{' -Scope ' + self.shown(named['scope']) if 'scope' in named else ''})")
        elif name in ("register-wmievent", "register-ciminstanceevent", "register-cimindicationevent", "register-objectevent",
                      "register-engineevent"):
            if name != "register-objectevent" and re.search(r"(?i)-(?:action|permanent|supportevent)", rest):
                self.act("persist" if "permanent" in rest.casefold() else "checks",
                         self.short(canonical_name + " " + rest, 200))
            return name == "register-engineevent" and rest.strip()
        elif (name in ("set-wmiinstance", "new-ciminstance", "set-ciminstance")
              and re.search(r"(?i)eventfilter|eventconsumer|filtertoconsumer", rest)):
            self.act("persist", "WMI event subscription: " + self.short(self.ps_expand(rest), 200))
            fields = self.value(self.bound(rest, ("class", "classname", "namespace", "arguments", "property", "path"))[0].get(
                "arguments" if "wmi" in name else "property", "''"))
            started = fields.get("commandlinetemplate") if isinstance(fields, dict) else None
            if isinstance(started, str) and started not in self.ps_expand(rest)[:200]:
                self.act("persist", "WMI event subscription that starts " + self.short(started, 300))
            self.stored(started if isinstance(started, str) else "")
        elif name in ("get-wmiobject", "get-ciminstance"):
            named, position = self.bound(rest, ("class", "classname", "namespace", "query", "filter"))
            wanted = self.shown(named.get("class", named.get("classname", named.get("query", position[0] if position else ""))))
            if VM_CLASSES.search(wanted):
                self.act("checks", wanted)
        elif name in ("remove-wmiobject", "remove-ciminstance"):
            shadow = (self.wmi_class(self.feeding or rest)[0] == "win32_shadowcopy"
                      or re.search(r"(?i)\bwin32_shadowcopy\b", self.ps_literals(rest)))
            self.act("delete", COPIES if shadow else "WMI objects: " + self.short(self.ps_expand(self.origin(self.feeding) or rest), 200))
        elif name in ("invoke-wmimethod", "invoke-cimmethod"):
            ending = self.wmi_class(self.feeding or self.origin(rest)) if re.search(r"(?i)\bterminate\b", rest) else ("", "")
            if ending[0] == "win32_process":
                self.act("end-process", ending[1] or "a process")
            elif re.search(r"(?i)win32_process", self.ps_literals(rest)) and re.search(r"(?i)\bcreate\b", self.ps_literals(rest)):
                named, position = self.bound(rest, ("class", "classname", "name", "methodname", "argumentlist", "arguments"))
                value = named.get("argumentlist", named.get("arguments", position[-1] if position else ""))
                table = re.search(r"(?i)commandline\s*=\s*('[^']*'|\"[^\"]*\"|\$\w+)", value)
                if table is None and re.fullmatch(r"\$\w+", value) and isinstance(self.names.get(value.casefold()), dict):
                    line = self.names[value.casefold()].get("commandline")
                    value = _ps_quote(line) if isinstance(line, str) else value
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
            return any(key in named for key in ("typedefinition", "memberdefinition", "assemblyname")) or position and position[0][0] != "@"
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
            if not host and name == "test-netconnection" and not (self.feeding or piped).strip():
                host = "internetbeacon.msedge.net"  # Where it goes when nobody says.
            if host:
                self.act("connect", host + (":" + self.shown(named["port"]) if "port" in named else ""))
        elif name in ("stop-process", "stop-service", "suspend-service"):
            named, position = self.bound(rest, ("name", "id", "processname", "force", "inputobject"))
            which = named.get("name", named.get("processname", named.get("id", position[0] if position else piped)))
            which = named.get("inputobject", which)
            if gone := self.served(which if which != piped else self.feeding):
                self.act("end-process", gone)
            else:
                if which == piped and self.feeding:
                    which = self.feeding
                for item in self.listed(which) if which != self.feeding or self.value(which) is not None else [self.fed_by()]:
                    self.act("end-process", ("service " if name != "stop-process" else "") + item)
        elif name in ("get-content", "import-csv", "import-clixml", "select-string"):
            named, position = self.bound(rest, ("path", "literalpath", "raw", "encoding", "pattern", "totalcount", "tail"))
            source = named.get("path", named.get("literalpath", position[-1 if name == "select-string" and "pattern" not in named else 0]
                                                 if position else None))
            if source is not None:
                self.act("read", self.shown(source))
        elif name in ("set-content", "add-content", "out-file", "tee-object", "export-csv", "export-clixml", "start-transcript"):
            named, position = self.bound(rest, ("path", "literalpath", "filepath", "value", "encoding", "append", "force",
                                                    "nonewline", "notypeinformation", "delimiter", "width", "variable", "inputobject"))
            target = named.get("path", named.get("literalpath", named.get("filepath", position[0] if position else None)))
            if target is not None:
                if target == "$true" and position:
                    target = position[0]
                append = name == "add-content" or "append" in named
                self.written("append" if append else "write", self.shown(target))
            elif name == "start-transcript" and not (self.feeding or piped).strip():
                self.written("write", HOME + "\\Documents\\PowerShell_transcript.txt")
            return "variable" in named
        elif name == "clear-content":
            named, position = self.bound(rest, ("path", "literalpath", "force", "filter", "include", "exclude", "stream"))
            for shown in self.listed(named.get("path", named.get("literalpath", position[0] if position else piped))):
                self.written("write", shown, " (empties it)")
        elif name in ("remove-item",):
            named, position = self.bound(rest, ("path", "literalpath", "recurse", "force", "filter", "include", "exclude"))
            target = named.get("path", named.get("literalpath", position[0] if position else piped))
            for shown in self.listed(target) or [""]:
                if gone := re.fullmatch(r"(?i)function:[\\/]?(?:global:)?([\w-]+)", shown):
                    self.act("delete", shown)
                    if self.ps_guard:
                        self.unsure.add(gone[1].casefold())
                    else:
                        self.functions.pop(gone[1].casefold(), None)
                elif gone := re.fullmatch(r"(?i)alias:[\\/]?([\w%-]+)", shown):
                    self.act("delete", shown)
                    self.ps_unmake_alias(gone[1], self.ps_guard)
                elif re.match(r"(?i)hk(?:lm|cu|cr|u|cc):|registry::", shown):
                    self.act("registry", f"removes {shown}")
                else:
                    self.deleted(shown)
        elif name in ("copy-item", "move-item", "rename-item"):
            named, position = self.bound(rest, ("path", "literalpath", "destination", "newname", "recurse", "force", "passthru"))
            values = position
            source = named.get("path", named.get("literalpath"))
            if source is None:  # Behind a pipe a single path is where the files go.
                source = values.pop(0) if values and not (self.feeding and len(values) == 1 and not {"destination", "newname"} & named.keys()) else (
                    ", ".join(map(_ps_quote, self.fed(piped))) if self.feeding else piped)
            if not source:
                return False
            target = named.get("destination", named.get("newname", values[0] if values else source if source.startswith("@") else "."))
            self.copied(self.shown(source), self.shown(target))
        elif name in ("mkdir", "md"):
            named, position = self.bound(rest, ("path", "name", "force"))
            target, below = self.shown(named.get("path", position[0] if position else "")), self.shown(named.get("name", ""))
            self.written("write", ntpath.join(target, below) if below else target, " (a folder)")
        elif name == "resolve-dnsname":
            named, position = self.bound(rest, ("name", "type", "server"))
            self.act("request", "the name server for " + self.shown(named.get("name", position[0] if position else piped)))
        elif name == "new-psdrive":
            named, position = self.bound(rest, ("name", "psprovider", "root", "credential", "scope", "persist"))
            if (root := self.shown(named.get("root", position[2] if len(position) > 2 else ""))).startswith("\\\\"):
                self.act("connect", root)
            elif REGISTRY.match(root):
                self.drives[self.shown(named.get("name", position[0] if position else "")).casefold()] = root
        elif name == "import-module":
            named, position = self.bound(rest, ("name", "assembly", "force", "prefix", "function", "scope", "global"))
            for module in self.listed(named.get("name", position[0] if position else "")):
                if MODULE_FILE.search(module):
                    self.act("run", f"{canonical_name} {module}")
        elif name in ("start-job", "start-threadjob"):
            named, _ = self.bound(rest.partition("{")[0], ("scriptblock", "filepath", "name", "argumentlist", "initializationscript"))
            if "filepath" in named:
                self.act("run", self.shown(named["filepath"]))
        elif name in ("invoke-command", "new-pssession", "enter-pssession"):
            named, position = self.bound(rest.partition("{")[0], ("computername", "session", "scriptblock", "argumentlist", "filepath",
                                                                  "credential", "connectionuri"))
            where = named.get("computername", position[0] if position and name != "invoke-command" else None)
            if where is None and "session" in named:
                made = re.match(r"(?i)(?:new-pssession|nsn)\s+(.*)", self.origin(named["session"]), re.S)
                there, position = self.bound(made[1], ("computername", "credential")) if made else ({}, [])
                where = there.get("computername", position[0] if position else named["session"])
            if where is None and name == "new-pssession" and not rest.strip() and not (self.feeding or piped).strip():
                where = "localhost"
            if where:
                self.act("connect", ", ".join(self.listed(where)) + f" ({canonical_name}" + (
                    ": its steps run on that computer)" if name == "invoke-command" else ")"))
            if "filepath" in named:
                self.act("run", self.shown(named["filepath"]))

    def task_program(self, source, depth=0):
        """What the action of a scheduled task runs."""
        source = source.strip()
        inner = source.removeprefix("@")
        if inner.startswith("(") and not (group := _group(inner, "(", ")"))[1].strip():
            source = group[0].strip()
        if depth > 6 or not source:
            return ""
        if len(parts := self.pieces(source, ",")) > 1:
            return " and ".join(filter(None, (self.task_program(part, depth + 1) for part in parts)))
        if variable := re.fullmatch(r"\$(\w+)", source):
            known = self.names.get(source.casefold())  # A parameter holds the action itself.
            known = known[1] if isinstance(known, tuple) and known[0] == "task-action" else {}
            made = " ".join(filter(None, map(known.get, ("execute", "argument"))))
            return self.task_programs.get(variable[1].casefold()) or made or f"‹{variable[1]}›"
        if not (made := re.match(r"(?i)new-scheduledtask(action)?\s+(.*)", source, re.S)):
            return ""
        if not made[1]:
            named, position = self.bound(made[2], ("action", "trigger", "settings", "principal", "description"))
            return self.task_program(named.get("action", position[0] if position else ""), depth + 1)
        named, position = self.bound(made[2], ("execute", "argument", "workingdirectory", "id"))
        return " ".join(filter(None, (self.shown(named.get("execute", position[0] if position else "")),
                                      self.shown(named.get("argument", position[1] if len(position) > 1 else "")))))

    def item(self, name, rest):
        """A change of an item or of its properties. True when that is nothing for the report."""
        named, position = self.bound(rest, ("path", "literalpath", "name", "value", "itemtype", "propertytype", "type", "force", "destination", "newname"))
        given = named.get("path", named.get("literalpath", position.pop(0) if position else None))
        if given is None:
            if name != "new-item" or "name" not in named or self.feeding:
                return False
            given = "''"
        path, source = self.item_path(given)
        target, moved = path, name in ("copy-itemproperty", "move-itemproperty", "rename-itemproperty")
        if moved and name != "rename-itemproperty":
            if "destination" not in named and not position:
                return False
            target, there = self.item_path(named.get("destination") or position.pop(0))
            source = source or there
        registry, extra = REGISTRY.match(target) or REGISTRY.match(path) or REGISTRY.search(source), self.shown(named["name"]) if name == "new-item" and "name" in named else ""
        if not registry and name in ("new-item", "set-item"):
            if re.match(r"(?i)(?:env|variable|function|alias):", path):
                return True
            folder = self.shown(named.get("itemtype", "")).casefold() in ("directory", "container")
            self.written("write", ntpath.join(path, extra) if extra else path, " (a folder)" if folder else "")
            return False
        if name == "new-item":
            value = named.get("value")
            self.registry(ntpath.join(path, extra) if extra else path, self.shown(value) if value else "")
            return False
        guard = self.ps_guard
        key = self.shown(named.get("name", position.pop(0) if position else ""))
        file = not registry and (FILE_PATH.match(path) or FILE_PATH.search(source) or re.fullmatch(r"(?i)isreadonly|attributes|\w+time(?:utc)?", key))
        if not registry and not file:
            if not re.match(r"[‹%]", path):  # A name alone is no path when the pipeline gives one, and other drives have other things.
                return not self.feeding and not re.match(r"\w+:", path)
            self.ps_guard = True
        value = self.shown(named.get("value", named.get("newname", position.pop(0) if position else "")))
        if moved:  # What the key gets is the value that stands in the other one, or under the old name.
            if name == "move-itemproperty" and not file:
                self.act("registry", f"removes {path}\\{key}")
            old = "‹" + re.sub("[‹›]", "", f"{path}\\{key}") + "›"
            key, value = value or key if name == "rename-itemproperty" else key, old
            path = target
        if file:
            self.written("write", path, f" (changes its {key or 'properties'}{' to ' + value if value else ''})")
        elif name in ("remove-itemproperty", "clear-itemproperty"):
            self.act("registry", f"removes {path}\\{key}")
        else:
            self.registry(path + ("\\" + key if key else ""), value)
        self.ps_guard = guard
        return False

    def file_changed(self, item, field, value):
        """A field of what Get-Item or Get-ChildItem gave, which Windows writes to the file."""
        name = item[1:].casefold()
        sources = [self.origin(item), self.sources_of.get(name, ""), *([self.heads.get(self.nesting - 1, "")] if name in ("_", "psitem") else [])]
        source = next((made for made in sources if re.match(r"(?i)(?:get-(?:child)?item|gi|gci|ls|dir)(?:\s|$)", made) and not REGISTRY.search(made)), "")
        if source:
            self.written("write", self.got_item(source) or f"‹{self.short(self.filled(source), 160)}›", f" (changes its {field} to {self.shown(value)})")

    def item_path(self, given):
        """The path in this argument, and the command that gave it when it is not known."""
        path = self.shown(given)
        if self.ps_key and not re.match(r"[A-Za-z]+:|\\|[‹%]", path):
            path = ntpath.normpath(ntpath.join(self.ps_key, path))
        if (drive := re.match(r"(\w+):", path)) and drive[1].casefold() in self.drives:
            path = ntpath.join(self.drives[drive[1].casefold()], path[drive.end():].lstrip("\\/"))
        if not (mark := re.match(r"‹[^›]*›", path)) or not (root := re.search(r"\$(\w+)((?:\.\w+)*)", given)):
            return path, self.origin(given) if path.startswith("‹") else ""
        inside = root[1].casefold() in ("_", "psitem")
        sources = [self.origin("$" + root[1]), self.sources_of.get(root[1].casefold(), ""), *([self.heads.get(self.nesting - 1, "")] if inside else [])]
        source = next((made for made in sources if REGISTRY.search(made) or FILE_PATH.search(made)), sources[0])
        if root[2].casefold() in ("", ".pspath", ".path") and re.match(r"(?i)(?:get-(?:child)?item|gi|gci|ls|dir)\s", source):
            path = (self.got_item(source) or f"‹{self.short(self.filled(source), 160)}›") + path[mark.end():]
        return path, source


def _after(words, option):
    """What stands behind an option of a program."""
    return next((words[at + 1] for at, word in enumerate(words[:-1]) if word.casefold() == option), "")


# What an expression is made of, kept for the next call on the same variable: its source can be long.
@lru_cache(maxsize=64)
def _last_item(source):
    return re.search(r"(?:\$(\w+)|\((?:[^()]|\([^()]*\))*\))$", source)


@lru_cache(maxsize=64)
def _other_kind(source, method):
    return bool(OTHER_KIND.match(source) or method == "setvalue" and re.match(r"\s*(?:@\(|['\"\d])", source)) and not re.search(
        r"(?i)service|process|registry|wmi|management|ps(?:custom)?object", source)


@lru_cache(maxsize=4)
def _has_service(code):
    return re.search(r"(?i)service|\bgsv\b", code) is not None


@lru_cache(maxsize=64)
def _last_call(text):
    """What stands in front of the last group of this code, and in the group."""
    masked = _script_code(text, ".ps1", mask_strings=True)
    depth, at = 0, len(masked) - 1
    while at >= 0 and masked[-1] == ")" and (depth := depth + (masked[at] == ")") - (masked[at] == "(")):
        at -= 1
    return (text[:at].rstrip(), text[at + 1:-1]) if at > 0 and masked[-1] == ")" else None


def _place(name, text):
    """A command and the beginning of its arguments, which tell one place in a script from another."""
    return name, re.sub(r"[\s`'\"&()]+", "", text[:400].partition("{")[0].partition("\n")[0])[:40].casefold()


REGISTRY = re.compile(r"(?i)\b(?:hk(?:lm|cu|cr|u|cc):|registry::|hkey_)")
FILE_PATH = re.compile(rf"(?i)(?<!\w)(?:[a-z]:(?:[\\/]|$)|\\\\\w|\.\.?(?:[\\/]|$)|(?:%|\$env:)(?:{'|'.join(map(re.escape, ENVIRONMENT))}|userprofile|tmp|windir)\b|\$(?:home|pwd|ps\w+root)\b)")
# Commands whose target the pipeline can give, and those of them that also take a text for it.
FED = {"new-itemproperty", "set-itemproperty", "remove-itemproperty", "clear-itemproperty", "copy-itemproperty", "move-itemproperty", "rename-itemproperty", "new-item",
       "set-item", "set-content", "add-content", "get-content", "import-csv", "import-clixml", "mkdir", "md", "start-transcript",
       "test-connection", "test-netconnection", "new-pssession", "enter-pssession"}
FED_TEXTS = {"import-csv", "import-clixml", "test-connection", "test-netconnection", "new-pssession", "enter-pssession"}
SELDOM = {"register-wmievent", "register-ciminstanceevent", "register-cimindicationevent", "set-wmiinstance", "new-ciminstance",
          "set-ciminstance", "invoke-wmimethod", "invoke-cimmethod"}
COMMANDS = frozenset(ALIASES.values()) | {name.casefold() for name in (
    "invoke-webrequest invoke-restmethod start-bitstransfer start-process invoke-item register-scheduledtask set-scheduledtask "
    "new-scheduledtaskaction new-scheduledtasktrigger new-service set-service new-itemproperty set-itemproperty new-item set-item "
    "remove-itemproperty clear-itemproperty copy-itemproperty move-itemproperty rename-itemproperty set-mppreference add-mppreference "
    "remove-mppreference set-netfirewallprofile new-netfirewallrule disable-netfirewallrule set-netfirewallrule "
    "disable-windowsoptionalfeature clear-eventlog remove-eventlog limit-eventlog disable-computerrestore remove-computersnapshot "
    "uninstall-windowsfeature add-windowscapability add-localgroupmember new-localuser set-localuser enable-localuser "
    "disable-bitlocker unblock-file enable-psremoting set-wsmanquickconfig restart-computer stop-computer remove-partition "
    "format-volume clear-disk set-executionpolicy register-wmievent register-ciminstanceevent register-objectevent "
    "register-engineevent register-cimindicationevent set-wmiinstance new-ciminstance set-ciminstance get-wmiobject get-ciminstance "
    "invoke-wmimethod "
    "invoke-cimmethod get-clipboard set-clipboard add-type compress-archive expand-archive send-mailmessage test-connection "
    "test-netconnection stop-process stop-service suspend-service get-content import-csv import-clixml select-string set-content "
    "unregister-scheduledtask disable-scheduledtask enable-scheduledtask start-scheduledtask remove-service "
    "add-content out-file tee-object export-csv export-clixml remove-item copy-item move-item rename-item mkdir md "
    "register-scheduledjob new-psdrive start-transcript resolve-dnsname clear-content start-threadjob "
    "mount-diskimage start-service restart-service resume-service remove-wmiobject remove-ciminstance new-pssession enter-pssession "
    "invoke-expression invoke-command get-process get-service new-object write-host write-output set-location").split()}
# Commands of Windows that only look, count, write to the screen or change nothing outside of the script.
HARMLESS = {name.casefold() for name in NAMES} - {"register-cimindicationevent", "clear-content"} | PS_GIVES | set("""
    add-history add-member remove-alias clear-history clear-host clear-variable complete-transaction convertfrom-csv convertfrom-markdown
    convertfrom-stringdata convertto-csv convertto-html convertto-xml export-modulemember format-custom format-hex format-wide get-acl
    get-adcomputer get-addomain get-adgroup get-adgroupmember get-aduser get-appxpackage get-appxprovisionedpackage
    get-authenticodesignature get-bitlockervolume get-cimclass get-ciminstance get-cimsession get-computerinfo get-computerrestorepoint
    get-counter get-disk get-dnsclient get-dnsclientcache get-dnsclientserveraddress get-event get-eventsubscriber get-executionpolicy
    get-filehash get-help get-history get-host get-hotfix get-installedmodule get-itempropertyvalue get-job get-localgroup
    get-localgroupmember get-localuser get-module get-mpcomputerstatus get-mppreference get-netadapter get-netconnectionprofile
    get-netfirewallprofile get-netfirewallrule get-netipaddress get-netipconfiguration get-netneighbor get-netroute get-nettcpconnection
    get-netudpendpoint get-package get-packageprovider get-partition get-physicaldisk get-pnpdevice get-printer get-psbreakpoint
    get-pscallstack get-psdrive get-psprovider get-psreadlineoption get-psrepository get-pssession get-pssnapin get-runspace
    get-scheduledtask get-scheduledtaskinfo get-smbshare get-startapps get-timezone get-tpm get-tracesource get-typedata get-uiculture
    get-unique get-uptime get-verb get-vm get-volume get-windowscapability get-windowsedition get-windowsfeature
    get-windowsoptionalfeature get-winevent gu h help history import-localizeddata import-powershelldatafile join-string man
    measure-command more new-cimsession new-cimsessionoption new-event new-jobtrigger new-module new-pssessionoption
    new-scheduledjoboption new-scheduledtask new-scheduledtaskprincipal new-scheduledtasksettingsset new-scheduledtasktrigger
    new-temporaryfile new-timespan ogv oh out-default out-gridview out-host pause prompt refreshenv remove-cimsession remove-event
    remove-job remove-module remove-psdrive remove-pssession remove-typedata remove-variable select-xml set-psdebug set-psreadlineoption
    show-command sls stop-job stop-transcript test-json test-modulemanifest unregister-event update-formatdata update-list
    update-typedata wait-event wait-process write-eventlog write-information""".split())
# Words at the place of a command that are none, or that stand for a harmless command: "date" is Get-Date.
WORDS = KEYWORDS | set("assembly base clean configuration data define dynamicparam hidden inlinescript module namespace parallel sequence "
                       "static type var windowsruntime workflow".split()) | {name[4:] for name in COMMANDS | HARMLESS if name.startswith("get-")}
# Commands that the reader knows and that give no step.
STEPS = COMMANDS - set("""
    clear-host clear-variable compare-object convert-path foreach-object format-list format-table get-alias get-childitem get-ciminstance
    get-command get-item get-itemproperty get-job get-location get-member get-module get-process get-psdrive get-service get-variable
    get-wmiobject group-object import-module invoke-command measure-object new-alias new-object new-psdrive new-scheduledtaskaction
    new-scheduledtasktrigger new-variable pop-location push-location receive-job register-objectevent remove-job remove-module
    remove-variable resolve-path select-object select-string set-alias set-location set-variable sort-object start-job start-sleep start-threadjob
    stop-job wait-job where-object write-host write-output""".split())
# With these arguments they give none either.
NO_CHANGE = re.compile(r"(?i)\s-(?:wh?a?t?i?f?(?::\s*\$true)?|\?)(?![\w:])")
# Methods that start a program, run code or load something. Most static ones of .NET only give a value.
EACH_NAME = re.compile(r"(?i)(?:^|\|)\s*(%|foreach(?:-object)?)(?=\s+(?![({])[^{|;\n]*(?:$|[|;}\n]))")
START_CALLS = re.compile(r"(?i)\.\s*(?:((?:begin|dynamic)?invoke\w*|shellexecute|exec|addscript|download\w+|upload\w+|delete|terminate|reboot|encrypt|stop|stopservice|kill)"
                         r"|(create)|run|copyto|moveto|setpassword|setvalue|win32shutdown|dde\w+)\s*\(")
# What gives an object that has a Stop or SetValue of another kind.
OTHER_KIND = re.compile(r"(?i)\s*\(*\s*(?:\[[\w.,\[\]]+\]\s*::|new-object\s+(?:-typename\s+)?['\"]?[a-z]|(?:start|get)-(?:thread)?job\b)"
                        r"|.*\.\s*get(?:runtime)?(?:field|propert|member)\w*\s*\(")
SERVED = re.compile(r"(?i)\s*(?:get-(process|service)|gps|(gsv)|ps)(?:\s+(\S.*))?\s*$", re.S)
FILTER = re.compile(r"(?i)(?:\?|(?:where|sort|select)(?:-object)?)\s")
ANY_CLASS = re.compile(r"(?i)wmiclass\]\s*(?!\s|'[^']*')")  # One whose name is not written out.
SYSTEM_OBJECT = re.compile(r"(?i)(?:get-wmiobject|gwmi|get-ciminstance|gcim)\s|\[(?:wmi|wmiclass|adsi)\]|new-object\s+-com")
PLAIN_METHOD = re.compile(r"(?i)\s*\[(?:system\.)?(?:string|char|int\d*|math|convert|array|datetime|text\.\w+|io\.path)\]\.getmethod\(")
ANY_CALL = re.compile(r"(?i)(?:^\s*|[({;|=]\s*|\n[^\S\n]*|\b(?:in|return|exit|throw)\b\s*)(?:&(?!&)|\.(?=\s)|(?=(?:[A-Za-z]:|\.{1,2}|~|%\w+%)[\\/]|\\\\\w))")
OWN_BODY = re.compile(r"(?i)(?:[)\]]|(?<![\w$-])(?:do|else|try|finally|catch|begin|process|end|trap|default|[%?]|foreach(?:-object)?|where(?:-object)?))\s*$")
FILE_OBJECT = re.compile(r"(?i)(get-item|gi|get-childitem|gci|dir|ls)\s|\[(?:system\.)?io\.(?:file|directory)info\]\s*(?:::\s*new\s*(?=\())?"
                         r"|new-object\s+(?:-typename\s+)?(?:system\.)?io\.(?:file|directory)info\b")
GETS_FILES = re.compile(r"(?i)(?<![\w$-])(?:get-item|gi|get-childitem|gci|dir|ls)(?![\w-])|\bio\.(?:file|directory)info\b|filesystemobject"
                       r"|(?<![\w$-])(?:get-wmiobject|gwmi|get-ciminstance|gcim)(?![\w-])|\[(?:wmi|wmiclass|adsi)\]")
OFFICE = re.compile(r"(?i)new-object\s+(?:-com\w*\s+['\"]?(?:excel|word|powerpoint|outlook|access)\.application|(?:-typename\s+)?['\"]?(?:system\.)?data\.data(?:table|set))\b")
PARAM_LIST = re.compile(r"(?i)(?<![\w$-])param\s*\(")
STARTS = re.compile(rf"[&%\\]|\.\s|\.\s*[\w'\"${{}}]*\s*\(|(?i:(?<![\w$-])(?:{'|'.join(map(re.escape, sorted({*ALIASES, *STEPS, *LAUNCHERS}, key=len, reverse=True)))})(?![\w-]))")
NO_STEP = re.compile(r"(?i)(?:add-type\s+-a\w*\s|tee-object\s+-v\w*\s|"
                     r"(?:new|set|remove|clear|copy)-item(?:property)?\s+(?:-(?:literal)?path\s+)?['\"]?(?:env|variable|function|alias):)")


NAMESPACES = {
    "diagnostics": "Process ProcessStartInfo", "io": "File Directory Path StreamReader StreamWriter MemoryStream FileStream FileInfo",
    "io.compression": "GZipStream DeflateStream CompressionMode ZipFile ZipArchive", "management.automation": "PowerShell ScriptBlock",
    "net": "WebClient WebRequest HttpWebRequest Dns ServicePointManager", "net.http": "HttpClient", "net.sockets": "TcpClient TcpListener UdpClient",
    "reflection": "Assembly", "runtime.interopservices": "Marshal", "security.cryptography": "Aes AesManaged AesCryptoServiceProvider "
    "RijndaelManaged CipherMode PaddingMode CryptoStream CryptoStreamMode", "text": "Encoding StringBuilder", "microsoft.win32": "Registry RegistryKey",
    "text.regularexpressions": "Regex", "collections": "ArrayList Hashtable", "threading": "Thread"}


def _plain_names(code, found=None):
    """A variable may be called anything inside ${...}, and a word may have quotes that mean nothing: i''ex. The reader knows names
    made of letters and digits, which found keeps. "(gal ie*)" stands for the one command that has such an alias."""

    def name(match):
        if match["name"] is None or re.fullmatch(r"(?:\w+:)?\w+|env:.*", match["name"], re.I):
            return match[0]
        return "$" + found.setdefault(match["name"].casefold(), f"odd_name_{len(found) + 1}")

    def token(match):
        if match["name"] and found is not None:
            return name(match)
        if match["alias"]:
            fits = {full for alias, full in ALIASES.items() if fnmatchcase(alias, match["alias"].casefold())}
            return (match["pipe"] or "") + fits.pop() if len(fits) == 1 else match[0]
        if match["fed"]:  # The walk reads "| . (...)" as one step and "| & (...)" as two.
            return "| . "
        if match["inside"]:
            return match["inside"][1:-1]
        return braces.sub(name, match[0]) if '"' in match[0][:2] and found is not None else match[0]

    braces = re.compile(r"\$\{(?P<name>(?:`.|[^{}`])+)\}")
    return re.sub(r"<#.*?(?:#>|\Z)|`.|(?<![^\s;{}()|&])#[^\n]*|" + PS_HERE + r"|(?P<inside>" + QUOTES_INSIDE + ")"
                  r"""|'[^']*(?:''[^']*)*'|"[^"`$]*(?:(?:`.|""|\$\{(?:`.|[^}`]){1,200}\}|\$(?!\{(?:`.|[^}`]){1,200}\}))[^"`$]*)*"|"""
                  + braces.pattern + r"""|(?P<pipe>\|\s*)?(?<!&)&\s*\(\s*(?:gal|get-alias)\s+(?:-name\s+)?['"]?(?P<alias>[\w*?]+)['"]?"""
                  r"""\s*\)(?!\.)|(?P<fed>\|\s*&)(?=\s*\()""",
                  token, code, flags=re.S | re.I)


def _full_types(code):
    """The code with the namespace in front of each type that "using namespace" lets it leave out: [Process] is [Diagnostics.Process]."""
    masked = _script_code(code, ".ps1", mask_strings=True)
    spaces = {name.casefold().removeprefix("system.") for name in re.findall(r"(?im)^[ \t]*using[ \t]+namespace[ \t]+([\w.]+)", masked)}
    full = {name.casefold(): f"{space}.{name}" for space in spaces for name in NAMESPACES.get(space, "").split()}
    if not full:
        return code
    parts, end = [], 0
    for match in re.finditer(r"(?i)(?:\[|\bnew-object\s+(?:-typename\s+)?)(\w+)(?![\w.])", masked):
        if match[1].casefold() in full:
            parts += code[end:match.start(1)], full[match[1].casefold()]
            end = match.end(1)
    return "".join(parts) + code[end:]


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
    world = World(expand, lambda path: True if path.casefold() in store else None, lambda path: None,
                  lambda path: not ntpath.splitext(path)[1],  # A name with an ending is taken for a file.
                  lambda path: store.get(path.casefold()), write, observe=lambda *entry: reader.observed(*entry))
    world.work, world.stand_in = 256 * 1024 * 1024, ENVIRONMENT["homepath"].casefold()
    stem = ntpath.basename(name.replace("/", "\\")) or "script.ps1"
    reader = _Reader(world, events, deadline, HOME + "\\Desktop\\" + stem, data)
    code = reader.code(text)
    reader.names["$profile"] = PROFILE
    context = getattr(events, "context", {})  # What the script that starts this one gave to it.
    for variable, value in context.get("environment", {}).items():
        reader.names["$env:" + variable.casefold()] = value
    store.update({path.casefold(): content for path, content in context.get("files", {}).items()})
    reader.cwd = context.get("folder") or reader.cwd
    events.place(HOME + "\\Desktop\\" + stem, reader.cwd)
    try:
        reader.ps_code = code
        if any(map(NEEDED.search, REQUIRES.findall(text))):
            for comment in TOKEN.finditer(text):
                if comment.lastgroup == "comment" and (line := REQUIRES.match(comment[0])) and (needed := NEEDED.search(line[1])):
                    reader.modules(re.split(r"\s-(?=[A-Za-z])", needed[1])[0])
        _drive(reader, reader.ps_params(code, tuple(context.get("arguments", ()))))
        done = 0
        while done < len(reader.later) and world.within(done < 40):
            body, level, may, new = reader.later[done]
            done += 1
            reader.level_now = level
            with reader.ps_new_shell() if new else reader.ps_scope(True), world.forecasting(may, later=False):
                body = reader.code(body)
                _drive(reader, body if new else reader.ps_params(body, [None] * 20))
        for source, args in world.limit({str(told): told for told in map(reader.ps_second_code, reader.ps_waiting.values())}.values(), 20):
            if source:  # Code for a second PowerShell whose start was not seen.
                with reader.ps_scope(True) if reader.ps_same_shell else reader.ps_new_shell(), world.forecasting(True, later=False):
                    reader.hidden(source, "code that the script runs in a second PowerShell")
                    _drive(reader, reader.code(reader.ps_params(reader.plain(source), args)))
        # Blocks that were kept in a variable and that nothing ran.
        ran = set(reader.ran)
        for body, level in world.limit(reader.kept_blocks, 40):
            reader.level_now = level
            with reader.ps_scope(True), world.forecasting(True, later=False):
                body = reader.ps_params(reader.code(body), [None] * 20)
                if body.strip() not in ran:
                    _drive(reader, body)
    except TimeoutError:
        events.note("The script takes longer to follow than Peelback allows, so this list can be incomplete.")
    for variable, value in list(reader.names.items()):
        if str(variable).startswith("$env:"):
            events.variable(variable[5:], value)
    if world.faults:
        events.note("Peelback failed on a part of this script, so this list can be incomplete.")
    elif cut:
        events.note("The script is larger than Peelback reads, so this list can be incomplete.")
    elif reader.steps <= 0:
        events.note("The script takes longer to follow than Peelback allows, so this list can be incomplete.")
    elif world.cuts:
        events.note("The script is larger or runs longer than Peelback follows, so this list can be incomplete.")
    if missed := reader.unnamed(code):
        events.note("The script also names these addresses, and Peelback did not see what it does with them: " + ", ".join(missed[:5]))
    silent = dict.fromkeys(name for part, names in reader.silent.items() if part not in reader.loud for name in names)
    for names, told in (([name for name in silent if not isinstance(name, _Unclear)], "Peelback could not tell what these do, so this list can be incomplete: "),
                        ([name for name in silent if isinstance(name, _Unclear)], "Peelback could not tell what these do, but they rarely matter: "),
                        (reader.missed(code), "Peelback did not get to these commands, so they are not in the list: "),
                        (list(reader.unfollowed.values()), "Peelback does not follow these commands, so what they do is not in the list: ")):
        if names:
            events.note(told + ", ".join(names[:5]) + (f" (and {len(names) - 5} more)." if len(names) > 5 else "."))
    own = {name.casefold() for name in (*MADE_FUNCTION.findall(code), *re.findall(r"(?i)\balias:[\\/]?([\w%?]+)", code))}
    result = readable(text, deadline, own | reader.ps_own_aliases | {name[1] for name in reader.names if name[:1] == ("$gone",)})
    if result and result.split() != text.split():
        events.readable("readable.ps1", result.encode("utf-8", "replace"))
