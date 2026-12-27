"""PowerShell files and commands, read without running them."""

import base64
import hashlib
from collections import ChainMap, Counter
from contextlib import contextmanager, nullcontext
import ctypes
from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import lru_cache
from io import BytesIO
from itertools import chain, islice
import ntpath
import re
from urllib.parse import urlsplit
import uuid
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
import zlib

from unpack_shell import MAX_NESTING, MAX_NUMBER, MAX_SCRIPT, MAX_SCRIPT_LINES, MAX_SCRIPT_STARTS, MAX_TOKENS, MAX_VALUE, _regex, _substituted
from unpack_shell import MODELED_TOOLS, PS_NUMBERS, SCRIPT_STRINGS
from unpack_powershell_objects import Objects, PS_MATCHING, _Builder, _Growing, _Results, _Table, _births, _is_object, _ps_outer, _ps_said
from unpack_shell import READ_METHODS, MISSING, SEQUENCES as PS_SEQUENCE, WINDOWS_TOOLS, _numbered, _ranks
from unpack_shell import _Char, _counted, _Drawn, _Guess, _GuessText, _MaybeText, _Open, _Several, _Unknown, _Unordered, _Value, _branches, _call_values, _commas, _group
from unpack_shell import _group_ends, _launcher
from unpack_shell import PS_GIVING, _byte_array, _method_command, _script_code, _script_string, _statements, _text_parts, _unknown_start, _unread_target, _value
from unpack_start import MAX_MENTIONS, MAX_SHELLS, PS_HERE, PS_REGISTRY, PS_START, PS_TOKEN, RUNNERS, SHELLS
from unpack_start import _ps_parameters, _ps_quote, _ps_start, _ps_value, _stem, ps_task_options, shell_path
from unpack_start import shortcut_data, split_command_line, with_program
from unpack_wincrypt import Aes, MODE_CBC, MODE_ECB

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
# What changes Windows itself, for the report. What it starts or registers is followed elsewhere.
PS_CHANGE = re.compile(r"(?:(?:stop|set|start|restart|suspend|remove|new|disable|enable|uninstall|clear|add|rename|unregister)-"
                       r"(?:service|process|mppreference|mpthreat|netfirewall\w+|windowsfeature|windowsoptionalfeature|eventlog|computer|"
                       r"computerrestore|localuser|localgroupmember|scheduledtask|itemproperty|bitlocker\w*|smbshare|executionpolicy)"
                       r"|kill|spps|spsv|sasv|sp|rp|clp)(?<!start-process)", re.I)
PS_REGISTRY_WORDS = ("new-itemproperty", "set-itemproperty", "remove-itemproperty", "clear-itemproperty", "new-item", "ni",
                     "set-item", "si")
PS_REGISTRY_PATH = re.compile(r"(?:\bregistry::|\bhk(?:lm|cu|cr|u|cc|ey_\w+):?\\)", re.I)
PS_HIVES = {"currentuser": "HKCU", "localmachine": "HKLM", "users": "HKU", "classesroot": "HKCR", "currentconfig": "HKCC"}
PS_CHANGE_METHOD = re.compile(r"\[(?:microsoft\.)?win32\.registry\]\s*::\s*setvalue", re.I)
PS_SET_ENVIRONMENT = re.compile(r"\[(?:system\.)?environment\]\s*::\s*setenvironmentvariable\s*(?=\()", re.I)
PS_FILE_METHOD = re.compile(r"\[(?:system\.)?io\.file\]\s*::\s*(copy|move|delete|writeallbytes|writealltext|appendalltext"
                            r"|writealllines|appendalllines|setattributes)\s*(?=\()", re.I)
PS_VARIABLE = re.compile(r"\$(?:\{([\w:]+)\}|((?:(?:env|global|script|local):)?\w+))", re.I)
PS_ASSIGN = re.compile(r"(?:(\[[\w.]+(?:\[\])?\])\s*)?(\$(?:\{[\w:]+\}|[\w:]+)(?:\.\w+){0,3})"
                       r"(\s*\[[^\r\n]+?\])?\s*(\+\+|--|[-+*/%]?=)(?!=)\s*(.*)", re.S)
PS_NEW_FUNCTION = re.compile(r"(?i)(new-item|ni)(?=\s[^{]*['\"\s]function:)(?:\s+-force|\s+(?:-(?:path|literalpath)\s+)?['\"]?function:[\\/]?(?:(?:global|script"
                             r"|local):)?([\w-]*)['\"]?|\s+-(?:itemtype|type)\s+\w+|\s+-name\s+['\"]?([\w-]+)['\"]?)+\s+(?=(?:-value\s+)?[{$(])")
PS_SET_FUNCTION = re.compile(r"(?i)(?:(?:set-item|si|new-item|ni)\s+(?:-(?:path|literalpath)\s+)?['\"]?function:[\\/]?(?:(?:global|script|local):)?([\w-]+)"
                             r"['\"]?\s+(?:-value\s+)?(?=[{$('\"])|\$\{?function:(?:(?:global|script|local):)?([\w-]+)\}?\s*=(?!=)\s*(?=[{$('\"]))")
# Variables that PowerShell sets itself, and those that a command or a call with [ref] sets.
PS_AUTOMATIC = set("_ args input matches error host home profile pid pwd psitem psculture psuiculture psversiontable psedition ofs iswindows islinux "
                   "ismacos iscoreclr lastexitcode myinvocation psboundparameters pscmdlet psscriptroot pscommandpath pshome shellid stacktrace this "
                   "event eventargs eventsubscriber sender foreach switch nestedpromptlevel executioncontext consolefilename enabledexperimentalfeatures "
                   "erroractionpreference warningpreference verbosepreference debugpreference informationpreference progresspreference confirmpreference "
                   "whatifpreference outputencoding psdefaultparametervalues psemailserver psmoduleautoloadingpreference pssenderinfo pssessionoption "
                   "pssessionapplicationname pssessionconfigurationname psnativecommandargumentpassing maximumhistorycount formatenumerationlimit "
                   "logcommandhealthevent true false null".split())
PS_GIVEN = re.compile(r"(?i)(?:\[ref\]\s*\(?\s*\$\{?(?:\w+:)?|-(?:\w*variable|[oewip]v)\s+['\"]?\+?|variable:[\\/]?)(\w+)")
PS_TYPED_BLOCK = re.compile(r"\[[\w.]+(?:\[[\w.,\[\]]{0,200}\])?\]\s*(?=\{)|\(\s*(?:\[[\w.,\[\]]+\]\s*)?\{")
PS_IF_NULL = re.compile(r"(\$[\w:{}]+(?:\.\w+|\[[^\[\]=]*\])*)\s*\?\?=\s*(.+)", re.S)
PS_SEVERAL = re.compile(r"((?:\$\w+(?:\[[^\[\]=]*\])?\s*,\s*)+\$\w+(?:\[[^\[\]=]*\])?)\s*=(?!=)(.+)", re.S)
PS_ALIASES = {"iex": "invoke-expression", "icm": "invoke-command", "sal": "set-alias", "nal": "new-alias",
              "?": "where-object", "where": "where-object", "sort": "sort-object", "select": "select-object", "measure": "measure-object",
              "gcm": "get-command", "gal": "get-alias", "iwr": "invoke-webrequest", "irm": "invoke-restmethod", "%": "foreach-object", "sajb": "start-job"}
PS_COMMANDS = tuple(sorted(set(PS_ALIASES.values()) | set(PS_FILES) | set(PS_REGISTRY) | {
    "start-process", "invoke-item", "start-job", "add-type", "new-object", "get-content", "get-item",
    "get-childitem", "write-output", "out-null", "test-path", "convertto-securestring", "start-bitstransfer"}))
PS_SIDE_METHOD = re.compile(r"(?:\.\s*(copyto|downloadfile|downloaddata|downloadstring|openread)|"
                            r"\[(?:system\.)?(array|buffer|io\.compression\.zipfile|runtime\.interopservices\.marshal)\]\s*::"
                            r"(reverse|extracttodirectory|blockcopy|copy)|\.\s*(save))\s*(?=\()", re.I)
# A method that starts a program: of WScript.Shell, Shell.Application, WMI and .NET.
PS_METHOD = re.compile(r"(?:\.(run|exec|shellexecute|create|start)|::(start))\s*(?=\()", re.I)
PS_NATIVE_THREAD = re.compile(r"::\s*(?:createthread|createremotethread|ntcreatethreadex)\s*(?=\()", re.I)
# Another command that starts a program, given a value that was not written out.
PS_UNKNOWN_TARGET = re.compile(r"(?:invoke-item|ii)\s+(?:-(?:path|literalpath)\s+)?[$@(]", re.I)
PS_TASK_INPUT = re.compile(r"(?i)(?<!\S)-(?:action|inputobject)\s+(?=\(|\$\w)")
# The folders of [Environment]::GetFolderPath.
PS_FOLDERS = {"startup": "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
              "commonstartup": "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp",
              "programs": "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs",
              "startmenu": "%APPDATA%\\Microsoft\\Windows\\Start Menu", "applicationdata": "%APPDATA%",
              "localapplicationdata": "%LOCALAPPDATA%", "commonapplicationdata": "C:\\ProgramData", "userprofile": "%USERPROFILE%",
              "desktop": "%USERPROFILE%\\Desktop", "desktopdirectory": "%USERPROFILE%\\Desktop",
              "mydocuments": "%USERPROFILE%\\Documents", "personal": "%USERPROFILE%\\Documents",
              "templates": "%APPDATA%\\Microsoft\\Windows\\Templates", "windows": "%WINDIR%", "system": "%WINDIR%\\System32",
              "programfiles": "%PROGRAMFILES%"}
# A decoding loop over bytes: the arithmetic of one element, which a bounded loop would be too slow to follow.
PS_MAP_TOKEN = re.compile(r"\s*(?:(0x[\da-f]+|\d+)|(\[(?:byte|int|int32|char)\])|(-bnot|-b?xor|-band|-bor|-shl|-shr|\+\+|[-+*%()\[\]])"
                          r"|(\$\w+)(\.(?:length|count))?)", re.I)
MAX_STATEMENTS = 40_000  # In one block of a script.
MAX_MAPPED = 1 << 20
# A request inside a larger expression, whose answer is used right where it is made.
PS_NESTED_REQUEST = re.compile(
    r"(?<![\w])\(\s*(iwr|irm|curl|wget|invoke-webrequest|invoke-restmethod)(?=\s)"
    r"|(?:\.\s*(download(?:string|data|file)(?:taskasync|async)?|get(?:string|bytearray|stream)async|open)"
    r"|\[(?:system\.)?net\.(?:web|httpweb)request\]\s*::\s*(create))\s*(?=\()", re.I)
PS_WEB_PARAMETERS = ("uri", "outfile", "method", "headers", "body", "contenttype", "useragent", "credential", "timeoutsec",
                     "proxy", "proxycredential", "maximumredirection", "websession", "sessionvariable", "infile")
PS_WEB_SWITCHES = ("force", "asynchronous", "usebasicparsing", "passthru", "usedefaultcredentials",
                   "proxyusedefaultcredentials", "skipcertificatecheck", "skiphttperrorcheck")
# Windows PowerShell's curl and wget are Invoke-WebRequest. A flag of curl.exe tells that the program was meant.
PS_WEB_ALIAS = re.compile(r"(?i)(?:curl|wget)(?=\s)(?!.*\s-(?!(?:uri|outf|useb|method|headers|body|useragent|timeoutsec)))", re.S)
# An attribute of a parameter or of a script, such as [Parameter(Mandatory=$true)] or [CmdletBinding()].
# The parameters that each function with [CmdletBinding()] has, and whether they take a value.
PS_COMMON = {name: takes for takes, names in (
    (False, "verbose vb debug db whatif wi confirm cf"), (True, "erroraction ea warningaction wa informationaction infa progressaction proga "
     "errorvariable ev warningvariable wv informationvariable iv outvariable ov outbuffer ob pipelinevariable pv")) for name in names.split()}
PS_ATTRIBUTE = r"""\[\s*[\w.]+\s*\((?:'[^']*'|"[^"]*"|\((?:[^()]|\([^()]*\))*\)|[^()'"])*\)\s*\]"""
# An operator between two values. One at the start belongs to the value behind it.
PS_TOP_OPERATOR = re.compile(r"(?i)[+*/%]|\.\.|(?<!\w)-(?=[a-z\d$(\s])|(?<=\d)-")
# What a second PowerShell in the same process is given.
PS_SECOND_RUNS = re.compile(r"(?im)(?:^|[;{}])\s*(?:\$[\w:]+\s*=\s*|\[void\]\s*)?(\$\w+)\.(?:begin)?invoke(?:async)?\s*(?=\()")
PS_SECOND = re.compile(r"(?i)\.\s*(addscript|createpipeline|addcommand|addparameters?|addargument|addstatement)\s*(?=\()")
# An operator that compares or works on two values, which "!" and "-not" in front of the first one bind before.
PS_COMPARES = re.compile(r"(?i)(?<=[\s)\]'\"\w])-(?:[ci]?(?:eq|ne|[lg][te]|(?:not)?(?:like|match|contains|in)|replace|split)"
                         r"|is(?:not)?|as|b(?:and|x?or)|join|f)(?![\w-])")
# Words whose block belongs to the code around it, so that "return" in it leaves that code.
PS_OWN_BLOCKS = set("foreach for while do switch if elseif else try catch finally trap begin process end clean".split())
# A command that can give something back, or a call of a method whose answer nothing takes, at the start of a statement.
# What sends the output of a statement to a file or away. The errors and warnings alone, as in "2>", are not its output.
PS_AWAY = re.compile(r"(?:(?<!\S)[1*]|(?<![&>\w*])|(?<=[A-Za-z_])|(?<=[A-Za-z_]\d))>>?(?!&)")
# A statement, without its texts and the insides of its blocks, that gives nothing back.
PS_NOTHING = re.compile(r"(?i)\s*(?:(?:\[[\w.,\[\]]+\]\s*)?\$(?:\{[^}]*\}|[\w:.]+)(?:\[[^\]]*\])*\s*(?:,\s*(?:\[[\w.,\[\]]+\]\s*)?\$[\w:]+\s*)*(?:(?:[-+*/%]|\?\?)?=(?!=)|(?:\+\+|--)\s*$)|(?:\+\+|--)|\[void\]|return\s*(?:\$null\s*)?$"
                        r"|(?:if|else|elseif|while|until|for|foreach|do|switch|try|catch|finally|trap|function|filter|class|enum|param|using|begin|process|end|clean|break|continue|exit|throw)(?![\w-])"
                        r"|(?:write-(?:host|warning|verbose|error|debug|information|progress)|out-(?:null|file|host|default|printer)|start-(?:process|service|sleep)|sleep"
                        r"|(?:set|add|clear)-content|(?:stop|set|remove|clear)-\w+|(?:copy|move|rename)-item|export-(?:csv|clixml)|import-module|kill|del|rm)(?![\w-])(?!.*\s-pa))", re.S)
# Statements that go by the answer of what they call.
PS_ASKS = re.compile(r"(?i)\s*(?:if|elseif|while|until|do|switch|foreach)\b")
PS_JUMPS = {"exit", "return", "throw", "break", "continue"}
PS_STREAM_METHOD = re.compile(r"(?i)\.\s*(write|writeline|writeasync|writebyte|setlength|flushfinalblock|flush|close|dispose|seek)(?=\()")
# Cmdlets whose answer a script leaves to chance.
PS_CHANCE = ("get-random", "new-guid", "new-temporaryfile")
PS_LOOP_LIMIT = 1024
# Commands that run the code they are given right there, also in parentheses inside of a statement.
PS_RUNNERS = frozenset(("iex", "invoke-expression", "icm", "invoke-command", "sajb", "start-job", "start-threadjob"))
PS_EACH_INVOKE = re.compile(r"(?i)[\w-]+\s+(?:-m\w*\s+)?['\"]?invoke(?:returnasis)?['\"]?\s*")
PS_EACH_BLOCK = re.compile(r"(?i)([\w-]+(?:\s+-(?:process|parallel))?)\s+(\$(?:\w+|\{[\w:]+\}))(?:\s+-(?:throttlelimit|timeoutseconds)\s+\d+)*\s*")
PS_BLOCK_SPLAT = re.compile(  # A command that runs a block, given in a table.
    r"(?i)(?:\$[\w:]+\s*=\s*)?(?:invoke-command|icm|start-job|sajb|start-threadjob|foreach-object|foreach|%|measure-command|where-object|where|\?)\s[^{}@;|]*?(?<=\s)@(\w+)(?=\s|$)")
PS_SHELL_HEAD = re.compile(r"(?i)(?:\S*\\)?(?:powershell|pwsh)(?:\.exe)?(?:\s|$)|(?:%|foreach(?:-object)?)\s(?:[^\n]*\s)?-pa\w*:?\s*$")
# What can change an alias, or what Set-Alias does, in another way than by its name.
PS_ALIAS_BY_OTHERS = re.compile(r"(?i)\.\s*(?:['\"]?options['\"]?|\$\w+|\([^()\n]{0,200}\))\s*=(?!=)|psdefaultparametervalues|(?<![\w$-])(?:import-alias|ipal)(?![\w-])"
                                r"|(?<![\w$-])(?:import-module|ipmo)\s[^|;\n]*[\\/$.]|using\s+module\b"
                                r"|(?<![\w$-])(?:copy|move|rename|set|clear)-item\s[^|;\n]*(?<![\w$])alias:|(?<![\w$-])(?:cpi?|copy|mi|mv|move|rni|ren|si|cli)\s[^|;\n]*(?<![\w$])alias:")
PS_ALIAS_CHANGE = re.compile(r"""(?ix)[\w-]+ (?:\s+ (?:-force(?!\S) | (?:-(?:name|value|option)\s+)?(?:'[^']*' | "(?:[^"$\x60]|\$(?!\())*" | \$\w+ | [\w%?.\\/][\w%?.:\\/-]*) (?!\S)))+ \s*""")
PS_INNER_CALLS = 64  # How many calls inside of one statement get their plain name.
# The sign of a call that stands inside of a statement, and whether there can be one with a dot.
PS_CALLED = re.compile(r"(?i)(?:(?:[({;|=]|\breturn(?=[\s&.]))\s*|\n[^\S\n]*)(&(?!&)|\.(?=[\s('\"$])|[\w-]+(?=[\s)};,|]|$)(?!\s*=))")
PS_BLOCK_HEAD = re.compile(r"(?i)(?:(?::\w+\s+)?(?:while|for|foreach|switch)\b[^(){}]*|(?:function|filter)\s+[\w:-]+\s*)(?=\()")
PS_BLOCK_CALL = r"(?:\$[\w.:]+\.invoke(?:returnasis)?|\[[\w.]*powershell\]::create)\s*\("  # .Invoke() of a block or of a second PowerShell.
PS_INNER_CALL = re.compile(r"(?:(?<![\w$)\]])|(?<=[A-Za-z]\]))[@$]?\(\s*(?:([\w-]+)(?=[\s)])|[&.]\s*(?=[${(])|(?=" + PS_BLOCK_CALL + r"|(?:\$[\w.:]+\.|\[\w+\]\s*::\s*)\w+\s*\())", re.I)
PS_INNER_RUNNER = re.compile(r"(?i)\(\s*(?:(?:" + "|".join(PS_RUNNERS) + r")\s|[&.]\s*[${(]|" + PS_BLOCK_CALL + ")")
# What may not be reached at all when it stands behind one of these.
PS_MAYBE_ASKED = re.compile(r"(?i)-(?:and|or)\b|\belseif\b|\s\?\??\s")
PS_YES_NO = re.compile(r"(?i)!|-(?:not|and|or)\b|\[bool")
# A value of a table that is a command and not an expression.
PS_TABLE_COMMAND = re.compile(r"(?i)(?:@\{|[;\n])[^\S\n]*[\w'\"$.-]+\s*=\s*(?=[&.]\s*[$'\"{(]|[a-z]:\\|\[[\w.]*powershell\]::create\s*\(|(?:" + "|".join(PS_RUNNERS) + r")\s|"
                              r"((?:\$[\w.:]+\.|\[\w+\]\s*::\s*)\w+\s*\(|[a-z][\w-]*(?![\w:.\\(-])))")
PS_DOT_CALL = re.compile(r"(?i)(?:(?:[({;|=]|return)\s*|\n[^\S\n]*)\.[\s('\"$]")
# Variables that PowerShell has from the start, with their values where a script could take letters from them.
PS_PART = r"@\(\s*(?:(?:0[xX][\da-fA-F]{1,2}|\d{1,3})\s*(?:,\s*(?=\d)|(?=\))))*\)"
PS_JOINED = re.compile(rf"\(\s*{PS_PART}(?:\s*\+\s*{PS_PART})+\s*\)|{PS_PART}(?:\s*\+\s*{PS_PART})*")
PS_BARE_ADDRESS = re.compile(r"""https?://(?:\$\((?:[^()]|\([^()]*\))*\)|[^\s;|,()'"])+""", re.I)
PS_WMI_CLASS = re.compile(r"(?i)(?:get-wmiobject|gwmi)(?=.*\s-list\b)(?:\s+(?:-list|-class))*\s+['\"]?win32_process['\"]?(?:\s+-list)?")
PS_NAMED_MEMBER = re.compile(r"""(?<=[\w)\]}])\.(?:(\$\w+(?=\s*\()|'[^']*(?:''[^']*)*'|"[^"\x60]*(?:\x60.[^"\x60]*)*")|\()""")
PS_NEW_OBJECT = re.compile(r"(?i)new-object\s+(?:-typename\s+)?(?:(?:system\.management\.automation\.)?ps(?:custom)?object|(?:system\.)?(diagnostics\.processstartinfo))"
                           r"\s+-property\s+(?=[@$(])")
PS_BLOCK_NAME = re.compile(r"\$(?:\{[^}]+\}|(?:\w+:)?\w+)(?:\.\$?\w+|\[[^\[\]]*\])*(?=\s)")
PS_OUTWARD = re.compile(r"(?i)\$\{?(?:script|global):|-sc\w*\s+['\"]?(?:script|global|\d)")  # A variable of the code around a block.
PS_SETS_IN_TEXT = re.compile(r"(?i)\$\w+\s*(?:[-+*/%]?=(?!=)|\+\+|--)|(?:\+\+|--)\$\w|\bforeach\s*\(\s*\$\w+\s+in\b|(?<![\w-])(?:sv|set-variable|nv|new-variable)\s")
PS_BARE_HEAD = re.compile(r"(?i)(foreach\s*\(\s*(?:\[[\w.\[\]]+\]\s*)?\$\w+\s+in|throw|exit)\s+(?=[&.a-z]|\$[\w.:]+\.\w+\s*\(|\[\w+\]\s*::)(?!(?:get-\w+|gci|dir|ls|gi|gc|cat|type)\b)")  # A command without ( ) around it.
PS_ALIAS_DRIVE = re.compile(r"(?i)\$(?:\{alias:([\w%-]+)\}|alias:([\w-]+))\s*=(?!=)\s*(.+)", re.S)
PS_FUNCTION_AGAIN = "the function"  # What an alias means after it was removed: a function of the same name, if there is one.
PS_ENDS = re.compile(r"(?i)\[(?:system\.)?environment\]\s*::\s*(?:exit|failfast)\s*\(|"
                     r"stop-process\s+(?:-(?:id|force)\s+)*\$pid\b(?!.*\s-w(?:h|i\b))|\(get-process\s+-id\s+\$pid\)\.kill\(\)")
PS_START_INFO = re.compile(r"(?i)\[(?:system\.)?(diagnostics\.processstartinfo)\]\s*(?=@\{)")
PS_GROWING = re.compile(r"(?is)(?:\[(?:system\.)?collections\.(?:arraylist|generic\.list\[[\w.]+\])\]\s*(?:::\s*new\s*\(\s*\)|(@\(.*\)))"
                        r"|new-object\s+(?:-typename\s+)?['\"]?(?:system\.)?collections\.(?:arraylist|generic\.list\[[\w.]+\])['\"]?(?:\s*\(\s*\))?)")
# What can end in an error: a command, a call of a method, a cast, a division by what may be nothing, and counting with a text.
# Texts are written as '' for it, and those of a number as that number.
PS_CAN_FAIL = re.compile(r"(?i)(?<![\w$.-])[a-z]\w*-[a-z]\w*|\w\.exe\b|(?:^|[;|{(=\n])\s*[&.]\s*[$('\w]|\w\s*\("
                         r"|(?<![\w$.-])(?:iwr|irm|curl|wget|iex|icm|start|saps|gc|gi|sc|ni|cp|mv|copy|move|mkdir|md|rm|del|ren|cd)(?![\w-])"
                         r"|\[(?!(?:string|void|object|ref|array|switch|bool)\])[\w.]+\]\s*['$]"
                         r"|[\w)\]]\s*[/%]\s*(?:0+(?![\w.])|[$('])|''\s*[-*/%]\s*[\d$(]")
# The first word of a command in the code of a text, or the sign that calls what stands behind it.
PS_SAID_WORD = re.compile(r"(?i)(?:(?:^|[;|({&=])\s*|\n[^\S\n]*)(?:([&.])\s*(?=[$('\"])|(?:[&.]\s+)?([a-z][\w-]*)(?![\w:=\]-]|\s*=))")
# A program by its path, or whatever "&" and "." call.
PS_SAID_PROGRAM = re.compile(r"(?:(?:^|[;|({=])\s*|\n[^\S\n]*)(?:(?:[A-Za-z]:|\.{1,2}|~|%\w+%|\\)[\\/]|(?:&(?!&)\s*|\.\s+)[^\s$({&])")
# Words that only work out a value there.
PS_GIVES = set("get-date get-random get-variable gv get-item gi get-location pwd get-culture get-member new-guid new-object join-path "
               "split-path convert-path resolve-path test-path select-object select where-object where foreach-object foreach sort-object sort "
               "measure-object measure group-object group out-string write-output echo convertto-json convertfrom-json convertto-securestring "
               "if for while do switch try return param function".split())
# Methods in the code of a text that are a step.
PS_SAID_CALL = re.compile(r"(?i)(?:\.\s*(?:download\w+|openread|upload\w+|get\w+async|run|exec|shellexecute|create|start|open|send\w*|kill"
                          r"|invoke\w*|save\w*|regwrite|setvalue|connect)"
                          r"|::\s*(?:start|load\w*|delete|copy|move|write\w+|append\w+|read\w+|create\w*|set\w+|extracttodirectory))\s*\(")
# One argument of a command: a text, a variable or a bare word.
PS_TICKS = re.compile("(" + PS_HERE + r"""|'[^']*(?:''[^']*)*'|"[^"\x60]*(?:\x60.[^"\x60]*)*")"""
                      r"""|(?<![^\s=;|{(>,])(?P<word>[^\s'"(){},;|&<>\x60]*(?:\x60[^\r\n][^\s'"(){},;|&<>\x60]*)+)|\x60(?P<one>.?)""", re.S)
PS_ARGUMENT = r"""(?:'[^']*(?:''[^']*)*'|"[^"\x60]*(?:\x60.[^"\x60]*)*"|\$[\w.:]+(?:\[[^\]\s]*\])?|[^\s,'"(){}@$;|]+)"""
PS_BARE_NUMBER = re.compile(r"(?i)0x[\da-f]{1,8}|\d{1,18}")
PS_VARIABLES = {"MaximumDriveCount": 4096, "MaximumAliasCount": 4096, "MaximumErrorCount": 256, "MaximumFunctionCount": 4096,
                "MaximumHistoryCount": 4096, "MaximumVariableCount": 4096, "VerbosePreference": "SilentlyContinue",
                "DebugPreference": "SilentlyContinue", "ErrorActionPreference": "Continue", "ShellId": "Microsoft.PowerShell",
                "ExecutionContext": None, "PSHOME": None, "PSCulture": "en-US"}
PS_TEXT_ENCODINGS = {"unicode": ("utf-16le", b"\xff\xfe"), "bigendianunicode": ("utf-16be", b"\xfe\xff"),
                     "utf8": ("utf-8", b"\xef\xbb\xbf"), "utf8nobom": ("utf-8", b""), "utf8bom": ("utf-8", b"\xef\xbb\xbf"),
                     "default": ("cp1252", b""), "ascii": ("ascii", b"")}
PS_SHUFFLE = re.compile(r"(?i)\(\s*get-random\s+(?:-inputobject\s+)?(\$\w+)\s+-count\s+\(?\1\.(?:count|length)\)?\s*\)")
PS_ASSIGNED_CALL = re.compile(r"\(\s*\$\w+\s*=\s*([\w-]+)\s+[^()|;{}]*\)")
PS_HASHES = {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "sha384": "sha384", "sha512": "sha512",
             "sha1managed": "sha1", "sha256managed": "sha256", "sha384managed": "sha384", "sha512managed": "sha512",
             **{f"{name}{kind}": name for name in ("md5", "sha1", "sha256", "sha384", "sha512") for kind in ("cryptoserviceprovider", "cng")}}
PS_CIPHERS = {"aes": "aes", "aescryptoserviceprovider": "aes", "rijndaelmanaged": "aes", "aesmanaged": "aes",
              "tripledes": "tripledes", "tripledescryptoserviceprovider": "tripledes"}


class _Match(str):
    """What a pattern found, which counts as its text."""


@dataclass
class _PSStream:
    """A stream in memory. One that was made of an array reads and writes that array itself, which is then a bytearray here."""
    data: bytes
    position: int = 0
    codec = ""  # Only a stream that writes text has one.

    def read(self):
        if self.data is None:
            return None
        result = bytes(self.data[self.position:])
        self.position = len(self.data)
        return result


@dataclass
class _PSFile:
    """A file that a stream writes."""
    path: str
    data: object  # Its bytes, or None when they cannot be told.
    position: int = 0
    codec: str = ""  # Of a StreamWriter.
    charged: int = 0  # What its last write took of the room for writing.
    written: bool = False


def _scopes(names):
    return names.maps if isinstance(names, ChainMap) else (names,)


def _holding(value):
    """All that a value holds and that can hold a list, and the lists and arrays themselves, by their id."""
    seen, left = {}, [value]
    while left:
        item = left.pop()
        if id(item) in seen or not isinstance(item, (dict, tuple, list, bytearray, bytes, _PSStream)):
            continue
        seen[id(item)] = item
        if isinstance(item, _PSStream):
            left.append(item.data)
        elif not (isinstance(item, (bytearray, bytes)) or isinstance(item, list) and all(type(part) in (int, str) for part in item[:64])):
            left.extend(item.values() if isinstance(item, dict) else item)
    return seen


def _ps_bytes(value):
    return bytes(_byte_array(value)) if isinstance(value, PS_SEQUENCE) else None


def _ps_decompress(data, mode):
    if data is None:
        return None
    stream = zlib.decompressobj(mode)
    result = stream.decompress(data, MAX_VALUE + 1)
    return result if len(result) <= MAX_VALUE and stream.eof and not stream.unused_data else None


@lru_cache(maxsize=1)
def _ps_des_api():
    pointer, number, count = ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int)
    signatures = (("EVP_CIPHER_CTX_new", pointer, ()), ("EVP_CIPHER_CTX_free", None, (pointer,)),
                  ("EVP_des_ede3_cbc", pointer, ()), ("EVP_des_ede3_ecb", pointer, ()),
                  ("EVP_DecryptInit_ex", number, (pointer, pointer, pointer, ctypes.c_char_p, ctypes.c_char_p)),
                  ("EVP_CIPHER_CTX_set_padding", number, (pointer, number)),
                  ("EVP_DecryptUpdate", number, (pointer, pointer, count, ctypes.c_char_p, number)),
                  ("EVP_DecryptFinal_ex", number, (pointer, pointer, count)))
    for path in ("libcrypto.so.3", "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
                 "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib"):
        try:
            library = ctypes.CDLL(path)
            for name, output, inputs in signatures:
                function = getattr(library, name)
                function.restype, function.argtypes = output, inputs
            return library
        except (OSError, AttributeError):
            continue
    return None


def _ps_des(key, iv, mode, data):
    library = _ps_des_api()
    if library is None or not (context := library.EVP_CIPHER_CTX_new()):
        return None
    try:
        cipher = library.EVP_des_ede3_cbc() if mode == "cbc" else library.EVP_des_ede3_ecb()
        key = key + key[:8] if len(key) == 16 else key
        out, length, final = ctypes.create_string_buffer(len(data) + 8), ctypes.c_int(), ctypes.c_int()
        if (library.EVP_DecryptInit_ex(context, cipher, None, key, iv) == 1
                and library.EVP_CIPHER_CTX_set_padding(context, 0) == 1
                and library.EVP_DecryptUpdate(context, out, ctypes.byref(length), data, len(data)) == 1
                and library.EVP_DecryptFinal_ex(context, ctypes.byref(out, length.value), ctypes.byref(final)) == 1):
            return out.raw[:length.value + final.value]
    finally:
        library.EVP_CIPHER_CTX_free(context)
    return None


def _ps_decrypt(kind, key, iv, mode, padding, data):
    block = len(iv)
    if not data or len(data) % block:
        return None
    if kind == "aes":
        cipher = Aes(key)
        cipher.mode, cipher.chain = (MODE_CBC if mode == "cbc" else MODE_ECB), iv
        decoded = cipher.crypt(data)
    else:
        decoded = _ps_des(key, iv, mode, data)
    if decoded is None:
        return None
    if padding == "pkcs7":
        count = decoded[-1]
        return decoded[:-count] if 1 <= count <= block and decoded.endswith(bytes([count]) * count) else None
    return decoded


def _ps_text(data, encoding):
    if data.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return _script_string(data)
    return data.decode(encoding, "replace")


def _ps_task_input(text):
    match = PS_TASK_INPUT.search(text)
    if not match:
        return ""
    value = text[match.end():]
    return _group(value, "(", ")")[0] if value.startswith("(") else re.match(r"\$[\w:]+", value)[0]


def _ps_unticked(text):
    """The code without the backticks that change nothing. A word that takes in a blank or a > with one becomes a text in quotes."""
    def plain(match):
        word = match["word"]
        if not word:
            return match[1] or match["one"]
        if not re.search(r"\x60>|(?<!^)\x60[ ](?!$)", word):
            return re.sub(r"\x60(.?)", r"\1", word)
        before = text[max(match.start() - 200, 0):match.start()].rstrip(" \t")
        starts = match.start() < 200 and not before or before[-1:] in tuple("=;|{(\n")  # Quotes alone would make a text of a program.
        return ("& " if starts else "") + '"' + re.sub(r"\x60([^$\"\x60])", r"\1", word) + '"'
    return PS_TICKS.sub(plain, text)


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

    quoted = r"""(?:'[^']*(?:''[^']*)*'|"[^"\x60]*(?:\x60.[^"\x60]*)*")"""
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


def _ps_shallow(text):
    """An expression with its texts and all that stands in parentheses, brackets and braces blanked."""
    depth, chars = 0, []
    for char in _script_code(text, ".ps1", mask_strings=True):
        depth -= char in ")]}" and depth > 0
        chars.append(" " if depth else char)
        depth += char in "([{"
    return "".join(chars)


def _ps_steps(statements):
    previous = next(statements, None)
    if previous is not None:
        for current in statements:
            yield *previous, current[0] == "|"
            previous = current
        yield *previous, False


class _Flag(str):
    """An argument that starts with a dash and has no quotes: the name of a parameter."""


@lru_cache(maxsize=32)
def _ps_marked(code):
    """A block without its comments and the insides of its texts, each of which leaves a word. Of a very long one only a word."""
    if len(code) >= 20000:
        return "Q"
    plain, masked = _script_code(code, ".ps1"), _script_code(code, ".ps1", mask_strings=True)
    return "".join("Q" if sign in "'\"" and blank != sign else blank for sign, blank in zip(plain, masked))


def _ps_unblocked(part):
    """The statement with its texts and the insides of its blocks blanked, but not what a table holds."""
    masked, opened = list(_script_code(part, ".ps1", mask_strings=True)), []
    for at, char in enumerate(masked):
        if char == "{":
            opened.append(at)
        elif char == "}" and opened:
            start = opened.pop()
            if masked[start - 1:start] != ["@"]:
                masked[start + 1:at] = " " * (at - start - 1)
    return "".join(masked)


def _ps_doubled(text):
    """The text in double quotes, so that PowerShell fills in its variables and code."""
    return '"' + "".join(part if part.startswith("$(") else part.replace('"', '""') for part in _text_parts(text)) + '"'


class PowerShell(Objects):
    """How PowerShell reads its files and command lines."""

    ps_home = r"C:\Windows\System32\WindowsPowerShell\v1.0"
    ps_default_encoding = "cp1252"
    ps_loop_limit = PS_LOOP_LIMIT
    ps_guard = False
    quiet = False  # Set while a value is only looked at, so that nothing changes.
    previous = ""  # The statement before this one, for a reader that reports what is piped.
    ps_results = None
    ps_spilled, ps_settling = [], False  # Variables that code inside an expression changed, and whether such code is read again.
    ps_changed, ps_stale, ps_around = None, (), {}  # What ps_undone gives back its items, what is unknown from then on, and the names outside.
    ps_expression_depth = 0
    ps_testing = ps_nulls = False  # Whether a condition is read, and whether it named a variable that nothing set.
    ps_code, ps_declared, ps_unread = None, None, False  # The whole script, the variables that it declares, and whether it ran unknown code.
    ps_began = False  # Whether the script got its arguments.
    # Whether unknown code ran, whether the statement uses what it may have changed, and whether a block gave such a value back.
    ps_opened = ps_touched = ps_gave = False
    ps_paid = None  # The assignment that got its value last.
    ps_key, ps_keys = None, ()  # The registry key that Set-Location went to, and those that Push-Location left.

    def ps_construct(self, kind, args):
        kind = kind.removeprefix("system.")
        if kind == "object[]" and len(args) == 1 and type(args[0]) is int:
            return [None] * args[0] if self.world.within(0 <= args[0] <= 64) else None
        if kind == "char[]" and len(args) == 1 and type(args[0]) is int:
            fits = self.world.within(0 <= args[0] <= self.ps_size) and self.world.spend(args[0])
            return ["\0"] * args[0] if fits else None
        if kind == "byte[]":
            size = args[0] if len(args) == 1 else None
            fits = type(size) is int and self.world.within(0 <= size <= self.ps_size) and self.world.spend(size)
            return bytearray(size) if fits else None
        if codec := {"utf8encoding": "utf-8", "unicodeencoding": "utf-16le", "asciiencoding": "ascii"}.get(
                kind.removeprefix("text.")):
            return ("encoding", codec)
        if kind == "io.filestream" and len(args) >= 2:
            return self.ps_open(args[0], args[1])
        if kind == "io.binarywriter" and args and isinstance(args[0], _PSFile):
            return args[0]
        if kind in ("io.binarywriter", "io.streamwriter") and args and isinstance(args[0], _PSStream):
            self.ps_invalidate(args[0])  # What it writes there is not followed.
            return None
        if kind == "io.streamwriter" and args:
            append = len(args) > 1 and args[1] is True
            encoding = next((item for item in args[1:] if isinstance(item, tuple) and item[0] == "encoding"), None)
            stream = args[0] if isinstance(args[0], _PSFile) else self.ps_open(args[0], "append" if append else "create")
            if stream is not None:
                stream.codec = encoding[1] if encoding else "utf-8"
                if encoding and not stream.data:
                    mark = {"utf-8": b"\xef\xbb\xbf", "utf-16le": b"\xff\xfe"}.get(encoding[1], b"")
                    stream.data, stream.position = None if stream.data is None else bytearray(mark), len(mark)
            return stream
        if kind == "io.binaryreader" and args and isinstance(args[0], _PSStream):
            return args[0]
        if kind == "security.cryptography.rfc2898derivebytes" and len(args) in (2, 3, 4):
            password, salt = args[0].encode() if isinstance(args[0], str) else args[0], args[1]
            rounds = args[2] if len(args) > 2 else 1000
            if password is None or salt is None or type(rounds) is not int or not 0 < rounds <= 1_000_000:
                return None
            name = str(args[3]).casefold() if len(args) > 3 else "sha1"
            if name not in PS_HASHES.values():
                return None
            return "derive", name, _ps_bytes(password), _ps_bytes(salt), rounds, [0]
        if kind == "text.stringbuilder":
            kinds = [type(arg) for arg in args]  # Nothing, a text, how much room there is, or a text and the room.
            return _Builder(args[0] if args and isinstance(args[0], str) and kinds[1:] in ([], [int]) else
                            "" if kinds in ([], [int], [int, int]) else None)
        if kind in ("hashtable", "collections.hashtable"):  # With a table: a copy of it.
            table = args[0] if len(args) == 1 and isinstance(args[0], _Table) and args[0].known else None
            return _Table(ordered=False, exact=True) if not args else None if table is None else _Table(
                ((table.written[key], item) for key, item in table.items()), False, True)
        if kind == "io.memorystream":
            if len(args) == 2 and type(args[1]) is bool:  # Whether it can be written to.
                args = args[:1]
            try:
                data = b"" if not args else None if len(args) > 1 else args[0] if isinstance(args[0], bytearray) else _ps_bytes(args[0])
            except (TypeError, ValueError):
                return None
            return _PSStream(data) if data is not None else None
        if kind in ("io.compression.gzipstream", "io.compression.deflatestream") and len(args) in (2, 3):
            stream, mode = args[:2]
            if isinstance(mode, str) and mode.casefold() == "decompress" and isinstance(stream, _PSStream):
                return ("inflate", stream, 31 if kind.endswith(".gzipstream") else -15)
        if kind == "security.cryptography.cryptostream" and len(args) == 3:
            stream, decryptor, mode = args
            opened = isinstance(decryptor, tuple) and decryptor[0] == "decryptor" and str(mode).casefold() == "read"
            if isinstance(stream, _PSStream) and opened:
                return ("decrypted", stream, decryptor)
            written = isinstance(decryptor, tuple) and decryptor[0] == "decryptor" and str(mode).casefold() == "write"
            if isinstance(stream, _PSStream) and written:
                return ("encrypted", stream, decryptor, [bytearray()])
        if kind == "io.streamreader" and len(args) in (1, 2):
            encoding = ("encoding", "utf-8") if len(args) == 1 else args[1]
            if isinstance(encoding, tuple) and encoding[0] == "encoding":
                return ("reader", args[0], encoding[1])
        if kind in ("diagnostics.process", "net.webclient") and not args:
            return (kind,)
        if kind == "diagnostics.processstartinfo" and not args:
            return kind, None, ""
        if kind == "diagnostics.processstartinfo" and len(args) in (1, 2):
            return (kind, args[0], args[1] if len(args) == 2 else "")
        if kind in ("management.automation.pscredential", "pscredential") and len(args) == 2:
            if isinstance(args[0], str) and isinstance(args[1], tuple) and args[1][0] == "secure-string":
                return ("credential", args[0], args[1][1])
        if (hashed := PS_HASHES.get(kind.removeprefix("security.cryptography."))) and not args:
            return "hasher", hashed
        if (cipher := PS_CIPHERS.get(kind.removeprefix("security.cryptography."))) and not args:
            return "cipher", cipher, {}
        return None

    def ps_static(self, kind, member, arguments):
        if kind == "security.cryptography.hashalgorithmname" and arguments is None:
            return member
        if kind.removeprefix("security.cryptography.") in PS_HASHES and member in ("create", "new") and arguments == []:
            return "hasher", PS_HASHES[kind.removeprefix("security.cryptography.")]
        if kind == "bitconverter" and member in ("toint32", "toint16", "touint32", "touint16") and len(arguments or []) == 2:
            data, at = _ps_bytes(arguments[0]) if arguments[0] is not None else None, arguments[1]
            size = 4 if member.endswith("32") else 2
            if data is None or type(at) is not int or not 0 <= at <= len(data) - size:
                return None
            return int.from_bytes(data[at:at + size], "little", signed=not member.startswith("tou"))
        if kind == "enum" and member == "parse" and len(arguments or []) in (2, 3) and isinstance(arguments[1], str):
            return arguments[1]
        if arguments is not None and (member == "new" or member == "create"
                                      and kind.removeprefix("security.cryptography.") in ("aes", "tripledes")):
            return self.ps_construct(kind, arguments)
        if kind == "convert" and member == "tobase64string" and len(arguments or []) == 1:
            try:
                data = _ps_bytes(arguments[0])
            except (TypeError, ValueError):
                return None
            if data is None or not self.world.spend(len(data)) or not self.world.within(len(data) <= self.ps_size // 4 * 3):
                return None
            return base64.b64encode(data).decode()
        if kind in ("io.filemode", "io.fileaccess", "io.fileshare", "security.cryptography.cryptostreammode") and arguments is None:
            return member
        if kind == "io.file" and member in ("create", "openwrite", "open", "createtext", "appendtext") and arguments:
            mode = {"create": "create", "openwrite": "openorcreate", "createtext": "create", "appendtext": "append",
                    "open": arguments[1] if len(arguments) > 1 else "open"}[member]
            stream = self.ps_open(arguments[0], mode)
            if stream is not None and member.endswith("text"):
                stream.codec = "utf-8"
            return stream
        if kind == "io.file" and member == "openread" and len(arguments or []) == 1 and isinstance(arguments[0], str):
            data = self.ps_read(arguments[0])
            return _PSStream(data) if data is not None else None
        if kind == "guid" and member == "newguid" and arguments == []:
            return self.ps_guid()
        if kind == "io.path" and member == "getrandomfilename" and arguments == []:
            letters = "abcdefghijklmnopqrstuvwxyz012345"
            name = "".join(letters[byte % 32] for byte in self.world.draw(11))
            return self.ps_drawn(name[:8] + "." + name[8:])
        if kind == "io.path" and member == "gettempfilename" and arguments == []:
            return self.ps_temporary()
        if (kind == "io.path" and len(arguments or []) == 1
                and member in ("getfilename", "getextension", "getfilenamewithoutextension", "getdirectoryname")):
            if not isinstance(arguments[0], str) or member == "getdirectoryname" and ("/" in arguments[0] or not arguments[0]):
                return None
            name = re.split(r"[\\/:]", arguments[0])[-1]
            stem, dot, ending = name.rpartition(".")
            return {"getfilename": name, "getextension": dot + ending if dot and ending else "", "getfilenamewithoutextension": stem if dot else name,
                    "getdirectoryname": "" if re.fullmatch(r"[a-zA-Z]:\\?", arguments[0]) else ntpath.dirname(arguments[0])}[member]
        if kind == "io.path" and member == "changeextension" and len(arguments or []) == 2:
            if all(isinstance(item, str) for item in arguments):
                return ntpath.splitext(arguments[0])[0] + ("." + arguments[1].lstrip(".") if arguments[1] else "")
            return None
        if kind.removeprefix("microsoft.") == "win32.registry" and member in PS_HIVES:
            return ("regkey", PS_HIVES[member]) if arguments is None else None
        if re.fullmatch(r"(?:microsoft\.)?win32\.registry(?:hive|view|keypermissioncheck)|security\.accesscontrol\.registryrights", kind) and arguments is None:
            return member
        if kind.removeprefix("microsoft.") == "win32.registrykey" and member in ("openbasekey", "openremotebasekey") and arguments:
            root = PS_HIVES.get(arguments[0].casefold()) if isinstance(arguments[0], str) else None
            other = arguments[1] if member == "openremotebasekey" and len(arguments) > 1 else ""
            return ("regkey", (f"\\\\{other}\\" if other else "") + root) if root and isinstance(other, str) else None
        if kind == "io.compression.compressionmode" and member == "decompress" and arguments is None:
            return "Decompress"
        if kind == "security.cryptography.ciphermode" and member in ("ecb", "cbc") and arguments is None:
            return member
        if kind == "security.cryptography.paddingmode" and member in ("none", "pkcs7") and arguments is None:
            return member
        if kind == "io.fileattributes" and arguments is None:
            return {"readonly": 1, "hidden": 2, "system": 4, "archive": 32, "normal": 128}.get(member)
        if kind == "environment" and member == "getfolderpath" and len(arguments or []) == 1 and isinstance(arguments[0], str):
            folder = PS_FOLDERS.get(arguments[0].casefold())
            if folder is None:
                return None
            parts = re.split(r"(%\w+%)", folder)
            parts[1::2] = map(self.expand, parts[1::2])
            return "".join(parts)
        if kind in ("regex", "text.regularexpressions.regex") and member in ("match", "matches") and len(arguments or []) == 2:
            text, pattern = arguments
            found = _regex(pattern, text, self.world) if isinstance(text, str) and isinstance(pattern, str) else None
            if found is None or not self.world.spend(len(text) >> 2):
                return None
            matches = [{"value": match[0], "groups": [{"value": item or ""} for item in (match[0], *match.groups())]}
                       for match in islice(found.finditer(text), 1 if member == "match" else MAX_TOKENS + 1)]
            if member == "match":
                return matches[0] if matches else {"value": "", "groups": [{"value": ""}]}
            return matches if self.world.within(len(matches) <= MAX_TOKENS) else None
        if kind in ("regex", "text.regularexpressions.regex") and member == "replace" and len(arguments or []) == 3:
            if not all(isinstance(value, str) for value in arguments) or not self.world.spend(len(arguments[0]) >> 2):
                return None
            return _substituted(arguments[1], arguments[2], arguments[0], 0, self.world)
        if kind in self.classes and arguments is None:
            return self.classes[kind][1].get(member)
        if kind in ("regex", "text.regularexpressions.regex") and member == "matches" and len(arguments or []) == 3:
            text, pattern, option = arguments
            if isinstance(text, str) and pattern == "." and str(option).casefold() == "righttoleft":
                return [_Match(char) for char in reversed(text) if char != "\n"]
            return None
        if kind == "runtime.interopservices.marshal" and len(arguments or []) == 1 and isinstance(arguments[0], tuple):
            # A SecureString that was made from a known text, on its way back to that text.
            tag = arguments[0][0]
            if tag == "secure-string" and member.startswith("securestringto"):
                return ("bstr", arguments[0][1])
            if tag == "bstr" and member.startswith("ptrtostring"):
                return arguments[0][1]
        if kind == "type" and member == "gettypefromprogid" and arguments and isinstance(arguments[0], str):
            return "progid", arguments[0].casefold()
        if kind == "activator" and member == "createinstance" and len(arguments or []) == 1 and isinstance(arguments[0], tuple):
            return arguments[0][1:] if arguments[0][0] == "progid" and arguments[0][1] in ("wscript.shell", "shell.application") else None
        if kind.endswith("automation.commandtypes") and arguments is None:
            return member
        if kind == "stringcomparison" and arguments is None:
            return member
        if kind == "stringsplitoptions" and member in ("none", "removeemptyentries") and arguments is None:
            return member
        if kind == "string" and member == "empty" and arguments is None:
            return ""
        if kind in ("scriptblock", "management.automation.scriptblock") and member == "create" and len(arguments or []) == 1:
            return ("scriptblock", arguments[0]) if isinstance(arguments[0], str) else None
        if kind == "reflection.assembly" and member == "load" and len(arguments or []) in (1, 2):
            try:
                data = _ps_bytes(arguments[0])
            except (ValueError, TypeError):
                data = None
            if data:
                self.world.observation("assembly-bytes", data, self.ps_guard)
                return ("assembly",)
        if kind == "io.file" and member in ("readallbytes", "readalltext", "readalllines") and len(arguments or []) in (1, 2):
            path = arguments[0]
            if not isinstance(path, str) or member == "readallbytes" and len(arguments) != 1:
                return None
            data = self.ps_read(path)
            if data is None or member == "readallbytes":
                return data
            encoding = ("encoding", "utf-8") if len(arguments) == 1 else arguments[1]
            if not isinstance(encoding, tuple) or encoding[0] != "encoding":
                return None
            text = _ps_text(data, encoding[1])
            return text.splitlines() if member == "readalllines" else text
        return None

    def ps_attributes(self, values, guard):
        if values and isinstance(values[0], str) and (path := shell_path(values[0], self.cwd)):
            exists = self.exists(path)
            if exists is not False and "*" not in path and "?" not in path:
                value = values[1] if len(values) == 2 else None
                if isinstance(value, str):
                    value = {"readonly": 1, "hidden": 2, "system": 4, "archive": 32, "normal": 128}.get(value.casefold())
                known = type(value) is int and value > 0 and not value & ~0xA7
                self.world.readonly[path.casefold()] = bool(value & 1) if known and exists and not guard else None

    def ps_attributes_command(self, rest, guard):
        flags, paths = [], []
        for raw in PS_TOKEN.findall(self.ps_literals(rest, unknown_values=True)):
            (flags if not raw.startswith(("'", '"')) and re.fullmatch(r"[+-][RSHArsha]", raw) else paths).append(_ps_value(raw))
        if len(paths) == 1 and all(re.fullmatch(r"[+-][rsha]", flag, re.I) for flag in flags):
            readonly = next((flag for flag in reversed(flags) if flag[1].casefold() == "r"), "")
            if readonly:
                self.ps_attributes([paths[0], "ReadOnly" if readonly.startswith("+") else "Normal"], guard)
            return bool(flags)
        return False

    def ps_member(self, value, chain, name):
        if isinstance(value, tuple):
            tag = value[0]
            if (tag, name) == ("invocation", "mycommand"):
                return ("my-command",)
            if (tag, name) == ("my-command", "path"):
                return self.path or None
            if (tag, name) == ("execution-context", "invokecommand"):
                return ("invoke-command",)
            if (tag, name) == ("command", "name") or tag == "command" and name == "definition" and "-" not in value[1]:
                return value[1]
            if (tag, name) == ("assembly", "entrypoint"):
                return ("assembly-method",)
        if name in ("psobject", "baseobject") and value is not None:
            return value
        if isinstance(value, tuple) and value[0] == "instance":
            return value[2].get(name)
        if isinstance(value, _Builder):
            return len(value.text) if name == "length" and value.text is not None else None
        if isinstance(value, _Table) and value.known and name not in value and name in ("keys", "values", "count"):
            return len(value) if name == "count" else value.listed(value.written.values() if name == "keys" else value.values())
        if isinstance(value, dict):
            return value.get(name, value.get(int(name)) if name.isdigit() else None)
        if isinstance(value, _PSStream) and name in ("length", "position"):
            return (len(value.data) if value.data is not None else None) if name == "length" else value.position
        if name == "value" and isinstance(value, _Match):
            return str(value)
        if name in ("length", "count") and isinstance(value, (str, *PS_SEQUENCE)):
            return len(value) if getattr(value, "known", True) and not (len(value) == 1 and getattr(value[0], "maybe", False)) else None
        return self.names.get(chain.casefold() + "." + name)

    def ps_stream(self, stream):
        if isinstance(stream, _PSStream):
            if self.ps_guard:
                stream.data = None
                return None
            position = stream.position
            data = stream.read()
            if self.quiet:
                stream.position = position
            return data
        if isinstance(stream, tuple) and stream[0] == "inflate":
            try:
                return _ps_decompress(self.ps_stream(stream[1]), stream[2])
            except zlib.error:
                return None
        if isinstance(stream, tuple) and stream[0] == "decrypted":
            data = self.ps_stream(stream[1])
            if data is not None and self.world.spend(len(data) * 16):
                return _ps_decrypt(*stream[2][1:], data)
        return None

    def ps_method(self, value, chain, name, args):
        if isinstance(value, _PSStream) and name in ("readint32", "readint16", "readbyte", "readbytes", "readuint32"):
            size = args[0] if name == "readbytes" and len(args) == 1 else {"readint16": 2, "readbyte": 1}.get(name, 4)
            if value.data is None or type(size) is not int or not 0 <= size <= self.ps_size or name != "readbytes" and args:
                return None
            chunk = value.data[value.position:value.position + size]
            if not self.ps_quiet():
                value.position += len(chunk)
            if name == "readbytes":
                return bytearray(chunk)
            return int.from_bytes(chunk, "little", signed=name.startswith("readint")) if len(chunk) == size else None
        if isinstance(value, tuple) and value[0] == "hasher" and name == "computehash" and len(args) in (1, 3):
            data = _ps_bytes(args[0]) if args[0] is not None else None
            if data is not None and len(args) == 3:
                data = data[args[1]:args[1] + args[2]] if type(args[1]) is int and type(args[2]) is int else None
            if data is None or not self.world.spend(len(data) >> 6):
                return None
            return bytearray(hashlib.new(value[1], bytes(data)).digest())
        if isinstance(value, tuple) and value[0] == "derive" and name == "getbytes" and len(args) == 1:
            _, algorithm, password, salt, rounds, used = value
            if password is None or salt is None or type(args[0]) is not int or not 0 < args[0] <= 256 - used[0]:
                return None
            if not self.world.spend(rounds >> 3):
                return None
            result = hashlib.pbkdf2_hmac(algorithm, bytes(password), bytes(salt), rounds, used[0] + args[0])[used[0]:]
            if not self.ps_quiet():
                used[0] += args[0]
            return bytearray(result)
        if isinstance(value, _PSStream) and name == "toarray" and not args:
            return value.data and bytes(value.data)
        if isinstance(value, _Table) and name in ("containskey", "contains") and len(args) == 1 and isinstance(args[0], (str, int)):
            return value.key(args[0]) in value if value.known and not value.exact else None
        # A copy: $table.Clone(), or $object.PSObject.Copy().
        if isinstance(value, _Table) and not args and value.known and (name == "copy" or name == "clone" and not value.ordered):
            return value.copied()
        if isinstance(value, _Table) and name == "getenumerator" and not args and value.known:
            return value.listed(_Table((("Key", key), ("Name", key), ("Value", item))) for key, item in zip(value.written.values(), value.values()))
        if isinstance(value, _Builder):  # What the call does to it was applied when its statement was reached.
            if name != "tostring":
                return value if name in ("append", "appendline", "insert", "remove", "replace", "clear") else None
            fits = value.text is not None and (not args or len(args) == 2 and all(type(arg) is int and arg >= 0 for arg in args))
            return (value.text[args[0]:args[0] + args[1]] if args else value.text) if fits else None
        if not isinstance(value, tuple):
            return None
        if value[0] == "type" and name == "getmethod" and args and isinstance(args[0], str):
            return ("method", value[1], args[0].casefold())
        if value[0] == "type" and name == "getconstructor":
            return ("constructor", value[1])
        if value[0] == "constructor" and name == "invoke" and len(args) == 1 and isinstance(args[0], (list, tuple)):
            return self.ps_construct(value[1], list(args[0]))
        if value[0] == "method" and name == "invoke" and len(args) == 2 and isinstance(args[1], (list, tuple)):
            return self.ps_static(value[1], value[2], list(args[1]))
        if value == ("invoke-command",) and args and name in ("getcommand", "getcmdlet", "getcommandname"):
            wanted = args[0][0] if isinstance(args[0], list) and len(args[0]) == 1 else args[0]
            found = wanted if isinstance(wanted, tuple) and wanted[0] == "command" else self.ps_command_named(wanted)
            return [found] if found and name == "getcommandname" else found
        if value == ("invoke-command",) and len(args) == 1 and isinstance(args[0], str):
            if name in ("newscriptblock", "expandstring"):
                return ("scriptblock", args[0]) if name == "newscriptblock" else _value(_ps_doubled(args[0]), ".ps1", self)
        if value[0] == "scriptblock" and name in ("getnewclosure", "clone") and not args:
            return self.ps_closure(value[1]) if name == "getnewclosure" else value
        if value[0] == "scriptblock" and name in ("invoke", "invokereturnasis") and not re.search(r"(?i)\$\{?(?:script|global):", value[1]):
            given = self.ps_value_of(value[1], args)
            return [given] if name == "invoke" and given is not None and not isinstance(given, list) else given
        if value == ("wscript.shell",) and name == "createshortcut" and len(args) == 1 and isinstance(args[0], str):
            return ("shortcut", args[0], {})
        if value[0] == "regkey" and name in ("opensubkey", "createsubkey") and args and isinstance(args[0], str):
            return ("regkey", ntpath.join(value[1], args[0]))
        if value[0] == "assembly" and name == "gettype" and len(args) == 1 and isinstance(args[0], str):
            return ("assembly-type",)
        if value[0] == "assembly-type" and name == "getmethod" and len(args) == 1 and isinstance(args[0], str):
            return ("assembly-method",)
        if value[0] == "credential" and name == "getnetworkcredential" and not args:
            return {"username": value[1], "password": value[2]}
        if value[0] == "reader" and name == "readtoend" and not args:
            data = self.ps_stream(value[1])
            if data is not None:
                return _ps_text(data, value[2])
        if value[0] == "cipher" and name == "createdecryptor" and len(args) in (0, 2):
            _, kind, fields = value
            if set(fields) - {"key", "iv", "mode", "padding", "blocksize", "keysize"}:
                return None
            key, iv = args if args else (fields.get("key"), fields.get("iv"))
            key, iv = _ps_bytes(key), _ps_bytes(iv)
            mode, padding = str(fields.get("mode", "cbc")).casefold(), str(fields.get("padding", "pkcs7")).casefold()
            sizes, block = ((16, 24, 32), 16) if kind == "aes" else ((16, 24), 8)
            if key and len(key) in sizes and iv and len(iv) == block and mode in ("cbc", "ecb") and padding in ("none", "pkcs7"):
                if kind == "tripledes":
                    normal = bytes(item & 254 for item in key)
                    if normal[:8] == normal[8:16] or normal[8:16] == normal[16:]:
                        return None
                return "decryptor", kind, key, iv, mode, padding
        if value[0] == "decryptor" and name == "transformfinalblock" and len(args) == 3:
            data, offset, size = _ps_bytes(args[0]), args[1], args[2]
            if data is None or type(offset) is not int or type(size) is not int or offset < 0 or size <= 0 or offset + size > len(data):
                return None
            if not self.world.spend(size * 16):
                return None
            return _ps_decrypt(*value[1:], data[offset:offset + size])
        return None

    def ps_secure(self, rest):
        position, options, _, unknown = _ps_parameters(self.ps_literals(rest, unknown_values=True, arrays=True, binary=True),
                                                       ("string", "key"), (), arrays=True)
        text = options.get("string", position[0] if position else "")
        keys = options.get("key")
        if unknown or not isinstance(text, str) or not text.startswith("76492d1116743f0423413b16050a5345") or not isinstance(keys, tuple):
            return None
        try:
            key = bytes(int(item) for item in keys)
            version, vector, data = base64.b64decode(text[32:], validate=True).decode("utf-16le").split("|")
            iv = base64.b64decode(vector, validate=True)
            if version != "2" or len(key) not in (16, 24, 32) or len(iv) != 16 or not self.world.spend(len(data) * 8):
                return None
            decoded = _ps_decrypt("aes", key, iv, "cbc", "pkcs7", bytes.fromhex(data))
            return ("secure-string", decoded.decode("utf-16le")) if decoded is not None else None
        except (ValueError, TypeError, OverflowError):
            return None

    def ps_read(self, path):
        data = self.read_file(path)
        absolute = shell_path(path, self.cwd)
        if (data is None and absolute and self.path and absolute.casefold() == self.path.casefold()
                and self.world.state(absolute, "original") == "original"):
            data = getattr(self, "ps_source", None)
        if data is not None and self.world.within(len(data) <= self.ps_size) and self.world.spend(len(data)):
            return data
        return None

    def ps_request(self, url, target, guard):
        if isinstance(url, str) and len(url) <= 4096:
            try:
                parsed = urlsplit(url)
            except ValueError:
                parsed = None
            if parsed and parsed.scheme in ("http", "https", "ftp") and parsed.netloc:
                self.world.observation("download-url", url, guard)
        if isinstance(target, str) and target != "$unknown":
            self.write_file(target, (None,), True)

    def ps_nested_requests(self, part, guard):
        masked = _script_code(part, ".ps1", mask_strings=True)
        depth = at = 0
        for match in PS_NESTED_REQUEST.finditer(masked):
            depth += masked.count("{", at, match.start()) - masked.count("}", at, match.start())
            at = match.start()
            if depth > 0:
                continue  # A block is read statement by statement, with the values that it has then.
            if not self.world.spend(len(part) - at):
                return
            if match[1]:
                inside = _group(part[match.start():], "(", ")")[0].lstrip()
                args, options, switches, unknown = _ps_parameters(
                    self.ps_literals(inside[len(match[1]):], unknown_values=True), PS_WEB_PARAMETERS, PS_WEB_SWITCHES)
                if "whatif" not in switches:
                    self.ps_request(options.get("uri", args[0] if args else None), options.get("outfile"), guard or unknown)
                continue
            method = (match[2] or match[3]).casefold()
            tail = _group(part[match.end():], "(", ")")[1]  # Only the arguments, not what is done with the answer.
            values = _call_values(part[match.end():len(part) - len(tail)], ".ps1", self)
            if method == "open":  # Of an XMLHTTP or WinHTTP object: the verb comes first.
                values = values[1:] if values[:1] and str(values[0]).casefold() in ("get", "post", "head", "put") else []
            if values:
                self.ps_request(values[0], values[1] if method.startswith("downloadfile") and len(values) == 2 else None, guard)

    def ps_archive(self, origin, destination, force, guard):
        if not isinstance(destination, str) or not (root := shell_path(destination, self.cwd)):
            return
        data = self.ps_read(origin) if isinstance(origin, str) else None
        if guard or data is None:
            self.world.affect(root, tree=True)
            return
        try:
            with ZipFile(BytesIO(data)) as archive:
                entries = archive.infolist()
                size = sum(item.file_size for item in entries)
                if not self.world.within(len(entries) <= MAX_SCRIPT_LINES and size <= self.ps_size) or not self.world.spend(size):
                    self.world.affect(root, tree=True)
                    return
                self.mkdir(root, guard, force=True)
                for item in entries:
                    if item.compress_type not in (ZIP_STORED, ZIP_DEFLATED):
                        break
                    name = item.filename.replace("/", "\\")
                    parts = name.rstrip("\\").split("\\")
                    if not all(part and part.rstrip(" .") == part and not re.search(r'[\x00-\x1f:<>|?*"]', part)
                               for part in parts):
                        break
                    path = root
                    for folder in parts[:-1] if not item.is_dir() else parts:
                        path = ntpath.join(path, folder)
                        self.mkdir(path, guard, force=True)
                    if not item.is_dir():
                        path = ntpath.join(path, parts[-1])
                        if not force and self.exists(path) is not False:
                            self.world.affect(path)
                            continue
                        with archive.open(item) as member:
                            payload = member.read(item.file_size + 1)
                        if len(payload) != item.file_size:
                            break
                        self.write_file(path, (payload,), guard)
                else:
                    return
        except (BadZipFile, OSError, RuntimeError, NotImplementedError, ValueError, zlib.error):
            pass
        self.world.affect(root, tree=True)

    def ps_drawn(self, value):
        self.world.drawn.add(value)
        return value

    def ps_guid(self):
        return self.ps_drawn(str(uuid.UUID(bytes=self.world.draw(16), version=4)))

    def ps_temporary(self):
        """GetTempFileName and New-TemporaryFile make the empty file that they name."""
        folder = self.expand("%TEMP%")
        if folder == "%TEMP%":
            return None
        path = ntpath.join(folder, "tmp" + self.world.draw(2).hex().upper() + ".tmp")
        self.write_file(path, (b"",), self.ps_guard)
        return self.ps_drawn(path)

    def ps_random(self, rest, incoming=None):
        """What Get-Random gives: a number, or some of the items that it is given."""
        position, options, switches, unknown = _ps_parameters(
            self.ps_literals(rest, unknown_values=True, arrays=True, binary=True),
            ("maximum", "minimum", "count", "inputobject", "setseed"), ("shuffle",), arrays=True)
        items = options.get("inputobject", incoming)
        maximum = options.get("maximum", position[0] if position else None)
        if isinstance(maximum, tuple):
            items, maximum = maximum, None
        count, minimum = options.get("count"), options.get("minimum", "0")
        try:
            count = None if count is None else int(count, 0)
            minimum, maximum = int(minimum, 0), int(maximum, 0) if maximum is not None else 2**31 - 1
        except (TypeError, ValueError):
            return None
        if unknown or count is not None and not self.world.within(0 <= count <= MAX_MAPPED):
            return None

        def number(limit):
            return int.from_bytes(self.world.draw(8), "little") % limit

        if items is None:
            if maximum <= minimum or not self.world.spend(count or 1):
                return None
            values = [_Drawn(minimum + number(maximum - minimum)) for _ in range(1 if count is None else count)]
        else:
            items = [items] if isinstance(items, str) else list(items) if isinstance(items, PS_SEQUENCE + (tuple,)) else []
            if not items or not self.world.spend(len(items)):
                return None
            values = []
            for _ in range(len(items) if "shuffle" in switches else min(count or 1, len(items))):
                value = items.pop(number(len(items)))
                if isinstance(value, str) and re.fullmatch(r"-?\d{1,9}", value):
                    value = _Drawn(value)
                values.append(_Drawn(value) if type(value) is int else self.ps_drawn(value) if isinstance(value, str) else value)
        return values[0] if len(values) == 1 else values

    def ps_open(self, path, mode):
        """A stream that writes this file. The file gets its bytes with each write, or when it is closed."""
        if not isinstance(path, str) or not isinstance(mode, str):
            return None
        path, mode = shell_path(path, self.cwd) or path, mode.casefold()
        data = bytearray()
        if mode in ("open", "openorcreate", "append") and self.exists(path) is not False:
            old = self.read_file(path)
            data = None if old is None else bytearray(old)
        return _PSFile(path, data, len(data) if mode == "append" and data is not None else 0)

    def ps_file_write(self, stream, chunk, guard):
        if chunk is None or guard or stream.data is None or not self.world.spend(len(chunk)):
            stream.data = None
        else:
            stream.data[stream.position:stream.position + len(chunk)] = chunk
            stream.position += len(chunk)
        self.ps_file_flush(stream, guard)

    def ps_file_flush(self, stream, guard):
        stream.written = True
        if stream.data is None:
            self.write_file(stream.path, (None,), True)
            return
        self.world.write_room += stream.charged  # The file holds these bytes once, however often it is written.
        room = self.world.write_room
        if self.world.spend(len(stream.data) >> 6):
            self.write_file(stream.path, (bytes(stream.data),), guard)
        stream.charged = room - self.world.write_room

    def ps_stream_call(self, part, guard):
        """Write, WriteLine, Flush, Close or Dispose of a stream that writes a file. True when the statement was one."""
        method = PS_STREAM_METHOD.search(_ps_outer(part))
        stream = method and self.ps_assigned(re.sub(r"(?i)^\s*\[void\]\s*", "", part[:method.start()]))
        name = method and method[1].casefold()
        if isinstance(stream, tuple) and stream[0] == "encrypted":
            # What is written into a decrypting stream comes out in the clear behind it, when the last block is closed.
            _, target, decryptor, held = stream
            if name == "write":
                args = _call_values(part[method.end():], ".ps1", self)
                chunk = _ps_bytes(args[0]) if args else None
                if chunk is None or guard or len(args) == 3 and not (type(args[1]) is int and type(args[2]) is int):
                    held[0] = None
                elif held[0] is not None:
                    held[0] += chunk[args[1]:args[1] + args[2]] if len(args) == 3 else chunk
            elif name in ("flushfinalblock", "close", "dispose") and held[0] and self.world.spend(len(held[0]) * 16):
                data = _ps_decrypt(*decryptor[1:], bytes(held[0]))
                target.data, held[0] = data, bytearray()
            return True
        if not isinstance(stream, (_PSFile, _PSStream)):
            return False
        if isinstance(stream, _PSStream):
            if name == "seek":  # Back to where the reading starts, after the stream was filled.
                args = _call_values(part[method.end():], ".ps1", self)
                stream.position = args[0] if args and type(args[0]) is int and args[0] >= 0 else stream.position
                return True
            if name == "setlength":
                size = [*_call_values(part[method.end():], ".ps1", self), None][0]
                known = isinstance(stream.data, bytes) and not guard and type(size) is int and 0 <= size <= len(stream.data)
                stream.data = stream.data[:size] if known else None
                return True
            if name not in ("write", "writeasync", "writebyte"):
                return False
        if name in ("flush", "close", "dispose"):
            if not stream.written:
                self.ps_file_flush(stream, guard)
            return True
        inside, tail = _group(part[method.end():], "(", ")")
        args = _call_values(part[method.end():len(part) - len(tail)], ".ps1", self) if inside.strip() else []
        chunk = None
        if stream.codec and len(args) <= 1:
            value = args[0] if args else ""
            if isinstance(value, (str, int)):
                chunk = (str(value) + ("\r\n" if name == "writeline" else "")).encode(stream.codec, "replace")
        elif args:
            try:
                chunk = _ps_bytes(args if name == "writebyte" else args[0])
                if chunk is not None and len(args) >= 3:
                    offset, size = args[1], args[2]
                    known = isinstance(offset, int) and isinstance(size, int) and 0 <= offset <= offset + size <= len(chunk)
                    chunk = chunk[offset:offset + size] if known else None
            except (TypeError, ValueError):
                chunk = None
        if isinstance(stream, _PSFile):
            self.ps_file_write(stream, chunk, guard)
        else:
            self.ps_stream_fill(stream, chunk, guard)
        return True

    def ps_stream_fill(self, stream, chunk, guard):
        """Put bytes at the place where a stream in memory stands. One that was made of an array cannot grow."""
        end = stream.position + len(chunk or b"")
        shared = isinstance(stream.data, bytearray)
        if (chunk is None or guard or stream.data is None or shared and end > len(stream.data)
                or not self.world.spend(len(stream.data) + len(chunk))):
            self.ps_invalidate(stream)
            return
        if shared:
            self.ps_changes_items(stream.data)[stream.position:end] = chunk
        else:
            stream.data = stream.data[:stream.position] + bytes(chunk) + stream.data[end:]
        stream.position = end

    def ps_registry_value(self, part, guard):
        """SetValue on a key that was opened as an object, or RegWrite of WScript.Shell, as the cmdlet that does the same."""
        method = re.search(r"(?i)\.\s*(setvalue|regwrite)\s*(?=\()", _script_code(part, ".ps1", mask_strings=True))
        if not method:
            return None
        owner = self.ps_assigned(part[:method.start()])
        writes = method[1].casefold() == "regwrite"
        if owner != ("wscript.shell",) if writes else not (isinstance(owner, tuple) and owner[0] == "regkey"):
            return None
        values = _call_values(part[method.end():], ".ps1", self)
        if len(values) < 2 or not all(isinstance(item, str) for item in values[:2]):
            return None
        # RegWrite takes the key and the name of the value in one path.
        key, _, name = values[0].rpartition("\\") if writes else (owner[1], "", values[0])
        if writes:
            key = re.sub(r"(?i)^(HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)\\", r"\1:\\", key)
        path, name, value = map(_ps_quote, (key, name or "(default)", values[1]))
        return f"powershell set-itemproperty -path {path} -name {name} -value {value}"

    def ps_wmi(self, part, guard):
        """A consumer of a permanent WMI subscription: Windows runs its command or script whenever its filter fires."""
        statement = self.ps_literals(part)
        table = {}
        for splat in re.findall(r"(?<!\S)@((?:\w+:)?\w+)", part):
            if isinstance(value := self.ps_splat(splat), dict):
                table.update(value)
        given = table.get("arguments", table.get("property"))
        if option := re.search(r"(?i)-(?:arg\w*|prop\w*)\s+\(?\s*(?:\[ordered\]\s*)?(?=@\{|\$\w)",
                               _script_code(part, ".ps1", mask_strings=True)):
            operand = part[option.end():]
            if operand.startswith("@"):
                inside, tail = _group(operand[1:], "{", "}")
                given = self.ps_assigned("@{" + inside + "}")
            else:
                given = self.names.get(re.match(r"\$\w+", operand)[0].casefold())
        kind = re.search(r"(?i)\b(commandline|activescript)eventconsumer\b", f'{statement} {table.get("class")} {table.get("classname")}')
        if not kind:
            return
        given = given if isinstance(given, dict) else {}
        name = given.get("name") if isinstance(given.get("name"), str) else "consumer"
        lines = []
        if kind[1].casefold() == "activescript":
            code, engine = given.get("scripttext"), str(given.get("scriptingengine", "vbscript")).casefold()
            if isinstance(code, str):
                with self.world.forecasting(True):
                    lines = [line for line, _, _ in self.ps_hosted("js" if engine.startswith(("j", "ecma")) else "vbs", code)]
                if not lines:
                    return
        else:
            line, program = given.get("commandlinetemplate"), given.get("executablepath")
            if isinstance(line, str) and line:
                lines = [with_program(program, line) if isinstance(program, str) else line]
            elif isinstance(program, str) and program:
                lines = [f'"{program}"']
        if not lines:
            yield _unknown_start(statement), True, self.cwd
        for line in self.world.limit(lines, MAX_SCRIPT_STARTS):
            yield f"powershell register-wmiconsumer -name {_ps_quote(name)} -command {_ps_quote(line)}", guard, self.cwd

    def ps_see(self, part, before, piped):
        """Each statement as it is reached. The reader of a script that is the input itself names its steps."""

    def ps_hosted(self, engine, code):
        """The starts of a script for Windows Script Host. The reader of every kind of script knows how."""
        return ()

    def ps_side_method(self, part, guard):
        method = PS_SIDE_METHOD.search(_ps_outer(part))
        if not method:
            return False
        args = _call_values(part[method.end():], ".ps1", self)
        name = (method[1] or method[3] or method[4]).casefold()
        kind = method[2].casefold() if method[2] else ""
        if kind == "array" and name == "reverse" and len(args) in (1, 3):
            value = args[0]
            if len(args) == 3 and isinstance(value, (list, bytearray)):
                start, size = args[1:]
                if guard or type(start) is not int or type(size) is not int or not 0 <= start <= start + size <= len(value) or size < 0:
                    self.ps_invalidate(value)
                else:
                    self.ps_changes_items(value)[start:start + size] = value[start:start + size][::-1]
                return True
            if isinstance(value, (list, bytearray)):
                if guard:
                    self.ps_invalidate(value)
                else:
                    self.ps_changes_items(value).reverse()
                return True
        if (kind == "buffer" and name == "blockcopy" or kind == "array" and name == "copy") and len(args) in (3, 5):
            source, start, target, at, length = args if len(args) == 5 else (args[0], 0, args[1], 0, args[2])
            if not isinstance(target, (list, bytearray)):
                return False
            fits = (isinstance(source, PS_SEQUENCE) and all(type(number) is int and number >= 0 for number in (start, at, length))
                    and start + length <= len(source) and at + length <= len(target) and self.world.spend(length))
            if guard or not fits:
                self.ps_invalidate(target)
            else:
                self.ps_changes_items(target)[at:at + length] = source[start:start + length]
            return True
        if kind == "io.compression.zipfile" and name == "extracttodirectory" and len(args) in (2, 3):
            self.ps_archive(args[0], args[1], len(args) == 3 and args[2] is True, guard or len(args) == 3 and type(args[2]) is not bool)
            return True
        if kind == "runtime.interopservices.marshal" and name == "copy" and len(args) == 4:
            value, offset, _, length = args
            if isinstance(value, (bytes, bytearray)) and type(offset) is int and type(length) is int and 0 <= offset <= offset + length <= len(value):
                self.world.observation("marshal-copy-bytes", bytes(value[offset:offset + length]), guard)
                return True
        owner = self.ps_assigned(part[:method.start()])
        if name == "save" and isinstance(owner, tuple) and owner[0] == "shortcut":
            fields = [owner[2].get(key, "") for key in ("targetpath", "arguments", "workingdirectory")]
            known = fields[0] and all(isinstance(item, str) for item in fields)
            self.write_file(owner[1], (shortcut_data(*fields) if known else None,), guard)
            return True
        if owner == ("net.webclient",) and name in ("downloadfile", "downloaddata", "downloadstring"):
            if len(args) == (2 if name == "downloadfile" else 1):
                self.ps_request(args[0], args[1] if name == "downloadfile" else None, guard)
                return True
        if owner == ("net.webclient",) and name == "openread" and len(args) == 1:
            self.ps_request(args[0], None, guard)
            return False
        if name == "copyto" and args and isinstance(args[0], _PSFile):
            self.ps_file_write(args[0], self.ps_stream(owner), guard)
            return True
        if name == "copyto" and len(args) == 1 and isinstance(args[0], _PSStream):
            self.ps_stream_fill(args[0], self.ps_stream(owner), False)
            return True
        return False

    def ps_file(self, call, part, doubtful):
        method = call[1].casefold()
        values = _call_values(part[call.end():], ".ps1", self)
        if not method.startswith(("write", "append")):
            overwrite = len(values) > 2 and values[2] is True
            self.change_files(method, values[:1 if method == "delete" else 2], doubtful, wildcard=False, folder=False,
                              replace=overwrite)
            return
        if len(values) < 2:
            return
        target, value = values[:2]
        data = None
        if method == "writeallbytes":
            try:
                data = _ps_bytes(value)
            except (ValueError, TypeError):
                pass
        if method.endswith("lines") and isinstance(value, list) and all(isinstance(item, str) for item in value):
            size = sum(map(len, value)) + 2 * len(value)
            value = "".join(item + "\r\n" for item in value) if self.world.within(size <= self.ps_size) else None
        append = method.startswith("append")
        if method.endswith(("text", "lines")) and isinstance(value, str):
            encoding = ("encoding", "utf-8") if len(values) == 2 else values[2]
            if isinstance(encoding, tuple) and encoding[0] == "encoding":
                data = value.encode(encoding[1], "replace")
                if len(values) > 2 and not (append and isinstance(target, str) and self.read_file(target)):
                    data = {"utf-8": b"\xef\xbb\xbf", "utf-16le": b"\xff\xfe"}.get(encoding[1], b"") + data
        self.write_file(target if isinstance(target, str) else None, (data,), doubtful, append=append)

    def ps_item(self, verb, rest, doubtful, incoming=None, content=None):
        switches = ("force", "recurse", "passthru", "append", "noclobber", "nonewline", "asbytestream")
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
            binary = encoding.casefold() == "byte" or "asbytestream" in enabled
            if isinstance(value, tuple) and "$unknown" not in value and not binary:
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
                codec = encoding.casefold() or ("utf8nobom" if self.ps_default_encoding == "utf-8" else "unicode" if verb == "output" else next(
                    (key for key, (_, bom) in PS_TEXT_ENCODINGS.items() if bom and previous and previous.startswith(bom)), "default"))
                if binary and value is not None:
                    try:
                        items = value if isinstance(value, (tuple, *PS_SEQUENCE)) else [value]
                        data = bytes(int(item) for item in items if type(item) is int or 0 < len(item) <= 3)
                        if len(data) != len(items):
                            data = None
                    except (ValueError, TypeError, OverflowError):
                        data = None
                elif isinstance(value, str) and "$unknown" not in value and codec in PS_TEXT_ENCODINGS:
                    codec, bom = PS_TEXT_ENCODINGS["utf8nobom" if codec == "utf8" and self.ps_default_encoding == "utf-8" else codec]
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
        room = [self.ps_size]

        def variable(match):
            name = (match[1] or match[2]).casefold()
            if name.startswith("env:") and "$" + name not in self.ps_names(name):
                reference = "%" + name[4:] + "%"
                value = self.expand(reference)
                return value if value != reference else match[0]
            if name == "psscriptroot" and self.path:
                return ntpath.dirname(self.path)
            if name == "pwd" and self.cwd:
                return self.cwd
            value = self.ps_names(name).get("$" + re.sub(r"^(?:script|global|local):", "", name))
            known = isinstance(value, (str, int)) and room[0] >= 0 and self.world.spend(len(str(value)))
            room[0] -= len(str(value)) if known else 0
            return str(value) if known else match[0]

        def token(match):
            raw = match[0]
            if raw.startswith(("'", "\x60")):
                return raw
            inner = raw[1:-1] if raw.startswith('"') else raw
            value = PS_VARIABLE.sub(variable, inner)
            return _ps_quote(value) if value != inner else raw

        value = re.sub(PS_HERE + r"""|'[^']*(?:''[^']*)*'|"[^"\x60]*(?:\x60.[^"\x60]*)*"|\x60.|\$(?:\{[\w:]+\}|[\w:]+)[\\/\w.-]*""",
                       token, text, flags=re.S)
        self.world.within(len(value) <= self.ps_size)
        return value[:self.ps_size]

    def ps_assigned(self, expression, depth=0):
        """What an assignment stores: a text, a number, a list or a table. None when a command gives it or it is unknown."""
        if (written := re.match(r"\s*(\(\s*)?@(?=\{)", expression)) and re.search(r"\}\s*\)?\.", expression):  # A member of a table that is written out.
            table, tail = _group(expression[written.end():], "{", "}")
            tail = tail.lstrip().removeprefix(")") if written[1] else tail
            if tail[:1] == "." and self.world.within(depth < MAX_NESTING) and isinstance(table := self.ps_assigned(f"@{{{table}}}", depth + 1), dict):
                self.names["$ps_table"], expression = table, "$ps_table" + tail
        self.ps_expression_depth += 1
        try:
            if self.world.within(self.ps_expression_depth + depth <= MAX_NESTING):
                return self.ps_assignment_value(expression, depth)
        finally:
            self.ps_expression_depth -= 1

    def ps_assignment_value(self, expression, depth):
        expression = self.ps_head(expression.strip())
        if block := PS_TYPED_BLOCK.match(expression):  # "[Action]{...}", also in parentheses.
            inside, tail = _group(expression, "(", ")") if expression[0] == "(" else (expression[block.end():], "")
            if not tail.strip():
                return self.ps_assigned(inside, depth + 1)
        ordered = re.match(r"(?i)\[(?:ordered|pscustomobject)\]", expression) is not None
        expression = re.sub(r"(?i)^\[(?:ordered|pscustomobject|psobject|hashtable|system\.collections\.hashtable)\]\s*(?=@\{)",
                            "", expression)
        if re.match(r"(?i)@?\(\s*new-scheduledtask", expression):
            inside, tail = _group(expression.lstrip("@"), "(", ")")
            if not tail.strip():
                return self.ps_assigned(inside, depth + 1)
        if match := re.fullmatch(r"(?i)(?:get-variable|gv|variable|(?:get-item|gi|get-childitem|gci|childitem|ls|dir)\s+variable:[\\/]?)"
                                 r"\s*(?:-name\s+)?['\"]?([\w*?]+)['\"]?(\s+-va\w*)?",
                                 expression):
            name = match[1]
            if "*" in name or "?" in name:  # Obfuscators spell a command with letters of the name of a variable.
                fits = [known for known in PS_VARIABLES if fnmatchcase(known.casefold(), name.casefold())]
                name = fits[0] if len(fits) == 1 else ""
            value = self.names.get("$" + name.casefold(), PS_VARIABLES.get(name))
            return value if match[2] or value is None else {"name": name, "value": value}
        if PS_YES_NO.search(expression):  # "!$a", "($a -and $b)", "[bool]0".
            inside, tail = _group(expression, "(", ")") if expression.startswith("(") else (expression, "")
            inside = expression if tail.strip() else inside.strip()
            if re.match(r"(?i)!|-not\b|\[bool(?:ean)?\]\s*[$'\"(\d]", inside) or re.search(r"(?i)[\s)]-(?:and|or)[\s(]", _ps_outer(inside)):
                return self.ps_test(re.sub(r"(?i)^\[bool\w*\]", "", inside))
        if match := re.fullmatch(r"(\$\w+)(\+\+|--)", expression):
            key = match[1].casefold()
            value = self.names.get(key)
            if type(value) is int:
                self.ps_step_number(key, value + (1 if match[2] == "++" else -1))
            return value if type(value) is int else None
        if match := re.fullmatch(r"(\$\w+|@\{.*\})\s*\+\s*(\$\w+|@\{.*\})", expression, re.S):  # Two tables in one.
            both = [self.ps_assigned(part, depth + 1) for part in match.groups()]
            if all(isinstance(part, _Table) for part in both):
                return both[0].joined(both[1])
        if re.fullmatch(r"(?i)new-object\s+(?:-typename\s+)?(?:(?:system\.)?management\.automation\.)?ps(?:custom)?object", expression):
            return _Table()
        if match := PS_NEW_OBJECT.match(expression) or PS_START_INFO.match(expression):  # With -Property @{...}, or [Type]@{...}.
            fields = self.ps_assigned(expression[match.end():], depth + 1)
            if not isinstance(fields, _Table):
                return None
            if not match[1]:
                return _Table(((fields.written[key], value) for key, value in fields.items())) if fields.known else None
            return ("diagnostics.processstartinfo", fields.get("filename"), fields.get("arguments", ""))
        if match := re.fullmatch(r"\+\+\s*(\$\w+)", expression):
            key = match[1].casefold()
            if type(self.names.get(key)) is int:
                value = self.names[key] + 1
                self.ps_step_number(key, value)
                return value
            return None
        if match := re.fullmatch(r"(?i)split-path\s+(.+)", expression, re.S):
            position, options, switches, unknown = _ps_parameters(self.ps_literals(match[1]), ("path", "literalpath"),
                                                                  ("parent", "leaf"))
            path = options.get("literalpath", options.get("path", position[0] if position else "$unknown"))
            if unknown or "$" in path:
                return None
            part = (ntpath.basename if "leaf" in switches else ntpath.dirname)(path)
            return self.world.resting(part) if self.world.chance(path) else part
        if PS_WMI_CLASS.fullmatch(expression):
            return ("win32-process",)
        if match := PS_GROWING.fullmatch(expression):
            items = self.ps_assigned(match[1], depth + 1) if match[1] else []
            return _Growing(items if isinstance(items, list) else [items], "arraylist" in match[0].casefold()) if items is not None else None
        if expression.casefold() == "new-guid":
            return self.ps_guid()
        if expression.casefold() == "new-temporaryfile":
            return self.ps_temporary()
        if match := re.fullmatch(r"(?i)get-random(?![\w-])(.*)", expression, re.S):
            return self.ps_random(match[1])
        if match := re.fullmatch(r"(?i)(?:get-item|gi)\s+(?:-(?:path|literalpath)\s+)?('[^']*'|\"[^\"]*\"|[^\s'\"]+)(?:\s+-force)?",
                                 expression):
            path = self.ps_literals(match[1])
            path = _ps_value(path)
            if PS_REGISTRY_PATH.match(path):
                return ("regkey", path)
            return shell_path(path, self.cwd) if self.exists(shell_path(path, self.cwd)) is True else None
        if expression.casefold().startswith(("new-scheduledtaskaction ", "new-scheduledtask ")):
            return self.ps_task_action(expression)
        if expression.casefold().startswith("convertto-securestring "):
            return self.ps_secure(expression[len("convertto-securestring "):])
        if match := re.fullmatch(r"(?i)convertfrom-json(?:\s+(?:-inputobject\s+)?(\S.*))?", expression, re.S):
            return self.ps_json(self.ps_assigned(match[1], depth + 1)) if match[1] else None
        content = self.ps_content(expression)
        if content is not None:
            return content
        if made := re.match(r"(?i)new-object\s+(?:-[ct]\w*\s+)?(?=\()", expression):  # The name of the type is put together.
            inside, tail = _group(expression[made.end():], "(", ")")
            kind = self.ps_assigned(f"({inside})", depth + 1)
            return self.ps_assigned(f"{made[0]}{_ps_quote(kind)} {tail}", depth + 1) if isinstance(kind, str) else None
        if match := re.fullmatch(r"(?i)new-object\s+(?:(-c\w*|-t\w*)\s+)?"
                                 r"""('[^']*(?:''[^']*)*'|"[^"]*"|\$\w+|[\w.]+(?:\[\])?)(.*)""", expression, re.S):
            if "|" in expression and any(before == "|" for before, _ in _statements(expression, ".ps1")):
                return None  # What the pipeline makes of it is worked out by its statements.
            kind, rest = match[2], match[3].strip()
            kind = self.names.get(kind.casefold()) if kind.startswith("$") else _ps_value(kind)
            if not isinstance(kind, str):
                return None
            kind = kind.casefold()
            if match[1] and match[1][:2].casefold() == "-c":
                return (kind,) if kind in ("wscript.shell", "shell.application") and not rest.casefold().startswith("-a") else None
            rest = re.sub(r"(?i)^-(?:argumentlist|args)\s+", "", rest)
            opened = rest.removeprefix("@")
            if opened.startswith("(") and not _group(opened, "(", ")")[1].strip():
                rest = _group(opened, "(", ")")[0]
            inner = rest.strip()
            while inner.startswith("(") and (group := _group(inner, "(", ")"))[0] and not group[1].strip():
                inner = group[0].strip()
            parts = list(self.world.limit(_commas(inner, ".ps1"), MAX_MENTIONS))
            made = [re.match(r"(?i)\s*new-object\s", part) for part in parts]
            if any(made):  # An object that is made right in the argument of another one.
                return self.ps_construct(kind, [self.ps_assigned(part, depth + 1) if new else _value(part, ".ps1", self)
                                                for part, new in zip(parts, made)])
            args = _call_values(rest.lstrip()[1:], ".ps1", self) if rest.lstrip().startswith(",") else (
                _call_values(rest, ".ps1", self) if rest else [])
            return self.ps_construct(kind, args)
        if match := re.fullmatch(r"(?i)get-(?:command|(alias))\s+(?:-name\s+)?(\S.*)", expression, re.S):
            pattern = _value(match[2], ".ps1", self)
            if pattern is None and re.fullmatch(r"[\w*?-]+", match[2]):
                pattern = match[2]
            return self.ps_command_named(pattern, match[1])
        if expression.startswith("{") and expression.endswith(("}", ")")):
            body, tail = _group(expression, "{", "}")
            if tail.casefold() == ".getnewclosure()":
                return self.ps_closure(body)
            if not tail:
                return ("scriptblock", body)
        if expression.startswith("@{") and not (table := _group(expression[1:], "{", "}"))[1].strip():
            inside = table[0]
            entries = (re.fullmatch(r"""([\w-]+|'[^']*(?:''[^']*)*'|"[^"]*")\s*=\s*(.*)""", part, re.S)
                       for _, part in self.world.limit(_statements(inside, ".ps1"), 16 * MAX_MENTIONS))
            table = _Table(ordered=ordered)
            cuts = self.world.cuts
            for entry in entries:
                key = int(entry[1]) if entry and entry[1].isdigit() and len(entry[1]) < 10 else entry and _ps_value(entry[1])
                if not entry or table.key(key) in table:
                    return None
                table.put(key, self.ps_assigned(entry[2], depth + 1))
            return table if cuts == self.world.cuts else None
        if PS_JOINED.fullmatch(expression) and self.world.spend(len(expression)):  # One long list, written in parts.
            return [int(item, 0) for item in re.findall(r"0[xX][\da-fA-F]+|\d+", expression)]
        listed = expression.lstrip("@")
        listed = listed[1:-1].strip() if listed.startswith("(") and listed.endswith(")") else expression
        if PS_NUMBERS.fullmatch(listed) and self.world.spend(len(listed)):  # Too long to be read token by token.
            return [int(item, 0) for item in listed.split(",")]
        value = _value(expression, ".ps1", self) if expression else None
        if value is None and re.match(r"@?\(", expression) and "{" in expression:  # A list of tables or blocks.
            inside, tail = _group(expression.lstrip("@"), "(", ")")
            if not tail.strip():
                items = []
                for _, part in self.world.limit(_statements(inside, ".ps1"), MAX_MENTIONS):
                    item = self.ps_assigned(part, depth + 1)
                    items.extend(item if isinstance(item, list) else [item])
                return None if None in items else items if len(items) != 1 or expression.startswith("@") else items[0]
        # A comma binds before any operator, as in a group. A command in a group is only read once more.
        if value is None and "," in expression and not PS_GIVING.match(expression):
            value = _value(f"({expression})", ".ps1", self)
        cuts = self.world.cuts
        parts = list(self.world.limit(_commas(expression, ".ps1"), MAX_TOKENS)) if value is None else ()
        if len(parts) > 1 and self.world.cuts == cuts and not any(
                PS_TOP_OPERATOR.search(_ps_shallow(part)[len(part) - len(part.lstrip()) + 1:]) for part in parts):
            values = [self.ps_assigned(part, depth + 1) if "{" in part else _value(part, ".ps1", self) for part in parts]
            return None if None in values else values
        return value

    def ps_step_number(self, key, value):
        """Give a variable the value that "++" or "--" in an assignment makes. In a block that may not run it is unknown behind it."""
        if self.quiet:
            return
        if self.ps_guard:
            self.ps_doubt(self.names, key)
        self.names[key] = value

    ps_said_ran = ()  # The code in the texts of this statement, which was run already.

    def ps_value_of(self, code, args=None):
        """What the statements of a parenthesized group give back, or a block that is given these arguments. None when they start
        something or it cannot be told."""
        self.ps_expression_depth += 1
        since, pending, testing = self.ps_since, self.ps_pending, self.ps_testing
        self.ps_pending, self.ps_testing = (), False
        try:
            if not self.world.within(self.ps_expression_depth <= MAX_SHELLS):
                return None
            called = [(function, function[1]) for function in self.functions.values()]
            self.ps_since = next(_births)  # The expression can be read again, so what is older must not change.
            value, runs = None, False  # Whether the statement has to run it, since what it starts is still to be reported.
            with self.ps_result() as result, self.ps_undone() as outward, self.ps_scope(True):
                inside = code if args is None else self.ps_params(_script_code(code, ".ps1"), args)
                try:
                    next(self.powershell(inside, False, 1))
                except StopIteration as done:
                    unsure = len(result) > 1 and str(done.value).startswith("maybe")  # It may have returned earlier than that.
                    value = self.ps_amount(result) if result and not unsure else None
                    value = value[:] if id(value) in self.ps_changed else value  # As it is before its items are put back.
                else:
                    runs = True
            if outward and not runs and self.ps_settles(code, args, value, outward):
                return value
            if outward or runs:
                self.ps_spilled.extend((scope, key, code) for scope, key, _ in outward)
                for function, before in called:
                    function[1] = before
                return None
            return value
        finally:
            self.ps_since, self.ps_pending, self.ps_testing = since, pending, testing
            self.ps_expression_depth -= 1

    def ps_settles(self, code, args, value, outward):
        """Whether code that sets a variable around it gives the same again once that is set: "if (!$script:a) { $script:a = 1 }; $script:a".
        Then the variable keeps its value."""
        if self.ps_settling or value is None or any(new is None for _, _, new in outward):
            return False
        before = [(scope, key, scope.get(key, MISSING)) for scope, key, _ in outward]
        for scope, key, new in outward:
            scope[key] = new
        loose, self.ps_spilled, self.ps_settling = self.ps_spilled, [], True
        try:
            same = self.ps_value_of(code, args) == value and not self.ps_spilled
        finally:
            self.ps_spilled, self.ps_settling = loose, False
        for scope, key, old in before if not same else ():
            scope[key] = old
            if old is MISSING:
                del scope[key]
        return same

    @contextmanager
    def ps_undone(self):
        """Code that stands inside of an expression, which is read more than once: the lists and arrays that it changes get their
        items back, and count as unknown from the next statement on. So do variables around it, which the list names that this gives."""
        before = self.ps_changed, self.ps_stale, self.ps_around
        outward, kept = [], [(scope, dict(scope)) for scope in _scopes(self.names)] if PS_OUTWARD.search(self.ps_code or "") else ()
        self.ps_changed, self.ps_stale, self.ps_around = {}, [], self.names
        try:
            yield outward
        finally:
            for scope, old in kept:
                keys = [key for key in {**old, **scope} if scope.get(key, MISSING) is not old.get(key, MISSING)]
                outward.extend((scope, key, scope.get(key)) for key in keys)
                if keys:
                    scope.clear()
                    scope.update(old)
            changed = [(place, items) for place, items in self.ps_changed.values() if items is not None]
            for place, items in changed:
                place[:] = items
            self.ps_changed, self.ps_stale, self.ps_around = before
            self.ps_stale = [*self.ps_stale, *(place for place, _ in changed)]

    def ps_changes_items(self, place):
        """Called before the items of a list or an array change in place."""
        if self.ps_changed is not None and id(place) not in self.ps_changed:
            old = any(id(place) in _holding(scope) for scope in _scopes(self.ps_around))
            self.ps_changed[id(place)] = place, place[:] if old else None  # One that the code made itself keeps what it gets.
        return place

    def ps_map(self, expression, element, position, count):
        """A function of one element and its position for the arithmetic of a decoding loop, and whether it gives
        characters. None when the expression is anything else. element and position are patterns."""
        text, chars = expression.strip().rstrip(";"), False
        while text.startswith("(") and (group := _group(text, "(", ")"))[0] and not group[1].strip():
            text = group[0].strip()
        text = re.sub(r"\[\s*\(([^()\[\]]*%[^()\[\]]*)\)\s*\]", r"[\1]", text)  # $k[($i % $k.Length)]
        if len(text) > 400:
            return None
        if cast := re.match(r"(?i)\[char\]\s*(?:\[(?:int|int32|byte)\]\s*)*", text):
            rest = text[cast.end():]  # Behind an operator, a character is only its number again.
            if rest.startswith("(") and not _group(rest, "(", ")")[1].strip() or re.fullmatch(element, rest, re.I):
                text, chars = rest, True
        # The element becomes #e, its position #i, and a key that repeats #k0.
        tables = []
        text = re.sub(element, " #e ", text, flags=re.I)

        def key(match):
            table = self.names.get(match[1].casefold())
            try:
                table = _ps_bytes(table) if not isinstance(table, str) else [ord(char) for char in table]
            except (TypeError, ValueError):
                return match[0]
            if not table:
                return match[0]
            own = re.fullmatch(r"(?i)(\$\w+)\.(?:length|count)", match[3])
            if own and own[1].casefold() != match[1].casefold():
                return match[0]
            length = str(len(table)) if own else match[3]
            index = match[2]
            if counter := re.fullmatch(r"(\$\w+)\+\+", index):
                if self.names.get(counter[1].casefold()) != 0:
                    return match[0]
                index = " #i "
            elif position:
                index = re.sub(position, " #i ", index, flags=re.I)
            if index.strip() != "#i" or not re.fullmatch(r"\d{1,6}", length) or not 0 < int(length) <= len(table):
                return match[0]
            tables.append((table, int(length)))
            return f" #k{len(tables) - 1} "

        text = re.sub(r"(?i)(\$\w+)\s*\[\s*([^\[\]%]{1,40}?)\s*%\s*(\$\w+\.(?:length|count)|\d+)\s*\]", key, text)
        if position:
            text = re.sub(position, " #i ", text, flags=re.I)
        tokens, at = [], 0
        while at < len(text) and text[at:].strip():
            if special := re.compile(r"\s*#(e|i|k\d)").match(text, at):
                tokens.append((special[1], None))
                at = special.end()
                continue
            match = PS_MAP_TOKEN.match(text, at)
            if not match:
                return None
            at = match.end()
            number, cast, sign, name, length = match.groups()
            if number:
                tokens.append(("n", int(number, 0)))
            elif sign:
                tokens.append((sign.casefold(), None))
            elif name:
                value = self.names.get(name.casefold())
                if length:
                    value = len(value) if isinstance(value, (str, *PS_SEQUENCE)) else None
                if type(value) is not int:
                    return None
                tokens.append(("n", value))
        levels = (("-bxor", "-band", "-bor", "-shl", "-shr"), ("+", "-"), ("*", "%"))
        apply = {"-bxor": int.__xor__, "-band": int.__and__, "-bor": int.__or__, "+": int.__add__, "-": int.__sub__,
                 "-shl": lambda a, b: a << (b & 31), "-shr": lambda a, b: a >> (b & 31), "*": int.__mul__,
                 "%": lambda a, b: a - b * int(a / b)}
        cursor = [0]

        def parse(level, depth):
            if depth > 12:
                raise ValueError
            if level == len(levels):
                kind, value = tokens[cursor[0]]
                cursor[0] += 1
                if kind == "(":
                    inner = parse(0, depth + 1)
                    if tokens[cursor[0]][0] != ")":
                        raise ValueError
                    cursor[0] += 1
                    return inner
                if kind == "-bnot":
                    inner = parse(level, depth + 1)
                    return lambda e, i, a=inner: ~a(e, i)
                if kind == "n":
                    return lambda e, i, value=value: value
                if kind == "e":
                    return lambda e, i: e
                if kind == "i":
                    return lambda e, i: i
                if kind.startswith("k"):
                    table, length = tables[int(kind[1:])]
                    return lambda e, i, table=table, length=length: table[i % length]
                raise ValueError
            left = parse(level + 1, depth)
            while cursor[0] < len(tokens) and tokens[cursor[0]][0] in levels[level]:
                sign = tokens[cursor[0]][0]
                cursor[0] += 1
                right = parse(level + 1, depth)
                left = lambda e, i, a=left, b=right, run=apply[sign]: run(a(e, i), b(e, i))
            return left

        try:
            function = parse(0, 0)
        except (ValueError, IndexError):
            return None
        return (function, chars) if cursor[0] == len(tokens) and any(kind == "e" for kind, _ in tokens) else None

    def ps_mapped(self, data, mapping, count):
        """The first count elements of data through a decoding function: bytes, characters, or None."""
        function, chars = mapping
        if not (0 <= count <= len(data) and self.world.within(count <= MAX_MAPPED) and self.world.spend(count)):
            return None
        try:
            # The characters of a string count as their codes. A text in a list could also be a written number.
            values = [function(ord(data[i]) if isinstance(data, str) else int.__index__(data[i]), i) for i in range(count)]
            return "".join(map(chr, values)) if chars else bytearray(values)
        except (TypeError, ValueError, ZeroDivisionError, OverflowError):
            return None

    def ps_decode_loop(self, variable, count, body, guard):
        """A loop whose variable runs from 0 to count and whose one statement decodes an element. True when applied."""
        body = self.ps_member_names(body.strip().rstrip(";").strip())
        # The length of a key is often kept in a variable of its own.
        body = re.sub(r"%\s*(\$\w+)(?![\w.])", lambda m: f"% {value}" if type(value := self.names.get(m[1].casefold())) is int else m[0], body)
        # A place in a key that is worked out first, as in "$p = $i % $key.Length; $d[$i] = $c[$i] -bxor $key[$p]".
        if first := re.match(r"(\$\w+)\s*=\s*([^;=\n\[]+%[^;=\n\[]+?)\s*[;\n]\s*(?=\$)", body):
            body = re.sub(re.escape(first[1]) + r"(?!\w)", lambda _: first[2], body[first.end():], flags=re.I)
        match = re.fullmatch(r"(\$\w+)\s*(?:\[\s*" + re.escape(variable) + r"\s*\]\s*=|(\+=))\s*(.+)", body, re.I | re.S)
        if guard or not match or "\n" in body:
            return False
        source = re.search(r"(?i)(\$\w+)\s*\[\s*" + re.escape(variable) + r"\s*\]", match[3])
        if not source:
            return False
        data = self.names.get(source[1].casefold())
        if not isinstance(data, (str, *PS_SEQUENCE)):
            return False
        mapping = self.ps_map(match[3], re.escape(source[1]) + r"\s*\[\s*" + re.escape(variable) + r"\s*\]",
                              re.escape(variable) + r"(?!\w)", count)
        result = mapping and self.ps_mapped(data, mapping, count)
        if result is None:
            return False
        key, old = match[1].casefold(), self.names.get(match[1].casefold())
        if match[2]:
            if isinstance(old, str):
                self.names[key] = old + (result if isinstance(result, str) else "".join(map(str, result)))
            elif old is None or isinstance(old, PS_SEQUENCE):
                self.names[key] = [*(old or ()), *result] if old else result
            else:
                return False
        elif isinstance(old, (list, bytearray)) and len(old) >= count and isinstance(result, bytearray):
            self.ps_changes_items(old)[:count] = result
        elif isinstance(old, bytes) and len(old) >= count and isinstance(result, bytearray):
            self.names[key] = result + old[count:]
        else:
            return False
        return True

    def ps_emitting_loop(self, variable, count, body, guard):
        """A loop that gives back one decoded element for each place, as in $(for(...){[char]($d[$i] -bxor 7)})."""
        body = body.strip().rstrip(";").strip()
        if guard or self.ps_results is None or re.search(r"[\n;|]|^\s*\$[\w:]+(?:\s*\[[^\]]*\])?\s*[-+]?=", body):
            return False
        body = self.ps_inline(body)
        source = re.search(r"(?i)(\$\w+)\s*\[\s*" + re.escape(variable) + r"\s*\]", body)
        data = source and self.names.get(source[1].casefold())
        if not isinstance(data, (str, *PS_SEQUENCE)):
            return False
        mapping = self.ps_map(body, re.escape(source[1]) + r"\s*\[\s*" + re.escape(variable) + r"\s*\]",
                              re.escape(variable) + r"(?!\w)", count)
        result = mapping and self.ps_mapped(data, mapping, count)
        if result is None:
            return False
        self.ps_results.extend(result)
        self.ps_results.said += 1
        return True

    def ps_inline(self, text):
        """Calls of a function that is one expression, written as that expression, so that a decoding loop can be read."""
        for name, (body, _, params) in list(self.functions.items()):
            body = body.strip().rstrip(";").strip()
            if name not in text.casefold() or not params.startswith("(") or len(body) > 200 or re.search(r"[\n;{}|=]", body):
                continue
            declared = [re.sub(r"\[[\w.\[\]]+\]", "", part).strip() for part in _group(params, "(", ")")[0].split(",")]
            for _ in range(8):
                call = re.search(r"(?i)(?<![\w$-])" + re.escape(name) + r"(?=\s)", text)
                if not call:
                    break
                rest, values = text[call.end():], []
                for _ in declared:
                    rest = rest.lstrip()
                    if rest.startswith("("):
                        inside, rest = _group(rest, "(", ")")
                        values.append(f"({inside})")
                    elif word := re.match(r"\$\w+|\d+", rest):
                        values.append(word[0])
                        rest = rest[word.end():]
                if len(values) != len(declared) or not all(re.fullmatch(r"\$\w+", key) for key in declared):
                    break
                table = dict(zip((key.casefold() for key in declared), values))
                written = re.sub(r"\$\w+", lambda m: table.get(m[0].casefold(), m[0]), body)
                text = f"{text[:call.start()]}({written}){rest}"
        return text

    def ps_member_names(self, part):
        """A member whose name is a text, a variable or put together, and a method reached through itself, written the plain way."""
        masked, pieces, done = _ps_outer(part), [], 0
        for match in PS_NAMED_MEMBER.finditer(part):
            start, end = match.start(), match.end()
            if start < done or masked[start] != ".":
                continue
            if match[0].endswith("("):
                inside, tail = _group(part[end - 1:], "(", ")")
                end = len(part) - len(tail)
            else:
                inside = match[1]
            value = self.ps_assigned(inside)
            if isinstance(value, str) and re.fullmatch(r"[A-Za-z_]\w{0,40}", value):
                pieces += part[done:start], "." + value
                done = end
        part = "".join(pieces) + part[done:]
        return re.sub(r"(?i)\.invoke\.invoke\(\s*\$null\s*,\s*@\(\s*\)\s*\)", ".Invoke()", part)

    def ps_named(self, name):
        """Whether this is the name of a program or a command when the script gives it no other meaning."""
        return PS_START.match(name) is not None

    def ps_command_named(self, pattern, alias=False):
        """What Get-Command or Get-Alias gives for a name or a pattern, when only one command fits it."""
        if not (isinstance(pattern, str) and len(pattern) < 128 and re.fullmatch(r"[\w*?-]+", pattern)):
            return None
        if not alias and (self.ps_cmdlet(pattern.casefold()) or pattern.casefold() in self.ps_own_aliases):
            return ("command", pattern, False)
        # A wildcard can also match commands installed outside the model.
        for names in (PS_ALIASES,) if alias else ((*PS_COMMANDS, *PS_ALIASES, *self.functions), self.ps_cmdlets):
            matches = {name for name in names if fnmatchcase(name, pattern.casefold())}
            if len(matches) == 1:
                return ("command", *matches, any(char in pattern for char in "*?"))
        return None

    ps_run_later = None  # The variables with a second PowerShell that a statement of its own starts.
    ps_own_aliases = frozenset()  # The names of all aliases that the script makes.
    ps_cmdlets = PS_COMMANDS  # What a name with a wildcard is compared with.

    def ps_cmdlet(self, name):
        """Whether a command of PowerShell has this name, so that it is the same with and without & and quotes."""
        return name in PS_ALIASES or re.fullmatch(r"[a-z]+-[a-z]+", name) is not None

    def ps_plain_calls(self, part, runs=True, uncertainty=None):
        """The statement with the plain name in each call inside of it by & or . whose name can be told: $x = &('Start-' + 'Process') b.exe."""
        own = self.ps_own_aliases
        if "&" not in part and not own and not PS_DOT_CALL.search(part):
            return part
        found = [match.start(1) for match in PS_CALLED.finditer(_ps_unblocked(part)) if match[1] in ("&", ".") or match[1].casefold() in own]
        loop = re.match(r"(?i)\s*(?:while|for|do)\b", part)  # A later round can call something else.
        for at in reversed(found[:PS_INNER_CALLS]):
            rest = part[at:]
            if not self.world.spend(len(rest)) or loop and re.match(r"[&.]\s*[(\"]?[^\s'()]*\$", rest):
                continue
            plain = self.ps_head(rest, uncertainty)
            if plain != rest and not plain.startswith("$unknown "):
                part = part[:at] + plain
                if runs:
                    self.ps_renamed(rest)
        return part

    def ps_renamed(self, text):
        """A command that goes on under its plain name, as the script wrote it."""

    def ps_head(self, text, uncertainty=None):
        """Resolve a cmdlet invoked through an alias, quoted name or scalar expression."""
        text = re.sub(r"(?i)^((?:&\s*|\.\s+)?)microsoft\.powershell\.\w+\\(?=\w+-)", r"\1", text)
        call = re.match(r"(?:&\s*|\.\s+|\.(?=[($]))", text)
        rest = text[call.end():] if call else text
        word = re.match(r"(?:[\w%-]+|\?)(?=\s|$|[({)};,|])", rest)
        if word:
            name, end = word[0], word.end()
        elif call:
            reader = _Value(rest, ".ps1", self)
            try:
                name = reader.term()
                if isinstance(name, tuple) and name[0] == "command":
                    if name[2] and uncertainty is not None:
                        uncertainty.append(True)
                    name = name[1]
                if not isinstance(name, str):
                    return text
                end = reader.tokens[reader.at - 1].end()
                if rest[end:end + 1] and not rest[end].isspace() and rest[end] not in ")};,|":
                    if rest[end] not in "($@{'\"" and not (rest[0] == "(" and rest[end].isalnum()):
                        return text
                    rest = f"{rest[:end]} {rest[end:]}"
                    text = call[0] + rest  # An argument can stand right behind the name.
            except (_Unknown, IndexError, TypeError, ValueError, OverflowError):
                return text
        else:
            return text
        known = name.casefold()
        gone = self.names.get(("$gone", known)) or known == self.ps_through
        aliases = None if known == self.ps_through else self.names.get(("$alias", known), None if gone else PS_ALIASES.get(known))
        passed = {known}
        while aliases and known not in self.ps_meanings and aliases.casefold() not in (known, self.ps_through) and self.names.get(("$alias", aliases.casefold())):
            known = aliases.casefold()  # An alias of an alias.
            if known in passed or not self.world.within(len(passed) < 200):  # Two that stand for each other start nothing.
                aliases = "$unknown"
                break
            passed.add(known)
            aliases = self.names["$alias", known]
        aliases = PS_ALIASES.get(aliases.casefold(), aliases) if aliases else aliases
        if uncertainty is not None and known in self.ps_meanings and known != self.ps_through:
            uncertainty.append(name)
            self.ps_alternates = (*self.ps_alternates, (known, rest[end:]))
        if uncertainty is not None and self.names.get(("$perhaps", "$alias", known)):
            uncertainty.append(name)
        target = aliases.casefold() if aliases is not None else name.casefold()
        if target == "$unknown":
            return "$unknown " + text
        if target in self.functions or target in PS_COMMANDS or PS_START.match(target) or self.ps_cmdlet(target):
            # Only local functions need to keep the call's scope marker.
            prefix = ". " if call and call[0].startswith(".") and target in self.functions else ""
            return prefix + (aliases if aliases is not None else name) + rest[end:]
        if aliases and isinstance(aliases, str):
            return "& " + _ps_quote(aliases) + rest[end:]
        return text

    def ps_has_steps(self, code):
        """Whether code that gives a value also does something."""
        code = re.sub(r"((?:[;(|={]\s*|\n[^\S\n]*)[&.]\s*)(?=['\"])", r"\1$", self.ps_plain_calls(";" + code, runs=False))  # A program in quotes is one too.
        masked = re.sub(r"(?i)\bparam\s*\((?:[^()]|\([^()]*\))*\)", ";", _script_code(code, ".ps1", mask_strings=True))
        if re.search(">(?!&)", masked):  # A file that a redirect writes.
            return True
        return PS_SAID_CALL.search(masked) or PS_SAID_PROGRAM.search(masked) or any(word[1] or word[2].casefold() not in PS_GIVES | self.functions.keys()
                                                  for word in PS_SAID_WORD.finditer(masked))

    def ps_text_acts(self, code, depth=0):
        """Whether the code in a text does something, sets a variable or calls something of the script, also in the texts inside of it."""
        masked = _script_code(";" + code, ".ps1", mask_strings=True)
        return bool(self.ps_has_steps(code) or any((word[2] or "").casefold() in self.functions for word in PS_SAID_WORD.finditer(masked))
                    or self.classes and PS_INNER_CALL.search(f"({masked[1:]})") or self.ps_own_aliases and self.ps_function_call(
                        plain := self.ps_plain_calls(";" + code, runs=False)[1:]) and plain != code
                    or PS_SETS_IN_TEXT.search(masked)
                    or depth < 8 and '"' in code and "$(" in code and any(self.ps_text_acts(inside, depth + 1) for inside in self.world.limit(
                        _ps_said(code.translate({123: "(", 125: ")"})), MAX_MENTIONS)))  # Also in those of its blocks.

    def ps_text_steps(self, part, ran, guard, depth):
        """Run the steps in "$( )" of the texts of a statement. What such code gives back is worked out where the text is read.
        Returns the variables around the text that it changed, with their values behind the statement."""
        previous, changed, done, names = self.previous, [], [], self.names
        given = {name.casefold() for name in re.findall(r"\$\w+", target[0])} if (target := re.match(r"[^=(){}\"']*=(?!=)", part)) else ()
        for code in self.world.limit(_ps_said(part), MAX_MENTIONS):
            if any(text in code for text in ran) or not self.ps_text_acts(code):
                continue
            loose, self.ps_spilled = self.ps_spilled, []  # The text was read before, for what the statement says.
            with self.ps_scope(True), self.ps_result(), self.ps_undone() as outward:
                ended = yield from self.powershell(code, guard, depth + 1)
                own = [(names, key, new) for key, new in self.names.maps[0].items() if key not in given]  # A text has no scope of its own.
            self.ps_spilled = [*loose, *self.ps_spilled]
            changed += [(scope, key, None if guard or ended and ended.startswith("maybe") else new) for scope, key, new in (*own, *outward)]
            done.append(code.strip())
        self.previous, self.ps_said_ran = previous, tuple(done)
        return changed

    def ps_can_fail(self, body):
        """Whether what stands in a try block can end in an error."""
        def plain(match):
            text = match[0]
            return text[1:-1] if text[1:-1].isdigit() else text if text[0] == '"' and "$(" in text else "''"

        return PS_CAN_FAIL.search(re.sub(SCRIPT_STRINGS[".ps1"], plain, body, flags=re.S)) is not None

    ps_answers = {}  # The calls that the variables with their answers stand for.

    def ps_answer(self, word, inside, result, asked, chancy):
        """What a call in parentheses gives. None when that cannot be told: what it runs may give more than is known, so only
        code that gives nothing at all counts as nothing."""
        name, code = (word or "").casefold(), None
        if name in self.functions:
            code = self.functions[name][0]
        elif block := re.match(r"\s*[&.]\s*(\{|\$[\w:]+(?=\s|$))", inside):
            held = ("scriptblock", _group(inside[block.start(1):], "{", "}")[0]) if block[1] == "{" else self.names.get(block[1].casefold())
            code = held[1] if isinstance(held, tuple) and held[0] == "scriptblock" else None
        if not result:
            return result if code is not None and not result.open else None
        # A function that catches an error can give the other answer too.
        if asked and (getattr(result, "chancy", False) or code is None and name not in PS_RUNNERS or re.search(
                r"(?i)\b(?:catch|if|switch|while|for|foreach)\b" if chancy else r"(?i)\bcatch\b", code or "")):
            return None
        return self.ps_told_by(code, result)

    def ps_told_by(self, code, result):
        """The value of what a function or a block gave, or None. An answer that is no or nothing holds only where all that it gives is known,
        and a yes only where it can't be a no as well."""
        value = self.ps_amount(result) if result else None
        if isinstance(value, bool) and (getattr(result, "chancy", False) or re.search(r"(?i)\bcatch\b", code or "")):
            return None
        return value if value or value is None or code is not None and not result.open and list.__len__(result) == 1 else None

    def ps_can_give(self, call, result, ended):
        """Called with all that a function gave, to show what it can be where that is not certain."""

    def ps_hand_on(self, result):
        """What a function gave goes to the code that called it."""
        self.ps_results.extend(result)
        self.ps_results.said, self.ps_results.open = self.ps_results.said + 1, self.ps_results.open or getattr(result, "open", True)

    def ps_outputs(self):
        """Called with each statement of a block when it begins, and with None at the end: marks results that can hold more than is known."""
        results, last, said, sent = self.ps_results, "", 0, False

        def told(part, pipes=False):
            nonlocal last, said, sent
            if results is None:
                return
            if last and results.said == said:
                results.open = results.open or not (sent or PS_NOTHING.match(outer := _ps_outer(last)) or ">" in last and PS_AWAY.search(outer))
            elif results.blank:  # A value that is not known.
                results.open = results.open or re.fullmatch(r"(?i)\s*(?:return\s*)?\$null\s*", last) is None
            results.blank = False
            sent = bool(part) and pipes and (sent or PS_NOTHING.match(part) is not None)  # "$null = ... | ..."
            last, said = "" if pipes or part is None else part, results.said
        return told

    def ps_asked(self, test, guard, depth):
        """The condition of a statement, in which variables with their answers stand for the functions that it calls."""
        test = self.ps_plain_calls(";" + test)[1:]
        masked, self.ps_left_by, self.ps_asking = _ps_outer(test), None, False
        if re.match(r"(?i)\s*(?:[&.]\s*[{$]|" + PS_BLOCK_CALL + ")", masked) and self.ps_has_steps(test):  # A block that is called right there.
            with self.ps_scope(True), self.ps_result() as result:
                ended = yield from self.powershell(test, guard, depth + 1)
            self.ps_left_by = ended if ended and ended.removeprefix("maybe ") in ("exit", "throw") else None
            self.names[f"$ps_answer{depth}"] = self.ps_result_value(result) or None
            return f"$ps_answer{depth}"
        if not any(word.casefold() in self.functions or word.casefold() in PS_RUNNERS for word in re.findall(r"(?:^|(?<=[(!]))\s*([\w-]+)", masked)):
            return test
        self.ps_asking = True
        test = yield from self.ps_inner_calls(f"({test})", guard, depth)
        return test[1:-1] if test[:1] == "(" and not _group(test, "(", ")")[1].strip() else test

    def ps_table_commands(self, part):
        """The statement with parentheses around each value of a table that is a command: "@{ a = & $b }" is "@{ a = (& $b) }"."""
        masked = _ps_unblocked(part)
        for match in reversed([*PS_TABLE_COMMAND.finditer(masked)][:PS_INNER_CALLS]):
            left, right = masked.rfind("{", 0, match.end()), masked.rfind("}", 0, match.end())
            if left < 1 or masked[left - 1] != "@" or right > left or match[1] and match[1].casefold() not in self.functions and "(" not in match[1]:
                continue
            depth, end = 0, len(masked)
            for sign in re.compile(r"[({})\n;]").finditer(masked, match.end()):
                depth += {"(": 1, "{": 1, ")": -1, "}": -1}.get(sign[0], 0)
                if depth < 0 or not depth and sign[0] in ";\n":
                    end = sign.start()
                    break
            part = f"{part[:match.end()]}({part[match.end():end].rstrip()}){part[end:]}"
        return part

    def ps_starts_block(self, called, dot=False):
        """Whether what stands behind "&" or in front of ".Invoke(" is a block that does something: steps, or variables that stay."""
        if self.classes and re.match(r"\[\w+\]\s*::|\$[\w.:]+\.(?!(?i:invoke))\w+\s*\(", called):
            return self.ps_method_call(_group("(" + called, "(", ")")[0] or called) is not None
        if called.startswith("["):
            return PS_SECOND.search(_group("(" + called, "(", ")")[0] or called) is not None
        if called.startswith("{"):
            block = _group(called, "{", "}")[0]
        else:
            name = re.match(r"(?i)\$[\w.:]+(?=\.invoke\w*\s*\()", called) or re.match(
                r"\$[\w.:]+(?:\[[^\[\]\n]{1,80}\])*(?=[\s)]|$)", called) or re.match(r"\(\s*[^\s&(]", called) and re.match(r"(?s).*", "(" + _group(called, "(", ")")[0] + ")")
            value = self.ps_assigned(name[0]) if name else None
            block = value[1] if isinstance(value, tuple) and value[0] == "scriptblock" else ""
        return block.strip() != "" and (self.ps_has_steps(block) or re.search(
            r"\$\w+\s*[-+]?=" if dot else r"(?i)\$(?:script|global|env):\w+\s*[-+]?=", _script_code(block, ".ps1", mask_strings=True)) is not None)

    ps_left_by, ps_asking = None, False  # How a function that a condition called ended the script, and whether such a call comes next.

    def ps_inner_calls(self, rest, guard, depth, runners=False):
        """Run the calls of functions that stand in parentheses as arguments, and put variables with the answers there."""
        asked, self.ps_asking = self.ps_asking, False
        for number in range(PS_INNER_CALLS + 1):
            masked = _ps_unblocked(rest)
            found = next((match for match in PS_INNER_CALL.finditer(masked)
                          if (match[1].casefold() in PS_RUNNERS or match[1].casefold() in self.functions if match[1]
                              else runners and self.ps_starts_block(rest[match.end():], rest[match.start():match.end()].rstrip()[-1:] == "."))), None)
            if found is None or not self.world.within(number < PS_INNER_CALLS):
                break
            inside, tail = _group(rest[found.start():].lstrip("@$"), "(", ")")
            # What stands behind "-and" may not be asked at all.
            chancy = guard or PS_MAYBE_ASKED.search(masked[:found.start()]) is not None
            with self.ps_scope(not inside.lstrip().startswith(".")), self.ps_result() as result:
                ended = yield from self.powershell(inside, chancy, depth + 1)
            if asked or runners:
                self.ps_left_by = ended if ended and ended.removeprefix("maybe ") in ("exit", "throw") else self.ps_left_by
            value = None if asked and chancy else self.ps_answer(found[1], inside, result, asked or PS_ASKS.match(rest), chancy)
            name = next(name for name in (f"$ps_answer{depth}_{at}" for at in range(number, 100)) if name not in rest)
            self.names[name] = value
            self.ps_answers = {**self.ps_answers, name: inside.strip()}
            keep = re.search(r"(?i)\b(?:if|elseif|while|until|switch|in)\s*$", masked[:found.start()])  # Its parentheses belong to the statement.
            rest = f"{rest[:found.start()]}{f'({name})' if keep else name}{tail}"
        return rest

    @staticmethod
    def each_word(text, masked, at=0, ends=""):
        """The same one by one, up to a bracket that closes more than was opened or to one of these signs."""
        word, joined = None, False
        while at < len(text) and masked[at] not in ends:
            if text[at].isspace():
                at += 1
                continue
            if text[at] == ",":
                joined, at = True, at + 1
                continue
            start = at
            while at < len(text) and not text[at].isspace() and text[at] != "," and masked[at] not in ends:
                if masked[at] in "([{":
                    at = _group_ends(masked, masked[at], ")]}"["([{".index(masked[at])]).get(at) or len(text)
                    continue
                if masked[at] in ")]}":
                    break
                if text[at] in "'\"":
                    string = re.compile(PS_HERE + r"""|'[^']*(?:''[^']*)*'?|"(?:`.|""|[^"`])*"?""", re.S).match(text, at)
                    at = string.end()
                    continue
                at += 1
            if at == start:
                break
            if joined and word is not None:
                word += "," + text[start:at]
            else:
                if word is not None:
                    yield word
                word = text[start:at]
            joined = False
        if word is not None:
            yield word

    def ps_arguments(self, rest):
        """The values of the arguments that stand behind the name of a function or a block. None for one that is not known."""
        values = []
        for word in self.world.limit(self.each_word(rest, _script_code(rest, ".ps1", mask_strings=True)), MAX_TOKENS):
            if splat := re.fullmatch(r"@((?:\w+:)?\w+)", word):  # The items of a list go there one by one, and those of a table by name.
                given = self.ps_splat(splat[1])
                if isinstance(given, _Table) and given.known:
                    values += (item for key, value in given.items() for item in (_Flag(f"-{key}:"), value))
                elif splat[1].casefold() == "args" and given is not None:
                    values += (_Flag(item) if isinstance(item, str) and re.fullmatch(r"-[A-Za-z]\w*:?", item) else item for item in given)
                else:
                    values += given if isinstance(given, list) else [None if given is None or isinstance(given, _Table) else given]
            elif flag := re.match(r"-[A-Za-z?]\w*:?", word):
                values.append(_Flag(flag[0] if flag[0][-1] == ":" else word))
                if flag[0][-1] == ":" and word[flag.end():]:
                    values.append(self.ps_argument(word[flag.end():]))
            else:
                values.append(self.ps_argument(word))
        return values

    def ps_argument(self, word):
        """The value of one argument. A word without quotes is a text, in which variables are filled in."""
        items = [item.strip() for item in _commas(word, ".ps1")] if "," in word else [word]
        if len(items) > 1 and all(items):  # Values with commas between them are one argument.
            return [self.ps_argument(item) for item in items]
        if PS_BARE_NUMBER.fullmatch(word):
            return int(word, 0)
        if re.fullmatch(r"-\d{1,18}", word):
            return int(word)
        if word[0] in "'\"$({@" and (word[0] != "@" or word[1:2] in ("(", "{", "'", '"')):
            value = self.ps_assigned(word)
            if value is not None or not re.match(r"\$[\w:]+[^\w:.\[(]", word):
                return value  # Else it is "$folder\a.exe".
        return self.ps_assigned(_ps_doubled(re.sub(r"\x60(.)", r"\1", word))) if "$" in word else _ps_value(word)

    def ps_method_arguments(self, inside):
        """The values between the parentheses of a call that runs code of the script."""
        return [self.ps_assigned(item) for item in self.world.limit(_commas(inside, ".ps1"), MAX_TOKENS)] if inside.strip() else []

    def ps_argument_list(self, text):
        """The arguments that -ArgumentList hands on to a block, and the text without them."""
        words, left, args = self.each_word(text, _script_code(text, ".ps1", mask_strings=True)), [], ()
        for word in words:
            if flag := re.match(r"(?i)-ar(?:gs|gu\w*|g)?(?::|$)", word):
                value = self.ps_argument(word[flag.end():] or next(words, "$null"))
                args = tuple(value) if isinstance(value, list) else (value,)
            else:
                left.append(word)
        return args, " ".join(left)

    def ps_block_args(self, tail):
        """The arguments behind a block that is called where it stands."""
        tail = tail.strip()
        if tail.startswith("("):
            inside, after = _group(tail, "(", ")")
            if not after.strip():
                return [self.ps_assigned(inside)]
        return self.ps_arguments(tail) if tail else []

    def ps_bind(self, params, args, advanced=False):
        """Give the parameters their values, by name first and then in order. advanced: the common parameters exist as well."""
        declared, aliases, places, rest = [], {}, {}, None
        self.ps_mark_open("$args", "$psboundparameters")
        for part in self.world.limit(_commas(params, ".ps1"), MAX_MENTIONS):
            attributes = "".join(match[0] for match in re.finditer(PS_ATTRIBUTE, part))
            part = re.sub(PS_ATTRIBUTE, "", part)
            match = re.fullmatch(r"\s*(?:\[([\w.]+(?:\[\])?)\]\s*)?(\$\w+)(?:\s*=\s*(.*))?\s*", part, re.S)
            if not match:
                return
            key = match[2].casefold()
            declared.append((key, match[1], match[3]))
            advanced = advanced or re.search(r"(?i)\[\s*parameter\b", attributes) is not None
            for names in re.findall(r"(?i)\[\s*alias\s*\(([^)]*)\)", attributes):
                aliases.update(dict.fromkeys(re.findall(r"\w+", names.casefold()), key))
            if place := re.search(r"(?i)\bposition\s*=\s*(\d{1,4})", attributes):
                places[key] = int(place[1])
            if re.search(r"(?i)valuefromremainingarguments(?!\s*=\s*\$false)", attributes):
                rest = key
        named, positional, flags, unclear = {}, [], [], False
        switches = {key for key, cast, _ in declared if cast and cast.casefold() in ("switch", "switchparameter")}
        values = iter(args)
        for token in values:
            if isinstance(token, _Flag) and (flag := re.fullmatch(r"-([a-z_]\w*)(?::(.*))?", token, re.I | re.S)):
                name, given = flag[1].casefold(), flag[2]
                keys = {key for key, _, _ in declared if key[1:].startswith(name)} | {key for alias, key in aliases.items() if alias.startswith(name)}
                key = "$" + name if "$" + name in keys else aliases.get(name, *keys if len(keys) == 1 else (None,))
                if key or advanced and name in PS_COMMON:
                    if given == "":
                        given = next(values, None)
                    elif given is not None:
                        given = {"$true": True, "$false": False}.get(given.casefold(), None if given.startswith("$") else given)
                    elif key in switches or not key and not PS_COMMON[name]:
                        given = True
                    else:
                        given = next(values, None)
                    if key:
                        named[key] = given
                    continue
                unclear = unclear or advanced and not rest  # Whether what follows belongs to this name cannot be told.
                flags.append((len(positional), str(token)))
                continue
            positional.append(None if unclear else token)
        order = [key for key, _, _ in declared if key not in named and key not in switches and key != rest and (not places or key in places)]
        order.sort(key=lambda key: places.get(key, 0))
        named.update(zip(order, positional))
        left = positional[len(order):]
        for at, flag in reversed(flags):  # A plain function finds a name that it does not have in $args, in its place.
            left.insert(max(0, at - len(order)), flag)
        if rest and rest not in named and left:
            named[rest], left = left, []
        if unclear:
            named.update({key: None for key in order if key not in named})
        missing = object()
        for key, cast, default in declared:
            value = named[key] if key in named else False if key in switches and default is None else missing
            if value is missing:
                value = None if default is None else self.ps_default(default) if "(" in default else self.ps_assigned(default)
            if type(value) is int and cast and cast.casefold() in ("bool", "boolean"):
                value = value != 0
            if isinstance(value, str) and cast and cast.casefold() in ("byte", "int", "int32", "char[]", "byte[]"):
                value = _value(f"[{cast}]" + _ps_quote(value), ".ps1", self)
            elif (cast and cast.casefold() == "char[]" and isinstance(value, PS_SEQUENCE) and len(value) <= self.ps_size
                    and all(type(item) is int and 0 <= item < 0x10000 for item in value)):
                value = [chr(item) for item in value]
            if cast and cast.casefold() in ("string", "string[]", "object[]", "array") and isinstance(value, (str, int, list)):
                value = self.ps_cast(f"[{cast.casefold()}]", value)
            self.names[key] = value
            self.ps_mark_open(key)
            if cast and cast.casefold() != "switch":
                self.names[("$type", key)] = f"[{cast}]"
        self.arguments = (None,) if unclear else tuple(left)
        given = [key for key, _, _ in declared if key in named]
        self.names["$psboundparameters"] = None if unclear else _Table(((key[1:], self.names[key]) for key in given), ordered=False)

    def ps_default(self, code):
        """What code that stands for a parameter gives when the parameter was not given. It can start something."""
        return self.ps_assigned(code)

    def ps_params(self, code, args):
        self.arguments = tuple(None if arg == "$unknown" else arg for arg in args)
        first, self.ps_began = not self.ps_began, True
        whole = first and self.ps_code is not None
        if whole or first and self.path:  # A command line does not say which of them had quotes.
            self.arguments = tuple(_Flag(arg) if isinstance(arg, str) and arg[:1] == "-" else arg for arg in self.arguments)
        if whole and not args:  # Who starts the script can give it any.
            self.arguments = _Open()
        if match := re.match(r"\s*(?:" + PS_ATTRIBUTE + r"\s*)*param\s*(?=\()", code, re.I):
            params, code = _group(code[match.end():], "(", ")")
            before = dict(self.names) if whole and not args else None
            self.ps_bind(params, self.arguments, "cmdletbinding" in match[0].casefold())
            if whole and not args:  # A switch that nobody gave a value here is not known either.
                self.arguments, self.names["$psboundparameters"] = _Open(), None
                self.names.update({key: None for key, value in self.names.items() if value is False and ("$type", key) not in self.names})
                self.ps_defaults = {key: value for key, value in self.names.items() if isinstance(key, str) and value is not None and (
                    before.get(key, MISSING) is not value)}
            return code
        self.arguments = tuple(str(arg) if isinstance(arg, _Flag) else arg for arg in self.arguments) if self.arguments else self.arguments
        return code

    ps_defaults = {}  # The parameters of the script that have their default, which whoever starts it can change.

    def ps_by_default(self, test):
        """Whether an answer rests on such a default."""
        return bool(self.ps_defaults) and any(
            key in self.ps_defaults and self.names.get(key) is self.ps_defaults[key] for key in map(str.casefold, re.findall(r"\$\w+", test)))

    def ps_other_way(self, body, depth):
        """The branch that a default leaves out: whoever starts the script can choose it. What it changes does not count behind it."""
        held = {key: item for scope in _scopes(self.names) for key, item in _holding(scope).items() if isinstance(item, (dict, list, bytearray, _PSStream))}
        held.update({id(item): item for holder in [*held.values()] if isinstance(holder, dict) for item in holder.values() if isinstance(item, _Builder)})
        before = [(item, item.copy() if isinstance(item, dict) else item[:] if isinstance(item, (list, bytearray)) else None, {
            key: value.copy() if isinstance(value, (dict, set)) else value for key, value in getattr(item, "__dict__", {}).items()}) for item in held.values()]
        try:
            with self.ps_scope(True), self.world.forecasting(True), self.ps_result():
                yield from self.powershell(body, True, depth + 1)
        finally:
            for item, items, state in before:
                if isinstance(item, dict):
                    item.clear()
                    item.update(items)
                elif items is not None:
                    item[:] = items
                getattr(item, "__dict__", {}).update(state)

    def ps_each_blocks(self, part):
        """The code that ForEach-Object runs before the first item, for each item, and behind the last one."""
        masked, named, blocks, at = _ps_outer(part), {}, [], 0
        while match := re.compile(r"(?i)(?:-(\w+):?\s*)?\{").search(masked, at):
            body, tail = _group(part[match.end() - 1:], "{", "}")
            at = max(match.end(), len(part) - len(tail))
            if match[1] and match[1][0] in "bBeE":
                named[match[1][0].casefold()] = body
            else:
                blocks.append(body)
        # The first of several blocks is the one for the start and the last of more than two the one for the end.
        blocks = [named["b"], *blocks] if "b" in named else blocks
        end = named.get("e", blocks.pop() if len(blocks) > 2 else "")
        return blocks.pop(0) if len(blocks) > 1 else "", "\n".join(blocks), end

    def ps_fed(self, body, declared, value):
        """What a function runs when something is piped to it: its blocks in order, "process" once for each item."""
        items = value if isinstance(value, list) else [value]
        param = re.search(r"(?i)valuefrompipeline\b(?:\s*=\s*\$true)?[^$]*(\$\w+)", declared)
        masked, blocks = _ps_outer(body), {}
        for match in re.finditer(r"(?i)(?<![\w$-])(begin|process|end)\s*(?=\{)", masked):
            blocks.setdefault(match[1].casefold(), _group(body[match.end():], "{", "}")[0])
        if "process" not in blocks:  # All of it runs once, at the end.
            return [(body, {"$input": items, **({param[1].casefold(): items[-1]} if param and items else {})})]
        return [(blocks.get("begin", ""), None), *((blocks["process"], {"$_": item, **({param[1].casefold(): item} if param else {})})
                                                   for item in items), (blocks.get("end", ""), None)]

    def ps_second(self, part):
        """The code that a second PowerShell in the same process is given, call by call, and the values for it."""
        calls = []
        for match in PS_SECOND.finditer(_ps_outer(part)):
            inside = _group(part[match.end():], "(", ")")[0]
            calls.append((match[1].casefold(), [self.ps_assigned(item) for item in _commas(inside, ".ps1")] if inside.strip() else []))
        if owner := re.match(r"(?i)\s*(?:\[void\]\s*)?(\$\w+)", part):  # What it gets in later statements goes with what it has.
            key = "$second", owner[1].casefold()
            alone = not any(kind.endswith(("script", "command", "pipeline")) for kind, _ in calls)
            told = [*(self.names.get(key) or ())[-MAX_MENTIONS * 16:], *calls]
            calls, self.names[key] = told if alone else calls, told
            if self.ps_run_later is None:
                self.ps_run_later = {match[1].casefold() for match in PS_SECOND_RUNS.finditer(self.ps_code or "")}
            if told and key[1] in self.ps_run_later and not PS_SECOND_RUNS.search(part):
                self.ps_waiting = {**self.ps_waiting, id(told[0]): told}
                return "", []  # All of it runs later, in one go.
            if told:
                self.ps_waiting.pop(id(told[0]), None)
        return self.ps_second_code(calls)

    ps_seconds = False  # Whether any was read, so that its start needs no word of its own.
    ps_same_shell = False  # Whether one is made with [powershell]::Create('CurrentRunspace'), which has all that the script has.
    ps_waiting = {}  # What was given to a second PowerShell, by its first call, until a statement starts it.

    def ps_second_code(self, calls):
        """The code and the values that these calls give to a second PowerShell."""
        self.ps_seconds = True
        lines, args = [], []
        for kind, values in calls:
            value = values[0] if values else ""
            if kind in ("addscript", "createpipeline", "addcommand"):
                value = value[1] if isinstance(value, tuple) and value[0] == "scriptblock" else value
                if not isinstance(value, str):
                    return None, []
                lines.append(value)
                continue
            if kind == "addstatement" or not lines:
                continue
            if kind == "addparameters":
                known = isinstance(value, dict) and getattr(value, "known", True)
                given = [(_Flag("-" + key), item) for key, item in value.items()] if known else [
                    ("", item) for item in (value if isinstance(value, list) else [None])]
            else:
                given = [(_Flag("-" + str(value) + ":" * bool(values[1:])), *values[1:2]) if kind == "addparameter" else ("", value)]
            for name, *item in given:
                if re.fullmatch(r"[\w.-]+(?: .*)?", lines[-1]):  # Of a command, not of a script.
                    told = [_ps_quote(str(each)) if isinstance(each, (str, int)) else "$unknown" for each in item]
                    lines[-1] += "".join(" " + word for word in (name, *told) if word)
                else:
                    args += [name, *(item or [True])] if name else item
        return "\n".join(lines), args

    def ps_environment(self, word, part, guard):
        """Set a variable of the environment through its drive or through .NET. True when the statement did that."""
        if call := PS_SET_ENVIRONMENT.match(part):
            name, value, *scope = [*_call_values(part[call.end():], ".ps1", self), None, None][:3]
            if scope[0] is not None and str(scope[0]).casefold() not in ("process", "0"):
                self.world.note_tool(self.ps_literals(part), guard, tool=True)
                return True
        elif word in ("set-item", "si", "new-item", "ni", "set-content", "sc") and re.search(r"\b(?:env|variable):", part, re.I):
            args, options, switches, unknown = _ps_parameters(self.ps_literals(part[len(word):], unknown_values=True),
                                                              ("path", "literalpath", "value", "name", "itemtype"),
                                                              ("force", "passthru"))
            if "whatif" in switches:
                return True
            path = options.get("literalpath", options.get("path"))
            if path is None:
                path = args.pop(0) if args else ""
            drive = re.fullmatch(r"(env|variable):[\\/]?(\w+)", path, re.I)
            if not drive or unknown:
                return False
            name, value = drive[2], options.get("value", args[0] if args else None)
            if drive[1].casefold() == "variable":
                value = None if guard else self.ps_given(part[len(word):], None if value == "$unknown" else value)
                self.names["$" + name.casefold()] = self.ps_typed(self.names, "$" + name.casefold(), value)
                return True
        else:
            return False
        if isinstance(name, str):
            self.ps_names("$env:")["$env:" + name.casefold()] = None if guard or value == "$unknown" else value
        return True

    def ps_given(self, rest, value):
        """The value for Set-Variable and its like where it is a group, a block or a variable, which can hold more than a text."""
        start = re.search(r"(?i)(?<=\s)-va\w*:?\s+", _ps_outer(rest)) or re.match(
            r"""(?i)\s*(?:-(?:name|path|literalpath)\s+)?(?:\((?:[^()]|\([^()]*\))*\)|'[^']*'|"[^"]*"|[^\s'"()-][^\s'"()]*)\s+""", rest)
        raw = rest[start.end():] if start else ""
        if not (opened := re.match(r"@?\(|\$\(|@?\{|\$\w+(?:\.\w+)*(?=\s|$)", raw)):
            return value
        sign = opened[0][-1]
        end = len(raw) - len(_group(raw[opened.end() - 1:], sign, ")" if sign == "(" else "}")[1]) if sign in "({" else opened.end()
        made = self.ps_assigned(raw[:end])
        return bytearray(made) if isinstance(made, bytes) else list(made) if isinstance(made, range) else made

    def ps_store(self, assignment, value, guard, block=False):
        self.ps_paid = assignment
        cast, raw, index, op = assignment.groups()[:4]
        key = raw.casefold().replace("{", "").replace("}", "")
        names = self.ps_names(key)
        key = re.sub(r"^\$(?:script|global|local):", "$", key)
        root, *fields = key.split(".")
        if self.ps_opened:
            names["$open", root] = self.ps_touched or (op != "=" or bool(fields or index)) and names.get(("$open", root), False)
        if fixed := (names.maps[0] if isinstance(names, ChainMap) else names).get(("$fixed", root)):
            if fixed == "maybe" and not fields and not index:
                names[root] = None
            if not fields and not index:
                return None  # It cannot be written to.
        block = block or self.ps_shuffled
        held = names.get(root) if root != "$args" else list(self.arguments) or None
        if index and held is not None:  # "$t.a[1] = 2" and "$l[0][1] = 2" change what stands in front of the last bracket.
            while (cut := _group(index.lstrip(), "[", "]"))[1].strip():
                raw, index = raw + index[:len(index) - len(cut[1])], cut[1]
            if fields or raw[-1] == "]" or root == "$args":
                room = self.world.work
                place = self.ps_assigned(raw)
                if self.world.work > 0:
                    self.world.work = room - len(raw)  # It is only looked up, which costs the same for a long list as for a short one.
                at = _value(index.strip()[1:-1], ".ps1", self)
                if isinstance(place, (list, bytearray)):
                    return self.ps_put_at(place, at, op, value, guard or block, cast)
                if isinstance(place, _Table):
                    return self.ps_put(place, at, op, self.ps_cast(cast.casefold(), value) if cast else value, guard, block)
                if raw[-1] == "]":
                    self.ps_forget(held)
                    return self.ps_invalidate(held, inside=True)
        if (fields or index) and held is None:
            self.ps_forget_loose()  # It can be another name of an object that is known.
        if (fields or index) and (_is_object(held) or fields and isinstance(held, list)):
            field = _value(index.lstrip()[1:-1], ".ps1", self) if index else fields.pop()
            holder = self.ps_holder(held, fields)
            if holder is None and not (index and isinstance(held, list) and not fields):
                self.ps_forget(held)
            if holder is not None or fields or not index:
                if holder is not None:
                    self.ps_put(holder, field, op, self.ps_cast(cast.casefold(), value) if cast else value, guard, block)
                return
        if block and not guard:
            # Inside an uncertain block the block itself can rely on a plain variable.
            if index or "." in key or key.startswith("$env:"):
                guard = True
            else:
                self.ps_doubt(names, key)
        old = names.get(key)
        if key.startswith("$env:") and key not in names:
            reference = f"%{key[5:]}%"
            old = self.expand(reference)
            old = "" if old == reference else old  # One that is not there yet reads as empty.
        if index:
            if isinstance(old, bytes):
                same, old = old, bytearray(old)
                for scope in _scopes(self.names):
                    scope.update({alias: old for alias, item in scope.items() if item is same})
            if isinstance(old, (list, bytearray)):
                self.ps_put_at(old, _value(index.lstrip()[1:-1], ".ps1", self), op, value, guard, cast)
            else:
                names[key] = None
            return
        if op == "+=" and not guard and key not in names and isinstance(value, (str, int)):
            pass  # Nothing was there before, so the sum is what is added.
        elif op != "=" and not guard:
            value = self.ps_sum(op, old, value)
        value = self.ps_cast(cast.casefold(), value) if fields and cast else value if fields else self.ps_typed(names, key, value, cast)
        if (guard or type(value) is int and value.bit_length() > MAX_NUMBER
                or isinstance(value, (str, list, bytes, bytearray)) and not self.world.spend(len(value))):
            value = None
        for name in self.owners.get(key, ()):
            names[name] = None  # Mask fields inherited from the caller.
        for dot in re.finditer(r"\.", key):
            self.owners.setdefault(key[:dot.start()], set()).add(key)
        owner, _, field = key.rpartition(".")
        if owner:
            obj = names.get(owner)
            if isinstance(obj, tuple) and obj[0] in ("cipher", "shortcut"):
                obj[2][field] = value
            elif isinstance(obj, _PSStream) and field == "position":
                if obj.data is not None and type(value) is int and 0 <= value <= len(obj.data):
                    obj.position = value
                else:
                    obj.data = None
        if isinstance(value, tuple) and value[0] == "diagnostics.processstartinfo":  # What it starts goes with it.
            source = (assignment[5] or "").strip().casefold()
            for at, field in enumerate((".filename", ".arguments"), 1):
                names[key + field] = value[at] if len(value) == 3 else names.get(source + field) if source.startswith("$") else None
            value = value[:1]
        names[key] = bytearray(value) if isinstance(value, bytes) else list(value) if isinstance(value, range) else value

    def ps_typed(self, names, key, value, cast=None):
        """The value as a variable takes it, which keeps the type that it was given once. A function has variables of its own."""
        own = names.maps[0] if isinstance(names, ChainMap) else names
        if cast and cast.casefold() not in ("[object]", "[psobject]", "[pscustomobject]", "[ordered]", "[void]"):
            own[("$type", key)] = cast
        cast = cast or own.get(("$type", key))
        return self.ps_cast(cast.casefold(), value) if cast else value

    def ps_put_at(self, place, at, op, value, guard, cast=None):
        """Give one item of a list or an array its value, which every name of that list sees."""
        fits = not guard and type(at) is int and -len(place) <= at < len(place) and not isinstance(place, _Unordered)
        if fits and op != "=":
            value = self.ps_sum(op, place[at], value)
        value = self.ps_cast(cast.casefold(), value) if cast else value
        if (not fits or value is None or type(value) is int and value.bit_length() > MAX_NUMBER
                or isinstance(place, bytearray) and not (type(value) is int and 0 <= value <= 255)
                or isinstance(value, (list, dict)) and id(place) in _holding(value)
                or isinstance(value, (str, list, bytes, bytearray)) and not self.world.spend(len(value))):
            self.ps_invalidate(place)
        else:
            self.ps_changes_items(place)[at] = value

    def ps_cast(self, cast, value):
        if re.fullmatch(r"\[(?:system\.)?collections\.arraylist\]", cast):
            return _Growing(value if isinstance(value, list) else [value], True) if value is not None else None
        if cast in ("[string[]]", "[object[]]", "[array]") and (type(value) in (str, int) or cast == "[string[]]" and isinstance(value, list)):
            items = value if isinstance(value, list) else [value]
            told = all(type(item) in (str, int, _Char) for item in items) and not isinstance(items, _Unordered)
            return None if not told else [str(item) for item in items] if cast == "[string[]]" else items
        if isinstance(value, tuple) and value and isinstance(value[0], str) and (
                cast[1:-1].endswith(value[0]) or value[0] == "scriptblock" and cast != "[string]"):
            return value  # It is such an object already.
        if cast == "[hashtable]" and isinstance(value, dict) or cast in ("[object[]]", "[array]") and isinstance(value, list):
            return value
        if cast == "[string]" and type(value) is bool:
            return str(value)
        if cast == "[string]" and type(value) is list and all(type(item) in (str, int, _Char) for item in value) and "$ofs" not in self.names:
            return " ".join(map(str, value))
        try:
            if cast == "[byte[]]" and isinstance(value, bytearray):
                return value
            if cast in ("[byte[]]", "[char[]]") and isinstance(value, PS_SEQUENCE):
                return _byte_array(value) if cast == "[byte[]]" else [_Char(_Value.character(item)) for item in value]
            if cast == "[char[]]" and isinstance(value, str):
                return list(map(_Char, value))
            value = _counted(value) if cast in ("[int]", "[int32]", "[byte]", "[long]") else value
            if isinstance(value, (int, str)) and type(value) is not bool:
                return _value(cast + (_ps_quote(value) if isinstance(value, str) else str(value)), ".ps1", self)
        except (_Unknown, TypeError, ValueError, OverflowError):
            pass
        return None

    def ps_invalidate(self, value, inside=False):
        """Forget a list, an array or what a stream holds under every name, also where it stands in a table, a list or a stream.
        inside does so for all the lists that a value holds."""
        gone = _holding(value) if inside else {id(value): value}
        if isinstance(value, _PSStream):
            gone[id(value.data)], value.data = value.data, None
        gone = {key: item for key, item in gone.items() if isinstance(item, (list, bytearray, bytes))}
        for scope in _scopes(self.names) if gone else ():
            for holder in _holding(scope).values():
                if isinstance(holder, _PSStream):
                    holder.data = None if id(holder.data) in gone else holder.data
                elif isinstance(holder, dict):
                    holder.update({key: None for key, item in holder.items() if id(item) in gone})
                elif isinstance(holder, list) and any(id(item) in gone for item in holder[:MAX_TOKENS]):
                    holder[:] = [None if id(item) in gone else item for item in holder]

    @contextmanager
    def ps_result(self):
        previous, self.ps_results = self.ps_results, _Results()
        try:
            yield self.ps_results
        finally:
            self.ps_results = previous

    def ps_emitted(self, value, guard, piped=False):
        self.ps_gave = self.ps_gave or self.ps_touched
        if self.ps_results is not None and not piped:
            # Bytes stay together: what takes them gets them back as bytes, however many they are.
            self.ps_results.extend([None] if guard else value if isinstance(value, (list, range)) else [value])
            self.ps_results.said, self.ps_results.blank = self.ps_results.said + 1, self.ps_results.blank or value is None

    def ps_result_value(self, items):
        if None in items:
            return None
        return items[0] if len(items) == 1 else items

    def ps_amount(self, items, open_ended=False):
        """The same, where it can be another amount or nothing. A text or a number stays, but no test counts on it. Nothing else is known then."""
        value = self.ps_result_value(items)
        if not value and getattr(items, "open", False):
            return None
        if not (open_ended or getattr(items, "chancy", False)) or value is None:
            return value
        if isinstance(value, _Table):
            value.known, value.maybe = False, True  # Its fields can still be read.
            return value
        if type(value) is list:
            return _Several(value) if any(isinstance(item, (bool, dict)) for item in value) else [_GuessText(item) if type(item) is str else item for item in value]
        return _MaybeText(value) if type(value) is str else _Guess(value) if type(value) is int else None if isinstance(value, (bool, dict)) else value

    def ps_stage(self, word, part, value):
        """What a stage of a pipeline makes of known items, in a tuple. None when that cannot be told."""
        items, rest, block = list(value) if isinstance(value, PS_SEQUENCE) else [value], part[len(word):].strip(), None
        mixed = isinstance(value, _Unordered) and len(items) > 1
        if None in items or len(items) > MAX_SCRIPT_LINES or "" in items and word == "measure-object" or getattr(value, "maybe", False) and (
                word == "measure-object" or not isinstance(value, _Table)):
            return None
        if found := re.search(r"(?i)(?:(?:^|\s)-(?:f\w*|p\w*)\s+)?(?<![@$])\{", rest):
            block, tail = _group(rest[found.end() - 1:], "{", "}")
            rest = rest[:found.start()] + tail
        elif word == "where-object" and (test := re.fullmatch(r"(?i)(?:-p\w*\s+)?(\w+)(?:\s+(-[a-z]+)\s+(\S.*))?", rest, re.S)):
            other = test[3] and (test[3] if test[3][0] in "'\"$(" or test[3].isdigit() else _ps_quote(test[3]))
            block, rest = f"$_.{test[1]}" + (f" {test[2]} {other}" if test[2] else ""), ""
        if block and re.search(r"(?i)\+\+|--|=|random", _script_code(block, ".ps1", mask_strings=True)):
            return None
        if word == "where-object":
            if not block or rest.strip():
                return None
            fits = self.ps_of_each(items, lambda: self.ps_test(block))
            chosen = None if None in fits else [item for item, fit in zip(items, fits) if fit]
        elif word == "foreach-object":
            named = re.fullmatch(r"(?i)(?:-m\w*\s+)?([a-z]\w*)(?:\s+(?:-a\w*\s+)?(\S.*))?", rest, re.S)
            if block or not named or not all(isinstance(item, (str, int, _Table)) for item in items):
                return None
            args = ",".join(word if word[0] in "'\"$" or word.isdigit() else _ps_quote(word) for word in PS_TOKEN.findall(named[2] or ""))
            chosen = self.ps_of_each(items, lambda: self.ps_assigned(f"$_.{named[1]}" + (
                f"({args})" if args or isinstance(self.names["$_"], str) and named[1].casefold() != "length" else "")))
            chosen = [item for given in chosen for item in (given if isinstance(given, list) else [given])]
        elif word == "sort-object":
            position, options, switches, unknown = _ps_parameters(rest, ("property",), ("descending", "unique"))
            field = options.get("property", position[0] if position else None)
            if unknown or len(position) > 1 or block and field:
                return None
            keys = self.ps_of_each(items, lambda: self.ps_assigned(block or f"$_.{field}")) if block or field else items
            ranks = [0] if len(items) == 1 else None if any(map(self.world.chance, keys)) else _ranks(keys)
            if ranks is None:
                return None
            chosen, seen = [], {}
            for rank, item in sorted(zip(ranks, items), key=lambda pair: pair[0], reverse="descending" in switches):
                if seen.setdefault(rank, item) != item:  # Which of the two comes first depends on the version.
                    return None
                chosen += [] if chosen and chosen[-1] == item and "unique" in switches else [item]
            mixed = False
        elif word == "select-object":
            position, options, switches, unknown = _ps_parameters(self.ps_literals(rest), ("first", "last", "skip", "expandproperty"), ("unique",))
            field, counts = options.pop("expandproperty", None), {key: int(count) for key, count in options.items() if count.isdigit()}
            if unknown or position or block or len(counts) < len(options) or counts and (mixed or switches) or "last" in counts and len(counts) > 1:
                return None
            chosen = items[-counts["last"]:] if counts.get("last") else [] if "last" in counts else items[counts.get("skip", 0):]
            chosen = chosen[:counts["first"]] if "first" in counts else chosen
            if field:
                chosen = self.ps_of_each(chosen, lambda: self.ps_assigned(f"$_.{field}"))
                chosen = [item for given in chosen for item in (given if isinstance(given, list) else [given])]
            if switches:
                if {type(item) for item in chosen} not in ({str}, {int}):
                    return None
                chosen = list(dict.fromkeys(chosen))
        elif word == "measure-object":
            position, options, switches, unknown = _ps_parameters(rest, ("property",), ("sum", "maximum", "minimum", "average"))
            field = options.get("property", position[0] if position else None)
            if unknown or block or len(position) > 1:
                return None
            numbers = [_numbered(item) for item in (self.ps_of_each(items, lambda: self.ps_assigned(f"$_.{field}")) if field else items)]
            made = {"count": None if None in numbers else len(items)}
            if numbers and all(type(number) is int for number in numbers):
                made |= {"sum": sum(numbers), "maximum": max(numbers), "minimum": min(numbers)}
            return _Table((key, item) for key, item in made.items() if key == "count" or key in switches),
        else:
            return None
        if chosen is None or None in chosen:
            return None
        return (_Unordered(chosen) if mixed and len(chosen) > 1 else chosen[0] if len(chosen) == 1 else chosen),

    def ps_of_each(self, items, give):
        """What this gives for each item, while $_ stands for it."""
        with self.ps_scope(True):
            made = []
            for item in items:
                self.names["$_"] = item
                made.append(give() if self.world.spend(16) else None)
            return made

    def ps_passed(self, assignment, value, guard, pipes):
        """Hand on what a stage of a pipeline gives: to the variable that the statement sets, or to what the code gives back."""
        if assignment and not pipes:
            self.ps_store(assignment, value, guard)
        else:
            self.ps_emitted(value, guard, pipes)

    def ps_own(self, name):
        """Whether a function of the script answers to this name. An alias goes first, also one that Windows has."""
        return name in self.functions and not self.ps_aliased(name)

    ps_windows_aliases = PS_ALIASES
    ps_meanings = {}  # What else an alias can stand for, once a script changes one that Windows or the script itself had made.
    ps_free_aliases = frozenset()  # Those that the script made without an option, so that it can change them.
    ps_settled = {}  # What an alias stood for before a change that any Windows allows. None once something else can have changed aliases.
    ps_alternated = None  # How often the other meanings of the same call were read.
    ps_through = None  # The alias that stands for the function of its name just now.
    ps_alternates, ps_alternating = (), 0  # The calls of such aliases in a statement, and how deep their other meanings are read.
    ps_level = 0  # How deep the statement that runs now stands: 0 for one of the script itself, outside of any loop, condition or function.

    def ps_first_meaning(self, name):
        """What an alias of this name stood for first: for the script, or else for Windows."""
        return self.names.get(("$alias", name)) or (None if self.names.get(("$gone", name)) else self.ps_windows_aliases.get(name))

    def ps_make_alias(self, name, target, guard, names=None, plain=False):
        """An alias that is made once has one meaning. With a second one both may be right: whether Windows allows the change depends on
        its version, on options and on scopes, and no way to write it may hide a step. plain: any Windows allows this change."""
        name, names = name.casefold(), self.names if names is None else names
        self.ps_free_aliases = self.ps_free_aliases if plain else self.ps_free_aliases - {name}
        if plain and not guard and not self.ps_level and self.ps_settled is not None and name not in self.ps_meanings and target != "$unknown":
            self.ps_own_aliases = self.ps_own_aliases | {name}
            if first := self.ps_first_meaning(name):
                self.ps_settled = {**self.ps_settled, name: (*self.ps_settled.get(name, ()), first)[-7:]}
            self.names["$alias", name] = target
            return
        self.ps_own_aliases = self.ps_own_aliases | {name}
        first = self.ps_first_meaning(name)
        if first is None and not guard:
            names["$alias", name] = target
        elif first is None:
            names["$perhaps", "$alias", name] = True
            names["$alias", name] = name if self.ps_named(name) else target
        if first and target.casefold() not in (first.casefold(), *map(str.casefold, self.ps_meanings.get(name, ()))):
            others = self.ps_meanings.get(name, ())
            if not self.world.within(len(others) < 8):  # The newest one always counts.
                others = others[:7]
            self.ps_meanings = {**self.ps_meanings, name: (*others, target)}

    def ps_unsettle(self):
        """Something else can have changed an alias, or kept one from being changed: what looked certain is one of its meanings from here on."""
        for name, before in (self.ps_settled or {}).items():
            if name not in self.ps_meanings:
                self.ps_meanings = {**self.ps_meanings, name: tuple(dict.fromkeys((*before, self.ps_first_meaning(name) or before[-1])))}
        self.ps_settled = None

    def ps_unmake_alias(self, name, guard):
        """The alias is removed. Of those that Windows makes, only these two can be told: any version lets them go."""
        name = name.casefold()
        if name in ("curl", "wget") and not guard and ("$alias", name) not in self.names:
            self.names["$gone", name] = True
        elif self.ps_first_meaning(name):
            self.ps_make_alias(name, PS_FUNCTION_AGAIN, guard)

    def ps_other_meanings(self, called, piped, depth):
        """Read the calls of aliases that have more than one meaning with each of the others. All of that only may happen."""
        if not self.world.within(self.ps_alternating < 3):
            return
        self.ps_alternating += 1
        try:
            for name, rest in called:
                masked, level, end = _script_code(rest, ".ps1", mask_strings=True), 0, len(rest)
                for sign in re.finditer(r"[({\[\])};|]", masked):
                    level += (sign[0] in "({[") - (sign[0] in "]})")
                    if level < 0 or not level and sign[0] in ";|":
                        end = sign.start()
                        break
                others = self.ps_meanings[name]
                if "$" not in rest[:end] + piped and not self.functions:
                    call = name, rest[:end], piped, others, self.cwd, self.ps_quiet()
                    self.ps_alternated = self.ps_alternated or Counter()
                    self.ps_alternated[call] += 1
                    if self.ps_alternated[call] > 8:  # It would give the same steps again.
                        continue
                if self.ps_alternating > 1 and not self.world.within(len(others) <= 2):
                    others = others[-2:]  # Each more would take as long again for all that stands inside of it.
                for other in others:
                    through = name if other == PS_FUNCTION_AGAIN else None
                    if through and name not in self.functions:
                        continue
                    word = name if through else other if self.ps_cmdlet(other.casefold()) or other.casefold() in self.functions else "& " + _ps_quote(other)
                    before, self.ps_through = self.ps_through, through
                    try:
                        with self.ps_result():
                            yield from self.powershell((f"{piped} | " if piped else "") + word + rest[:end], True, depth + 1)
                    finally:
                        self.ps_through = before
        finally:
            self.ps_alternating -= 1

    def ps_forced(self, given, text):
        """Whether a command is given -Force, which "-Force:$false" is not. None: that is not known."""
        value = re.search(r"(?i)(?<!\S)-f(?:o(?:r(?:ce?)?)?)?:\s*(\$[\w:]+|\([^()]*\)|[^\s;|)]+)", _script_code(text, ".ps1", mask_strings=True))
        return self.ps_test(text[value.start(1):value.end(1)]) if value else given

    def ps_aliased(self, name):
        """Whether an alias has this name here, so that a function of the same name is never reached by it."""
        return name != self.ps_through and (self.ps_first_meaning(name) or name).casefold() != name

    def ps_function_call(self, text):
        if match := re.match(r"(?:\.\s+)?([\w-]+)(?=[\s(]|$)", text):
            name = match[1].casefold()
            if name in self.functions and not self.ps_aliased(name):
                return name, text[match.end():]
        return self.ps_method_call(text)

    def ps_invoke(self, part, word, called, piped, pipe_value):
        """The code, local-scope flag and arguments of a local script invocation."""
        if word in ("invoke-expression", "iex"):
            operand = re.sub(r"(?i)^\s*-c(?:o\w*)?(?::\s*|\s+)", "", part[len(word):]).strip()
            value = self.ps_assigned(operand) if operand else pipe_value if pipe_value is not None else self.ps_assigned(piped)
            return (value if isinstance(value, str) else None), False, ()
        if word in ("invoke-command", "start-job", "start-threadjob") and (
                group := re.match(r"(?i)[\w-]+(?:\s*|(?:\s[^{(]*?)?\s-sc\w*\s+)(?=\()", _ps_outer(part))):
            inside, tail = _group(part[group.end():], "(", ")")
            value = self.ps_assigned(inside)
            if isinstance(value, tuple) and value[0] == "scriptblock":  # It goes on as a block in a variable does.
                self.names["$ps_block"] = value
                part = f"{part[:group.end()]} $ps_block {tail}"
        if word in ("invoke-command", "start-job", "start-threadjob") and (made := re.search(r"(?i)\$\{function:[\w-]+\}", part)):
            self.names["$ps_block"] = self.ps_assigned(part[made.start():made.end()])
            part = f"{part[:made.start()]}$ps_block{part[made.end():]}"
        args, rest = self.ps_argument_list(part[len(word):]) if word in ("invoke-command", "start-job", "start-threadjob") else ((), "{")
        if "{" not in _script_code(rest, ".ps1", mask_strings=True):
            position, opts, switches, unknown = _ps_parameters(self.ps_literals(rest, arrays=True), (
                "scriptblock", "filepath", "computername", "session", "credential", "configurationname", "name"), ("asjob", "nolocalscope"), arrays=True)
            value = opts.get("scriptblock", position[0] if position else "")
            value = self.ps_assigned(value) if isinstance(value, str) else None
            local = not ({"computername", "session", "filepath"} & opts.keys() or "asjob" in switches and word == "invoke-command" or unknown)
            source = value[1] if local and isinstance(value, tuple) and value[0] == "scriptblock" else None
            return source, "job" if word != "invoke-command" else "nolocalscope" not in switches, args
        if word == "foreach-object" and PS_EACH_INVOKE.fullmatch(part):  # "$blocks | % Invoke".
            blocks = self.ps_assigned(piped) if pipe_value is None else pipe_value
            blocks = blocks if isinstance(blocks, list) else [blocks]
            if blocks and all(isinstance(block, tuple) and block[0] == "scriptblock" for block in blocks):
                return "; ".join(f"& {{{block[1]}\n}}" for block in self.world.limit(blocks, MAX_MENTIONS)), True, ()
        if PS_SECOND.search(_ps_outer(part)):  # A second PowerShell in the same process.
            source, args = self.ps_second(part)
            return source, self.ps_same_shell or "currentrunspace" in part.casefold() or "new", args
        if run := PS_SECOND_RUNS.match(part):
            if not self.names.get(("$second", run[1].casefold())) and len(self.ps_waiting) == 1:  # The object has another name by now.
                self.names["$second", run[1].casefold()] = [*self.ps_waiting.values()][0]
            if self.names.get(("$second", run[1].casefold())):
                source, args = self.ps_second(part)
                return source, self.ps_same_shell or "new", args
        if invoke := re.search(r"\.(invoke|invokereturnasis|invokescript|invokewithcontext|dynamicinvoke)\s*(?=\()", _ps_outer(part), re.I):
            owner = self.ps_assigned(re.sub(r"(?i)^\s*\[void\]", "", part[:invoke.start()]))
            if isinstance(owner, tuple) and owner[0] == "scriptblock" and invoke[1].casefold() != "invokescript":
                args, tail = _group(part[invoke.end():], "(", ")")
                values = self.ps_method_arguments(args)
                values = values[2:] if invoke[1].casefold() == "invokewithcontext" else values
                return (None if tail.strip() else owner[1]), True, values
            if owner == ("invoke-command",) and invoke[1].casefold() == "invokescript":
                args = _call_values(part[invoke.end():], ".ps1", self)
                return (args[0] if len(args) == 1 and isinstance(args[0], str) else None), True, ()
            if owner is None and "{" in _ps_outer(part[invoke.end():]):
                return None  # A window runs the block that it is given: read below like any block.
            if owner is None or owner == ("assembly-method",):
                return None, True, ()
        if called or part.startswith(". "):
            value = self.ps_assigned(re.sub(r"^(?:&\s*|\.\s+)", "", part))
            if isinstance(value, tuple) and value[0] == "scriptblock":
                return value[1], not part.startswith(". "), ()
            if (block := self.ps_called_block(part)) is not None:
                return block[0][1], not part.startswith(". "), self.ps_arguments(block[1])
        return None

    def ps_called_block(self, part):
        """The known block that "& $block 'argument'", "& $table.block 'argument'" or "& (...) 'argument'" calls, and its arguments."""
        text = re.sub(r"^(?:&\s*|\.\s+)", "", part)
        if text.startswith("("):
            inside, rest = _group(text, "(", ")")
            name = f"({inside})"
        else:
            name = found[0] if (found := PS_BLOCK_NAME.match(text)) else ""
            rest = text[len(name):]
        value = self.ps_assigned(re.sub(r"^\$\{(\w+)\}", r"$\1", name)) if name and rest[:1].isspace() else None
        return (value, rest) if isinstance(value, tuple) and value[0] == "scriptblock" else None

    def ps_closure(self, body):
        """A block that keeps the variables of the place where it is made."""
        masked, held = _script_code(body, ".ps1", mask_strings=True), []
        param = re.match(r"(?i)\s*(?:\[[^\]]*\]\s*)*param\s*(?=\()", masked)
        at = len(body) - len(_group(body[param.end():], "(", ")")[1]) if param else 0
        for name in self.world.limit(dict.fromkeys(re.findall(r"\$\{?(\w+)", body[at:])), MAX_MENTIONS):
            value = self.names.get("$" + name.casefold())
            if type(value) in (str, int) and len(str(value)) < 1000 and not re.search(rf"(?i)\${name}\b", body[:at]) and name.casefold() not in PS_AUTOMATIC:
                held.append(f"${name} = {_ps_quote(value) if isinstance(value, str) else value}; ")
        return "scriptblock", body[:at] + " " * bool(at) + "".join(held) + body[at:]

    def ps_name_blocks(self, part):
        """The call of a function of the script with a variable in place of each block that it is given, which is a value like any other."""
        masked = _ps_outer(part)
        if "{" not in masked or not (self.ps_function_call(part) or re.match(r"(?i)add-member\b", part)) or not re.match(r"(?:\.\s+)?[\w-]+\s", part):
            return part
        pieces, done, at, ends = [], 0, 0, {left: _group_ends(masked, left, right) for left, right in ("()", "{}")}
        while found := re.compile(r"\(|(?<![$@\w)])\{").search(masked, at):
            at = ends[found[0]].get(found.start())
            if not at:
                return part
            if found[0] == "{":
                name, body = f"$ps_block{len(pieces)}", part[found.start() + 1:at - 1]
                self.names[name] = ("scriptblock", body)
                self.ps_keep(body)
                pieces.append(f"{part[done:found.start()]} {name} ")
                done = at
        return "".join(pieces) + part[done:]

    def ps_keep(self, body):
        """A block that something is given and that may never run. The report shows its steps all the same."""

    def ps_expanded(self, part):
        """$ExecutionContext.InvokeCommand.ExpandString('...') as the text in double quotes that it stands for, whose code runs."""
        found = re.search(r"(?i)(\$[\w.]+)\.expandstring\s*(?=\()", _ps_outer(part))
        inside, rest = _group(part[found.end():], "(", ")") if found else ("", "")
        text = self.ps_assigned(inside) if inside and self.ps_assigned(found[1]) == ("invoke-command",) else None
        return f'{part[:found.start()]}{_ps_doubled(text)}{rest}' if isinstance(text, str) and "$(" in text else part

    def ps_with_block(self, part):
        """Invoke-Command for other computers with the known block written out that a variable or an expression holds."""
        masked = _ps_outer(part)
        if "{" in masked or not re.search(r"(?i)\s-(?:comp|cn|sess)\w*", masked) or not (
                block := re.search(r"(?i)(?<=\s)(?:-sc\w*\s+(?:\(|\$\w+)|\()", masked)):
            return part
        start = block.end() - 1 if block[0][-1] == "(" else block.start() + block[0].index("$")
        end = len(part) - len(_group(part[start:], "(", ")")[1]) if part[start] == "(" else block.end()
        value = self.ps_assigned(part[start:end])
        return f"{part[:start]}{{{value[1]}}}{part[end:]}" if isinstance(value, tuple) and value[0] == "scriptblock" else part

    def ps_switch(self, head, body, guard, depth):
        flags, _, operand = head[6:].partition("(")
        flags = {flag.casefold() for flag in flags.split()}
        known = flags <= {"-exact", "-casesensitive", "-wildcard", "-regex"}
        value = self.ps_assigned(operand.strip().removesuffix(")")) if known else None
        value = None if self.world.chance(value) or self.ps_touches(operand) else value
        names, outer, left, before = self.names, self.names.get("$_", MISSING), None, self.ps_open_switch
        self.ps_open_switch = value is not None and self.ps_by_default(operand)
        try:
            for item in self.world.limit(value if type(value) in (list, range) else [value], MAX_TOKENS):  # Each item of a list by itself.
                names["$_"] = item
                ended = yield from self.ps_switch_item(flags, body, item, guard, depth)
                if ended in ("break", "likely break"):
                    return None
                guard = guard or ended == "maybe break"
                if ended and ended.startswith("maybe ") and ended not in ("maybe break", "maybe continue"):
                    guard, left = True, ended
                elif ended not in (None, "maybe break", "continue", "maybe continue"):
                    return ended
        finally:
            self.ps_open_switch = before
            names["$_"] = outer
            if outer is MISSING:
                del names["$_"]
        return left

    ps_open_switch = False  # Whether a switch goes by a default.

    def ps_switch_item(self, flags, body, value, guard, depth):
        """The arms that take one value. "continue" goes on with the next value, and does not reach a loop around the switch."""
        matched, possible, default, left, gone = False, False, None, None, None
        for _ in self.world.limit(range(MAX_MENTIONS + 1), MAX_MENTIONS):
            arm = re.match(r"""\s*(default|\$[\w:]+|-?\d+|[a-z][\w.*?-]*|'[^']*(?:''[^']*)*'|"[^"`]*(?:`.[^"`]*)*")\s*(?=\{)|\s*(?=\{)""", body, re.I)
            label = "" if arm else body.lstrip(" \t\r\n;")  # A label that is worked out, such as "(Test-Path C:/a)".
            begin = _ps_outer(label[:4000]).find("{")
            if not arm and begin <= 0:
                if body.strip():
                    yield from self.powershell(body, True, depth)
                break
            block, body = _group(label[begin:] if label else body[arm.end():], "{", "}")
            if label:
                test = label[:begin].strip()
                if self.ps_has_steps(test):
                    with self.ps_result():
                        yield from self.powershell(test, guard, depth)
                key = self.ps_test(test) if value is True else self.ps_assigned(test)
                equal = key if value is True else self.ps_case(flags, str(key), str(value)) if all(
                    isinstance(item, (str, int)) and type(item) is not bool and not self.world.chance(item) for item in (value, key)) else None
            elif arm[1] is None:  # A condition of its own.
                test, arm = block, re.match(r"\s*(?=\{)", body)
                if not arm:
                    break
                block, body = _group(body[arm.end():], "{", "}")
                if self.ps_has_steps(test):
                    with self.ps_result():
                        yield from self.powershell(test, guard, depth)
                equal = self.ps_test(test) if value is not None else None
            elif arm[1].casefold() == "default":
                default = block
                continue
            else:
                key = self.ps_assigned(arm[1]) if arm[1][0] in "$-'\"" or arm[1].isdigit() else arm[1]
                told = all(isinstance(item, (str, int)) and type(item) is not bool for item in (value, key))
                equal = self.ps_case(flags, str(key), str(value)) if told else None
                if "-regex" in flags and equal is not False:
                    self.ps_matched(re.search(str(key), str(value), 0 if "-casesensitive" in flags else re.I) if equal else None)
            matched |= equal is True
            possible |= equal is None
            if (equal is False or gone) and self.ps_open_switch:
                yield from self.ps_other_way(block, depth)
            elif equal is not False:
                ended = yield from self.powershell(block, guard or equal is None, depth)
                if ended and ended.startswith("maybe "):  # The other arms may still run.
                    guard, left = True, ended if ended != "maybe continue" else left
                    continue
                if ended and not self.ps_open_switch:
                    return ended
                gone = ended
            if not body.strip():
                break
        if default is not None and matched and self.ps_open_switch:
            yield from self.ps_other_way(default, depth)
        if gone:
            return gone if gone in ("break", "continue") else "maybe " + gone  # Another value would not end here.
        if default is not None and not matched:
            return (yield from self.powershell(default, guard or possible, depth)) or left
        return left

    def ps_case(self, flags, key, value):
        """Whether an arm of switch takes this value. None when that cannot be told."""
        exact = "-casesensitive" in flags
        if not flags & {"-wildcard", "-regex"}:
            return key == value if exact else key.casefold() == value.casefold()
        if len(key) > 64 or len(value) > 256:
            return None
        if "-wildcard" in flags:
            return None if re.search(r"[\[\x60]", key) else fnmatchcase(*(value, key) if exact else (value.casefold(), key.casefold()))
        if len(re.findall(r"[*+]", key)) > 3 or _regex(key, value, self.world) is None or "(?" in key:
            return None
        return bool(re.search(key, value, 0 if exact else re.I))

    def ps_hex_loop(self, variable, count, body, guard):
        """A loop that turns two digits into a byte on each round. True when applied."""
        name = re.escape(variable)
        match = re.fullmatch(r"(?i)\s*(\$\w+)\s*(?:\[\s*" + name + r"\s*/\s*2\s*\]\s*=|(\+=))\s*(?:\[byte\]\s*)?\(?\s*"
                             r"\[(?:system\.)?convert\]::(?:tobyte|toint32)\(\s*(\$\w+)\.substring\(\s*" + name +
                             r"\s*,\s*2\s*\)\s*,\s*16\s*\)\s*\)?\s*;?\s*", body)
        text = match and self.names.get(match[3].casefold())
        if guard or not isinstance(text, str) or count != len(text) or not re.fullmatch(r"(?:[\da-fA-F]{2})*", text):
            return False
        old, data = self.names.get(match[1].casefold()), bytes.fromhex(text)
        if not self.world.spend(len(data)):
            return False
        if match[2]:
            self.names[match[1].casefold()] = [*(old or ()), *data] if old else bytearray(data)
        elif isinstance(old, (list, bytearray)) and len(old) >= len(data):
            self.ps_changes_items(old)[:len(data)] = data
        else:
            return False
        return True

    def ps_loop(self, word, head, body, tail, guard, depth):
        """Yield starts across a bounded loop and return its exit status."""
        if ".read" in f"{head}{body}".casefold():
            again = _group(tail[tail.find("("):], "(", ")")[0] if word == "do" and "(" in tail else ""
            if self.ps_copy_loop(head + "{" + body + "}" + (f"{tail.partition('(')[0]}({again})" if again else ""), guard):
                return
        if word == "for":
            inside, _ = _group(head[3:].lstrip(), "(", ")")
            cuts = [sign.start() for sign in re.finditer(";", _ps_outer(inside))]
            parts = [inside[start:end] for start, end in zip([0, *(cut + 1 for cut in cuts)], [*cuts, len(inside)])]
            if len(parts) != 3:
                return (yield from self.powershell(body, True, depth))
            init, test, update = parts
            ended = yield from self.powershell(init, guard, depth)
            if ended:
                return ended
            start = re.fullmatch(r"(?i)\s*(?:\[int\]\s*)?(\$\w+)\s*=(?!=)[^=]+", init)
            if start and self.names.get(start[1].casefold()) != 0:
                start = None
            bound = start and re.fullmatch(r"(?i)\s*" + re.escape(start[1]) + r"\s*-lt(?![a-z])\s*(.+?)\s*", test)
            if bound and update.strip().casefold() in (start[1].casefold() + "++", "++" + start[1].casefold()):
                count = _value(bound[1], ".ps1", self)
                if type(count) is int and (self.ps_decode_loop(start[1], count, body, guard)
                                           or self.ps_emitting_loop(start[1], count, body, guard)):
                    return
            elif bound and re.fullmatch(r"(?i)\s*" + re.escape(start[1]) + r"\s*\+=\s*2\s*", update):
                if self.ps_hex_loop(start[1], _value(bound[1], ".ps1", self), body, guard):
                    return
        else:
            test, update = _group((head[5:] if word == "while" else re.sub(r"(?i)^\s*(?:while|until)\s*", "", tail)).lstrip(),
                                  "(", ")")[0], ""
        test = test.strip()
        # "while ($i -lt $n) { ...; $i++ }" is a counting loop in other words.
        if word == "while" and (bound := re.fullmatch(r"(?i)(\$\w+)\s*-lt(?![a-z])\s*(.+)", test)):
            counted = re.fullmatch(r"(?s)(.*?)[;\n]\s*(?:" + re.escape(bound[1]) + r"\s*\+\+|\+\+\s*" + re.escape(bound[1])
                                   + r")\s*;?\s*", _script_code(body, ".ps1"), re.I)
            if counted and self.names.get(bound[1].casefold()) == 0:
                count = _value(bound[2], ".ps1", self)
                if type(count) is int and self.ps_decode_loop(bound[1], count, counted[1], guard):
                    self.names[bound[1].casefold()] = count
                    return
        negate = word == "do" and tail.strip().casefold().startswith("until")
        held = None
        limit, endless = self.ps_rounds(test, body) if word != "for" or not test else (self.ps_loop_limit, False)
        condition, gone = test, None  # gone says how a round may have ended the script.
        for i in range(limit + 1):
            if test and (i or word != "do"):
                condition = yield from self.ps_asked(test, guard, depth)
                if left := self.ps_left_by:
                    if not left.startswith("maybe"):
                        return left
                    guard = True
            known = True if word == "do" and not i else self.ps_test(condition) if test else True if word == "for" else None
            self.ps_settle(self.ps_count(test, guard, False) if i or word != "do" else ())
            if negate and i and known is not None:
                known = not known
            if known and self.ps_nulls:  # Whether nothing that is followed sets what it waits for.
                before, held = held, [*map(id, self.names.values())]
                if i > 64 or before == held:
                    return "maybe break"
            if known is False:
                return gone
            if endless and i >= limit or not self.world.within(i < limit and self.ps_worth(i)) or not self.step(test):
                return "maybe break"
            with self.ps_again(guard or known is None or gone):
                ended = yield from self.powershell(body, guard or known is None or gone is not None, depth)
            if ended == "likely break":  # It tries the same again until it works.
                return None
            if ended in ("break", "maybe break"):  # What stands behind a loop without an end only runs once it was left.
                return ended if ended == "maybe break" and test.casefold() not in ("$true", "1") else None
            if ended in ("maybe exit", "maybe return", "maybe throw"):
                gone = gone or ended
            elif ended not in (None, "continue", "maybe continue"):
                return ended
            if update:
                yield from self.powershell(update, guard or known is None, depth)
            if known is None or guard or gone and (i > 255 or test.casefold() in ("$true", "1", "")):
                return gone

    def ps_worth(self, rounds):
        """Whether a loop that has run this often is still worth another round."""
        return True

    def ps_rounds(self, test, body):
        """How often to follow a loop, and whether it has no end by the look of it."""
        return self.ps_loop_limit, False

    def ps_literals(self, part, unknown_values=False, arrays=False, binary=False, numbers=False):
        """The statement with each value that can be told written in its place."""
        self.world.within(len(part) <= self.ps_size)
        part = part[:self.ps_size]
        reader = _Value(part, ".ps1", self)
        if not reader.complete:
            return "$unknown"
        found, between = self.names.get("$matches"), self.ps_between  # The values are only looked at, whether or not the step runs.
        pieces, done = [], 0
        while reader.at < len(reader.tokens):
            start, match = reader.at, reader.tokens[reader.at]
            token, before, written = match[0], part[max(0, match.start() - 1):match.start()], None
            if token == "@" and (name := re.compile(r"(?i)(?:(?:script|global|local|private):)?\w+").match(part, match.end())):
                table, behind = self.ps_names(name[0].casefold()).get("$" + name[0].casefold().rpartition(":")[2]), start + (4 if ":" in name[0] else 2)
                if name[0].casefold() == "args":  # What this function was given goes on, the names of parameters as such.
                    written = "$unknown" if None in self.arguments or isinstance(self.arguments, _Open) else " ".join(
                        arg if isinstance(arg, str) and re.fullmatch(r"-[A-Za-z]\w*", arg) else _ps_quote(str(arg)) if isinstance(arg, (str, int))
                        else "$unknown" for arg in self.arguments)
                    end, reader.at = name.end(), behind
                elif isinstance(table, _Table) and not table.known and not table:
                    written, end, reader.at = "$unknown", name.end(), behind
                elif isinstance(table, dict):
                    written = " ".join(f"-{key}:${str(value).lower()}" if type(value) is bool else
                                       f"-{key} " + _ps_quote(" ".join(map(str, value)) if isinstance(value, list)
                                                              else "$unknown" if value is None or isinstance(value, (tuple, _Unordered)) else str(value))
                                       for key, value in table.items())
                    end, reader.at = name.end(), behind
                elif arrays and isinstance(table, list) and table and all(isinstance(item, str) for item in table):
                    written, end, reader.at = " ".join(map(_ps_quote, table)), name.end(), behind
            if token.casefold() in ("http", "https") and not before.strip() and "$(" in (address := PS_BARE_ADDRESS.match(part, match.start()) or [""])[0]:
                try:  # Without quotes it reads the same as with them.
                    written, end = _ps_quote(str(_Value(f'"{address[0]}"', ".ps1", self).expression())), address.end()
                    while reader.at < len(reader.tokens) and reader.tokens[reader.at].start() < end:
                        reader.at += 1
                except (_Unknown, IndexError, TypeError, ValueError, OverflowError):
                    pass
            if written is None and (token[0] in "'\"$[" or token.startswith(("@'", '@"'))
                  or token == "(" and not re.match(r"[\w)\]@]", before) or arrays and token == "@"
                  or token.casefold() == "-join") and (
                    not re.match(r"[\w\\]", before)):
                reader.depth, reader.commas = 0, False
                try:
                    value = reader.expression()
                    end = reader.tokens[reader.at - 1].end()
                    plain = reader.at == start + 1 and token[0] in "'\"" and "$(" not in token and "`" not in token
                    if isinstance(value, (str, int)) and type(value) is not bool and not plain and part[end:end + 1] in ("", " ", "\t", "\n", "\r", ")", ",", ";"):
                        written = str(value) if numbers and type(value) is int and value >= 0 else _ps_quote(str(value))
                    elif arrays and (isinstance(value, list) and not isinstance(value, _Unordered) and all(isinstance(item, str) for item in value)
                                     or binary and isinstance(value, PS_SEQUENCE) and all(type(item) is int for item in value)):
                        if self.world.within(len(value) <= self.ps_size // 6):
                            written = ",".join(_ps_quote(str(item)) for item in value) or "$unknown"
                        else:
                            written = "$unknown"
                except (_Unknown, IndexError, TypeError, ValueError, OverflowError):
                    self.world.spend(16 * (reader.at - start))  # What was read for nothing counts as work too.
                    if token.startswith(("@'", '@"')) or unknown_values and token[0] in '$"':
                        end, written = match.end(), "$unknown"
                        while token[0] == "$" and (chain := re.compile(r"\.\w+(?=[(\[])|[(\[]").match(part, end)):
                            if chain[0] in "([":
                                inside, tail = _group(part[end:], chain[0], ")" if chain[0] == "(" else "]")
                                if not inside and tail == "":
                                    break
                                end = len(part) - len(tail)
                            else:
                                end = chain.end()
                        while reader.at < len(reader.tokens) and reader.tokens[reader.at].start() < end:
                            reader.at += 1
                        pieces += part[done:match.start()], written
                        done = end
                        reader.at = max(reader.at, start + 1)
                        continue
            if written is None:
                reader.at = start + 1
                continue
            pieces += part[done:match.start()], written
            done = end
        self.ps_between = between
        if self.names.get("$matches") is not found:
            self.names["$matches"] = found
        return self.ps_expand("".join(pieces) + part[done:])

    @staticmethod
    def called_on(text):
        """The variable or the group that a text ends with, on which a method is called: "if (($a)" gives "($a)"."""
        if text.endswith(")"):
            text = text if len(text) < 2000 else text[-2000:]
            ends = _group_ends(_script_code(text, ".ps1", mask_strings=True), "(", ")")
            start = next((at for at, end in ends.items() if end == len(text)), 0)
            return text if re.search(r"[\w@$]$", text[:start]) else text[start:]
        variable = re.search(r"(?<![\w.)\]])\$\{?[\w:.]+\}?$", text)
        return variable[0] if variable else text

    def ps_call(self, part, guard):
        """The start that a method call makes, as (command, doubtful, folder). None when the statement calls none."""
        masked = _script_code(part, ".ps1", mask_strings=True)
        call = PS_METHOD.search(masked)
        if not call:
            return None
        method, owner = (call[1] or call[2]).casefold(), masked[:call.start()].rstrip()
        inside, _ = _group(part[call.end():], "(", ")")
        caller = None
        if call[2]:
            if not re.fullmatch(r"\[(?:system\.)?diagnostics\.process\]", owner, re.I):
                return None
        else:
            caller = self.ps_assigned(self.called_on(part[:call.start()].rstrip()))
            expected = {"run": "wscript.shell", "exec": "wscript.shell", "shellexecute": "shell.application",
                        "create": "win32-process", "start": "diagnostics.process"}[method]
            if caller is not None and caller != (expected,):
                return None
            if caller is None and not owner.startswith(("$", "(")):
                return None
            guard = guard or caller is None or PS_MAYBE_ASKED.search(owner) is not None
        info = None  # A ProcessStartInfo object whose fields were set before.
        if method == "start":
            name = inside.strip() if call[2] else (re.search(r"\$[\w.]+$", owner) or [""])[0]
            keys = (f"{name}.startinfo.filename", f"{name}.filename") if name.startswith("$") else ()
            info = next((key.casefold()[:-9] for key in keys if key.casefold() in self.names), None)
            if info is None and not call[2]:
                return _unknown_start(part), True, self.cwd
        if info is None:
            values = _call_values(part[call.end():], ".ps1", self)
        else:
            values = [self.names.get(info + ".filename"), self.names.get(info + ".arguments", "")]
        if values[:1] in ([], [""]):
            return _unknown_start(part), True, self.cwd
        if not isinstance(values[0], str):
            return _unknown_start(part), True, self.cwd
        if method in ("start", "shellexecute") and len(values) > 1 and not isinstance(values[1], str):
            return _unknown_start(part), True, self.cwd
        command = re.sub(r"%[\w()]+%", lambda m: self.expand(m[0]), _method_command(method, values))
        folder = self.cwd
        if info and info + ".workingdirectory" in self.names:
            value = self.names[info + ".workingdirectory"]
            folder = shell_path(value, folder) if isinstance(value, str) and value else folder if value == "" else None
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

    def ps_registry_location(self, path, guard, push, pop):
        """Follow Set-Location into the registry, where the file location stays as it was. True when this was such a step."""
        if pop:
            if not self.ps_keys:
                return False
            self.ps_key, self.ps_keys = self.ps_keys[-1], self.ps_keys[:-1]
            return True
        inside = self.ps_key and not re.match(r"[a-z]+:|[\\/$]", path, re.I)
        if not (PS_REGISTRY_PATH.match(path) or inside):
            self.ps_key = None
            return False
        if push:
            self.ps_keys = (*self.ps_keys, self.ps_key)[-MAX_NESTING:]
        self.ps_key = None if guard else ntpath.normpath(ntpath.join(self.ps_key, path) if inside else path)
        return True

    def ps_in_key(self, part, start):
        """The statement with the current key written where it says "." for it."""
        def key(match):
            return _ps_quote(self.ps_key + (match[2] or ""))

        rest = re.sub(r"""(?<=\s)(["']?)\.(\\[^\s'"]*)?\1(?=\s|$)""", key, part[start:], count=1)
        return part[:start] + rest

    def ps_output(self, text):
        text = re.sub(r"^(?:write-output|echo|write)\s+(?:-inputobject\s+)?", "", text, flags=re.I)
        value = self.ps_lines(_value(text, ".ps1", self) if text else None)
        return value if isinstance(value, str) else None

    def ps_lines(self, value):
        """A list of texts and numbers as the file cmdlets write it: one to a line. Anything else stays as it is."""
        if not isinstance(value, list) or not all(isinstance(item, (str, int)) for item in value):
            return value
        fits = self.world.spend(len(value)) and self.world.within(sum(len(str(item)) + 2 for item in value) <= self.ps_size)
        return "\r\n".join(map(str, value)) if fits else None

    def ps_content(self, text):
        """Read the text or bytes of a known file."""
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
        position, options, switches, unknown = _ps_parameters(self.ps_literals(rest), ("path", "literalpath", "encoding"),
                                                              ("raw", "asbytestream"))
        path = options.get("literalpath", options.get("path", position[0] if position else ""))
        if unknown or not path or path == "$unknown":
            return None
        data = self.ps_read(path)
        if data is None:
            return None
        codec = options.get("encoding", "").casefold()
        if (codec == "byte" or "asbytestream" in switches) and not piped:
            return bytearray(data)
        if codec and codec not in PS_TEXT_ENCODINGS:
            return None
        text = _ps_text(data, PS_TEXT_ENCODINGS[codec][0] if codec else self.ps_default_encoding)
        if "raw" in switches:
            return text + ("\r\n" if piped else "")
        lines = text.splitlines()
        if piped:
            return "\r\n".join(lines) + ("\r\n" if lines else "")
        return lines[0] if len(lines) == 1 else lines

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
            return next((item for key, item in value.items() if str(key).casefold() == "commandline" and isinstance(item, str)), "$unknown")
        if wmi and isinstance(value, list):
            return value[0] if value and isinstance(value[0], str) else "$unknown"
        return argument if wmi else "$unknown"

    def ps_names(self, name):
        if name.lstrip("$").startswith(("script:", "global:", "env:")) and isinstance(self.names, ChainMap):
            return self.names.maps[-1]
        if name.lstrip("$").startswith("local:") and isinstance(self.names, ChainMap):
            return self.names.maps[0]
        return self.names

    def ps_splat(self, name):
        """What @name hands on to a command: a table, a list, or None when that is not known."""
        name = name.casefold()
        if name == "args":
            return None if None in self.arguments or isinstance(self.arguments, _Open) else list(self.arguments)
        table = self.ps_names(name).get("$" + name.rpartition(":")[2])
        return None if isinstance(table, _Table) and not table.known and not table else table

    def ps_block_splat(self, part, splat):
        """A command that runs a block, with the table that holds the block written out: "Invoke-Command @i"."""
        table, name = self.ps_splat(splat[1]), "$" + splat[1]
        keys = list(table) if isinstance(table, _Table) and table.known else []
        if not any(isinstance(value, tuple) and value[0] == "scriptblock" for value in keys and table.values()) or not all(
                isinstance(key, str) and re.fullmatch(r"(?i)(?!comp|cn|sess|host|vm|cont|conn)\w+", key) for key in keys):
            return part  # On another computer nobody can tell whether it runs, and the step that connects to it is shown.
        given = [f"-{key} {{{value[1]}}}" if isinstance(value := table[key], tuple) and value[0] == "scriptblock" else
                 f"-{key}" if value is True else f"-{key}:$false" if value is False else
                 f"-{key} {_ps_quote(value)}" if type(value) is str and len(value) < 1000 else f"-{key} {name}.{key}" for key in keys]
        return part[:splat.start(1) - 1] + " ".join(given) + part[splat.end(1):]

    @contextmanager
    def ps_scope(self, local):
        names, functions, arguments = self.names, self.functions, self.arguments
        if local:
            self.names = names.new_child() if isinstance(names, ChainMap) else ChainMap({}, names)
            self.functions = functions.copy()
        try:
            yield
        finally:
            self.names, self.functions, self.arguments = names, functions, arguments

    @contextmanager
    def ps_new_shell(self):
        """Another PowerShell has the aliases of Windows again, none that the script made or changed, and no function in place of a command.
        A name that is no command there can only be a function that the script handed on."""
        names, functions, arguments, meanings = self.names, self.functions, self.arguments, self.ps_meanings
        self.names = {key: value for key, value in names.items() if not (isinstance(key, tuple) and {"$alias", "$gone"} & {*key[:2]})}
        self.functions = {name: body for name, body in functions.items() if not (
            name in PS_ALIASES or name in self.ps_windows_aliases or name in self.ps_cmdlets or self.ps_named(name))}
        self.ps_meanings = {}
        try:
            yield
        finally:
            self.names, self.functions, self.arguments, self.ps_meanings = names, functions, arguments, meanings

    @contextmanager
    def ps_job_scope(self):
        names, functions, arguments, meanings = self.names, self.functions, self.arguments, self.ps_meanings
        self.names, self.functions, self.arguments, self.ps_meanings = {}, {}, (), {}
        try:
            for key, value in names.items():
                if isinstance(key, str):
                    if key.startswith("$env:"):
                        self.names[key] = value
                    elif isinstance(value, (str, int)):
                        self.names["$using:" + key[1:]] = value
            yield
        finally:
            self.names, self.functions, self.arguments = names, functions, arguments

    def ps_test(self, text, depth=0):
        """Whether a condition holds. None when that cannot be told."""
        testing, self.ps_testing = self.ps_testing, True  # A variable that nothing set is $null in it.
        self.ps_nulls = self.ps_nulls and depth > 0
        try:
            known = self.ps_tested(text, depth)
            return known if known or depth or not self.ps_nulls else None  # What it would skip is still worth to show.
        finally:
            self.ps_testing = testing

    def ps_tested(self, text, depth):
        if not self.world.within(depth <= MAX_NESTING):
            return None
        text = text.strip()
        # -and and -or rank alike and are read from the left.
        depth_at, cuts = 0, []
        for found in re.finditer(r"(?i)[(\[{]|[)\]}]|(?<=[\s)])-(and|or)(?=[\s(!$])", _script_code(text, ".ps1", mask_strings=True)):
            if not found[1]:
                depth_at += 1 if found[0] in "([{" else -1
            elif not depth_at:
                cuts.append(found)
        if cuts:
            if self.ps_counts(text):  # Whether the other side sees the new number is not followed.
                return None
            last = cuts[-1]
            left, decides = self.ps_test(text[:last.start()], depth + 1), last[1].casefold() == "or"
            if left is decides:  # One side settles it, and the other is not looked at.
                return decides
            right = self.ps_test(text[last.end():], depth + 1)
            if decides and left is None and PS_MATCHING.search(text):
                self.ps_matched(None)
            if right is decides:
                return decides
            return None if None in (left, right) else not decides
        if match := re.match(r"(-not\b|!)\s*(.+)", text, re.I | re.S):
            compared = PS_COMPARES.search(_ps_shallow(match[2]))  # "!" binds before that.
            result = self.ps_test(match[2][:compared.start()] if compared else match[2], depth + 1)
            if result is None or not compared:
                return None if result is None else not result
            text = ("$false " if result else "$true ") + match[2][compared.start():]
        if text.startswith("("):
            body, tail = _group(text, "(", ")")
            if body and not tail.strip():
                return self.ps_test(body, depth + 1)
        if (match := re.fullmatch(r"(?is)(.+?)\s-ne\s+(\$\w+)", text)) and self.ps_never_set(match[2]):
            left = _value(match[1], ".ps1", self)  # "until the next one is nothing".
            if isinstance(left, (str, int)):
                return left != ""
        value = _value(f"({text})" if "," in text else text, ".ps1", self)
        if value is None and PS_MATCHING.search(text):
            self.ps_matched(None)
        value = value[0] if isinstance(value, PS_SEQUENCE) and len(value) == 1 else value
        if isinstance(value, PS_SEQUENCE) and getattr(value, "known", True) or isinstance(value, (str, int)) and not isinstance(value, (_Drawn, _MaybeText)):
            return bool(value)
        if isinstance(value, (_Table, tuple)):
            return None if getattr(value, "maybe", False) else True
        return self.condition(self.ps_expand(text))

    def ps_is_null(self, name, names):
        """Whether a condition names a variable that nothing gave a value so far, which is $null then."""
        key = "$" + name.split(":")[-1]
        if not self.ps_testing or self.ps_code is None or self.ps_unread or key in names or key[1:] in PS_AUTOMATIC:
            return False
        if self.ps_declared is None:  # What gets its value in ways that are not followed.
            masked = _script_code(self.ps_code, ".ps1", mask_strings=True)
            self.ps_declared = {found.casefold() for found in PS_GIVEN.findall(self.ps_code)}
            for match in self.world.limit(re.finditer(r"(?i)(?:\bparam|\b(?:function|filter)\s+[\w:-]+)\s*(?=\()", masked), MAX_MENTIONS):
                self.ps_declared |= {found.casefold() for found in re.findall(r"\$(\w+)", _group(self.ps_code[match.end():], "(", ")")[0])}
        self.ps_nulls = self.ps_nulls or key[1:] not in self.ps_declared
        return key[1:] not in self.ps_declared

    def ps_never_set(self, name):
        """Whether nothing in the script gives this variable a value, so that it is $null."""
        return False

    def ps_items(self, text):
        word, *tail = text.split(None, 1)
        if word.casefold() not in ("get-item", "gi", "get-childitem", "gci", "ls"):
            return None
        rest = tail[0] if tail else ""
        pattern = "*"
        if given := re.search(r"""(?i)(?<!\S)-filter\s+('[^']*'|"[^"]*"|[^\s'"]+)""", rest):
            pattern, rest = _ps_value(given[1]), rest[:given.start()] + rest[given.end():]
        tokens = PS_TOKEN.findall(rest)
        flags = {token.casefold() for token in tokens if token.startswith("-")}
        paths = [_ps_value(token) for token in tokens if not token.startswith("-")]
        if flags - {"-path", "-literalpath", "-force", "-file", "-directory"}:
            return None
        listing = word.casefold() in ("get-childitem", "gci", "ls")
        matches = []
        for path in self.world.limit(paths or (["."] if listing else []), MAX_MENTIONS):
            if listing and self.exists(path, directory=True) is True:
                matches.append(self.glob(ntpath.join(path, pattern), directories="-file" not in flags))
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
        if text.strip().startswith(("(", "@(")):
            return self.ps_task_action(_group(text.strip().lstrip("@"), "(", ")")[0], depth + 1)
        value = self.names.get(text.casefold())
        return value if isinstance(value, tuple) and value[0] == "task-action" else None

    def powershell(self, code, doubtful=False, depth=0):
        outer = self.ps_doubted
        if outer is None and doubtful:
            self.ps_doubted = {}
        touched, gave, self.ps_gave = self.ps_touched, self.ps_gave, False
        silent = self.ps_silences(code)
        results, outputs = self.ps_results, self.ps_outputs()
        steps = self.ps_statements(code, doubtful, depth, silent, outputs)
        try:
            while True:
                try:
                    command, unsure, folder = next(steps)
                except StopIteration as done:
                    ended = done.value
                    break
                yield command, unsure or self.ps_touched, folder
        finally:
            steps.close()
            silent(None)
            outputs(None)
            if results is not None:
                results.said += 1
            self.ps_touched, self.ps_gave = touched or self.ps_gave, gave or self.ps_gave
            if outer is None:
                self.ps_end_doubt()
        if not depth:
            yield from self.ps_uncalled(ended)
        return ended

    def ps_silences(self, code):
        """What is told of each statement of this code when it begins, and None at the end."""
        return lambda part, before="": None

    def ps_dotted(self, part):
        """The file that ". file" runs, as far as it is known."""
        file = re.match(r"""\.\s+('[^']*'|"[^"]*"|[^\s'"()]+)(?=\s|$)""", part)
        return _value(file[1], ".ps1", self) if file and file[1][0] in "$'\"" else file and file[1]

    def ps_open_names(self):
        """Code that is not known ran in this scope: each variable can hold another value by now. It keeps the old one, and steps
        that use it, or what is made from it, count as something that may happen."""
        self.ps_unread = self.ps_opened = True
        self.ps_unsettle()
        self.ps_forget_loose()
        for key in [key for key in self.names if isinstance(key, str) and re.match(r"\$(?!ps_)", key) and key[1:] not in PS_AUTOMATIC]:
            self.names["$open", key.partition(".")[0]] = True

    def ps_touches(self, text):
        """Whether a statement, apart from its blocks, uses a variable that unknown code may have changed."""
        if not self.ps_opened:
            return False
        outer, start = _ps_outer(text), 0
        shown = ""
        for block in re.finditer(r"(?<![@$])\{[^{}]*\}", outer):  # The insides are blank there.
            shown, start = shown + text[start:block.start()], block.end()
        shown = re.sub(PS_HERE + r"|'[^']*(?:''[^']*)*'", lambda quoted: quoted[0] if '"' in quoted[0][:2] else "''", shown + text[start:], flags=re.S)
        if (assignment := PS_ASSIGN.fullmatch(shown)) and assignment[4] == "=" and not assignment[3] and not re.search(r"\w\.", assignment[2]):
            shown = assignment[5]
        elif (several := PS_SEVERAL.fullmatch(shown)) and "[" not in several[1]:
            shown = several[2]
        shown = re.sub(r"(?i)^(\s*foreach\s*\(\s*(?:\[[\w.\[\]]+\]\s*)?)\$\w+(?=\s+in\b)", r"\1", shown)
        return any(self.names.get(("$open", "$" + name.casefold())) for name in
                   re.findall(r"(?i)(?:\$\{?|(?<!\S)@)(?:(?:script|global|local|using):)?((?:env:)?\w+)", shown))

    def ps_mark_open(self, *keys):
        """What these variables get comes from this statement."""
        if self.ps_opened:
            self.names.update({("$open", key): self.ps_touched for key in keys})

    def ps_uncalled(self, ended):
        """What functions and classes do that nothing was seen to call."""
        for name, (body, called, params) in {id(entry): (name, entry) for name, entry in self.functions.items()}.values():
            # A script that ends early never gets to its other functions. A class can be used in ways that are not followed.
            if called or ended and not ended.startswith(("maybe", "likely")) and not name.startswith("["):
                continue
            with self.ps_scope(True), self.world.forecasting(True):
                # Parameters take their defaults. The others, switches too, are not known.
                before = dict(self.names)
                if params.startswith("("):
                    self.ps_bind(_group(params, "(", ")")[0], ())
                else:
                    body = self.ps_params(body, ())
                for key, value in self.names.items():
                    if value is False and before.get(key) is not False:
                        self.names[key] = None
                yield from self.powershell(body, True, 1)

    def ps_quiet(self):
        """Whether an expression is only looked at, so that reading must not move a stream on."""
        return False

    ps_size = MAX_SCRIPT  # The longest text or array that is kept.
    ps_depth_limit = MAX_SHELLS * 2  # Blocks and scripts inside each other.

    def ps_unsure(self, guard, touched, uncertainty=()):
        """Whether a statement may not run. What it reports is also unsure when it uses what unknown code may have changed."""
        guard = guard or bool(uncertainty)
        self.ps_guard = guard or self.doubtful or touched
        return guard

    def ps_set_function(self, part, made, guard):
        """A function that the script writes to its drive, as in "Set-Item function:f {...}" or "$function:f = {...}"."""
        given, name = part[made.end():], (made[1] or made[2]).casefold()
        value = ("scriptblock", _group(given, "{", "}")[0]) if given[0] == "{" else self.ps_assigned(given)
        value = ("scriptblock", value) if isinstance(value, str) else value
        old = self.functions.pop(name, ("",))[0]
        if isinstance(value, tuple) and value[0] == "scriptblock":
            if guard:
                self.names["$ps_maybe"] = None
            self.functions[name] = [f"if ($ps_maybe) {{{value[1]}}} else {{{old}}}" if guard else value[1], False, ""]

    def ps_store_several(self, several, pipes, guard, doubtful, depth):
        """Several variables at once: "$a, $b = 1, 2" and "$s[$i], $s[$j] = $s[$j], $s[$i]"."""
        given = None if pipes else self.ps_assigned(several[2])
        keys = [key.strip() for key in _commas(several[1], ".ps1")]
        fits = given if type(given) is list else [given] if isinstance(given, (str, int)) else None
        if fits is not None:  # The last one takes what is left, and what is left over gets nothing.
            fits = [*fits, *[""] * (len(keys) - len(fits))]
            fits[len(keys) - 1:] = [fits[-1] if len(fits) == len(keys) else fits[len(keys) - 1:]]
        for at, key in enumerate(keys):
            self.ps_store(PS_ASSIGN.fullmatch(key + "="), fits[at] if fits else None, guard, doubtful)
        if given is None:  # What gives the values can be a loop or a block with steps of its own.
            with self.ps_result():
                yield from self.powershell(several[2], guard, depth + 1)

    def ps_sets(self, word, part, guard, touched, pipe_value):
        """Set-Variable and Set-Alias, and those that make a new one. True when the statement was one."""
        if word in ("set-variable", "sv", "set", "new-variable", "nv"):
            args, opts, switches, unknown = _ps_parameters(self.ps_literals(part[len(word):], unknown_values=True),
                                                           ("name", "value", "scope", "description", "option"),
                                                           ("force", "passthru"))
            name = opts["name"] if "name" in opts else args.pop(0) if args else ""
            value = opts["value"] if "value" in opts else args[0] if args else pipe_value
            if re.fullmatch(r"\w+", name) and "whatif" not in switches:
                scope = opts.get("scope", "").casefold()
                names = self.ps_names(scope + ":") if scope else self.names
                if scope.isdigit() and scope != "0" and isinstance(names, ChainMap):  # Of the function that called this one.
                    for names in names.maps:
                        names["$" + name.casefold()] = None
                    return True
                value = None if guard or unknown or value == "$unknown" else value
                value = self.ps_given(part[len(word):], value) if not guard else value
                key, own = "$" + name.casefold(), names.maps[0] if isinstance(names, ChainMap) else names
                kept, option = own.get(("$fixed", key)), opts.get("option", "").casefold()
                force = self.ps_forced("force" in switches, part)
                if kept == "constant" or kept and force is False or word in ("new-variable", "nv") and key in own and force is False:
                    return True  # It is an error, and the variable stays as it is.
                value = None if kept and force is None else value
                if fixed := next((kind for kind in ("constant", "readonly") if kind in option), None):
                    own[("$fixed", key)] = "maybe" if guard else fixed
                names[key] = self.ps_typed(names, key, value)
                if self.ps_opened:
                    names["$open", key] = touched
            return True
        if word in ("set-item", "si", "new-item", "ni") and "alias:" in part.casefold():
            args, opts, switches, _ = _ps_parameters(self.ps_literals(part[len(word):], unknown_values=True),
                                                     ("path", "literalpath", "name", "value", "itemtype", "options"), ("force", "passthru"))
            place = opts.get("path") or opts.get("literalpath") or (args.pop(0) if args else "")
            if made := re.fullmatch(r"(?i)alias:[\\/]?([\w%-]*)", str(place)):
                name = made[1] or opts.get("name", "")
                if name and "whatif" not in switches:
                    self.ps_make_alias(name, opts["value"] if "value" in opts else args[0] if args else "$unknown", guard)
                return True
        if word == "remove-alias":
            for name in _ps_parameters(self.ps_literals(part[len(word):]), ("name", "scope"), ("force",))[0]:
                self.ps_unmake_alias(name, guard)
            return True
        if word in ("new-alias", "set-alias"):
            args, opts, switches, unknown = _ps_parameters(self.ps_literals(part[len(word):], unknown_values=True),
                                                           ("name", "value", "scope", "description", "option"),
                                                           ("force", "passthru"), (("options", "option"),))
            name = opts["name"] if "name" in opts else args.pop(0) if args else ""
            target = opts["value"] if "value" in opts else args[0] if args else "$unknown"
            # Windows refuses a change with a word too many, an option without its value and the like. Then the alias keeps what it stood for.
            exact = not unknown and len(args) == ("value" not in opts) and PS_ALIAS_CHANGE.fullmatch(part) is not None
            scope = opts.get("scope", "").casefold()
            if re.fullmatch(r"[\w%-]+", name) and "whatif" not in switches:
                options = set(re.split(r"[\s,]+", str(opts.get("option", "none")).casefold().strip()))
                old = "own" if ("$alias", name.casefold()) in self.names else "Windows" if self.ps_first_meaning(name.casefold()) else ""
                # Windows PowerShell 5.1 gives nearly all of its aliases the option AllScope, and refuses a change that leaves
                # it out: "The AllScope option cannot be removed from the alias 'cat'". PowerShell 7 allows it, so then both meanings count.
                plain = exact and not scope and word == "set-alias" and options <= {"none", "allscope"} and (
                    old == "own" and name.casefold() in self.ps_free_aliases and options == {"none"} or
                    old == "Windows" and "allscope" in options and self.ps_forced("force" in switches, part) is True)
                self.ps_make_alias(name, target, guard or unknown, self.ps_names(scope + ":") if scope in ("global", "script", "local", "private") else None,
                                   plain)
                if not plain:  # Any other change can have made it one that Windows does not let go.
                    free = not old and options == {"none"} and exact and not (guard or scope or self.ps_level)
                    self.ps_free_aliases = self.ps_free_aliases - {name.casefold()} | ({name.casefold()} if free else set())
            elif "$" in name:  # It can be any alias.
                self.ps_unsettle()
            return True
        return False

    def ps_hands_on(self, word, part, assignment, piped, pipe_value, pipe_assignment, pipes):
        """A command that only gives a value: that value, the assignment that a later stage of the pipeline goes by, and the one that
        takes the value now. None for any other command."""
        if word in PS_CHANCE or word == "select-string":
            value = None if word == "select-string" else self.ps_random(part[len(word):], pipe_value) if word == "get-random" else self.ps_assigned(word)
            return value, pipe_assignment or assignment, pipe_assignment or assignment
        if word == "new-object" and (pipes or self.ps_results is not None) and (value := self.ps_assigned(part)) is not None:
            return value, None, pipe_assignment
        if word in ("write-output", "echo", "write"):
            return self.ps_assigned(re.sub(r"^\s*-inputobject\s+", "", part[len(word):].lstrip(), flags=re.I)), None, None
        if word in ("get-content", "gc"):
            return self.ps_content(part), assignment, None
        if pipe_value is not None and (made := self.ps_stage(word, part, pipe_value)) is not None:
            return made[0], pipe_assignment, pipe_assignment
        if word in ("convertto-securestring", "convertfrom-json") and isinstance(pipe_value, str):
            value = self.ps_json(pipe_value) if word == "convertfrom-json" else self.ps_secure(_ps_quote(pipe_value) + part[len(word):])
            return value, pipe_assignment, pipe_assignment
        if word == "out-string" and piped and not part[len(word):].strip():
            rows, value = pipe_value if isinstance(pipe_value, list) else [pipe_value], None
            if all(isinstance(row, str) for row in rows):
                size = sum(map(len, rows)) + 2 * len(rows)
                value = "".join(row + "\r\n" for row in rows) if self.world.within(size <= self.ps_size) else None
            return value, pipe_assignment, pipe_assignment
        return None

    def ps_fetches(self, word, part, guard):
        """The commands that ask the web, unpack an archive or compile code. True when the statement was one."""
        if word in ("invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "expand-archive"):
            parameters = {
                "start-bitstransfer": ("source", "destination", "description", "displayname", "priority", "credential",
                                       "proxyusage", "proxylist", "proxycredential", "transferpolicy", "transfertype"),
                "expand-archive": ("path", "literalpath", "destinationpath"),
            }.get(word, PS_WEB_PARAMETERS)
            args, opts, switches, unknown = _ps_parameters(self.ps_literals(part[len(word):], unknown_values=True), parameters,
                                                           PS_WEB_SWITCHES)
            if "whatif" not in switches:
                first, second = (args + [None, None])[:2]
                if word == "expand-archive":
                    origin = opts.get("literalpath", opts.get("path", first))
                    destination = opts.get("destinationpath", second)
                    if destination is None and isinstance(origin, str) and origin != "$unknown":
                        destination = ntpath.splitext(ntpath.basename(origin))[0]
                    self.ps_archive(origin, destination, "force" in switches, guard or unknown)
                elif word == "start-bitstransfer":
                    source, target = opts.get("source", first), opts.get("destination", second)
                    transfer = opts.get("transfertype", "download").casefold()
                    if transfer == "download":
                        self.ps_request(source, target, guard or unknown)
                    elif transfer in ("upload", "uploadreply"):
                        self.ps_request(target, None, guard or unknown)
                else:
                    self.ps_request(opts.get("uri", first), opts.get("outfile"), guard or unknown)
            return True
        if word == "add-type":
            args, options, _, unknown = _ps_parameters(self.ps_literals(part[len(word):], unknown_values=True),
                                                       ("typedefinition", "memberdefinition", "name", "namespace",
                                                        "referencedassemblies", "language", "outputassembly", "path"),
                                                       ("passthru", "ignorewarnings"))
            value = options.get("typedefinition", options.get("memberdefinition", args[0] if args else None))
            if isinstance(value, str) and value != "$unknown":
                self.world.observation("add-type-source", value, guard or unknown)
            if "outputassembly" in options:
                self.write_file(options["outputassembly"], (None,), True)
            return True
        return False

    def ps_waits_or_moves(self, word, part, guard, piped):
        """Wait-Job and Set-Location with their like. True when the statement was one."""
        if word in ("wait-job", "receive-job"):
            position, options, switches, unknown = _ps_parameters(part[len(word):], ("job", "name", "timeout"),
                                                                  ("any", "force", "keep", "wait"))
            if not (guard or unknown or "any" in switches or "timeout" in options) and (word == "wait-job" or "wait" in switches):
                query = options.get("job", position[0] if position else piped)
                self.world.wait_for_jobs(f'-name {options["name"].casefold()}' if "name" in options else query.casefold())
            return True
        if word in ("set-location", "sl", "cd", "chdir", "push-location", "pushd", "pop-location", "popd"):
            positional, options, _, unknown = _ps_parameters(
                self.ps_literals(part[len(word):]), ("path", "literalpath", "stackname"),
                ("passthru",), (("lp", "literalpath"), ("pspath", "literalpath")))
            value = options.get("literalpath", options.get("path", positional[0] if positional else "$unknown"))
            if unknown or "stackname" in options:
                value = "$unknown"
            push, pop = word in ("push-location", "pushd"), word in ("pop-location", "popd")
            if not self.ps_registry_location(value, guard, push, pop):
                self.location(value, guard, push=push, pop=pop)
            return True
        return False

    def ps_task_text(self, part, piped):
        """Register-ScheduledTask with its action or its XML written out."""
        value = self.ps_task_action(_ps_task_input(part) or piped)
        if value is None and (splat := re.search(r"(?<!\S)@((?:\w+:)?\w+)", part)):
            table = self.ps_splat(splat[1])
            value = table.get("action") if isinstance(table, dict) else None
        if xml := re.search(r"(?i)(?<!\S)-xml\s+(?=\()", _script_code(part, ".ps1", mask_strings=True)):
            _, tail = _group(part[xml.end():], "(", ")")
            end = len(part) - len(tail)
            operand = part[xml.end():end]
            text = self.ps_content(operand) or _value(operand, ".ps1", self)
            part = part[:xml.end()] + _ps_quote(text if isinstance(text, str) else "$unknown") + tail
        part = self.ps_literals(part).replace(" -action '$unknown'", "")
        if value:
            options = " ".join(f"-{key} {_ps_quote(value[1][key])}" for key in ("execute", "argument", "workingdirectory")
                               if key in value[1])
            part += " -Action (New-ScheduledTaskAction " + options + " )"
        return "powershell " + part

    def ps_file_command(self, word, part, guard, piped, pipe_value):
        """A command that writes, copies, moves or deletes files."""
        verb = PS_FILES[word]
        writes_text = verb in ("write", "append", "output")
        rest = part[len(word):]
        binary = writes_text and bool(re.search(r"(?i)-(?:enc\w*(?:\s+|:)['\"]?byte\b|asbytestream\b)", rest))
        content = None
        # Bytes held in a variable are passed as they are: written out as text they could pass the length limit.
        if binary and (given := re.search(r"(?i)-value\s+(\$\w+)(?![\w.\[])", rest)):
            held = self.names.get(given[1].casefold())
            if isinstance(held, (bytes, bytearray)):
                content, rest = held, rest[:given.start()] + rest[given.end():]
        operands = self.ps_literals(rest, unknown_values=writes_text, arrays=True, binary=binary)
        if piped and writes_text:
            content = pipe_value if pipe_value is not None else self.ps_output(piped)
            content = content if binary else self.ps_lines(content)
        items = self.ps_items(piped) if piped and content is None else None
        if items is None:
            if not self.ps_item(verb, operands, guard, content=content) and piped:
                self.world.doubt_paths(map(_ps_value, PS_TOKEN.findall(piped)[1:]), self.cwd)
        else:
            for item in self.world.limit(items, MAX_MENTIONS):
                self.ps_item(verb, operands, guard, item)

    def ps_job(self, word, head, body, tail, assignment, guard, depth):
        """Start-Job with its block, which has variables and a folder of its own."""
        given = re.sub(r"(?i)(?<!\S)-scr\w*\s*$", "", head[len(word):])  # The block stands after it.
        args, rest = self.ps_argument_list(given + " " + tail)
        _, options, _, _ = _ps_parameters(self.ps_literals(rest, arrays=True), ("name", "scriptblock"), (), arrays=True)
        identity = (assignment[2].casefold() if assignment else None, f'-name {options["name"].casefold()}'
                    if "name" in options else None)
        folder, locations = self.cwd, self.locations.copy()
        with self.ps_job_scope(), self.world.background_job(identity):
            try:
                body = self.ps_params(body, args)
                yield from self.powershell(body, guard, depth + 1)
            finally:
                self.cwd, self.locations = folder, locations

    def ps_command_block(self, word, part, head, body, tail, guard, depth):
        """Invoke-Command with its block, here or on other computers."""
        given = re.sub(r"(?i)(?<!\S)-scr\w*\s*$", "", head[len(word):])  # The block stands after it.
        args, rest = self.ps_argument_list(given + " " + tail)
        _, options, switches, unknown = _ps_parameters(self.ps_literals(rest, arrays=True), (
            "scriptblock", "inputobject", "computername", "session", "filepath", "credential", "configurationname"), ("asjob", "nolocalscope"), arrays=True)
        if {"computername", "session"} & options.keys():
            yield _unknown_start(part), True, self.cwd
            with self.ps_job_scope(), self.world.forecasting(True):  # What it does there starts nothing on this computer.
                for _ in self.powershell(self.ps_params(body, args), True, depth + 1):
                    pass
        else:
            with self.ps_scope("nolocalscope" not in switches):
                body = self.ps_params(body, args)
                yield from self.powershell(body, guard or unknown or "asjob" in switches, depth + 1)

    def ps_loop_items(self, loop, body):
        """What "foreach ($x in ...)" goes over, and whether that is known."""
        items = self.ps_assigned(f"({loop[2]})" if "|" in loop[2] else loop[2])
        if items is None:
            items = self.ps_items(loop[2].strip())
        maybe = getattr(items, "maybe", False)
        items = [items] if isinstance(items, (str, int)) or maybe and isinstance(items, _Table) else items
        certain = isinstance(items, PS_SEQUENCE) and not maybe
        rounds, simple = items if certain or maybe else [None], body.strip()
        if rounds and PS_START.match(simple) and not re.search(r"[;|&\n]|" + re.escape(loop[1]) + r"\b", simple, re.I):
            target, _ = _ps_start(self.ps_literals(simple))
            program = split_command_line(target)[0]
            if program.casefold().endswith(".exe") and _stem(program) not in MODELED_TOOLS:
                rounds = rounds[:1]  # Every round starts the same executable.
        return rounds, certain

    def ps_all_at_once(self, rounds, body):
        """The block of ForEach-Object as it was read, and what it makes of all items at once when it only calculates. Otherwise None."""
        if re.fullmatch(r"\s*\d{1,9}\s*", body) and self.world.spend(len(rounds) * 8):  # An empty buffer: 0..65535 | % {0}
            return body, [int(body)] * len(rounds)
        if len(rounds) < 2:
            return body, None
        body = self.ps_inline(body)
        mapping = self.ps_map(body, r"\$(?:_|psitem)\b", "", len(rounds))
        result = mapping and self.ps_mapped(rounds, mapping, len(rounds))
        if result is None and isinstance(rounds, range) and rounds == range(len(rounds)):
            source = re.search(r"(\$\w+)\s*\[\s*\$_\s*\]", body)
            data = source and self.names.get(source[1].casefold())
            if isinstance(data, PS_SEQUENCE):
                mapping = self.ps_map(body, re.escape(source[1]) + r"\s*\[\s*\$_\s*\]", r"\$_\b", len(rounds))
                result = mapping and self.ps_mapped(data, mapping, len(rounds))
        return body, list(result) if isinstance(result, str) else result

    def ps_handlers(self, body, tail, ended, guard, depth):
        """What stands behind a try block. Returns how the whole may have ended."""
        if ended in ("break", "return", "exit") and self.ps_can_fail(body):
            ended = ("likely " if ended == "break" else "maybe ") + ended  # An error in front of it would have led past it.
        typed_jump = None
        while catch := re.match(r"\s*catch\b([^{]*)(?=\{)", tail, re.I):
            handler, tail = _group(tail[catch.end():], "{", "}")
            if ended not in ("throw", "maybe throw"):
                if self.ps_can_fail(body):
                    self.ps_perhaps(handler)
                continue
            typed = bool(catch[1].strip())
            result = yield from self.powershell(handler, guard or typed or ended != "throw", depth + 1)
            if not typed:
                ended = result or typed_jump
            else:
                typed_jump = typed_jump or result
                ended = "maybe throw"
        if final := re.match(r"\s*finally\s*(?=\{)", tail, re.I):
            handler, _ = _group(tail[final.end():], "{", "}")
            ended = (yield from self.powershell(handler, guard, depth + 1)) or ended
        return ended

    def ps_program(self, statement, part, called, piped, guard):
        """The start of a program, or a command that nothing here follows. part is the statement with its values written in."""
        program = split_command_line(part)[0]
        if not program:
            return
        if PS_START.match(part):
            part = self.ps_launched(statement)
            launch = _ps_start(part)
            if launch is None:
                yield _unknown_start(statement), True, self.cwd
                return
            target, folder = launch
            if target:
                redirect = ("redirectstandardoutput", "redirectstandarderror")
                _, launch_opts, _, _ = _ps_parameters(part[PS_START.match(part).end():], redirect, (),
                                                     (("rso", redirect[0]), ("rse", redirect[1])), arrays=True)
                for key in redirect:
                    path = launch_opts.get(key)
                    if isinstance(path, str) and path != "$unknown":
                        self.write_file(path, (None,), True)
            if target and re.match(r"[$@(]", split_command_line(target)[0]):
                yield _unknown_start(target), True, self.cwd
                return
            if target and _stem(split_command_line(target)[0]) in MODELED_TOOLS:
                current = shell_path(folder, self.cwd) if folder else self.cwd
                yield from self.ps_started(target, target, guard or current is None, current)
                return
            if target and _unread_target(target):
                yield _unknown_start(target), True, self.cwd
        elif re.match(r"[$@(]", program) or PS_UNKNOWN_TARGET.match(part):
            yield _unknown_start(part), True, self.cwd
            return
        if (called or re.match(r"(?i)\.{0,2}[\\/]|[a-z]:", program)
                or program.casefold().endswith((".exe", ".com", ".bat", ".cmd"))
                or _stem(program) in (RUNNERS | SHELLS | WINDOWS_TOOLS) - {"call", "sc"}):
            if piped:
                self.world.unknown_command(part, self.cwd, piped)
            if PS_START.match(part):
                yield "powershell " + part, guard, self.cwd
            else:
                line = _ps_native(self.ps_launched(statement))
                yield from self.ps_started(line, line, guard, self.cwd)
        else:
            self.world.unknown_command(part, self.cwd, piped)
            yield "powershell " + part, guard, self.cwd

    def ps_statements(self, code, doubtful, depth, silent=lambda part, before="": None, outputs=lambda part, pipes=False: None):
        """Follow conditions, blocks and functions. Returns how the code may have ended early."""
        if not self.world.within(depth <= self.ps_depth_limit) or not self.world.spend(len(code)):
            return
        self.wmi = self.wmi or "win32_process" in code.casefold()
        leaving, previous, prev_value, prev_assignment = None, "", None, None

        def gone(how):  # A script that may have ended before does not only return here.
            return leaving if leaving in ("maybe exit", "maybe throw") and how in ("return", "maybe return") else how

        code = re.sub(r"\x60\r?\n", " ", code)
        # A script can be padded with statements that do nothing, and with empty ones. The time limit holds for them as well.
        filled = (item for item in _statements(code, ".ps1") if item[1].strip() or item[0] not in (";", "\n"))
        statements = self.world.limit(filled, MAX_STATEMENTS)
        trap = False
        if "trap" in code.casefold():
            statements = list(statements)
            trap = any(re.match(r"trap\s*(?:\[[^\]]+\]\s*)?\{", part, re.I) for _, part in statements)
        piping, owed, touched, changed = False, None, False, ()  # owed is what a pipeline sets that is still running.
        for before, part, pipes in chain(_ps_steps(iter(statements)), (("\n", "", False),)):  # The last one only ends the statement before it.
            self.ps_settle()
            if owed and before != "|" and not piping:
                if self.ps_paid is not owed:  # A stage that is not followed gives the value.
                    self.ps_store(owed, None, True)
                owed = None
            if part.startswith("}"):
                part = part.lstrip("} ")
            if part and not self.step(part):
                break
            if self.ps_spilled:
                loose, self.ps_spilled = self.ps_spilled, []
                for scope, key, _ in loose:
                    scope[key] = None
            for scope, key, value in changed:
                scope[key] = value
            changed, self.ps_said_ran = (), ()
            if self.ps_stale:
                stale, self.ps_stale = self.ps_stale, []
                self.ps_invalidate(stale, inside=True)
            # A backtick in front of a letter of a bare word changes nothing.
            part = _ps_unticked(part)
            if not part:
                piping = piping or before == "|"  # "| & name" comes as an empty statement and the call.
                continue
            self.ps_level = depth
            if self.ps_settled is not None and PS_ALIAS_BY_OTHERS.search(part):
                self.ps_unsettle()
            silent(part, before)
            outputs(part, pipes)
            void = part[:6].casefold() == "[void]"
            if bare := PS_BARE_HEAD.match(part):
                rest, tail = part[bare.end():], ""
                if "(" in bare[1]:
                    rest, tail = _group(part[bare[0].index("("):], "(", ")")
                    rest, tail = rest[bare.end() - bare[0].index("(") - 1:], ")" + tail
                part = f"{bare[1]} ({rest}){tail}"
            if PS_NAMED_MEMBER.search(part) or ".invoke.invoke" in part.casefold():
                part = self.ps_member_names(part)
            if re.match(r"\.[$({]", part):  # ".$f" is ". $f".
                part = ". " + part[1:]
            if maybe := PS_IF_NULL.fullmatch(part):
                part = f"if ($null -eq {maybe[1]}) {{ {maybe[1]} = {maybe[2]} }}"
            fed, piping = before == "|" or piping and before == "&", False
            guard = doubtful or before in ("&&", "||")
            self.ps_touched = touched = fed and touched or self.ps_touches(part)
            if fed:
                self.ps_mark_open("$_")
            self.ps_unsure(guard, touched)
            piped, previous = previous if fed else "", ""
            pipe_value, prev_value = prev_value if fed else None, None
            pipe_assignment, prev_assignment = prev_assignment if fed else None, None
            uncertainty = []
            normalized = self.ps_head("& " + part if before == "&" else part, uncertainty)
            if normalized != ("& " + part if before == "&" else part):
                self.ps_renamed("& " + part if before == "&" else part)
            guard = self.ps_unsure(guard, touched, uncertainty)
            if before != "&" or normalized != "& " + part:
                part = normalized
                if before == "&" and part[:1] not in ("&", "."):  # From here on it is the plain command.
                    before = "|" if fed else ";"
            if " @" in part and (splat := PS_BLOCK_SPLAT.match(part)):
                part = self.ps_block_splat(part, splat)
            if "get-random" in part.casefold():  # All of a list in random order: the same items.
                part = PS_SHUFFLE.sub(r"\1", part)
            if self.classes and void:  # What a method gives back does not matter.
                part = part[6:].lstrip()
            if part.startswith(","):  # ",$value" hands an array on as one thing.
                part = part[1:].lstrip()
            if not part:
                continue
            part, ran, ended = yield from self.ps_class_calls(part, guard, depth)
            if ended and ended.removeprefix("maybe ") in ("exit", "throw"):
                if not (guard or trap or ended.startswith("maybe")):
                    return ended
                leaving, doubtful = ended, True
            if ".read" in part.casefold():  # What a stream reads into a buffer is not known.
                for name in re.findall(r"(?i)\.read(?:async)?\(\s*(\$\w+)\s*,", _script_code(part, ".ps1", mask_strings=True)):
                    self.names[name.casefold()] = None
            if self.ps_default_encoding == "cp1252" and (alias := PS_WEB_ALIAS.match(part)) and alias[0].casefold() != self.ps_through and not (
                    {("$gone", alias[0].casefold()), ("$alias", alias[0].casefold())} & self.names.keys()):
                part = "invoke-webrequest" + part[alias.end():]
            part = self.ps_plain_calls(part, uncertainty=uncertainty)
            guard = self.ps_unsure(guard, touched, uncertainty)
            if self.ps_alternates:
                called, self.ps_alternates = self.ps_alternates, ()
                yield from self.ps_other_meanings(called, piped if len(called) == 1 else "", depth)
                self.ps_unsure(guard, touched, uncertainty)
            if ".expandstring" in part.casefold():
                part = self.ps_expanded(part)
            if "@{" in part and "=" in part and PS_TABLE_COMMAND.search(part):
                part = self.ps_table_commands(part)
            told = part
            if "(" in part and (PS_INNER_RUNNER.search(part) or (self.functions or self.classes) and PS_INNER_CALL.search(part)) and not re.match(r"(?i)(?:function|filter|class|while|for|do)\b", part):
                self.ps_left_by = None
                part = yield from self.ps_inner_calls(part, guard, depth, runners=True)
                if left := self.ps_left_by:
                    if not (left.startswith("maybe") or trap and left == "throw"):
                        return left
                    leaving, doubtful, guard = left, True, True
                known = all(self.names.get(name) is not None for name in re.findall(r"\$ps_answer\w+", part))
                told = part if known else told  # Without the values the code itself says more.
            self.ps_see(told, before, piped)
            self.ps_nested_requests(part, guard)
            if '"' in part and "$(" in part and not re.match(r"(?i)(?:function|filter|class)\b", part):
                changed = yield from self.ps_text_steps(part, ran, guard, depth)
            matching = "match" in part.casefold() and PS_MATCHING.search(_ps_outer(part))
            if ">" in part:
                pipes = pipes or PS_AWAY.search(outer := _ps_outer(part)) is not None and not PS_ASSIGN.match(outer)  # What it gives goes to the file.
                part, output, append = _ps_redirect(part)
                if output:
                    self.ps_item("output", self.ps_literals(output) + (" -Append" if append else ""), guard,
                                 content=self.ps_output(part))
            if maker := PS_NEW_FUNCTION.match(part):
                part = f"{maker[1]} function:{maker[2] or maker[3]} {part[maker.end():]}"
            if made := PS_SET_FUNCTION.match(part):
                self.ps_set_function(part, made, guard)
                continue
            if made := PS_ALIAS_DRIVE.fullmatch(part):
                value = self.ps_assigned(made[3])
                self.ps_make_alias(made[1] or made[2], value if isinstance(value, str) else "$unknown", guard)
                continue
            if several := PS_SEVERAL.fullmatch(part):
                yield from self.ps_store_several(several, pipes, guard, doubtful, depth)
                continue
            part = re.sub(r"^(\+\+|--)\s*(\$\w+)$", r"\2\1", part)
            assignment = PS_ASSIGN.fullmatch(part)
            owed = owed or (assignment if pipes else None)
            if assignment and re.match(r"\$\w+\s*=(?!=)", assignment[5]):  # "$a = $b = 1".
                yield from self.powershell(assignment[5], guard, depth + 1)
                part = part[:assignment.start(5)] + re.match(r"\$\w+", assignment[5])[0]
                assignment = PS_ASSIGN.fullmatch(part)
            self.ps_same_shell = self.ps_same_shell or "::create" in part.casefold() and "currentrunspace" in part.casefold()
            if assignment and "::create" in part.casefold() and self.names.get(second := ("$second", assignment[2].casefold())):
                self.names[second] = None  # A new one has nothing to run yet.
            self.ps_change(part, assignment, guard, doubtful or self.ps_shuffled, pipe_value, ran)
            if self.ps_results is not None and not pipes and not void and (added := re.match(r"(?i)(\$\w+)\.add(?=\()", part)):
                held = self.names.get(added[1].casefold())  # An ArrayList gives back the place of what it takes.
                if isinstance(held, _Growing) and held.counts and not _group(part[added.end():], "(", ")")[1].strip():
                    self.ps_emitted(len(held) - 1 if held.known else None, guard)
            if assignment:
                chancy = before in ("&&", "||") or bool(uncertainty)
                uncertainty = []
                part = self.ps_head(assignment[5], uncertainty)
                chancy = chancy or bool(uncertainty)
                guard = self.ps_unsure(guard, touched, uncertainty)
                value = self.ps_assigned(part)
                for item in value if isinstance(value, list) and "{" in part else ():
                    if isinstance(item, tuple) and item[0] == "scriptblock":
                        self.ps_keep(item[1])
                if value is None and matching:
                    self.ps_matched(None)
                # A call of a function inside the expression.
                if value is None and self.functions and "(" in part and not re.match(r"(?i)if\s*\(", part):
                    called = yield from self.ps_inner_calls(part, guard, depth)
                    if called != part:
                        part, value = called, self.ps_assigned(called)
                if value is not None or assignment[4] in ("++", "--"):
                    if not pipes:
                        self.ps_store(assignment, value, chancy, doubtful)
                    previous, prev_value, prev_assignment = part, None if guard else value, assignment
                    continue
                if not part:
                    self.ps_store(assignment, None, guard)
                    continue
                if re.match(r"\$[\w:]+\s*(?:\+=|-=)", part):
                    self.ps_store(assignment, None, guard)
                    continue
                if not self.ps_function_call(part):
                    self.ps_store(assignment, None, guard)
                self.ps_paid = None
            if self.functions and re.match(r"(?i)(?:if|while|elseif)\s*\(", part):
                # "if (($answer = fetch $list) ...)" calls the function before it looks at the answer.
                for call in PS_ASSIGNED_CALL.finditer(_ps_outer(part)):
                    if call[1].casefold() in self.functions:
                        yield from self.powershell(part[call.start(0) + 1:call.end() - 1], guard, depth + 1)
            condition = re.match(r"if\s*(?=\()", part, re.I)
            if matching and not condition and not re.match(r"(?i)(?:while|do|for|switch)\b", part) and self.ps_assigned(part) is None:
                self.ps_matched(None)
            if condition:
                test, branches = _group(part[condition.end():], "(", ")")
                branches = branches.lstrip()
                if not branches.startswith("{"):
                    continue
                test = yield from self.ps_asked(test, guard, depth)
                if left := self.ps_left_by:
                    if not (left.startswith("maybe") or trap and left == "throw"):
                        return left
                    leaving, doubtful, guard = left, True, True
                known = None if self.ps_touches(test) else self.ps_test(test)
                self.ps_settle(self.ps_count(test, guard, doubtful))
                yes, no = _branches(branches, "{", "}")
                chosen = known is not None and self.ps_by_default(test)
                other = (no if known else yes) if chosen else ""
                with self.ps_result() if assignment else nullcontext() as result:  # $x = if (...) {...} keeps what it gives.
                    ended = (yield from self.powershell(yes, guard or known is None, depth + 1)) if known is not False else None
                    if known is None and matching:
                        self.ps_matched(None)
                    if known is not True and no:
                        body = no if re.match(r"(?i)if\s*\(", no) else _branches(no, "{", "}")[0]
                        otherwise = yield from self.powershell(body, guard or known is None, depth + 1)
                        ended = ended or otherwise
                if other:
                    yield from self.ps_other_way(other if known is False or re.match(r"(?i)if\s*\(", other) else _branches(other, "{", "}")[0], depth)
                if chosen and ended in ("exit", "return", "throw"):
                    ended = "maybe " + ended
                if assignment and result and known is not None:
                    self.ps_store(assignment, self.ps_result_value(result), chancy, doubtful)
                if ended in PS_JUMPS and not (trap and ended == "throw"):
                    return gone(ended)
                leaving = leaving or ended
                doubtful = doubtful or bool(ended)
                continue
            dot = part.startswith(". ")
            # The name of a program file, such as sc.exe, is not the alias that it begins with.
            word = re.match(r"[\w%-]+(?![\w%-]|\.\w|[\\/:])", part[2:].lstrip() if dot else part)
            word = word[0].casefold() if word else ""
            if self.ps_own(word):  # A function of the script goes before a cmdlet of its name.
                word = "$own"
            if (PS_CHANGE.fullmatch(word) or PS_FILES.get(word) in ("delete", "new", "rename") and PS_REGISTRY_PATH.search(part)
                    or PS_CHANGE_METHOD.match(part)):
                self.world.note_tool(self.ps_literals(part), guard, tool=True)
            if self.ps_environment(word, part, guard) or self.ps_sets(word, part, guard, touched, pipe_value):
                continue
            if word in ("set-wmiinstance", "swmi", "new-ciminstance", "set-ciminstance"):
                if re.search(r"(?i)__eventfilter|eventconsumer|__filtertoconsumerbinding", self.ps_literals(part)):
                    self.world.note_tool(self.ps_literals(part), guard, tool=True)
                yield from self.ps_wmi(part, guard)
                continue
            if self.ps_key and (word in PS_REGISTRY or word in PS_REGISTRY_WORDS):
                part = self.ps_in_key(part, len(word))
            if registry := self.ps_registry_value(part, guard):
                yield registry, guard, self.cwd
                continue
            if word in ("new-item", "ni", "set-item", "si") and PS_REGISTRY_PATH.search(self.ps_literals(part)):
                yield "powershell " + self.ps_literals(part), guard, self.cwd
                continue
            if setting := re.match(r"(?i)\[(?:microsoft\.)?win32\.registry\]\s*::\s*setvalue\s*(?=\()", part):
                values = _call_values(part[setting.end():], ".ps1", self)
                if len(values) >= 3 and all(isinstance(value, str) for value in values[:3]):
                    key, name, value = map(_ps_quote, values[:3])
                    yield f"powershell set-itemproperty -path {key} -name {name} -value {value}", guard, self.cwd
                    continue
            if word == "throw" and trap:
                leaving, doubtful = "maybe throw", True
                continue
            if PS_ENDS.match(part):
                part, word = "exit", "exit"
            if word in PS_JUMPS:
                source = part[len(word):].strip().removeprefix(",").lstrip()  # "return ,$x" hands a list on as one thing.
                if word in ("exit", "throw") and self.functions and source:  # "exit (Main)" runs Main.
                    yield from self.ps_inner_calls(f"({source})" if self.ps_function_call(source) else source, guard, depth)
                if word == "return" and source:
                    value = self.ps_assigned(source)
                    if value is None and (self.ps_function_call(source) or source.split(None, 1)[0].casefold() in PS_RUNNERS) or (
                                          (block := re.match(r"(?i)[&.]\s*(?=[${(])|(?=" + PS_BLOCK_CALL + ")", source)) and self.ps_starts_block(source[block.end():])):
                        with self.ps_result() as result:
                            yield from self.powershell(source, guard, depth + 1)
                        for item in result:
                            self.ps_emitted(item, guard)
                        if self.ps_results is not None:
                            self.ps_results.open = self.ps_results.open or result.open
                        value = self.ps_result_value(result) if result else None
                    else:
                        self.ps_emitted(value, guard)
                    self.ps_returned = None if guard else value
                for scope, key, value in changed:  # What a text in it set, once.
                    scope[key] = value
                return gone("maybe " + word if guard else word)
            if word == "attrib" and self.ps_attributes_command(part[len(word):], guard):
                continue
            if handed := self.ps_hands_on(word, part, assignment, piped, pipe_value, pipe_assignment, pipes):
                previous, prev_value, prev_assignment, target = part, *handed
                self.ps_passed(target, prev_value, guard, pipes)
                continue
            if word == "out-null" and pipe_assignment:
                self.ps_store(pipe_assignment, None, guard)
                continue
            if self.ps_fetches(word, part, guard):
                continue
            if word == "invoke-command":
                part = self.ps_with_block(part)
            if word == "foreach-object" and (each := PS_EACH_BLOCK.fullmatch(part)):  # "| % $f" is "| % { ... }".
                block = self.ps_assigned(each[2])
                part = f"{each[1]} {{{block[1]}\n}}" if isinstance(block, tuple) and block[0] == "scriptblock" else part
            if self.ps_stream_call(part, guard) or self.ps_side_method(part, guard):
                continue
            if PS_NATIVE_THREAD.search(_ps_outer(part)):
                yield _unknown_start(part), True, self.cwd
                continue
            # A call in the head of a loop or a function is not the statement.
            if (word not in ("while", "for", "do", "foreach", "switch", "function", "filter", "class") or "(" not in part) and (
                    invocation := self.ps_invoke(part, word, before == "&" or part.startswith("&"), piped, pipe_value)):
                source, local, args = invocation
                if source is None:
                    self.ps_unread = True
                    self.ps_forget_loose()  # Code that is not known can change what it was given.
                    if not local:
                        self.ps_open_names()
                if source is not None and self.world.within(depth < MAX_SHELLS * 2):
                    if (made := self.ps_rc4(source, args)) is not None:
                        source, self.names["$ps_answer"] = "$ps_answer", made
                    with {"new": self.ps_new_shell, "job": self.ps_job_scope}.get(local, lambda: self.ps_scope(local))(), self.ps_result() if assignment or pipe_assignment or pipes else nullcontext() as result:
                        source = _script_code(source, ".ps1")
                        if local or args:
                            source = self.ps_params(source, args)
                        ended = yield from self.powershell(source, guard or self.ps_touched, depth + 1)
                    if result is not None:
                        value = self.ps_amount(result) if result and not re.search(r"(?i)^start-|\.begininvoke", part) else None
                        previous, prev_value, prev_assignment = part, value, assignment or pipe_assignment
                        if prev_assignment and not pipes:
                            self.ps_store(prev_assignment, value, guard, doubtful)
                    if ended in PS_JUMPS - {"return"} and not (trap and ended == "throw"):
                        return ended
                    if ended and ended.removeprefix("maybe ") != "return":
                        leaving, doubtful = ended, True
                else:
                    yield _unknown_start(part), True, self.cwd
                continue
            if self.ps_waits_or_moves(word, part, guard, piped):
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
                yield self.ps_task_text(part, piped), guard, self.cwd
                continue
            if word in PS_REGISTRY or word in (
                    "unregister-scheduledtask", "disable-scheduledtask", "enable-scheduledtask", "start-scheduledtask",
                    "new-service", "remove-service", "set-service", "start-service", "set-itemproperty", "new-itemproperty",
                    "remove-itemproperty", "clear-itemproperty"):
                yield "powershell " + self.ps_literals(part), guard, self.cwd
                continue
            if word in PS_FILES and not dot:
                self.ps_file_command(word, part, guard, piped, pipe_value)
                continue
            # A group that stands for a value, such as a decoding pipeline in parentheses, is read before its blocks.
            if (re.match(r"(?i)\$?\(|@\{|-join\b|\[string\]|['\"]", part) and before != "&" and "{" in part
                    and (value := self.ps_assigned(part)) is not None):
                previous, prev_value = part, value
                self.ps_emitted(value, guard, pipes or void)
                continue
            part = self.ps_name_blocks(part)
            # Any other block may run: a loop, an arm of switch or what a command such as ForEach-Object is given.
            masked = _script_code(part, ".ps1", mask_strings=True)
            # The body of a loop or a function stands behind its head, which can hold a block of its own.
            head = PS_BLOCK_HEAD.match(masked)
            block = re.compile(r"(?<![$@])\{").search(masked, len(part) - len(_group(part[head.end():], "(", ")")[1]) if head else 0)
            if block and word != "catch" or word in ("function", "filter", "class", "foreach", "for", "while", "switch"):
                if not block:
                    continue
                body, tail = _group(part[block.start():], "{", "}")
                name = re.match(r"(?:function|(filter))\s+(?:(?:global|script|local|private):)?([\w-]+)", part, re.I)
                if name:
                    params, body = part[name.end():block.start()].strip(), f"process {{{body}}}" if name[1] else body
                    self.functions[name[2].casefold()] = [body, False, params]
                    continue
                head = part[:block.start()].strip()
                typed = re.match(r"(?i)foreach\s*\(\s*(\[[\w.]+(?:\[\])?\])\s*(?=\$)", head)
                head = "foreach(" + head[typed.end():] if typed else head
                if word == "class":
                    self.ps_class(part, body)  # Its methods are read when something calls them, or at the end.
                    continue
                if word in ("where-object", "where", "select-object", "select") and piped:
                    previous = "? " + piped.partition(" ")[2]
                if not head and before != "&":
                    previous = part
                    continue
                invoked = head in (".", "&") or not head and before == "&"
                if word in ("start-job", "start-threadjob"):
                    yield from self.ps_job(word, head, body, tail, assignment, guard, depth)
                    previous = "start-job"
                    continue
                if word in ("for", "while", "do", "switch"):
                    with self.ps_result() if assignment else nullcontext() as result:  # $x = for (...) {...} keeps what it gives.
                        if word == "switch":
                            ended = yield from self.ps_switch(head, body, guard, depth + 1)
                        else:
                            ended = yield from self.ps_loop(word, head, body, tail, guard, depth + 1)
                    if assignment and result:
                        self.ps_store(assignment, self.ps_amount(result), chancy, doubtful)
                    if word != "switch":  # "do {...} while (...)$text" has one more statement on the same line.
                        rest = tail
                        if word == "do" and (end := re.match(r"(?i)\s*(?:while|until)\s*(?=\()", tail)):
                            rest = _group(tail[end.end():], "(", ")")[1]
                        if rest.strip(" \t\r\n;)}") and not ended:
                            yield from self.powershell(rest, guard, depth)
                    if ended in PS_JUMPS and not (trap and ended == "throw"):
                        return gone(ended)
                    leaving = leaving or ended
                    doubtful = doubtful or bool(ended)
                    continue
                if word == "invoke-command":
                    with self.ps_result() if pipes or void else nullcontext():
                        yield from self.ps_command_block(word, part, head, body, tail, guard, depth)
                    continue
                begin = end = ""
                certain = invoked or word in ("try", "do", "finally", "begin", "process", "end", "clean")
                rounds = [None]
                pipeline = word == "foreach-object" or re.fullmatch(r"(?i)foreach(?:\s+-\w+:?)?", head) is not None
                if pipeline and "{" in _ps_outer(tail):
                    begin, body, end = self.ps_each_blocks(part)
                if pipeline and piped:
                    items = pipe_value if pipe_value is not None else self.ps_items(piped)
                    if items is not None:
                        rounds, certain = items if isinstance(items, PS_SEQUENCE) else [items], not getattr(items, "maybe", False)
                    else:
                        self.world.doubt_paths(map(_ps_value, PS_TOKEN.findall(piped)[1:]), self.cwd)
                if loop := re.fullmatch(r"foreach\s*\(\s*(\$\w+)\s+in\s+(.+)\)", head, re.I | re.S):
                    rounds, certain = self.ps_loop_items(loop, body)
                    if certain and not rounds:
                        continue
                alone = pipeline and piped and not (begin or end)  # ForEach-Object with nothing but a block for each item.
                counted = certain and isinstance(rounds, range) and rounds == range(len(rounds))
                if counted and (loop or alone) and self.ps_decode_loop(loop[1] if loop else "$_", len(rounds), body, guard):
                    continue
                if alone and certain and not guard:
                    body, prev_value = self.ps_all_at_once(rounds, body)
                    if prev_value is not None:
                        previous, prev_assignment = part, pipe_assignment
                        self.ps_passed(pipe_assignment, prev_value, guard, pipes)
                        continue
                collected, open_ended = _Results(), not certain  # Whether nobody can tell how much it gives.
                if begin:
                    with self.ps_result() as collected:
                        yield from self.powershell(begin, guard, depth + 1)
                limit = MAX_SCRIPT_LINES if pipeline or loop else MAX_MENTIONS
                for item in self.world.limit(rounds, limit):
                    if loop:
                        self.ps_mark_open(loop[1].casefold())
                        self.names[loop[1].casefold()] = self.ps_typed(self.names, loop[1].casefold(), item, typed and typed[1])
                    if pipeline:
                        self.names["$_"] = item
                    with self.ps_new_shell() if PS_SHELL_HEAD.match(head) else self.ps_scope(invoked and head != "."), self.ps_any_order(rounds), self.ps_again(not certain and (pipeline or loop)):
                        if invoked and re.match(r"\s*(?:\[[^\]]*\]\s*)*param\s*\(|(?s:.*)[$@]args\b", body, re.I):
                            body = self.ps_params(body, self.ps_block_args(tail))
                        elif not invoked and re.match(r"(?i)\s*(?:\[[^\]]*\]\s*)*param\s*\(", body):  # What an event or a window gives to it is not known.
                            body = self.ps_params(body, [None] * 20)
                        if pipeline or (invoked or loop) and assignment or void:
                            with self.ps_result() as result:
                                ended = yield from self.powershell(body, guard or not certain, depth + 1)
                            collected.extend(result)
                            collected.open = collected.open or result.open
                            open_ended = open_ended or getattr(result, "chancy", False) or str(ended).startswith(("maybe", "likely"))
                        else:
                            ended = yield from self.powershell(body, guard or not certain, depth + 1)
                    if word == "try":
                        ended = yield from self.ps_handlers(body, tail, ended, guard, depth)
                    if invoked and ended in ("return", "maybe return"):
                        break
                    if ended in ("return", "maybe return") and (pipeline or head[-1:] in ("(", ",") or word and word not in PS_OWN_BLOCKS):
                        continue  # It only leaves the block that the command or the method was given.
                    if ended in ("maybe break", "likely break") and loop and isinstance(rounds, (list, range)) and len(rounds) <= MAX_MENTIONS:
                        guard = True  # The next address of a list is what the script tries when this one fails.
                        continue
                    if ended in ("break", "maybe break", "likely break") and word in ("for", "foreach", "while", "switch", "do"):
                        break
                    if ended in ("continue", "maybe continue") and loop:
                        continue
                    if ended in PS_JUMPS and not (trap and ended == "throw"):
                        return gone(ended)
                    leaving = leaving or ended
                    doubtful = doubtful or bool(ended)
                    guard = guard or bool(ended) and len(rounds) > 1
                    if not self.steps:
                        break
                if end:
                    with self.ps_result() as result:
                        yield from self.powershell(end, guard, depth + 1)
                    collected.extend(result)
                    collected.open = collected.open or result.open
                if (invoked or loop) and assignment and collected:
                    self.ps_store(assignment, self.ps_amount(collected, open_ended), chancy, doubtful)
                if pipeline:
                    cuts = len(rounds) > limit or self.steps <= 0
                    prev_value = None if cuts else self.ps_amount(collected, open_ended)
                    prev_value = _Unordered(prev_value) if isinstance(rounds, _Unordered) and isinstance(prev_value, list) else prev_value
                    previous, prev_assignment = part, pipe_assignment
                    if pipe_assignment and not pipes:
                        self.ps_store(pipe_assignment, prev_value, guard or not certain or cuts)
                    else:
                        self.ps_emitted(prev_value, guard or not certain or cuts, pipes)
                continue
            if function := self.ps_function_call(part):
                name, rest = function
                body, _, params = self.functions[name]
                self.functions[name][1] = True
                method = name.startswith("[")
                if method:  # Of a class: values between commas.
                    args = self.ps_method_arguments(_group(rest, "(", ")")[0])
                    owner = self.ps_object(name, part)
                else:
                    rest = yield from self.ps_inner_calls(rest, guard, depth)
                    args = self.ps_arguments(rest)
                # Now it runs, so what reading it before would have changed is right again.
                self.ps_spilled = [entry for entry in self.ps_spilled if entry[2] != self.functions[name][0] and name not in entry[2].casefold()]
                with self.ps_scope(not dot):
                    self.arguments = args
                    if method:
                        self.names["$this"] = owner
                    if params.startswith("("):
                        self.ps_bind(_group(params, "(", ")")[0], args)
                    else:
                        body = self.ps_params(body, args)
                    before, self.ps_returned = self.ps_returned, None
                    rounds = self.ps_fed(body, params + self.functions[name][0], pipe_value) if piped and not method else ((body, None),)
                    with self.ps_result() as result:
                        for code, given in self.world.limit(rounds, MAX_SCRIPT_LINES):
                            self.names.update(given or {})
                            ended = yield from self.powershell(code, guard, depth + 1)
                            if ended and ended != "return":
                                break
                    returned, self.ps_returned = self.ps_returned, before
                # A function gives back all that its steps leave behind, a method only what stands behind "return".
                self.ps_can_give(part, result, ended)
                if len(result) > 1 and str(ended).startswith("maybe"):  # It may have returned earlier than that.
                    result = [None]
                value = (owner if "]::new/" in name else returned if ended == "return" else None) if method and name[1] != "#" else (
                    self.ps_told_by(self.functions.get(name, ("",))[0], result))
                if (assignment or pipe_assignment) and not pipes:
                    self.ps_store(assignment or pipe_assignment, value, assignment and chancy, doubtful)
                elif method and not (value is None and ended is None):
                    self.ps_emitted(value, guard, pipes or void)
                elif not (method or pipes or self.ps_results is None):
                    self.ps_hand_on([None] if result and value is None else result)
                if assignment or pipes:
                    previous, prev_value, prev_assignment = part, value, assignment or pipe_assignment
                if ended in PS_JUMPS - {"return"} and not (trap and ended == "throw"):
                    return ended
                if ended and ended.removeprefix("maybe ") != "return":
                    leaving, doubtful = ended, True
                continue
            if dot and (target := PS_TOKEN.match(self.ps_literals(part[2:].lstrip()))):
                path = shell_path(_ps_value(target[0]), self.cwd)
                if path and path.casefold().endswith(".ps1") and (data := self.read_file(path)) is not None:
                    if self.world.within(len(data) <= self.ps_size):
                        prior, self.path = self.path, path
                        source, self.ps_source = getattr(self, "ps_source", None), data
                        try:
                            ended = yield from self.powershell(_script_code(_script_string(data), ".ps1"), guard, depth + 1)
                        finally:
                            self.path = prior
                            self.ps_source = source
                        if ended in PS_JUMPS - {"return"} and not (trap and ended == "throw"):
                            return ended
                        if ended and ended.removeprefix("maybe ") != "return":
                            leaving, doubtful = ended, True
                    continue
            if dot and (not re.search(r"(?i)\.(?:exe|com|bat|cmd)$", file := str(self.ps_dotted(part))) or file.casefold() in self.functions):  # A program can't reach the names of a script.
                self.ps_open_names()
            if file_call := PS_FILE_METHOD.match(part):
                if file_call[1].casefold() == "setattributes":
                    self.ps_attributes(_call_values(part[file_call.end():], ".ps1", self), guard)
                else:
                    self.ps_file(file_call, part, guard)
                continue
            if not part:
                continue  # "> a.txt" alone only makes the file.
            if not (before == "&" or part.startswith("&") or dot):
                value = self.ps_assigned(part) if part[0] in "'\"$[@(-!+" or part[0].isdigit() or part[0] == "." and part[1:2].isdigit() else None
                if value is not None:
                    previous, prev_value = part, value
                    self.ps_emitted(value, guard, pipes or void)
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
            if evaluated := re.match(r"(?:iex|invoke-expression)(?![\w-])\s*(?:-c(?:o\w*)?(?::\s*|\s+))?(.*)", part, re.I | re.S):
                text = _value(evaluated[1] or piped, ".ps1", self) if evaluated[1] or piped else None
                if isinstance(text, str) and self.world.within(depth < MAX_SHELLS * 2):
                    ended = yield from self.powershell(text, guard, depth + 1)
                    if ended in PS_JUMPS - {"return"} and not (trap and ended == "throw"):
                        return ended
                    if ended and ended.removeprefix("maybe ") != "return":
                        leaving, doubtful = ended, True
                else:
                    self.ps_open_names()
                    yield _unknown_start(part), True, self.cwd
                continue
            if not part:
                continue
            if called:
                if part.startswith("'") and (token := PS_TOKEN.match(part)):
                    part = '"' + _ps_value(token[0]) + '"' + part[token.end():]
            elif part[0] in "'\"$[@(-!+" or part[0].isdigit():
                continue  # A value, which runs nothing.
            yield from self.ps_program(statement, part, called, piped, guard)
        return leaving
