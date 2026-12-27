"""PowerShell files and commands, read without running them."""

import base64
import hashlib
from collections import ChainMap
from contextlib import contextmanager, nullcontext
import ctypes
from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import lru_cache
from io import BytesIO
from itertools import islice
import ntpath
import re
from urllib.parse import urlsplit
import uuid
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
import zlib

from unpack_shell import MAX_NESTING, MAX_SCRIPT, MAX_SCRIPT_LINES, MAX_SCRIPT_STARTS, MAX_TOKENS, MAX_VALUE, _regex, MODELED_TOOLS, PS_NUMBERS
from unpack_shell import READ_METHODS, WINDOWS_TOOLS
from unpack_shell import _Drawn, _Unknown, _Value, _branches, _call_values, _commas, _group, _launcher, _method_command
from unpack_shell import _script_code, _script_string, _statements, _unknown_start, _unread_target, _value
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
PS_CHANGE_METHOD = re.compile(r"\[(?:microsoft\.)?win32\.registry\]\s*::\s*setvalue", re.I)
PS_SET_ENVIRONMENT = re.compile(r"\[(?:system\.)?environment\]\s*::\s*setenvironmentvariable\s*(?=\()", re.I)
PS_FILE_METHOD = re.compile(r"\[(?:system\.)?io\.file\]\s*::\s*(copy|move|delete|writeallbytes|writealltext|appendalltext"
                            r"|writealllines|appendalllines|setattributes)\s*(?=\()", re.I)
PS_VARIABLE = re.compile(r"\$(?:\{([\w:]+)\}|((?:(?:env|global|script|local):)?\w+))", re.I)
PS_ASSIGN = re.compile(r"(?:(\[\w+(?:\[\])?\])\s*)?(\$(?:\{[\w:]+\}|[\w:]+)(?:\.\w+){0,3})"
                       r"(\s*\[[^\r\n]+?\])?\s*(\+\+|--|[+\-]?=)(?!=)\s*(.*)", re.S)
PS_SEQUENCE = (list, bytes, bytearray, range)
PS_ALIASES = {"iex": "invoke-expression", "icm": "invoke-command", "sal": "set-alias", "nal": "new-alias",
              "gcm": "get-command", "iwr": "invoke-webrequest", "irm": "invoke-restmethod", "%": "foreach-object"}
PS_COMMANDS = tuple(sorted(set(PS_ALIASES.values()) | set(PS_FILES) | set(PS_REGISTRY) | {
    "start-process", "invoke-item", "start-job", "add-type", "new-object", "get-content", "get-item",
    "get-childitem", "write-output", "out-null", "test-path", "convertto-securestring", "start-bitstransfer"}))
@lru_cache(maxsize=32)
def _ps_outer(part):
    """The statement with its texts and the insides of its blocks blanked: a call in a block is not a call of the statement."""
    masked = list(_script_code(part, ".ps1", mask_strings=True))
    opened = []
    for at, char in enumerate(masked):
        if char == "{":
            opened.append(at)
        elif char == "}" and opened:
            start = opened.pop()
            if not opened:
                masked[start + 1:at] = " " * (at - start - 1)
    return "".join(masked)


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
PS_ATTRIBUTE = r"""\[\s*[\w.]+\s*\((?:'[^']*'|"[^"]*"|\((?:[^()]|\([^()]*\))*\)|[^()'"])*\)\s*\]"""
PS_JUMPS = {"exit", "return", "throw", "break", "continue"}
PS_STREAM_METHOD = re.compile(r"(?i)\.\s*(write|writeline|writeasync|flushfinalblock|flush|close|dispose|seek)\s*(?=\()")
# Cmdlets whose answer a script leaves to chance.
PS_CHANCE = ("get-random", "new-guid", "new-temporaryfile")
# A wildcard or a simple pattern, which cannot take long to match.
PS_PLAIN_PATTERN = re.compile(r"\^?(?:[\w #@!~,;:=%&'/-]|\\[\W dws]|\.|(?<=[\w.\]])[*+?])*\$?")
PS_LOOP_LIMIT = 1024
# Variables that PowerShell has from the start, with their values where a script could take letters from them.
PS_PART = r"@\(\s*(?:(?:0[xX][\da-fA-F]{1,2}|\d{1,3})\s*(?:,\s*(?=\d)|(?=\))))*\)"
PS_JOINED = re.compile(rf"\(\s*{PS_PART}(?:\s*\+\s*{PS_PART})+\s*\)|{PS_PART}(?:\s*\+\s*{PS_PART})*")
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
             "sha1managed": "sha1", "sha256managed": "sha256", "sha512managed": "sha512"}
PS_CIPHERS = {"aes": "aes", "aescryptoserviceprovider": "aes", "rijndaelmanaged": "aes", "aesmanaged": "aes",
              "tripledes": "tripledes", "tripledescryptoserviceprovider": "tripledes"}


@dataclass
class _PSStream:
    data: bytes
    position: int = 0
    codec = ""  # Only a stream that writes text has one.

    def read(self):
        if self.data is None:
            return None
        result = self.data[self.position:]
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


def _ps_bytes(value):
    return bytes(value) if isinstance(value, PS_SEQUENCE) else None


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


def _ps_steps(statements):
    previous = next(statements, None)
    if previous is not None:
        for current in statements:
            yield *previous, current[0] == "|"
            previous = current
        yield *previous, False


class PowerShell:
    """How PowerShell reads its files and command lines."""

    ps_home = r"C:\Windows\System32\WindowsPowerShell\v1.0"
    ps_default_encoding = "cp1252"
    ps_loop_limit = PS_LOOP_LIMIT
    ps_guard = False
    quiet = False  # Set while a value is only looked at, so that nothing changes.
    ps_results = None
    ps_expression_depth = 0
    ps_doubted = None  # What an uncertain block has assigned, to be forgotten when it ends.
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
        if kind == "io.memorystream":
            if len(args) == 2 and type(args[1]) is bool:  # Whether it can be written to.
                args = args[:1]
            try:
                data = _ps_bytes(args[0]) if len(args) == 1 else b"" if not args else None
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
        if kind in ("diagnostics.processstartinfo", "diagnostics.process", "net.webclient") and not args:
            return (kind,)
        if kind in ("management.automation.pscredential", "pscredential") and len(args) == 2:
            if isinstance(args[0], str) and isinstance(args[1], tuple) and args[1][0] == "secure-string":
                return ("credential", args[0], args[1][1])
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
        if kind == "io.path" and member == "changeextension" and len(arguments or []) == 2:
            if all(isinstance(item, str) for item in arguments):
                return ntpath.splitext(arguments[0])[0] + ("." + arguments[1].lstrip(".") if arguments[1] else "")
            return None
        if kind in ("win32.registry", "microsoft.win32.registry") and member in ("currentuser", "localmachine"):
            return ("regkey", "HKCU" if member == "currentuser" else "HKLM") if arguments is None else None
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
        if kind in ("regex", "text.regularexpressions.regex") and member == "matches" and len(arguments or []) == 2:
            text, pattern = arguments
            found = _regex(pattern, len(text)) if isinstance(text, str) and isinstance(pattern, str) else None
            if found is None or not self.world.spend(len(text) >> 2):
                return None
            matches = [{"value": match[0]} for match in islice(found.finditer(text), MAX_TOKENS + 1)]
            return matches if self.world.within(len(matches) <= MAX_TOKENS) else None
        if kind in ("regex", "text.regularexpressions.regex") and member == "matches" and len(arguments or []) == 3:
            text, pattern, option = arguments
            if isinstance(text, str) and pattern == "." and str(option).casefold() == "righttoleft":
                return list(text[::-1])
            return None
        if kind == "runtime.interopservices.marshal" and len(arguments or []) == 1 and isinstance(arguments[0], tuple):
            # A SecureString that was made from a known text, on its way back to that text.
            tag = arguments[0][0]
            if tag == "secure-string" and member.startswith("securestringto"):
                return ("bstr", arguments[0][1])
            if tag == "bstr" and member.startswith("ptrtostring"):
                return arguments[0][1]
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
            if (tag, name) == ("command", "name"):
                return value[1]
            if (tag, name) == ("assembly", "entrypoint"):
                return ("assembly-method",)
        if name in ("psobject", "baseobject") and value is not None:
            return value
        if isinstance(value, dict):
            return value.get(name)
        if isinstance(value, _PSStream) and name in ("length", "position"):
            return (len(value.data) if value.data is not None else None) if name == "length" else value.position
        if name in ("length", "count") and isinstance(value, (str, *PS_SEQUENCE)):
            return len(value)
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
            return value.data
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
        if value == ("invoke-command",) and len(args) == 1 and isinstance(args[0], str):
            if name in ("newscriptblock", "expandstring"):
                return ("scriptblock", args[0]) if name == "newscriptblock" else self.ps_expand(args[0])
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
            if name != "write":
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
                chunk = _ps_bytes(args[0])
                if chunk is not None and len(args) >= 3:
                    offset, size = args[1], args[2]
                    known = isinstance(offset, int) and isinstance(size, int) and 0 <= offset <= offset + size <= len(chunk)
                    chunk = chunk[offset:offset + size] if known else None
            except (TypeError, ValueError):
                chunk = None
        if isinstance(stream, _PSFile):
            self.ps_file_write(stream, chunk, guard)
        elif chunk is None or guard or stream.data is None or not self.world.spend(len(stream.data) + len(chunk)):
            stream.data = None
        else:
            stream.data = stream.data[:stream.position] + bytes(chunk) + stream.data[stream.position + len(chunk):]
            stream.position += len(chunk)
        return True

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
        for splat in re.findall(r"(?<!\S)@(\w+)", part):
            if isinstance(value := self.names.get("$" + splat.casefold()), dict):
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
        if kind == "array" and name == "reverse" and len(args) == 1:
            value = args[0]
            if isinstance(value, (list, bytearray)):
                if guard:
                    self.ps_invalidate(value)
                else:
                    value.reverse()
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
                target[at:at + length] = source[start:start + length]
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
            dest = args[0]
            data = self.ps_stream(owner)
            if data is None or dest.data is None or not self.world.spend(len(data) + len(dest.data)):
                dest.data = None
            else:
                dest.data = dest.data[:dest.position] + data + dest.data[dest.position + len(data):]
                dest.position += len(data)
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
        self.world.within(len(value) <= self.ps_size)
        return value[:self.ps_size]

    def ps_assigned(self, expression, depth=0):
        """What an assignment stores: a text, a number, a list or a table. None when a command gives it or it is unknown."""
        self.ps_expression_depth += 1
        try:
            if self.world.within(self.ps_expression_depth + depth <= MAX_NESTING):
                return self.ps_assignment_value(expression, depth)
        finally:
            self.ps_expression_depth -= 1

    def ps_assignment_value(self, expression, depth):
        expression = expression.strip()
        if expression.startswith(","):  # ",x" hands an array on as one thing.
            expression = expression[1:].lstrip()
        expression = self.ps_head(expression)
        expression = re.sub(r"(?i)^\[(?:ordered|pscustomobject|psobject|hashtable|system\.collections\.hashtable)\]\s*(?=@\{)",
                            "", expression)
        if re.match(r"(?i)@?\(\s*new-scheduledtask", expression):
            inside, tail = _group(expression.lstrip("@"), "(", ")")
            if not tail.strip():
                return self.ps_assigned(inside, depth + 1)
        if match := re.fullmatch(r"(?i)(?:get-variable|gv|variable|get-item\s+variable:|gi\s+variable:)"
                                 r"\s*(?:-name\s+)?['\"]?([\w*?]+)['\"]?(\s+-va\w*)?",
                                 expression):
            name = match[1]
            if "*" in name or "?" in name:  # Obfuscators spell a command with letters of the name of a variable.
                fits = [known for known in PS_VARIABLES if fnmatchcase(known.casefold(), name.casefold())]
                name = fits[0] if len(fits) == 1 else ""
            value = self.names.get("$" + name.casefold(), PS_VARIABLES.get(name))
            return value if match[2] or value is None else {"name": name, "value": value}
        if match := re.fullmatch(r"\+\+\s*(\$\w+)", expression):
            key = match[1].casefold()
            if type(self.names.get(key)) is int:
                value = self.names[key] + 1
                if not self.quiet:
                    self.names[key] = value
                return value
            return None
        if match := re.fullmatch(r"(?i)split-path\s+(.+)", expression, re.S):
            position, options, switches, unknown = _ps_parameters(self.ps_literals(match[1]), ("path", "literalpath"),
                                                                  ("parent", "leaf"))
            path = options.get("literalpath", options.get("path", position[0] if position else "$unknown"))
            if unknown or "$" in path:
                return None
            return (ntpath.basename if "leaf" in switches else ntpath.dirname)(path)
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
        content = self.ps_content(expression)
        if content is not None:
            return content
        if match := re.fullmatch(r"(?i)new-object\s+(?:(-comobject|-typename)\s+)?"
                                 r"""('(?:''|[^'])*'|"[^"]*"|\$\w+|[\w.]+(?:\[\])?)(.*)""", expression, re.S):
            kind, rest = match[2], match[3].strip()
            kind = self.names.get(kind.casefold()) if kind.startswith("$") else _ps_value(kind)
            if not isinstance(kind, str):
                return None
            kind = kind.casefold()
            if match[1] and match[1].casefold() == "-comobject":
                return (kind,) if kind in ("wscript.shell", "shell.application") and not rest else None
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
        if match := re.fullmatch(r"(?i)get-command\s+(?:-name\s+)?(\S.*)", expression, re.S):
            pattern = _value(match[1], ".ps1", self)
            if pattern is None and re.fullmatch(r"[\w*?-]+", match[1]):
                pattern = match[1]
            if isinstance(pattern, str) and len(pattern) < 128 and re.fullmatch(r"[\w*?-]+", pattern):
                # A wildcard can also match commands installed outside the model.
                matches = [name for name in (*PS_COMMANDS, *PS_ALIASES, *self.functions)
                           if fnmatchcase(name, pattern.casefold())]
                matches = list(dict.fromkeys(matches))
                if len(matches) == 1:
                    return ("command", matches[0], any(char in pattern for char in "*?"))
            return None
        if expression.startswith("{") and expression.endswith("}"):
            body, tail = _group(expression, "{", "}")
            if not tail:
                return ("scriptblock", body)
        if expression.startswith("@{"):
            inside, tail = _group(expression[1:], "{", "}")
            if tail.strip():
                return None
            entries = (re.fullmatch(r"""([\w-]+|'(?:''|[^'])*'|"[^"]*")\s*=\s*(.*)""", part, re.S)
                       for _, part in self.world.limit(_statements(inside, ".ps1"), MAX_MENTIONS))
            table = {}
            cuts = self.world.cuts
            for entry in entries:
                if not entry or (key := _ps_value(entry[1]).casefold()) in table:
                    return None
                table[key] = self.ps_assigned(entry[2], depth + 1)
            return table if cuts == self.world.cuts else None
        if PS_JOINED.fullmatch(expression) and self.world.spend(len(expression)):  # One long list, written in parts.
            return [int(item, 0) for item in re.findall(r"0[xX][\da-fA-F]+|\d+", expression)]
        listed = expression.lstrip("@")
        listed = listed[1:-1].strip() if listed.startswith("(") and listed.endswith(")") else expression
        if PS_NUMBERS.fullmatch(listed) and self.world.spend(len(listed)):  # Too long to be read token by token.
            return [int(item, 0) for item in listed.split(",")]
        value = _value(expression, ".ps1", self) if expression else None
        cuts = self.world.cuts
        parts = list(self.world.limit(_commas(expression, ".ps1"), MAX_TOKENS)) if value is None else ()
        if len(parts) > 1 and self.world.cuts == cuts:
            values = [_value(part, ".ps1", self) for part in parts]
            return None if None in values else values
        return value

    def ps_value_of(self, code):
        """What the statements of a parenthesized group give back. None when they start something or it cannot be told."""
        self.ps_expression_depth += 1
        try:
            if not self.world.within(self.ps_expression_depth <= MAX_SHELLS):
                return None
            called = [(function, function[1]) for function in self.functions.values()]
            with self.ps_result() as result, self.ps_scope(True):
                for _ in self.powershell(code, False, 1):
                    for function, before in called:  # Its starts are still to be reported.
                        function[1] = before
                    return None
            return self.ps_result_value(result) if result else None
        finally:
            self.ps_expression_depth -= 1

    def ps_map(self, expression, element, position, count):
        """A function of one element and its position for the arithmetic of a decoding loop, and whether it gives
        characters. None when the expression is anything else. element and position are patterns."""
        text, chars = expression.strip().rstrip(";"), False
        text = re.sub(r"\[\s*\(([^()\[\]]*%[^()\[\]]*)\)\s*\]", r"[\1]", text)  # $k[($i % $k.Length)]
        if len(text) > 400:
            return None
        if cast := re.match(r"(?i)\[char\]\s*(?=\()", text):
            text, chars = text[cast.end():], True
        # The element becomes #e, its position #i, and a key that repeats #k0.
        tables = []
        text = re.sub(element, " #e ", text, flags=re.I)

        def key(match):
            table = self.names.get(match[1].casefold())
            try:
                table = _ps_bytes(table) if not isinstance(table, str) else [ord(char) for char in table]
            except (TypeError, ValueError):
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
            if not table or index.strip() != "#i" or not re.fullmatch(r"\d{1,6}", length) or not 0 < int(length) <= len(table):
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
            old[:count] = result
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
        """A member whose name sits in a variable, and a method reached through itself, written the plain way."""
        def named(match):
            value = self.names.get(match[1].casefold())
            return "." + value if isinstance(value, str) and re.fullmatch(r"[A-Za-z_]\w{0,40}", value) else match[0]
        part = re.sub(r"(?<=[\w)\]}])\.\(\s*(\$\w+)\s*\)", named, part)
        return re.sub(r"(?i)\.invoke\.invoke\(\s*\$null\s*,\s*@\(\s*\)\s*\)", ".Invoke()", part)

    def ps_head(self, text, uncertainty=None):
        """Resolve a cmdlet invoked through an alias, quoted name or scalar expression."""
        text = re.sub(r"(?i)^((?:&\s*|\.\s+)?)microsoft\.powershell\.\w+\\(?=\w+-)", r"\1", text)
        call = re.match(r"(?:&\s*|\.\s+|\.(?=[($]))", text)
        rest = text[call.end():] if call else text
        word = re.match(r"[\w%-]+(?=\s|$|[({])", rest)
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
                if rest[end:end + 1] and not rest[end].isspace():
                    return text
            except (_Unknown, IndexError, TypeError, ValueError, OverflowError):
                return text
        else:
            return text
        aliases = self.names.get(("$alias", name.casefold()), PS_ALIASES.get(name.casefold()))
        target = aliases.casefold() if aliases is not None else name.casefold()
        if target == "$unknown":
            return "$unknown " + text
        if target in self.functions or target in PS_COMMANDS or PS_START.match(target):
            # Only local functions need to keep the call's scope marker.
            prefix = ". " if call and call[0].startswith(".") and target in self.functions else ""
            return prefix + (aliases if aliases is not None else name) + rest[end:]
        if aliases and isinstance(aliases, str):
            return "& " + _ps_quote(aliases) + rest[end:]
        return text

    def ps_inner_calls(self, rest, guard, depth):
        """Run the calls of functions that stand in parentheses as arguments, and put variables with the answers there."""
        for number in range(8):
            masked = _ps_outer(rest)
            found = next((match for match in re.finditer(r"(?<![\w$)\]])@?\(\s*([\w-]+)(?=\s)", masked)
                          if match[1].casefold() in self.functions), None)
            if found is None:
                break
            inside, tail = _group(rest[found.start():].lstrip("@"), "(", ")")
            with self.ps_scope(True), self.ps_result() as result:
                yield from self.powershell(inside, guard, depth + 1)
            name = f"ps_answer{depth}_{number}"
            self.names["$" + name] = self.ps_result_value(result)
            rest = f"{rest[:found.start()]}${name}{tail}"
        return rest

    def ps_arguments(self, rest):
        """The values of the arguments that stand behind the name of a function."""
        held = []

        def hold(match):  # Bytes and objects cannot be written out as text, so they are handed over as they are.
            value = self.ps_assigned(match[0]) if "." in match[0] else self.names.get(match[0].casefold())
            if value is None or isinstance(value, (str, int)) or match.string.count('"', 0, match.start()) % 2:
                return match[0]
            held.append(value)
            return f"'\ue000{len(held) - 1}'"

        rest = re.sub(r"(?<!\S)\$\w+(?:\.\w+)?(?!\S)", hold, rest)
        start = 0
        for _ in range(16):  # A list or bytes written in parentheses stay one argument.
            if not (found := re.compile(r"(?<!\S)@?\(").search(_ps_outer(rest), start)):
                break
            _, tail = _group(rest[found.end() - 1:], "(", ")")
            end = len(rest) - len(tail)
            value = self.ps_assigned(rest[found.start():end]) if not tail or tail[0].isspace() else None
            start = end
            if isinstance(value, (list, bytes, bytearray)):
                held.append(value)
                rest = f"{rest[:found.start()]}'\ue000{len(held) - 1}'{rest[end:]}"
                start = found.start() + 1
        tokens = PS_TOKEN.findall(self.ps_literals(rest, unknown_values=True, arrays=True, numbers=True))
        # A number written bare is a number for the function too.
        values = [None if token == "$unknown" else int(token, 0) if PS_BARE_NUMBER.fullmatch(token) else _ps_value(token)
                  for token in tokens]
        return [held[int(value[1:])] if isinstance(value, str) and value[:1] == "\ue000" else value for value in values]

    def ps_block_args(self, tail):
        """The arguments behind a block that is called where it stands."""
        tail = tail.strip()
        if tail.startswith("("):
            inside, after = _group(tail, "(", ")")
            if not after.strip():
                return [self.ps_assigned(inside)]
        return self.ps_arguments(tail) if tail else []

    def ps_bind(self, params, args):
        declared = []
        for part in self.world.limit(_commas(params, ".ps1"), MAX_MENTIONS):
            part = re.sub(PS_ATTRIBUTE, "", part)
            match = re.fullmatch(r"\s*(?:\[([\w.]+(?:\[\])?)\]\s*)?(\$\w+)(?:\s*=\s*(.*))?\s*", part, re.S)
            if not match:
                return
            declared.append((match[2].casefold(), match[1], match[3]))
        named, positional = {}, []
        switches = {key for key, cast, _ in declared if cast and cast.casefold() == "switch"}
        values = iter(args)
        for token in values:
            if isinstance(token, str) and token.startswith("-"):
                flag = token[1:].casefold()
                keys = [key for key, _, _ in declared if key[1:].startswith(flag)]
                key = "$" + flag if "$" + flag in keys else keys[0] if len(keys) == 1 else None
                if key:
                    named[key] = True if key in switches else next(values, None)
                    continue
            positional.append(token)
        values = iter(positional)
        missing = object()
        for key, cast, default in declared:
            value = named[key] if key in named else False if key in switches else next(values, missing)
            if value is missing:
                value = self.ps_assigned(default) if default is not None else None
            if isinstance(value, str) and cast and cast.casefold() in ("byte", "int", "int32", "char[]", "byte[]"):
                value = _value(f"[{cast}]" + _ps_quote(value), ".ps1", self)
            elif (cast and cast.casefold() == "char[]" and isinstance(value, PS_SEQUENCE) and len(value) <= self.ps_size
                    and all(type(item) is int and 0 <= item < 0x10000 for item in value)):
                value = [chr(item) for item in value]
            self.names[key] = value
        self.arguments = tuple(values)

    def ps_params(self, code, args):
        self.arguments = tuple(None if arg == "$unknown" else arg for arg in args)
        if match := re.match(r"\s*(?:" + PS_ATTRIBUTE + r"\s*)*param\s*(?=\()", code, re.I):
            params, code = _group(code[match.end():], "(", ")")
            self.ps_bind(params, self.arguments)
            return code
        return code

    def ps_environment(self, word, part, guard):
        """Set a variable of the environment through its drive or through .NET. True when the statement did that."""
        if call := PS_SET_ENVIRONMENT.match(part):
            name, value, *scope = [*_call_values(part[call.end():], ".ps1", self), None, None][:3]
            if scope[0] is not None and str(scope[0]).casefold() not in ("process", "0"):
                self.world.note_tool(self.ps_literals(part), guard, tool=True)
                return True
        elif word in ("set-item", "si", "new-item", "ni", "set-content", "sc") and re.search(r"\benv:", part, re.I):
            args, options, switches, unknown = _ps_parameters(self.ps_literals(part[len(word):], unknown_values=True),
                                                              ("path", "literalpath", "value", "name", "itemtype"),
                                                              ("force", "passthru"))
            if "whatif" in switches:
                return True
            path = options.get("literalpath", options.get("path"))
            if path is None:
                path = args.pop(0) if args else ""
            drive = re.fullmatch(r"env:\\?(\w+)", path, re.I)
            if not drive or unknown:
                return False
            name, value = drive[1], options.get("value", args[0] if args else None)
        else:
            return False
        if isinstance(name, str):
            self.ps_names("$env:")["$env:" + name.casefold()] = None if guard or value == "$unknown" else value
        return True

    def ps_store(self, assignment, value, guard, block=False):
        cast, raw, index, op = assignment.groups()[:4]
        key = raw.casefold().replace("{", "").replace("}", "")
        names = self.ps_names(key)
        key = re.sub(r"^\$(?:script|global|local):", "$", key)
        if block and not guard:
            # Inside an uncertain block the block itself can rely on a plain variable.
            if index or "." in key or key.startswith("$env:"):
                guard = True
            else:
                if self.ps_doubted is None:
                    self.ps_doubted = {}
                self.ps_doubted[id(names), key] = names, key
        old = names.get(key)
        if key.startswith("$env:") and key not in names:
            reference = f"%{key[5:]}%"
            old = self.expand(reference)
            old = "" if old == reference else old  # One that is not there yet reads as empty.
        at = _value(index.lstrip()[1:-1], ".ps1", self) if index else None
        if index:
            if not isinstance(old, (list, bytearray, bytes)):
                names[key] = None
                return
            if type(at) is not int or not -len(old) <= at < len(old):
                self.ps_invalidate(old)
                names[key] = None
                return
            prior = old[at]
        else:
            prior = old
        if op == "+=" and not guard and key not in names and not index and isinstance(value, (str, int)):
            pass  # Nothing was there before, so the sum is what is added.
        elif op != "=" and not guard:
            if type(prior) is int and (type(value) is int or op in ("++", "--")):
                value = prior + (1 if op == "++" else -1 if op == "--" else value if op == "+=" else -value)
            elif op == "+=" and isinstance(prior, str) and isinstance(value, str):
                value = prior + value if self.world.within(len(prior) + len(value) <= self.ps_size) else None
            elif op == "+=" and isinstance(prior, PS_SEQUENCE) and value is not None:
                more = value if isinstance(value, PS_SEQUENCE) else [value]
                value = [*prior, *more] if self.world.within(len(prior) + len(more) <= self.ps_size) else None
            else:
                value = None
        if cast:
            value = self.ps_cast(cast.casefold(), value)
        if guard or isinstance(value, (str, list, bytes, bytearray)) and not self.world.spend(len(value)):
            value = None
        if index:
            if value is None or isinstance(old, (bytearray, bytes)) and (type(value) is not int or not 0 <= value <= 255):
                self.ps_invalidate(old)
                names[key] = None
            elif isinstance(old, bytes):
                replacement = bytearray(old)
                replacement[at] = value
                for scope in self.names.maps if isinstance(self.names, ChainMap) else (self.names,):
                    for alias, candidate in scope.items():
                        if candidate is old:
                            scope[alias] = replacement
            else:
                old[at] = value
            return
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
        names[key] = bytearray(value) if isinstance(value, bytes) else list(value) if isinstance(value, range) else value

    def ps_cast(self, cast, value):
        if cast == "[hashtable]" and isinstance(value, dict) or cast in ("[string[]]", "[object[]]", "[array]") and isinstance(value, list):
            return value
        try:
            if cast in ("[byte[]]", "[char[]]") and isinstance(value, PS_SEQUENCE):
                return bytearray(value) if cast == "[byte[]]" else [_Value.character(item) for item in value]
            if cast == "[char[]]" and isinstance(value, str):
                return list(value)
            if isinstance(value, (int, str)) and type(value) is not bool:
                return _value(cast + (_ps_quote(value) if isinstance(value, str) else str(value)), ".ps1", self)
        except (_Unknown, TypeError, ValueError, OverflowError):
            pass
        return None

    def ps_invalidate(self, value):
        for scope in self.names.maps if isinstance(self.names, ChainMap) else (self.names,):
            for key, item in scope.items():
                if item is value:
                    scope[key] = None

    @contextmanager
    def ps_result(self):
        previous, self.ps_results = self.ps_results, []
        try:
            yield self.ps_results
        finally:
            self.ps_results = previous

    def ps_emitted(self, value, guard, piped=False):
        if self.ps_results is not None and not piped:
            # Bytes stay together: what takes them gets them back as bytes, however many they are.
            self.ps_results.extend([None] if guard else value if isinstance(value, (list, range)) else [value])

    def ps_result_value(self, items):
        if None in items:
            return None
        return items[0] if len(items) == 1 else items

    def ps_function_call(self, text):
        if match := re.match(r"(?:\.\s+)?([\w-]+)(?=[\s(]|$)", text):
            name = match[1].casefold()
            if name in self.functions:
                return name, text[match.end():]
        # A static method of a class that the script declares: "[Name]::Method($a, $b)".
        if match := re.match(r"\s*(\[[\w.]+\]\s*::\s*\w+)\s*(?=\()", text):
            name = re.sub(r"\s+", "", match[1].casefold())
            if name in self.functions and not _group(text[match.end():], "(", ")")[1].strip():
                return name, text[match.end():]
        return None

    def ps_class(self, part, body):
        """Keep the static methods of a class like functions, so that a call of one runs what stands in it."""
        if not (declared := re.match(r"(?i)class\s+(\w+)", part)):
            return
        masked = _script_code(body, ".ps1", mask_strings=True)
        methods = re.finditer(r"(?i)\bstatic\s+(?:hidden\s+)?(?:\[[\w.\[\], ]+\]\s*)?(\w+)\s*(?=\()", masked)
        for method in self.world.limit(methods, MAX_MENTIONS):
            params, tail = _group(body[method.end():], "(", ")")
            inside, _ = _group(tail.lstrip(), "{", "}")
            name = f"[{declared[1]}]::{method[1]}".casefold()
            self.functions[name] = [inside, True, f"({params})"]  # The class itself is walked, so it counts as read.

    def ps_invoke(self, part, word, called, piped, pipe_value):
        """The code, local-scope flag and arguments of a local script invocation."""
        if word in ("invoke-expression", "iex"):
            operand = re.sub(r"(?i)^\s*-command\s+", "", part[len(word):]).strip()
            value = self.ps_assigned(operand) if operand else pipe_value if pipe_value is not None else self.ps_assigned(piped)
            return (value if isinstance(value, str) else None), False, ()
        if word == "invoke-command" and (group := re.match(r"(?i)\s*(?:-scriptblock\s+)?(?=\()", part[len(word):])):
            inside, tail = _group(part[len(word) + group.end():], "(", ")")
            value = self.ps_assigned(inside)
            if isinstance(value, tuple) and value[0] == "scriptblock":
                _, options, _, unknown = _ps_parameters(self.ps_literals(tail, arrays=True), ("argumentlist",), (), arrays=True)
                args = options.get("argumentlist", ())
                return (None if unknown else value[1]), True, args if isinstance(args, tuple) else (args,)
        if word == "invoke-command" and "{" not in _script_code(part, ".ps1", mask_strings=True):
            rest = self.ps_literals(part[len(word):], arrays=True)
            position, opts, switches, unknown = _ps_parameters(rest, ("scriptblock", "filepath", "computername", "argumentlist",
                                                                     "session", "credential", "configurationname"),
                                                               ("asjob", "nolocalscope"), arrays=True)
            value = self.ps_assigned(opts.get("scriptblock", position[0] if position else ""))
            local = not ({"computername", "session", "filepath"} & opts.keys() or "asjob" in switches or unknown)
            source = value[1] if local and isinstance(value, tuple) and value[0] == "scriptblock" else None
            args = opts.get("argumentlist", ())
            return source, "nolocalscope" not in switches, args if isinstance(args, tuple) else (args,)
        if invoke := re.search(r"\.(invoke|invokereturnasis|invokescript)\s*(?=\()", _ps_outer(part), re.I):
            owner = self.ps_assigned(part[:invoke.start()])
            if isinstance(owner, tuple) and owner[0] == "scriptblock" and invoke[1].casefold() != "invokescript":
                args, tail = _group(part[invoke.end():], "(", ")")
                values = _call_values(args, ".ps1", self) if args.strip() else []
                return (None if tail.strip() else owner[1]), True, values
            if owner == ("invoke-command",) and invoke[1].casefold() == "invokescript":
                args = _call_values(part[invoke.end():], ".ps1", self)
                return (args[0] if len(args) == 1 and isinstance(args[0], str) else None), True, ()
            if owner is None or owner == ("assembly-method",):
                return None, True, ()
        if called or part.startswith(". "):
            value = self.ps_assigned(part[2:].lstrip() if part.startswith(". ") else part)
            if isinstance(value, tuple) and value[0] == "scriptblock":
                return value[1], not part.startswith(". "), ()
        return None

    def ps_switch(self, head, body, guard, depth):
        flags, _, operand = head[6:].partition("(")
        flags = {flag.casefold() for flag in flags.split()}
        known = flags <= {"-exact", "-casesensitive", "-wildcard", "-regex"} and "-casesensitive" not in flags
        value = self.ps_assigned(operand.strip().removesuffix(")")) if known else None
        value = None if self.world.chance(value) else value
        matched, possible, default = False, False, None
        for _ in self.world.limit(range(MAX_MENTIONS + 1), MAX_MENTIONS):
            arm = re.match(r"""\s*(default|\$[\w:]+|-?\d+|'(?:''|[^'])*'|"(?:`.|[^"])*")\s*(?=\{)""", body, re.I)
            if not arm:
                if body.strip():
                    yield from self.powershell(body, True, depth)
                break
            block, body = _group(body[arm.end():], "{", "}")
            if arm[1].casefold() == "default":
                default = block
                continue
            key = self.ps_assigned(arm[1])
            equal = self.ps_case(flags, str(key), str(value)) if type(value) in (str, int) and type(key) in (str, int) else None
            matched |= equal is True
            possible |= equal is None
            if equal is not False:
                ended = yield from self.powershell(block, guard or equal is None, depth)
                if ended == "break":
                    return
                if ended == "maybe break":
                    guard = True
                    continue
                if ended:
                    return ended
            if not body.strip():
                break
        if default is not None and not matched:
            ended = yield from self.powershell(default, guard or possible, depth)
            if ended not in ("break", "maybe break"):
                return ended

    def ps_case(self, flags, key, value):
        """Whether an arm of switch takes this value. None when that cannot be told."""
        if not flags & {"-wildcard", "-regex"}:
            return key.casefold() == value.casefold()
        if len(key) > 64 or len(value) > 256:
            return None
        if "-wildcard" in flags:
            return fnmatchcase(value.casefold(), key.casefold())
        if len(re.findall(r"[*+]", key)) > 3 or not PS_PLAIN_PATTERN.fullmatch(key):
            return None
        return bool(re.search(key, value, re.I))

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
            old[:len(data)] = data
        else:
            return False
        return True

    def ps_loop(self, word, head, body, tail, guard, depth):
        """Yield starts across a bounded loop and return its exit status."""
        if word == "for":
            inside, _ = _group(head[3:].lstrip(), "(", ")")
            parts = inside.split(";")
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
        limit, endless = self.ps_rounds(test, body) if word != "for" or not test else (self.ps_loop_limit, False)
        for i in range(limit + 1):
            known = True if word == "do" and not i else self.ps_test(test) if test else True if word == "for" else None
            if negate and i and known is not None:
                known = not known
            if known is False:
                return
            if endless and i >= limit or not self.world.within(i < limit and self.ps_worth(i)) or not self.step(test):
                return "maybe break"
            ended = yield from self.powershell(body, guard or known is None, depth)
            if ended in ("break", "maybe break"):
                return ended if ended == "maybe break" else None
            if ended not in (None, "continue", "maybe continue"):
                return ended
            if update:
                yield from self.powershell(update, guard or known is None, depth)
            if known is None or guard:
                return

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
        pieces, done = [], 0
        while reader.at < len(reader.tokens):
            start, match = reader.at, reader.tokens[reader.at]
            token, before, written = match[0], part[max(0, match.start() - 1):match.start()], None
            if token == "@" and (name := re.compile(r"\w+").match(part, match.end())):
                table = self.names.get("$" + name[0].casefold())
                if isinstance(table, dict):
                    written = " ".join(f"-{key}:${str(value).lower()}" if type(value) is bool else
                                       f"-{key} " + _ps_quote(" ".join(map(str, value)) if isinstance(value, list)
                                                              else "$unknown" if value is None or isinstance(value, tuple) else str(value))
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
                    if isinstance(value, (str, int)) and type(value) is not bool and not plain and part[end:end + 1] in ("", " ", "\t", "\n", "\r", ")", ",", ";"):
                        written = str(value) if numbers and type(value) is int and value >= 0 else _ps_quote(str(value))
                    elif arrays and (isinstance(value, list) and all(isinstance(item, str) for item in value)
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
        return self.ps_expand("".join(pieces) + part[done:])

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
            caller = self.ps_assigned(part[:call.start()])
            expected = {"run": "wscript.shell", "exec": "wscript.shell", "shellexecute": "shell.application",
                        "create": "win32-process", "start": "diagnostics.process"}[method]
            if caller is not None and caller != (expected,):
                return None
            if caller is None and not owner.startswith(("$", "(")):
                return None
            guard = guard or caller is None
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
        names, functions, arguments = self.names, self.functions, self.arguments
        if local:
            self.names = names.new_child() if isinstance(names, ChainMap) else ChainMap({}, names)
            self.functions = functions.copy()
        try:
            yield
        finally:
            self.names, self.functions, self.arguments = names, functions, arguments

    @contextmanager
    def ps_job_scope(self):
        names, functions, arguments = self.names, self.functions, self.arguments
        self.names, self.functions, self.arguments = {}, {}, ()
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
            last = cuts[-1]
            left, right = self.ps_test(text[:last.start()], depth + 1), self.ps_test(text[last.end():], depth + 1)
            decides = last[1].casefold() == "or"  # The answer of one side that settles it.
            if decides in (left, right):
                return decides
            return None if None in (left, right) else not decides
        if match := re.match(r"(-not\b|!)\s*(.+)", text, re.I | re.S):
            result = self.ps_test(match[2], depth + 1)
            return None if result is None else not result
        if text.startswith("("):
            body, tail = _group(text, "(", ")")
            if body and not tail.strip():
                return self.ps_test(body, depth + 1)
        if (match := re.fullmatch(r"(?is)(.+?)\s-ne\s+(\$\w+)", text)) and self.ps_never_set(match[2]):
            left = _value(match[1], ".ps1", self)  # "until the next one is nothing".
            if isinstance(left, (str, int)):
                return left != ""
        value = _value(text, ".ps1", self)
        if isinstance(value, (str, bool, int)) and not isinstance(value, _Drawn):
            return bool(value)
        return self.condition(self.ps_expand(text))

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
        try:
            return (yield from self.ps_statements(code, doubtful, depth))
        finally:
            if outer is None and self.ps_doubted is not None:
                for names, key in self.ps_doubted.values():
                    names[key] = None
                self.ps_doubted = None

    def ps_quiet(self):
        """Whether an expression is only looked at, so that reading must not move a stream on."""
        return False

    ps_size = MAX_SCRIPT  # The longest text or array that is kept.
    ps_depth_limit = MAX_SHELLS * 2  # Blocks and scripts inside each other.

    def ps_statements(self, code, doubtful, depth):
        """Follow conditions, blocks and functions. Returns how the code may have ended early."""
        if not self.world.within(depth <= self.ps_depth_limit) or not self.world.spend(len(code)):
            return
        self.wmi = self.wmi or "win32_process" in code.casefold()
        leaving, previous, prev_value, prev_assignment = None, "", None, None
        code = re.sub(r"\x60\r?\n", " ", code)
        statements = self.world.limit(_statements(code, ".ps1"), MAX_SCRIPT_LINES)
        trap = False
        if "trap" in code.casefold():
            statements = list(statements)
            trap = any(re.match(r"trap\s*(?:\[[^\]]+\]\s*)?\{", part, re.I) for _, part in statements)
        piping = False
        for before, part, pipes in _ps_steps(iter(statements)):
            if part.startswith("}"):
                part = part.lstrip("} ")
            if not self.step(part):
                break
            # A backtick in front of a letter of a bare word changes nothing.
            part = re.sub("(" + PS_HERE + r"""|'(?:''|[^'])*'|"(?:\x60.|[^"\x60])*")|\x60(.?)""",
                          lambda m: m[1] or m[2], part, flags=re.S)
            if not part:
                piping = piping or before == "|"  # "| & name" comes as an empty statement and the call.
                continue
            if ".(" in part or ".invoke.invoke" in part.casefold():
                part = self.ps_member_names(part)
            fed, piping = before == "|" or piping and before == "&", False
            guard = doubtful or before in ("&&", "||")
            self.ps_guard = guard or self.doubtful
            piped, previous = previous if fed else "", ""
            pipe_value, prev_value = prev_value if fed else None, None
            pipe_assignment, prev_assignment = prev_assignment if fed else None, None
            uncertainty = []
            normalized = self.ps_head("& " + part if before == "&" else part, uncertainty)
            guard = guard or bool(uncertainty)
            self.ps_guard = guard or self.doubtful
            if before != "&" or normalized != "& " + part:
                part = normalized
            if "get-random" in part.casefold():  # All of a list in random order: the same items.
                part = PS_SHUFFLE.sub(r"\1", part)
            if part.startswith(","):  # ",$value" hands an array on as one thing.
                part = part[1:].lstrip()
            if ".read" in part.casefold():  # What a stream reads into a buffer is not known.
                for name in re.findall(r"(?i)\.read(?:async)?\s*\(\s*(\$\w+)\s*,", _script_code(part, ".ps1", mask_strings=True)):
                    self.names[name.casefold()] = None
            if self.ps_default_encoding == "cp1252" and (alias := PS_WEB_ALIAS.match(part)):
                part = "invoke-webrequest" + part[alias.end():]
            self.ps_see(part, before, piped)
            self.ps_nested_requests(part, guard)
            if ">" in part:
                part, output, append = _ps_redirect(part)
                if output:
                    self.ps_item("output", self.ps_literals(output) + (" -Append" if append else ""), guard,
                                 content=self.ps_output(part))
            assignment = PS_ASSIGN.fullmatch(part)
            if assignment:
                chancy = before in ("&&", "||") or bool(uncertainty)
                uncertainty = []
                part = self.ps_head(assignment[5], uncertainty)
                chancy = chancy or bool(uncertainty)
                guard = guard or bool(uncertainty)
                self.ps_guard = guard or self.doubtful
                value = self.ps_assigned(part)
                if value is None and self.functions and "(" in part:  # A call of a function inside the expression.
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
            if self.functions and re.match(r"(?i)(?:if|while|elseif)\s*\(", part):
                # "if (($answer = fetch $list) ...)" calls the function before it looks at the answer.
                for call in PS_ASSIGNED_CALL.finditer(_ps_outer(part)):
                    if call[1].casefold() in self.functions:
                        yield from self.powershell(part[call.start(0) + 1:call.end() - 1], guard, depth + 1)
            condition = re.match(r"if\s*(?=\()", part, re.I)
            if condition:
                test, branches = _group(part[condition.end():], "(", ")")
                branches = branches.lstrip()
                if not branches.startswith("{"):
                    continue
                known = self.ps_test(test)
                yes, no = _branches(branches, "{", "}")
                ended = (yield from self.powershell(yes, guard or known is None, depth + 1)) if known is not False else None
                if known is not True and no:
                    body = no if re.match(r"(?i)if\s*\(", no) else _branches(no, "{", "}")[0]
                    otherwise = yield from self.powershell(body, guard or known is None, depth + 1)
                    ended = ended or otherwise
                if ended in PS_JUMPS and not (trap and ended == "throw"):
                    return ended
                leaving = leaving or ended
                doubtful = doubtful or bool(ended)
                continue
            dot = part.startswith(". ")
            # The name of a program file, such as sc.exe, is not the alias that it begins with.
            word = re.match(r"[\w%-]+(?![\w%-]|\.\w|[\\/:])", part[2:].lstrip() if dot else part)
            word = word[0].casefold() if word else ""
            if (PS_CHANGE.fullmatch(word) or PS_FILES.get(word) in ("delete", "new", "rename") and PS_REGISTRY_PATH.search(part)
                    or PS_CHANGE_METHOD.match(part)):
                self.world.note_tool(self.ps_literals(part), guard, tool=True)
            if self.ps_environment(word, part, guard):
                continue
            if word in ("set-variable", "sv", "new-variable", "nv"):
                args, opts, switches, unknown = _ps_parameters(self.ps_literals(part[len(word):], unknown_values=True),
                                                               ("name", "value", "scope", "description", "option"),
                                                               ("force", "passthru"))
                name = opts["name"] if "name" in opts else args.pop(0) if args else ""
                value = opts["value"] if "value" in opts else args[0] if args else pipe_value
                if re.fullmatch(r"\w+", name) and "whatif" not in switches:
                    scope = opts.get("scope", "").casefold()
                    names = self.ps_names(scope + ":") if scope else self.names
                    names["$" + name.casefold()] = None if guard or unknown or value == "$unknown" else value
                continue
            if word in ("set-wmiinstance", "swmi", "new-ciminstance", "set-ciminstance"):
                if re.search(r"(?i)__eventfilter|eventconsumer|__filtertoconsumerbinding", self.ps_literals(part)):
                    self.world.note_tool(self.ps_literals(part), guard, tool=True)
                yield from self.ps_wmi(part, guard)
                continue
            if word in PS_CHANCE or word == "select-string":
                value = None
                if word == "get-random":
                    value = self.ps_random(part[len(word):], pipe_value)
                elif word != "select-string":
                    value = self.ps_assigned(word)
                previous, prev_value, prev_assignment = part, value, pipe_assignment or assignment
                if prev_assignment and not pipes:
                    self.ps_store(prev_assignment, value, guard)
                else:
                    self.ps_emitted(value, guard, pipes)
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
            if word in PS_JUMPS:
                if word == "return" and part[len(word):].strip():
                    source = part[len(word):].strip()
                    value = self.ps_assigned(source)
                    if value is None and self.ps_function_call(source):
                        yield from self.powershell(source, guard, depth + 1)
                    else:
                        self.ps_emitted(value, guard)
                return "maybe " + word if guard else word
            if word in ("new-alias", "set-alias"):
                args, opts, switches, unknown = _ps_parameters(self.ps_literals(part[len(word):], unknown_values=True),
                                                               ("name", "value", "scope", "description", "option"),
                                                               ("force", "passthru"))
                name = opts["name"] if "name" in opts else args.pop(0) if args else ""
                target = opts["value"] if "value" in opts else args[0] if args else "$unknown"
                scope = opts.get("scope", "").casefold()
                if not unknown and re.fullmatch(r"[\w%-]+", name) and "whatif" not in switches:
                    names = self.ps_names(scope + ":") if scope else self.names
                    key = ("$alias", name.casefold())
                    if word == "set-alias" or key not in names:
                        names[key] = "$unknown" if guard else target
                continue
            if word in ("write-output", "echo", "write"):
                prev_value = self.ps_assigned(re.sub(r"^\s*-inputobject\s+", "", part[len(word):].lstrip(), flags=re.I))
                previous = part
                self.ps_emitted(prev_value, guard, pipes)
                continue
            if word in ("get-content", "gc"):
                previous, prev_value = part, self.ps_content(part)
                prev_assignment = assignment
                self.ps_emitted(prev_value, guard, pipes)
                continue
            if word == "attrib" and self.ps_attributes_command(part[len(word):], guard):
                continue
            if isinstance(pipe_value, list) and re.fullmatch(r"(?i)(?:where-object|where|\?)\s*\{\s*\$_\s*\}", part):
                prev_value = [item for item in pipe_value if item != ""]
                previous, prev_assignment = part, pipe_assignment
                if pipe_assignment and not pipes:
                    self.ps_store(pipe_assignment, prev_value, guard)
                else:
                    self.ps_emitted(prev_value, guard, pipes)
                continue
            if word == "convertto-securestring" and isinstance(pipe_value, str):
                prev_value = self.ps_secure(_ps_quote(pipe_value) + part[len(word):])
                previous, prev_assignment = part, pipe_assignment
                if pipe_assignment and not pipes:
                    self.ps_store(pipe_assignment, prev_value, guard)
                continue
            if word == "out-null" and pipe_assignment:
                self.ps_store(pipe_assignment, None, guard)
                continue
            if word == "out-string" and piped and not part[len(word):].strip():
                rows = pipe_value if isinstance(pipe_value, list) else [pipe_value]
                if all(isinstance(row, str) for row in rows):
                    size = sum(map(len, rows)) + 2 * len(rows)
                    prev_value = "".join(row + "\r\n" for row in rows) if self.world.within(size <= self.ps_size) else None
                previous, prev_assignment = part, pipe_assignment
                if pipe_assignment and not pipes:
                    self.ps_store(pipe_assignment, prev_value, guard)
                else:
                    self.ps_emitted(prev_value, guard, pipes)
                continue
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
                continue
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
                continue
            if self.ps_stream_call(part, guard) or self.ps_side_method(part, guard):
                continue
            if PS_NATIVE_THREAD.search(_ps_outer(part)):
                yield _unknown_start(part), True, self.cwd
                continue
            if invocation := self.ps_invoke(part, word, before == "&", piped, pipe_value):
                source, local, args = invocation
                if source is not None and self.world.within(depth < MAX_SHELLS * 2):
                    with self.ps_scope(local):
                        source = _script_code(source, ".ps1")
                        if local or args:
                            source = self.ps_params(source, args)
                        ended = yield from self.powershell(source, guard, depth + 1)
                    if ended in PS_JUMPS and not (local and ended == "return") and not (trap and ended == "throw"):
                        return ended
                    if ended and ended.removeprefix("maybe ") != "return":
                        leaving, doubtful = ended, True
                else:
                    yield _unknown_start(part), True, self.cwd
                continue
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
                if value is None and (splat := re.search(r"(?<!\S)@(\w+)", part)):
                    table = self.names.get("$" + splat[1].casefold())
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
                continue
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
                continue
            # A group that stands for a value, such as a decoding pipeline in parentheses, is read before its blocks.
            if part.startswith("(") and before != "&" and "{" in part and (value := self.ps_assigned(part)) is not None:
                previous, prev_value = part, value
                self.ps_emitted(value, guard, pipes)
                continue
            # Any other block may run: a loop, an arm of switch or what a command such as ForEach-Object is given.
            block = re.search(r"(?<![$@])\{", _script_code(part, ".ps1", mask_strings=True))
            if block and word != "catch" or word in ("function", "filter", "class", "foreach", "for", "while", "switch"):
                if not block:
                    continue
                body, tail = _group(part[block.start():], "{", "}")
                name = re.match(r"(?:function|filter)\s+([\w-]+)", part, re.I)
                if name:
                    params = part[name.end():block.start()].strip()
                    self.functions[name[1].casefold()] = [body, False, params]
                    continue
                head = part[:block.start()].strip()
                if word == "class":
                    self.ps_class(part, body)
                if word in ("where-object", "where", "select-object", "select") and piped:
                    previous = "? " + piped.partition(" ")[2]
                if not head and before != "&":
                    previous = part
                    continue
                invoked = head in (".", "&") or not head and before == "&"
                if word in ("start-job", "start-threadjob"):
                    given = re.sub(r"(?i)(?<!\S)-scr\w*\s*$", "", head[len(word):])  # The block stands after it.
                    _, options, _, _ = _ps_parameters(self.ps_literals(given + " " + tail, arrays=True),
                                                      ("name", "scriptblock", "argumentlist"), (), arrays=True)
                    args = options.get("argumentlist", ())
                    identity = (assignment[2].casefold() if assignment else None, f'-name {options["name"].casefold()}'
                                if "name" in options else None)
                    folder, locations = self.cwd, self.locations.copy()
                    with self.ps_job_scope(), self.world.background_job(identity):
                        try:
                            body = self.ps_params(body, args if isinstance(args, tuple) else (args,))
                            yield from self.powershell(body, guard, depth + 1)
                        finally:
                            self.cwd, self.locations = folder, locations
                    previous = "start-job"
                    continue
                if word in ("for", "while", "do", "switch"):
                    with self.ps_result() if assignment else nullcontext() as result:  # $x = for (...) {...} keeps what it gives.
                        if word == "switch":
                            ended = yield from self.ps_switch(head, body, guard, depth + 1)
                        else:
                            ended = yield from self.ps_loop(word, head, body, tail, guard, depth + 1)
                    if assignment and result:
                        self.ps_store(assignment, self.ps_result_value(result), chancy, doubtful)
                    if word != "switch":  # "do {...} while (...)$text" has one more statement on the same line.
                        rest = tail
                        if word == "do" and (end := re.match(r"(?i)\s*(?:while|until)\s*(?=\()", tail)):
                            rest = _group(tail[end.end():], "(", ")")[1]
                        if rest.strip(" \t\r\n;)}") and not ended:
                            yield from self.powershell(rest, guard, depth)
                    if ended in PS_JUMPS and not (trap and ended == "throw"):
                        return ended
                    leaving = leaving or ended
                    doubtful = doubtful or bool(ended)
                    continue
                if word == "invoke-command":
                    given = re.sub(r"(?i)(?<!\S)-scr\w*\s*$", "", head[len(word):])  # The block stands after it.
                    operands = self.ps_literals(given + " " + tail, arrays=True)
                    _, options, switches, unknown = _ps_parameters(operands, ("scriptblock", "argumentlist", "inputobject",
                                                                             "computername", "session", "filepath",
                                                                             "credential", "configurationname"),
                                                                  ("asjob", "nolocalscope"), arrays=True)
                    if {"computername", "session"} & options.keys():
                        yield _unknown_start(part), True, self.cwd
                    else:
                        with self.ps_scope("nolocalscope" not in switches):
                            args = options.get("argumentlist", ())
                            body = self.ps_params(body, args if isinstance(args, tuple) else (args,))
                            yield from self.powershell(body, guard or unknown or "asjob" in switches, depth + 1)
                    continue
                certain = invoked or word in ("try", "do", "finally", "begin", "process", "end", "clean")
                rounds = [None]
                pipeline = word == "foreach-object" or head.casefold() == "foreach"
                if pipeline and piped:
                    items = pipe_value if pipe_value is not None else self.ps_items(piped)
                    if items is not None:
                        rounds, certain = items if isinstance(items, PS_SEQUENCE) else [items], True
                    else:
                        self.world.doubt_paths(map(_ps_value, PS_TOKEN.findall(piped)[1:]), self.cwd)
                if loop := re.fullmatch(r"foreach\s*\(\s*(\$\w+)\s+in\s+(.+)\)", head, re.I | re.S):
                    items = self.ps_assigned(loop[2])
                    if items is None:
                        items = self.ps_items(loop[2].strip())
                    items = [items] if isinstance(items, (str, int)) else items
                    if isinstance(items, PS_SEQUENCE) and not items:
                        continue
                    certain = isinstance(items, PS_SEQUENCE)
                    rounds = items if certain else [None]
                    simple = body.strip()
                    if PS_START.match(simple) and not re.search(r"[;|&\n]|" + re.escape(loop[1]) + r"\b", simple, re.I):
                        target, _ = _ps_start(self.ps_literals(simple))
                        program = split_command_line(target)[0]
                        if program.casefold().endswith(".exe") and _stem(program) not in MODELED_TOOLS:
                            rounds = rounds[:1]  # Every round starts the same executable.
                if loop and certain and isinstance(rounds, range) and rounds == range(len(rounds)):
                    if self.ps_decode_loop(loop[1], len(rounds), body, guard):
                        continue
                if pipeline and certain and piped and isinstance(rounds, range) and rounds == range(len(rounds)):
                    if self.ps_decode_loop("$_", len(rounds), body, guard):
                        continue
                if pipeline and certain and piped and not guard and len(rounds) > 1:
                    body = self.ps_inline(body)
                    mapping = self.ps_map(body, r"\$(?:_|psitem)\b", "", len(rounds))
                    result = mapping and self.ps_mapped(rounds, mapping, len(rounds))
                    if result is None and isinstance(rounds, range) and rounds == range(len(rounds)):
                        source = re.search(r"(\$\w+)\s*\[\s*\$_\s*\]", body)
                        data = source and self.names.get(source[1].casefold())
                        if isinstance(data, PS_SEQUENCE):
                            mapping = self.ps_map(body, re.escape(source[1]) + r"\s*\[\s*\$_\s*\]", r"\$_\b", len(rounds))
                            result = mapping and self.ps_mapped(data, mapping, len(rounds))
                    if result is not None:
                        prev_value = list(result) if isinstance(result, str) else result
                        previous, prev_assignment = part, pipe_assignment
                        if pipe_assignment and not pipes:
                            self.ps_store(pipe_assignment, prev_value, guard)
                        else:
                            self.ps_emitted(prev_value, guard, pipes)
                        continue
                collected = []
                limit = MAX_SCRIPT_LINES if pipeline or loop else MAX_MENTIONS
                for item in self.world.limit(rounds, limit):
                    if loop:
                        self.names[loop[1].casefold()] = item
                    if pipeline:
                        self.names["$_"] = item
                    with self.ps_scope(invoked and head != "."):
                        if invoked and re.match(r"\s*(?:\[[^\]]*\]\s*)*param\s*\(", body, re.I):
                            body = self.ps_params(body, self.ps_block_args(tail))
                        if pipeline or (invoked or loop) and assignment:
                            with self.ps_result() as result:
                                ended = yield from self.powershell(body, guard or not certain, depth + 1)
                            collected.extend(result)
                        else:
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
                    if ended in ("continue", "maybe continue") and loop:
                        continue
                    if ended in PS_JUMPS and not (trap and ended == "throw"):
                        return ended
                    leaving = leaving or ended
                    doubtful = doubtful or bool(ended)
                    if not self.steps:
                        break
                if (invoked or loop) and assignment and collected:
                    self.ps_store(assignment, self.ps_result_value(collected), chancy, doubtful)
                if pipeline:
                    cuts = len(rounds) > limit or self.steps <= 0
                    prev_value = None if cuts else self.ps_result_value(collected)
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
                if name.startswith("["):  # A method of a class: values between commas.
                    args = _call_values(rest, ".ps1", self) if re.sub(r"[()\s]", "", rest) else []
                else:
                    rest = yield from self.ps_inner_calls(rest, guard, depth)
                    args = self.ps_arguments(rest)
                with self.ps_scope(not dot):
                    self.arguments = args
                    if params.startswith("("):
                        self.ps_bind(_group(params, "(", ")")[0], args)
                    else:
                        body = self.ps_params(body, args)
                    if assignment:
                        with self.ps_result() as result:
                            ended = yield from self.powershell(body, guard, depth + 1)
                    else:
                        ended = yield from self.powershell(body, guard, depth + 1)
                if assignment:
                    self.ps_store(assignment, self.ps_result_value(result), chancy, doubtful)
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
            if file_call := PS_FILE_METHOD.match(part):
                if file_call[1].casefold() == "setattributes":
                    self.ps_attributes(_call_values(part[file_call.end():], ".ps1", self), guard)
                else:
                    self.ps_file(file_call, part, guard)
                continue
            if not (before == "&" or part.startswith("&") or dot):
                value = self.ps_assigned(part) if part[0] in "'\"$[@(-!" or part[0].isdigit() else None
                if value is not None:
                    previous, prev_value = part, value
                    self.ps_emitted(value, guard, pipes)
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
                launch = _ps_start(part)
                if launch is None:
                    yield _unknown_start(statement), True, self.cwd
                    continue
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
        if not depth:
            for body, called, params in list(self.functions.values()):
                if not called:
                    with self.ps_scope(True), self.world.forecasting(True):
                        # Parameters take their defaults. The others, switches too, are not known.
                        before = dict(self.names)
                        if params.startswith("("):
                            self.ps_bind(_group(params, "(", ")")[0], ())
                        else:
                            body = self.ps_params(body, ())
                        for name, value in self.names.items():
                            if value is False and before.get(name) is not False:
                                self.names[name] = None
                        yield from self.powershell(body, True, 1)
        return leaving
