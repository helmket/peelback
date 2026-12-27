"""Reads Python programs without running them.

An interpreter of its own works through the source. It calculates with real numbers and text, so it opens every layer
that decodes and executes the next one. Everything outside, such as files, the network and other programs, only exists
as a name. A call to it is noted and gives an unknown value.
"""

import ast
import base64
import binascii
import builtins
import bz2
import codecs
import datetime
import functools
import gzip
import hashlib
import hmac
import html
import io
import itertools
import json
import lzma
import math
import ntpath
import operator
import random
import re
import string
import struct
import subprocess
import textwrap
import time
import urllib.parse
import uuid
import zlib

from unpack_wincrypt import Aes, Rc4

MAX_STEPS = 12_000_000
MORE_STEPS = 2_000_000  # For the functions that nothing called, after the program used up its steps.
MAX_DEPTH = 400  # Calls inside each other.
MAX_VALUE = 64 * 1024 * 1024  # Characters or bytes that one operation may build.
MAX_BITS = 1 << 20
MAX_TURNS = 3  # Rounds of an endless loop that does something outside.
MAX_CODE = 300  # Pieces of code that a program makes and runs.
MAX_NAME = 160
MAX_FOLDED = 4096
HOME = "C:\\Users\\User"
ENVIRONMENT = {
    "USERNAME": "User", "USERPROFILE": HOME, "HOMEPATH": "\\Users\\User", "HOMEDRIVE": "C:", "SYSTEMDRIVE": "C:",
    "APPDATA": HOME + "\\AppData\\Roaming", "LOCALAPPDATA": HOME + "\\AppData\\Local", "TEMP": HOME + "\\AppData\\Local\\Temp",
    "TMP": HOME + "\\AppData\\Local\\Temp", "PROGRAMDATA": "C:\\ProgramData", "PROGRAMFILES": "C:\\Program Files",
    "PROGRAMFILES(X86)": "C:\\Program Files (x86)", "SYSTEMROOT": "C:\\Windows", "WINDIR": "C:\\Windows",
    "COMPUTERNAME": "DESKTOP-4F2K9QD", "COMSPEC": "C:\\Windows\\System32\\cmd.exe", "OS": "Windows_NT", "PUBLIC": "C:\\Users\\Public",
    "NUMBER_OF_PROCESSORS": "8", "PROCESSOR_ARCHITECTURE": "AMD64",
}
MISSING = object()
OPEN, CLOSE = "\u2039\u203a"  # Around the name of something that is not known, in a text that is otherwise known.


class Unknown:
    """Something outside the program, or what came from there. Its name says where it is from."""

    __slots__ = ("name",)

    def __init__(self, name):
        self.name = name if len(name) <= MAX_NAME else name[:MAX_NAME]

    def __str__(self):
        for pattern, words in ORIGINS:
            if pattern.search(self.name):
                return f"{OPEN}{words}{CLOSE}"
        return f"{OPEN}{self.name}{CLOSE}"

    __repr__ = __str__


class Remote(Unknown):
    def __init__(self, name, endpoint="", condition=False, channel=True):
        super().__init__(name)
        self.endpoint, self.condition = endpoint, condition
        self.channel = channel


class Request(Unknown):
    def __init__(self, endpoint, method):
        super().__init__("urllib.request.Request")
        self.endpoint, self.method = endpoint, method


class Dispatch:
    def __init__(self, selector, handlers):
        self.selector, self.handlers = selector, handlers


ORIGINS = tuple((re.compile(pattern), words) for pattern, words in (
    (r"^input\(|\.stdin\b", "typed text"),
    (r"\.recv\w*\(|\.makefile\(", "data from the network"),
    (r"^(?:requests|httpx|aiohttp|urllib\w*|cloudscraper|http\.client)\..*\((?!.*\.status)", "answer from the web"),
    (r"^(?:subprocess|os\.popen)\b.*\(", "output of a program"),
    (r"^(?:pyperclip|win32clipboard|clipboard)\.", "clipboard"),
))


class Builtin:
    __slots__ = ("name",)

    def __init__(self, name):
        self.name = name

    def __repr__(self):
        return f"<built-in {self.name}>"


class Real:
    """A function of Python itself that only calculates."""

    __slots__ = ("name", "call")

    def __init__(self, name, call):
        self.name, self.call = name, call


class Function:
    def __init__(self, node, scope, defaults, keywords, owner=None):
        self.node, self.scope, self.defaults, self.keywords, self.owner = node, scope, defaults, keywords, owner
        self.name = getattr(node, "name", "<lambda>")
        self.calls, self.kind, self.attributes = 0, None, {}


class Bound:
    __slots__ = ("function", "instance")

    def __init__(self, function, instance):
        self.function, self.instance = function, instance


class Class:
    def __init__(self, name, bases, names):
        self.name, self.bases, self.names = name, bases, names

    def find(self, name, depth=0):
        """The attribute, or None. An unknown base may have any."""
        if name in self.names:
            return self.names[name]
        for base in self.bases if depth < 32 else ():
            if isinstance(base, Class) and (found := base.find(name, depth + 1)) is not MISSING:
                return found
        return MISSING

    def outside(self, depth=0):
        """The first base that is not part of the program."""
        for base in self.bases if depth < 32 else ():
            found = base.outside(depth + 1) if isinstance(base, Class) else base
            if found is not None:
                return found
        return None


class Instance:
    def __init__(self, cls, loose=False):
        self.cls, self.names = cls, {}
        self.loose = loose  # Not every attribute has been set, so one that is missing says nothing.


class Parent:
    """What super() gives."""

    def __init__(self, cls, instance):
        self.cls, self.instance = cls, instance


class Error:
    """An exception as a value."""

    def __init__(self, name, args=()):
        self.name, self.args = name, tuple(args)

    def __str__(self):
        return f"{self.name}: {' '.join(map(str, self.args))}" if self.args else self.name


class Code:
    """What compile() or marshal.loads() gave."""

    def __init__(self, text=None, data=None, mode="exec"):
        self.text, self.data, self.mode = text, data, mode


class File:
    def __init__(self, path, mode, content=None):
        self.path, self.mode, self.content = path, mode, content
        self.written, self.position = [], 0


class SocketCall(Unknown):
    def __init__(self, owner, method):
        super().__init__(owner.cls.name + "." + method)
        self.owner, self.method = owner, method


class Socket(Instance):
    def __init__(self, name, endpoint=""):
        super().__init__(Class(name, [], {}))
        self.names["peer"] = endpoint


class Memory(Instance):
    def __init__(self, executable):
        super().__init__(Class("virtual memory", [], {}))
        self.names.update(executable=executable, bytes=b"")


class Environment(dict):
    """The environment variables of Windows, whose names have no case."""

    def __getitem__(self, name):
        return super().get(str(name).upper(), Unknown(f"%{name}%"))

    def get(self, name, default=None):
        return super().get(str(name).upper(), default)

    def __contains__(self, name):
        return super().__contains__(str(name).upper())


class PathText(str):
    """A pathlib path."""


class Scope:
    __slots__ = ("names", "parent", "outer", "owner", "this")

    def __init__(self, names, parent=None, owner=None, this=None):
        self.names, self.parent, self.outer, self.owner, self.this = names, parent, {}, owner, this


class Raised(Exception):
    def __init__(self, value):
        self.value = value


class Jump(Exception):
    """Return, break, continue or the end of the program."""

    def __init__(self, kind, value=None):
        self.kind, self.value = kind, value


class Cut(Exception):
    """A limit was reached."""


# Functions that only calculate, by the name a program knows them under.
CIPHER_NAMES = ("Crypto.Cipher", "Cryptodome.Cipher")


def _inflate(data, wbits=15, bufsize=0):
    worker = zlib.decompressobj(wbits)
    result = worker.decompress(bytes(data), MAX_VALUE)
    if worker.unconsumed_tail:
        raise Cut
    if not worker.eof:
        raise zlib.error("incomplete or truncated stream")
    return result


def _limited(module):
    def run(data, *_, **__):
        with module.open(io.BytesIO(bytes(data))) as stream:
            result = stream.read(MAX_VALUE + 1)
        if len(result) > MAX_VALUE:
            raise Cut
        return result
    return run


def _unpad(data, size=16, style="pkcs7"):
    count = data[-1]
    if not 0 < count <= size or data[-count:] != bytes([count]) * count:
        raise ValueError("Padding is incorrect.")
    return data[:-count]


def _pad(data, size=16, style="pkcs7"):
    count = size - len(data) % size
    return bytes(data) + bytes([count]) * count


def _aes(key, mode, iv, data, encrypt=False):
    cipher = Aes(bytes(key))
    if mode == "ecb":
        blocks = [data[at:at + 16] for at in range(0, len(data), 16)]
        return b"".join(cipher._encrypt_block(block) if encrypt else cipher._decrypt_blocks(block) for block in blocks)
    if mode in ("ctr", "gcm", "eax"):
        counter = int.from_bytes(iv, "big")
        size, out = 1 << 128, bytearray()
        for at in range(0, len(data), 16):
            block = cipher._encrypt_block((counter % size).to_bytes(16, "big"))
            out += bytes(a ^ b for a, b in zip(data[at:at + 16], block))
            counter = counter + 1 if mode != "gcm" else counter >> 32 << 32 | (counter + 1) & 0xFFFFFFFF
        return bytes(out)
    if encrypt:
        out, last = bytearray(), bytes(iv)
        for at in range(0, len(data), 16):
            last = cipher._encrypt_block(bytes(a ^ b for a, b in zip(data[at:at + 16], last)))
            out += last
        return bytes(out)
    plain = cipher._decrypt_blocks(data)
    return bytes(a ^ b for a, b in zip(plain, bytes(iv) + data))


def _fernet(key, token):
    key = base64.urlsafe_b64decode(key)
    raw = base64.urlsafe_b64decode(token)
    if len(key) != 32 or len(raw) < 57 or raw[0] != 0x80:
        raise ValueError("Invalid token")
    return _unpad(_aes(key[16:], "cbc", raw[9:25], raw[25:-32]))


def _pbkdf2(password, salt, dkLen=16, count=1000, prf=None, hmac_hash_module=None):
    name = hmac_hash_module.name.rpartition(".")[2].lower() if isinstance(hmac_hash_module, Unknown) else "sha1"
    raw = password.encode() if isinstance(password, str) else bytes(password)
    return hashlib.pbkdf2_hmac(name, raw, bytes(salt), min(count, 2_000_000), dkLen)


def _join(*parts):
    return ntpath.join(*(str(part) for part in parts))


REAL = {
    **{f"base64.{name}": getattr(base64, name) for name in dir(base64) if re.fullmatch(r"\w*(?:en|de)code\w*", name)
       and name not in ("encode", "decode")},
    **{f"binascii.{name}": getattr(binascii, name) for name in dir(binascii) if callable(getattr(binascii, name))
       and not isinstance(getattr(binascii, name), type) and name[0] != "_"},
    "zlib.decompress": _inflate, "zlib.compress": zlib.compress, "zlib.crc32": zlib.crc32, "zlib.adler32": zlib.adler32,
    "zlib.decompressobj": zlib.decompressobj,
    "bz2.decompress": _limited(bz2), "bz2.compress": bz2.compress, "gzip.decompress": _limited(gzip), "gzip.compress": gzip.compress,
    "lzma.decompress": _limited(lzma), "lzma.compress": lzma.compress,
    "codecs.decode": codecs.decode, "codecs.encode": codecs.encode,
    **{f"hashlib.{name}": getattr(hashlib, name) for name in
       ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "sha3_512", "blake2b", "blake2s", "new", "pbkdf2_hmac")},
    "hmac.new": hmac.new, "hmac.digest": hmac.digest, "hmac.compare_digest": hmac.compare_digest,
    "struct.unpack": struct.unpack, "struct.pack": struct.pack, "struct.calcsize": struct.calcsize, "struct.unpack_from": struct.unpack_from,
    "struct.iter_unpack": struct.iter_unpack,
    "json.loads": json.loads, "json.dumps": lambda value, *_, **__: json.dumps(value, default=str),
    "ast.literal_eval": ast.literal_eval, "html.unescape": html.unescape, "html.escape": html.escape,
    **{f"urllib.parse.{name}": getattr(urllib.parse, name) for name in
       ("quote", "unquote", "quote_plus", "unquote_plus", "urlencode", "urljoin", "urlparse", "urlsplit", "parse_qs", "unquote_to_bytes")},
    **{f"re.{name}": getattr(re, name) for name in
       ("sub", "subn", "findall", "search", "match", "fullmatch", "split", "compile", "escape", "finditer")},
    **{f"math.{name}": getattr(math, name) for name in dir(math) if name[0] != "_" and callable(getattr(math, name))
       and name not in ("factorial", "comb", "perm", "prod")},
    **{f"operator.{name}": getattr(operator, name) for name in dir(operator) if callable(getattr(operator, name))
       and name.strip("_") not in ("pow", "ipow", "lshift", "ilshift", "mul", "imul", "attrgetter", "methodcaller", "call")
       and not name.startswith("__")},
    **{f"itertools.{name}": getattr(itertools, name) for name in
       ("cycle", "chain", "islice", "zip_longest", "count", "repeat", "accumulate", "product", "permutations", "combinations",
        "groupby", "starmap", "takewhile", "dropwhile", "compress")},
    "itertools.chain.from_iterable": itertools.chain.from_iterable,
    "functools.reduce": functools.reduce,
    "textwrap.dedent": textwrap.dedent, "string.capwords": string.capwords,
    "random.Random": random.Random, "io.BytesIO": io.BytesIO, "io.StringIO": io.StringIO, "uuid.UUID": uuid.UUID,
    **{f"{name}.PBKDF2": _pbkdf2 for name in ("Crypto.Protocol.KDF", "Cryptodome.Protocol.KDF")},
    **{f"{name}.{call}": function for name in ("Crypto.Util.Padding", "Cryptodome.Util.Padding")
       for call, function in (("unpad", _unpad), ("pad", _pad))},
    "os.path.join": _join, "ntpath.join": _join,
    **{f"os.path.{name}": getattr(ntpath, name) for name in ("basename", "dirname", "splitext", "split", "normpath", "isabs")
    },
    "os.path.abspath": lambda path: ntpath.normpath(ntpath.join(HOME + "\\Desktop", str(path))),
    "os.path.realpath": lambda path, **_: ntpath.normpath(ntpath.join(HOME + "\\Desktop", str(path))),
    "os.path.expanduser": lambda path: str(path).replace("~", HOME, 1) if str(path).startswith("~") else path,
    "os.path.expandvars": lambda path: re.sub(r"%([^%]+)%|\$\{?(\w+)\}?", lambda match: ENVIRONMENT.get(
        (match[1] or match[2]).upper(), match[0]), str(path)),
    "os.fspath": str, "os.getcwd": lambda: HOME + "\\Desktop", "os.getlogin": lambda: "User", "getpass.getuser": lambda: "User",
    "platform.system": lambda: "Windows", "platform.release": lambda: "10", "platform.version": lambda: "10.0.19045",
    "platform.node": lambda: ENVIRONMENT["COMPUTERNAME"], "platform.machine": lambda: "AMD64",
    "platform.platform": lambda *_, **__: "Windows-10-10.0.19045-SP0", "platform.architecture": lambda *_: ("64bit", "WindowsPE"),
    "socket.gethostname": lambda: ENVIRONMENT["COMPUTERNAME"], "tempfile.gettempdir": lambda: ENVIRONMENT["TEMP"],
    "sys.getrecursionlimit": lambda: 1000, "sys.getsizeof": lambda value, *_: 64, "sys.gettrace": lambda: None,
}
CONSTANTS = {
    **{f"string.{name}": getattr(string, name) for name in dir(string) if isinstance(getattr(string, name), str) and name[0] != "_"},
    "os.name": "nt", "os.sep": "\\", "os.linesep": "\r\n", "os.pathsep": ";", "os.curdir": ".", "sys.platform": "win32",
    "sys.version_info": (3, 11, 9, "final", 0), "sys.version": "3.11.9 (tags/v3.11.9:de54cf5) [MSC v.1938 64 bit (AMD64)]",
    "sys.hexversion": 0x030B09F0, "sys.executable": HOME + "\\AppData\\Local\\Programs\\Python\\Python311\\python.exe",
    "sys.maxsize": (1 << 63) - 1, "sys.byteorder": "little", "sys.prefix": "C:\\Python311",
    "math.pi": math.pi, "math.e": math.e, "math.inf": math.inf, "os.devnull": "nul", "sys.flags.interactive": 0,
    **{f"re.{name}": getattr(re, name) for name in ("I", "IGNORECASE", "S", "DOTALL", "M", "MULTILINE", "X", "VERBOSE", "A", "ASCII", "U")},
    **{f"subprocess.{name}": value for name, value in (("PIPE", -1), ("STDOUT", -2), ("DEVNULL", -3), ("CREATE_NO_WINDOW", 0x08000000),
                                                       ("SW_HIDE", 0), ("CREATE_NEW_CONSOLE", 16))},
    **{f"winreg.{name}": Unknown(name) for name in ("HKEY_CURRENT_USER", "HKEY_LOCAL_MACHINE", "HKEY_CLASSES_ROOT", "HKEY_USERS")},
    **{f"{name}.AES.block_size": 16 for name in CIPHER_NAMES},
}
INVENTED = ("os.", "platform.", "socket.", "getpass.", "tempfile.", "sys.")
# Values of these types cannot reach anything outside, so the program may use their methods.
PLAIN = (str, bytes, bytearray, int, float, bool, complex, type(None), range, slice)
HOLDERS = (list, tuple, dict, set, frozenset)
SAFE = PLAIN + HOLDERS + (
    re.Pattern, re.Match, type(hashlib.md5()), type(hashlib.blake2b()), type(hashlib.blake2s()), hmac.HMAC, type(zlib.decompressobj()),
    io.BytesIO, io.StringIO, random.Random, uuid.UUID, datetime.datetime, datetime.date, datetime.timedelta,
    urllib.parse.ParseResult, urllib.parse.SplitResult, type({}.keys()), type({}.values()), type({}.items()), memoryview)
TYPES = {name: getattr(builtins, name) for name in (
    "str", "bytes", "bytearray", "int", "float", "bool", "complex", "list", "tuple", "dict", "set", "frozenset", "range", "slice",
    "memoryview")}
ERRORS = {name: value for name, value in vars(builtins).items() if isinstance(value, type) and issubclass(value, BaseException)}
SIMPLE = {name: getattr(builtins, name) for name in (
    "abs", "all", "any", "ascii", "bin", "chr", "divmod", "enumerate", "format", "hash", "hex", "len", "max", "min", "oct", "ord",
    "reversed", "round", "sorted", "sum", "zip")}
BUILTINS = {*TYPES, *ERRORS, *SIMPLE, "print", "input", "open", "exec", "eval", "compile", "__import__", "globals", "locals", "vars", "dir",
            "getattr", "setattr", "delattr", "hasattr", "isinstance", "issubclass", "callable", "iter", "next", "map", "filter", "repr",
            "type", "object", "super", "property", "staticmethod", "classmethod", "id", "pow", "exit", "quit", "help", "breakpoint",
            "__build_class__"}
DUNDERS = {"__add__", "__radd__", "__mul__", "__xor__", "__rxor__", "__sub__", "__mod__", "__getitem__", "__contains__", "__len__",
           "__iter__", "__eq__", "__ne__", "__lt__", "__gt__", "__str__", "__repr__", "__and__", "__or__", "__floordiv__", "__next__",
           "__setitem__", "__invert__", "__neg__", "__truediv__", "__rshift__", "__int__", "__bool__", "__format__", "__hash__"}
BINARY = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv,
          ast.Mod: operator.mod, ast.Pow: operator.pow, ast.LShift: operator.lshift, ast.RShift: operator.rshift, ast.BitOr: operator.or_,
          ast.BitXor: operator.xor, ast.BitAnd: operator.and_, ast.MatMult: operator.matmul}
SPECIAL = {ast.Add: "add", ast.Sub: "sub", ast.Mult: "mul", ast.Div: "truediv", ast.FloorDiv: "floordiv", ast.Mod: "mod", ast.Pow: "pow",
           ast.LShift: "lshift", ast.RShift: "rshift", ast.BitOr: "or", ast.BitXor: "xor", ast.BitAnd: "and", ast.MatMult: "matmul"}
COMPARE = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}
UNARY = {ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Invert: operator.invert}

# What a call to a library does, from its name. The words after it say which argument tells the most.
WEB = r"(?:requests|httpx|aiohttp|urllib3?|urllib2|cloudscraper|curl_cffi|tls_client|http\.client|grequests)(?:\.\w+)*\."
ACTIONS = tuple((kind, re.compile(pattern), wanted) for kind, pattern, wanted in (
    ("download", r"urllib\.(?:request\.)?urlretrieve|wget\.download", "url"),
    ("send", WEB + r"(?:post|put|patch)", "url"),
    ("request", WEB + r"(?:get|head|options|delete|request|urlopen|open|stream|ws_connect|Request)", "url"),
    ("request", r"websockets?\.(?:\w+\.)*(?:connect|create_connection|WebSocketApp)|http\.client\.HTTPS?Connection|"
                r"ftplib\.FTP(?:_TLS)?|smtplib\.SMTP(?:_SSL)?|paramiko\..*\.connect|telebot\.TeleBot|discord\.\w*Webhook.*", "address"),
    ("connect", r"socket\..*(?:connect|connect_ex|create_connection|sendto)|asyncio\.open_connection", "address"),
    ("listen", r"socket\..*(?:bind|create_server)|http\.server\.\w*HTTPServer|socketserver\.\w+Server|flask\..*\.run|asyncio\.start_server",
     "address"),
    ("send-mail", r"smtplib\..*\.(?:sendmail|send_message)|ftplib\..*\.stor\w+", "all"),
    ("send-data", r"socket\..*\.(?:send|sendall)", "all"),
    ("run", r"os\.(?:system|popen|startfile|exec\w+|spawn\w+|posix_spawn)|subprocess\.(?:Popen|run|call|check_call|check_output|getoutput|"
            r"getstatusoutput)|commands\.getoutput|asyncio\.create_subprocess_\w+|pty\.spawn|.*WScript\.Shell.*\.Run|win32api\.(?:WinExec|"
            r"ShellExecute)|.*shell32\.ShellExecute[AW]|.*kernel32\.(?:WinExec|CreateProcess[AW])", "command"),
    ("install", r"pip\..*main", "all"),
    ("delete", r"os\.(?:remove|unlink|rmdir|removedirs)|shutil\.rmtree|pathlib\..*\.(?:unlink|rmdir)", "all"),
    ("copy", r"shutil\.(?:copy\w*|move)|os\.(?:rename|replace)", "all"),
    ("registry", r"(?:winreg|_winreg|win32api)\.(?:SetValueEx?|CreateKeyEx?|DeleteKeyEx?|DeleteValue|Reg(?:SetValueEx|CreateKeyEx?|"
                 r"DeleteKeyEx?|DeleteValue))", "all"),
    ("inject", r".*\.(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread(?:Ex)?|QueueUserAPC|NtCreateThreadEx|SetThreadContext|"
               r"NtWriteVirtualMemory|NtMapViewOfSection)", "none"),
    ("shellcode", r".*\.(?:CreateThread|HeapCreate|EnumWindows)|ctypes\.CFUNCTYPE", "none"),
    ("native", r"ctypes\.(?:windll|oledll|cdll|CDLL|WinDLL|OleDLL|PyDLL)\b.*", "all"),
    ("keys", r"pynput\.(?:keyboard|mouse)\.(?:\w*Listener|GlobalHotKeys)|keyboard\.(?:on_press\w*|on_release\w*|hook\w*|record|"
             r"read_event|read_key)|(?:pyHook|pyWinhook)\..*|mouse\.hook|.*\.SetWindowsHookEx[AW]|.*\.GetAsyncKeyState", "none"),
    ("input", r"pyautogui\.(?!screenshot)\w+|pynput\..*\.(?:press|release|click|type|move)|keyboard\.(?:write|press\w*|send|block_key)|"
              r".*\.(?:BlockInput|SendInput|mouse_event|keybd_event)", "none"),
    ("screen", r"(?:PIL\.)?ImageGrab\.grab\w*|pyautogui\.screenshot|pyscreenshot\.grab|mss\..*(?:grab|shot)|.*\.BitBlt", "none"),
    ("camera", r"cv2\.VideoCapture", "none"),
    ("microphone", r"pyaudio\..*open|sounddevice\.(?:rec|InputStream)|speech_recognition\.Microphone", "none"),
    ("clipboard", r"pyperclip\.(?:paste|copy|waitFor\w+)|win32clipboard\.\w*Clipboard\w*|clipboard\.(?:paste|copy)", "all"),
    ("secrets", r"(?:.*\.)?CryptUnprotectData|browser_cookie3\.\w+|keyring\.get_\w+|win32cred\.Cred(?:Read|Enumerate)", "none"),
    ("checks", r".*\.(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess)|psutil\.(?:process_iter|"
               r"virtual_memory|cpu_count|disk_usage|boot_time|pids)|uuid\.getnode|sys\.settrace", "none"),
    ("end-process", r"psutil\..*\.(?:kill|terminate)|os\.kill", "all"),
    ("persist", r".*\.(?:RegisterTaskDefinition|CreateShortcut|CreateShortCut)", "all"),
))
ADDRESS = re.compile(r"(?:https?|wss?|ftps?|tcp)://", re.I)
LOADED = re.compile(r"(?:__import__|importlib\.(?:import_module|__import__))")
SOCKETS = {"socket.socket", "socket.create_connection", "websocket.create_connection", "websocket.WebSocket", "websockets.connect"}
SOCKET_READ = {"recv", "recvfrom", "recv_into", "read", "readline", "readexactly", "readuntil"}
TELEGRAM_API = "https://api.telegram.org"
RESOURCE_PATHS = tuple((re.compile(pattern, re.I), description) for pattern, description in (
    (r"(?:^|[/\\])(?:Login Data|Login Data For Account|logins\.json|key[34]\.db)$", "browser login databases"),
    (r"(?:^|[/\\])(?:Cookies|cookies\.sqlite)$", "browser cookie databases"),
    (r"(?:^|[/\\])(?:Web Data|formhistory\.sqlite)$", "browser autofill databases"),
    (r"(?:^|[/\\])(?:History|places\.sqlite)$", "browser history databases"),
    (r"(?:^|[/\\])discord(?:canary|ptb|development)?[/\\](?:Local Storage|Local State)(?:[/\\]|$)", "Discord local account data"),
    (r"(?:^|[/\\])tdata(?:[/\\]|$)", "Telegram local session data"),
    (r"(?:^|[/\\])(?:wallet\.dat|Electrum[/\\]wallets|Exodus[/\\]exodus\.wallet)(?:[/\\]|$)", "cryptocurrency wallet files"),
))
ORDER_ACTIONS = {"run": "start a program", "read": "read files", "write": "write files", "append": "change files", "delete": "delete files",
                 "copy": "copy or move files", "screen": "take screenshots", "keys": "watch keystrokes", "clipboard": "access the clipboard",
                 "download": "download files", "unknown-code": "run supplied code", "end-process": "end processes",
                 "persist": "set a program to start again later", "send-data": "send data", "send": "send data", "registry": "change the registry"}


class Interpreter:
    def __init__(self, source, name, events, deadline=math.inf):
        self.events, self.deadline = events, deadline
        self.source, self.path = source, HOME + "\\Desktop\\" + (name or "script.py")
        self.steps = self.depth = self.doubt = 0
        self.outside = 0  # Calls to something outside, by which an endless loop is told.
        self.invented = 0  # Uses of what Peelback made up about the computer, such as folder names.
        self.limit = MAX_STEPS
        self.kept, self.latest, self.level = [], (0, 0, None), 0  # Syntax trees, and the innermost code that ran.
        self.functions, self.used, self.files, self.open_files = [], set(), {self.path.casefold(): source}, []
        self.codes, self.folded, self.imported = set(), {}, set()
        self.orders, self.order_actions, self.resources = [], {}, {}
        self.globals = {"__name__": "__main__", "__file__": self.path, "__builtins__": Unknown("builtins"), "__doc__": None,
                        "__package__": None, "__spec__": None, "__loader__": Unknown("__loader__")}
        self.random = random.Random(0)
        self.constants = {**CONSTANTS, "sys.argv": [self.path], "sys.modules": {}, "sys.path": [HOME + "\\Desktop"],
                          "os.environ": Environment(ENVIRONMENT)}
        context = getattr(events, "context", {})
        self.constants["sys.argv"] += context.get("arguments", [])
        self.constants["os.environ"].update({key.upper(): value for key, value in context.get("environment", {}).items()})
        self.files.update({self.full(path).casefold(): data for path, data in context.get("files", {}).items()
                           if self.full(path).casefold() != self.path.casefold()})
        self.evaluators = {getattr(ast, name[5:]): getattr(self, name) for name in dir(self) if name.startswith("expr_")}
        self.runners = {getattr(ast, name[5:]): getattr(self, name) for name in dir(self)
                        if name.startswith("stmt_") and hasattr(ast, name[5:])}

    # The program as a whole

    def run(self):
        tree = parse(self.source)
        from unpack_pyarmor import report, source_marker
        opened = []
        if armor := source_marker(tree):
            from unpack_pyc import read_code
            found, constants, computed = armor
            opened = [lambda data=data: read_code(data, "unprotected.pyc", self, Scope(self.globals), report=True)
                      for data in report(found, constants, self.events, self.deadline, computed).values()]
        self.kept.append(tree)
        self.latest = 0, len(self.source), tree
        whole = self.deadline
        self.deadline -= (whole - time.monotonic()) / 4
        for part in (*opened, lambda: self.program(tree.body), self.unused_functions):
            try:
                part()
            except Jump:
                pass
            except Cut:
                self.events.note("The program does more than Peelback works through, so this list can be incomplete.")
                self.limit, self.doubt, self.yields = self.steps + MORE_STEPS, 0, ()
            self.deadline = whole
            self.close_files()
        self.describe_observations()

    def program(self, statements):
        scope, before = Scope(self.globals), self.doubt
        for statement in statements:
            try:
                self.body((statement,), scope)
            except Raised as error:
                self.events.note(f"The program would stop with an error in line {statement.lineno} ({self.reason(error.value)[:200]}). "
                                 "Peelback read on behind it.")
                self.doubt = before + 1  # Peelback may be wrong about the error.
        self.doubt = before

    def reason(self, error):
        return str(error) if isinstance(error, Error) else self.name_of(error.cls if isinstance(error, Instance) else error)

    def unused_functions(self):
        """Functions that nothing called may still run: as handlers, or when some condition is met."""
        self.doubt += 1
        instances = {}
        for number in range(2000):
            if number >= len(self.functions):
                break
            function = self.functions[number]
            if function.calls or isinstance(function.node, ast.Lambda):
                continue
            arguments = []
            if isinstance(function.owner, Class) and function.kind != "staticmethod":
                instance = instances.get(function.owner)
                if instance is None:
                    instance = instances[function.owner] = Instance(function.owner, loose=True)
                    start = function.owner.find("__init__")
                    if isinstance(start, Function):
                        self.try_function(start, [instance])
                    if function.calls:
                        continue
                arguments = [instance]
            self.try_function(function, arguments)
        self.doubt -= 1

    def try_function(self, function, arguments):
        limit = self.limit
        self.limit = min(limit, self.steps + 100_000)
        try:
            self.call_function(function, arguments, {}, fill=True)
        except Cut:
            if self.limit == limit or time.monotonic() > self.deadline:
                raise
        except (Jump, Raised):
            pass
        finally:
            self.limit = limit

    def step(self, count=1):
        self.steps += count
        if self.steps > self.limit or self.steps % 1024 < count and time.monotonic() > self.deadline:
            raise Cut

    def look_at_clock(self):
        if self.steps > self.limit or time.monotonic() > self.deadline:
            raise Cut

    def note(self, kind, detail=""):
        self.events.action(kind, detail, bool(self.doubt))
        if self.orders and kind in ORDER_ACTIONS:
            self.order_actions.setdefault(self.orders[-1], {})[ORDER_ACTIONS[kind]] = None

    def on_order(self, value, run):
        if not isinstance(value, Remote) or not value.condition:
            return run()
        self.orders.append(value.endpoint or "the network")
        try:
            return run()
        finally:
            self.orders.pop()

    def describe_observations(self):
        for endpoint, actions in list(self.order_actions.items())[:6]:
            self.events.note(f"On order from {endpoint}, the program may {', '.join(actions)}.")
        for description, target in list(self.resources.items())[:8]:
            self.events.note(f"The program looks for {description}: {target}.")

    def handover(self):
        for key, value in self.constants["os.environ"].items():
            if ENVIRONMENT.get(key) != value:
                self.events.variable(key, value)

    def resource(self, target):
        if not isinstance(target, str) or len(target) > 1000:
            return
        for pattern, description in RESOURCE_PATHS:
            if pattern.search(target):
                self.resources.setdefault(description, target)

    # Statements

    def body(self, statements, scope):
        for statement in statements:
            self.step()
            runner = self.runners.get(type(statement))
            if runner:
                try:
                    runner(statement, scope)
                except (Raised, Jump, Cut):
                    raise
                except RecursionError:
                    raise Raised(Error("RecursionError")) from None
                except Exception as exc:  # What a real calculation raised, the program can catch.
                    raise Raised(Error(type(exc).__name__, exc.args)) from None

    def maybe(self, run):
        """Run what may or may not happen. A jump out of it does not count for the rest."""
        self.doubt += 1
        try:
            run()
        except (Jump, Raised) as left:
            return left
        finally:
            self.doubt -= 1
        return None

    def stmt_Expr(self, node, scope):
        self.value(node.value, scope)

    def stmt_Assign(self, node, scope):
        value = self.value(node.value, scope)
        for target in node.targets:
            self.assign(target, value, scope)

    def stmt_AnnAssign(self, node, scope):
        if node.value is not None:
            self.assign(node.target, self.value(node.value, scope), scope)

    def stmt_AugAssign(self, node, scope):
        old = self.value(node.target, scope)
        self.assign(node.target, self.binary(type(node.op), old, self.value(node.value, scope), True), scope)

    def stmt_FunctionDef(self, node, scope):
        function = self.make_function(node, scope)
        value = function
        for decorator in reversed(node.decorator_list):
            maker = self.value(decorator, scope)
            if isinstance(maker, Builtin) and maker.name in ("staticmethod", "classmethod", "property"):
                function.kind = maker.name
            elif isinstance(maker, Unknown):
                if not maker.name.endswith((".setter", ".wraps()", ".getter")):
                    self.library(maker.name, [function], {})
            else:
                made = self.call(maker, [value], {})
                value = made if not isinstance(made, Unknown) else value
        self.store(node.name, value, scope)

    stmt_AsyncFunctionDef = stmt_FunctionDef

    def make_function(self, node, scope):
        arguments = node.args
        defaults = [self.value(item, scope) for item in arguments.defaults]
        keywords = {item.arg: self.value(value, scope) for item, value in zip(arguments.kwonlyargs, arguments.kw_defaults)
                    if value is not None}
        function = Function(node, scope, defaults, keywords, scope.owner)
        if len(self.functions) < 20_000:
            self.functions.append(function)
        return function

    def stmt_ClassDef(self, node, scope):
        bases = [self.value(base, scope) for base in node.bases if not isinstance(base, ast.Starred)]
        made = Class(node.name, bases, {})
        self.body(node.body, Scope(made.names, scope, made))
        value = made
        for decorator in reversed(node.decorator_list):
            maker = self.value(decorator, scope)
            result = self.call(maker, [value], {})
            value = result if not isinstance(result, Unknown) else value
        self.store(node.name, value, scope)

    def stmt_Return(self, node, scope):
        raise Jump("return", self.value(node.value, scope) if node.value is not None else None)

    def stmt_Break(self, node, scope):
        raise Jump("break")

    def stmt_Continue(self, node, scope):
        raise Jump("continue")

    def stmt_Delete(self, node, scope):
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.home(target.id, scope).pop(target.id, None)
            elif isinstance(target, ast.Subscript):
                owner = self.value(target.value, scope)
                if isinstance(owner, (list, dict, bytearray)):
                    del owner[self.value(target.slice, scope)]

    def stmt_Global(self, node, scope):
        for name in node.names:
            scope.outer[name] = self.globals_of(scope)

    def stmt_Nonlocal(self, node, scope):
        for name in node.names:
            at = scope.parent
            while at is not None and name not in at.names:
                at = at.parent
            scope.outer[name] = at.names if at else self.globals_of(scope)

    def stmt_If(self, node, scope):
        test = self.value(node.test, scope)
        known = self.truth(test)
        if known is None:
            left = self.on_order(test, lambda: self.maybe(lambda: self.body(node.body, scope)))
            if node.orelse:
                other = self.on_order(test, lambda: self.maybe(lambda: self.body(node.orelse, scope)))
                if left is not None and other is not None:
                    raise left if getattr(left, "value", None) is not None else other
        else:
            self.body(node.body if known else node.orelse, scope)

    def loop(self, run):
        """One round. Returns whether the loop goes on."""
        try:
            run()
        except Jump as jump:
            if jump.kind == "break":
                return False
            if jump.kind != "continue":
                raise
        return True

    def stmt_While(self, node, scope):
        waiting = 0
        while True:
            known = self.truth(self.value(node.test, scope))
            if known is False:
                break
            before = self.outside
            if known is None:
                self.maybe(lambda: self.body(node.body, scope))
                return
            if not self.loop(lambda: self.body(node.body, scope)):
                return
            if self.outside > before:
                waiting += 1
                if waiting >= MAX_TURNS and isinstance(node.test, ast.Constant):
                    return
                if waiting >= 1000:
                    return
        self.body(node.orelse, scope)

    def stmt_For(self, node, scope):
        items = self.value(node.iter, scope)
        if isinstance(items, (Unknown, Instance, Builtin, File)) and not (isinstance(items, File) and items.content is not None):
            if isinstance(items, Instance) and self.special(items, "__iter__"):
                items = self.call_special(items, "__iter__")
            if not isinstance(items, (list, tuple)):
                self.assign(node.target, Unknown(self.name_of(items) + "[]"), scope)
                self.maybe(lambda: self.body(node.body, scope))
                return
        waiting = 0
        for item in self.each(items):
            before = self.outside
            self.assign(node.target, item, scope)
            if not self.loop(lambda: self.body(node.body, scope)):
                return
            waiting += self.outside > before
            if waiting >= 256:
                return
        self.body(node.orelse, scope)

    stmt_AsyncFor = stmt_For

    def stmt_Try(self, node, scope):
        try:
            before = self.outside
            try:
                self.body(node.body, scope)
            except Raised as error:
                handler = next((item for item in node.handlers if self.catches(item, error.value, scope)), None)
                if handler is None:
                    raise
                self.handle(handler, error.value, scope)
            else:
                self.body(node.orelse, scope)
                if self.outside > before:  # A call to the outside can fail.
                    for handler in node.handlers:
                        self.maybe(lambda: self.handle(handler, Unknown("error"), scope))
        finally:
            self.body(node.finalbody, scope)

    stmt_TryStar = stmt_Try

    def handle(self, handler, error, scope):
        if handler.name:
            self.store(handler.name, error, scope)
        self.body(handler.body, scope)

    def catches(self, handler, error, scope):
        if handler.type is None or isinstance(error, Unknown):
            return True
        wanted = self.value(handler.type, scope)
        names = {self.name_of(item) for item in (wanted if isinstance(wanted, tuple) else (wanted,))}
        if isinstance(error, Error):
            raised = ERRORS.get(error.name)
            return error.name in names or raised is not None and any(issubclass(raised, ERRORS[name]) for name in names if name in ERRORS)
        while isinstance(error, (Instance, Class)):
            cls = error.cls if isinstance(error, Instance) else error
            if cls.name in names or cls.outside() is not None and self.name_of(cls.outside()) in names:
                return True
            error = next((base for base in cls.bases if isinstance(base, Class)), None)
        return bool(names & {"Exception", "BaseException"})

    def stmt_Raise(self, node, scope):
        value = self.value(node.exc, scope) if node.exc is not None else Error("Exception")
        if isinstance(value, Builtin):
            value = Error(value.name)
        raise Raised(value)

    def stmt_Assert(self, node, scope):
        if self.truth(self.value(node.test, scope)) is False:
            raise Raised(Error("AssertionError"))

    def stmt_With(self, node, scope):
        opened = []
        for item in node.items:
            value = self.value(item.context_expr, scope)
            opened.append(value)
            if isinstance(value, Instance) and self.special(value, "__enter__"):
                value = self.call_special(value, "__enter__")
            if item.optional_vars is not None:
                self.assign(item.optional_vars, value, scope)
        try:
            self.body(node.body, scope)
        finally:
            for value in opened:
                if isinstance(value, File):
                    self.close(value)
                elif isinstance(value, Instance) and self.special(value, "__exit__"):
                    self.call_special(value, "__exit__", None, None, None)

    stmt_AsyncWith = stmt_With

    def stmt_Import(self, node, scope):
        for item in node.names:
            self.note_import(item.name)
            self.store(item.asname or item.name.partition(".")[0], Unknown(item.name if item.asname else item.name.partition(".")[0]), scope)

    def stmt_ImportFrom(self, node, scope):
        module = "." * node.level + (node.module or "")
        self.note_import(module)
        for item in node.names:
            if item.name == "*":
                if module == "builtins":
                    continue
                scope.names.setdefault("*", []).append(module)
            else:
                self.store(item.asname or item.name, self.member(Unknown(module), item.name), scope)

    def note_import(self, name):
        if name not in self.imported and len(self.imported) < 500:
            self.imported.add(name)
            self.events.used(name, module=True)

    def stmt_Match(self, node, scope):
        subject = self.value(node.subject, scope)
        doubt = self.doubt
        try:
            for case in node.cases:
                bindings = {}
                known = self.match(case.pattern, subject, scope, bindings)
                if known is False:
                    continue

                def chosen():
                    for name, value in bindings.items():
                        self.store(name, value, scope)
                    guard = True if case.guard is None else self.truth(self.value(case.guard, scope))
                    if guard is None:
                        self.maybe(lambda: self.body(case.body, scope))
                    elif guard:
                        self.body(case.body, scope)
                    return guard

                if known is None:
                    before = {n: self.home(n, scope).get(n, MISSING) for n in bindings}
                    self.maybe(chosen)
                    for n, value in before.items():
                        if value is MISSING:
                            self.home(n, scope).pop(n, None)
                        else:
                            self.store(n, value, scope)
                    self.doubt += 1
                else:
                    selected = chosen()
                    if selected:
                        return
                    self.doubt += selected is None
        finally:
            self.doubt = doubt

    def match(self, pattern, subject, scope, names):
        kind = type(pattern).__name__
        if kind == "MatchAs":
            if pattern.name:
                names[pattern.name] = subject
            return True if pattern.pattern is None else self.match(pattern.pattern, subject, scope, names)
        if kind in ("MatchValue", "MatchSingleton"):
            value = self.value(pattern.value, scope) if kind == "MatchValue" else pattern.value
            return self.truth(self.compare(ast.Eq if kind == "MatchValue" else ast.Is, subject, value))
        if kind == "MatchOr":
            possible = False
            for item in pattern.patterns:
                trial = {}
                held = self.match(item, subject, scope, trial)
                if held is True:
                    names.update(trial)
                    return True
                if held is None:
                    names.update(trial)
                    possible = True
            return None if possible else False
        if kind == "MatchStar":
            if pattern.name:
                names[pattern.name] = subject
            return True
        unknown = isinstance(subject, Unknown)
        if kind == "MatchSequence":
            parts = pattern.patterns
            star = next((i for i, part in enumerate(parts) if type(part).__name__ == "MatchStar"), None)
            if unknown:
                values = [subject] * len(parts)
            elif not isinstance(subject, (list, tuple, range)) or len(subject) < len(parts) - (star is not None):
                return False
            elif star is None:
                if len(subject) != len(parts):
                    return False
                values = subject
            else:
                end = len(subject) - (len(parts) - star - 1)
                values = [*subject[:star], list(self.each(subject[star:end])), *subject[end:]]
        elif kind == "MatchMapping":
            keys = [self.value(key, scope) for key in pattern.keys]
            parts = pattern.patterns
            if not unknown and (not isinstance(subject, dict) or any(key not in subject for key in keys)):
                return False
            values = [subject] * len(parts) if unknown else [subject[key] for key in keys]
            if pattern.rest:
                names[pattern.rest] = subject if unknown else {k: v for k, v in subject.items() if k not in keys}
        elif kind == "MatchClass":
            parts = pattern.patterns + pattern.kwd_patterns
            held = self.match_class(subject, self.value(pattern.cls, scope), len(pattern.patterns), pattern.kwd_attrs)
            if held is None:
                return False
            unknown = isinstance(held, Unknown)
            values = [held] * len(parts) if unknown else held
        else:
            return None
        matches = [self.match(part, value, scope, names) for part, value in zip(parts, values)]
        return False if False in matches else None if unknown or None in matches else True

    def match_class(self, subject, kind, positional, keywords):
        if isinstance(subject, Unknown) or isinstance(kind, Unknown):
            return Unknown("class pattern")
        if not self.builtin_isinstance([subject, kind], {}, None):
            return None
        values, names = [], ()
        if positional:
            if isinstance(kind, Builtin) and kind.name in ("bool", "bytearray", "bytes", "dict", "float", "frozenset", "int",
                                                          "list", "set", "str", "tuple") and positional == 1:
                values.append(subject)
            else:
                names = kind.find("__match_args__") if isinstance(kind, Class) else ()
                if not isinstance(names, tuple) or len(names) < positional:
                    return None
                names = names[:positional]
        try:
            return (*values, *(self.member(subject, name) for name in (*names, *keywords)))
        except AttributeError:
            return None

    # Names

    def globals_of(self, scope):
        while scope.parent is not None:
            scope = scope.parent
        return scope.names

    def home(self, name, scope):
        return scope.outer.get(name, scope.names)

    def store(self, name, value, scope):
        self.home(name, scope)[name] = value

    def assign(self, target, value, scope):
        kind = type(target)
        if kind is ast.Name:
            self.store(target.id, value, scope)
        elif kind in (ast.Tuple, ast.List):
            self.spread(target.elts, value, scope)
        elif kind is ast.Starred:
            self.assign(target.value, value, scope)
        elif kind is ast.Attribute:
            owner = self.value(target.value, scope)
            self.set_member(owner, target.attr, value)
        elif kind is ast.Subscript:
            owner, key = self.value(target.value, scope), self.value(target.slice, scope)
            if isinstance(owner, (list, dict, bytearray)) and not isinstance(key, Unknown):
                if isinstance(owner, dict) and not self.hashable(key):
                    return
                if isinstance(owner, bytearray) and isinstance(value, Unknown):
                    return
                owner[key] = value
            elif isinstance(owner, Instance) and self.special(owner, "__setitem__"):
                self.call_special(owner, "__setitem__", key, value)

    def spread(self, targets, value, scope):
        if isinstance(value, Unknown):
            for number, target in enumerate(targets):
                item = value if isinstance(value, Remote) else Unknown(f"{value.name}[{number}]")
                self.assign(target, item, scope)
            return
        items = list(self.each(value))
        star = next((at for at, target in enumerate(targets) if isinstance(target, ast.Starred)), None)
        if star is not None:
            behind = len(targets) - star - 1
            items = [*items[:star], items[star:len(items) - behind], *items[len(items) - behind:]]
        if len(items) != len(targets):
            raise ValueError("wrong number of values to unpack")
        for target, item in zip(targets, items):
            self.assign(target, item, scope)

    def set_member(self, owner, name, value):
        if isinstance(owner, (Instance, Class)):
            owner.names[name] = value
        elif isinstance(owner, Function):
            owner.attributes[name] = value

    def expr_Name(self, node, scope):
        return self.load(node.id, scope)

    def load(self, name, scope):
        found = scope.outer.get(name, MISSING)
        if found is not MISSING:
            return found.get(name, Unknown(name))
        at = scope
        while at is not None:
            if name in at.names and (at is scope or at.owner is None or at.parent is None or not isinstance(at.owner, Class)
                                     or at.names is not at.owner.names):
                return at.names[name]
            at = at.parent
        if name in BUILTINS:
            return Builtin(name)
        if name == "__class__" and scope.owner:
            return scope.owner
        stars = self.globals_of(scope).get("*")
        if stars:
            return self.member(Unknown(stars[-1]), name)
        if name in ("unicode", "unichr", "xrange", "raw_input", "long", "basestring"):  # Python 2
            return Builtin({"unichr": "chr", "xrange": "range", "raw_input": "input", "long": "int"}.get(name, "str"))
        if name in ("WindowsError", "True", "False"):
            return Builtin("OSError")
        raise Raised(Error("NameError", (f"name '{name}' is not defined",)))

    # Expressions

    def value(self, node, scope):
        self.steps += 1
        if self.steps & 1023 == 0:
            self.look_at_clock()
        return self.evaluators[type(node)](node, scope)

    def expr_Constant(self, node, scope):
        return node.value

    def expr_JoinedStr(self, node, scope):
        return "".join(str(self.value(item, scope)) for item in node.values)

    def expr_FormattedValue(self, node, scope):
        value = self.value(node.value, scope)
        if node.conversion != -1:
            value = self.text(value, {115: str, 114: repr, 97: ascii}[node.conversion])
        return self.format_value(value, self.value(node.format_spec, scope) if node.format_spec is not None else "")

    def format_value(self, value, spec):
        if not isinstance(spec, str):
            return self.text(value)
        if len(spec) > 1000 or re.search(r"\d{6}", spec):
            raise Cut
        if isinstance(value, Instance) and self.special(value, "__format__"):
            return self.call_special(value, "__format__", spec)
        return format(value, spec) if isinstance(value, PLAIN) else self.text(value)

    def text(self, value, how=str):
        if isinstance(value, Instance):
            made = self.call_special(value, "__str__" if self.special(value, "__str__") else "__repr__")
            return made if isinstance(made, str) else f"<{value.cls.name}>"
        if isinstance(value, Error):
            return repr(value) if how is repr else " ".join(map(str, value.args))
        if isinstance(value, (Function, Class, Bound, Real, Code, File)):
            return f"<{self.name_of(value)}>"
        if isinstance(value, int) and value.bit_length() > MAX_BITS:
            raise Cut
        return how(value)

    def expr_List(self, node, scope):
        return self.elements(node.elts, scope)

    def expr_Tuple(self, node, scope):
        return tuple(self.elements(node.elts, scope))

    def expr_Set(self, node, scope):
        return {item for item in self.elements(node.elts, scope) if self.hashable(item)}

    def elements(self, nodes, scope):
        items = []
        for node in nodes:
            if isinstance(node, ast.Starred):
                value = self.value(node.value, scope)
                items += [value] if isinstance(value, Unknown) else self.each(value)
            else:
                items.append(self.value(node, scope))
        return items

    def expr_Dict(self, node, scope):
        made = {}
        for key, value in zip(node.keys, node.values):
            value = self.value(value, scope)
            if key is None:
                made.update(value if isinstance(value, dict) else {})
            else:
                key = self.value(key, scope)
                if self.hashable(key):
                    made[key] = value
        return made

    @staticmethod
    def hashable(value):
        try:
            hash(value)
        except TypeError:
            return False
        return True

    def expr_Lambda(self, node, scope):
        return self.make_function(node, scope)

    def expr_IfExp(self, node, scope):
        known = self.truth(self.value(node.test, scope))
        if known is None:
            self.doubt += 1
            try:
                first, second = self.value(node.body, scope), self.value(node.orelse, scope)
            finally:
                self.doubt -= 1
            return second if isinstance(first, Unknown) else first
        return self.value(node.body if known else node.orelse, scope)

    def expr_BoolOp(self, node, scope):
        wanted, unsure, value = isinstance(node.op, ast.Or), None, None
        for item in node.values:
            value = self.value(item, scope)
            known = self.truth(value)
            if known is None:
                unsure = unsure or value
            elif known is wanted:
                return unsure or value
        return unsure if unsure is not None else value

    def expr_UnaryOp(self, node, scope):
        value = self.value(node.operand, scope)
        if isinstance(node.op, ast.Not):
            known = self.truth(value)
            return value if known is None else not known
        if isinstance(value, Instance):
            return self.call_special(value, {ast.USub: "__neg__", ast.Invert: "__invert__", ast.UAdd: "__pos__"}[type(node.op)])
        return value if isinstance(value, Unknown) else UNARY[type(node.op)](value)

    def expr_BinOp(self, node, scope):
        # Long sums of text are nested as deep as they are long.
        operands = []
        while isinstance(node, ast.BinOp):
            operands.append(node)
            node = node.left
        value = self.value(node, scope)
        for part in reversed(operands):
            value = self.binary(type(part.op), value, self.value(part.right, scope))
        return value

    def binary(self, kind, left, right, own=False):
        if isinstance(left, PathText) and kind is ast.Div:
            return PathText(ntpath.join(left, str(right)))
        if isinstance(left, Instance) or isinstance(right, Instance):
            for owner, name, other in ((left, f"__{SPECIAL[kind]}__", right), (right, f"__r{SPECIAL[kind]}__", left)):
                if isinstance(owner, Instance) and self.special(owner, name):
                    return self.call_special(owner, name, other)
            return Unknown("value")
        if isinstance(left, Unknown) or isinstance(right, Unknown):
            if kind is ast.Add and (isinstance(left, str) or isinstance(right, str)) or kind is ast.Mod and isinstance(left, str):
                right = right if kind is ast.Mod else str(right)
                return left % str(right) if kind is ast.Mod else str(left) + right
            return left if isinstance(left, Unknown) else right
        if kind is ast.Mod and isinstance(left, (str, bytes)):
            self.check_format(left if isinstance(left, str) else left.decode("latin-1"))
            if isinstance(right, (tuple, dict)):
                fill = {key: self.printable(value) for key, value in right.items()} if isinstance(right, dict) else tuple(map(self.printable, right))
                return left % fill
            return left % self.printable(right)
        if kind is ast.Mult:
            for text, count in ((left, right), (right, left)):
                if isinstance(text, (str, bytes, bytearray, list, tuple)) and isinstance(count, int) and len(text) * max(count, 0) > MAX_VALUE:
                    raise Cut
            if isinstance(left, int) and isinstance(right, int) and left.bit_length() + right.bit_length() > MAX_BITS * 8:
                raise Cut
        if kind is ast.Pow and isinstance(left, int) and isinstance(right, int) and right > 0 and left.bit_length() * right > MAX_BITS:
            raise Cut
        if kind is ast.LShift and isinstance(right, int) and right > MAX_BITS:
            raise Cut
        if own and isinstance(left, list) and kind is ast.Add:
            left.extend(self.each(right))
            return left
        if kind is ast.Add and isinstance(left, (str, bytes)):
            self.step(len(left) >> 12)
        return BINARY[kind](left, right)

    def printable(self, value):
        return value if isinstance(value, PLAIN + HOLDERS) else self.text(value)

    @staticmethod
    def check_format(text):
        """A width in a format can ask for any size."""
        if any(int(width) > 100_000 for width in re.findall(r"\d{6,}", text[:100_000])[:100] if "%" in text or ":" in text or len(text) < 40):
            raise Cut

    def expr_Compare(self, node, scope):
        left = self.value(node.left, scope)
        for kind, item in zip(node.ops, node.comparators):
            right = self.value(item, scope)
            result = self.compare(type(kind), left, right)
            known = self.truth(result)
            if not known:
                return result
            left = right
        return result

    def compare(self, kind, left, right):
        unknown = left if isinstance(left, Unknown) else right if isinstance(right, Unknown) else None
        if unknown is not None:
            literal = right if unknown is left else left
            if (isinstance(unknown, Remote) and unknown.channel and kind in (ast.Eq, ast.NotEq, ast.In, ast.NotIn)
                    and isinstance(literal, (str, bytes, int))):
                return Remote(unknown.name, unknown.endpoint, True)
            if isinstance(literal, str) and unknown.name.startswith(("os.walk(", "os.listdir(")):
                self.resource(literal)
            return unknown
        if kind in (ast.Is, ast.IsNot):
            same = left is right or isinstance(left, Builtin) and isinstance(right, Builtin) and left.name == right.name
            return same is (kind is ast.Is)
        if kind in (ast.In, ast.NotIn):
            if isinstance(right, Instance):
                return self.call_special(right, "__contains__", left)
            found = left in right
            if not found and isinstance(right, HOLDERS) and any(isinstance(item, Unknown) for item in right):
                return Unknown("value")
            return found is (kind is ast.In)
        if isinstance(left, Builtin) and isinstance(right, Builtin):
            left, right = left.name, right.name
        if isinstance(left, Instance) and (name := {ast.Eq: "__eq__", ast.NotEq: "__ne__", ast.Lt: "__lt__", ast.Gt: "__gt__"}.get(kind)) \
                and self.special(left, name):
            return self.call_special(left, name, right)
        return COMPARE[kind](left, right)

    def truth(self, value):
        """True, False or None for not known."""
        if isinstance(value, Unknown):
            return None
        if isinstance(value, Instance):
            for name in ("__bool__", "__len__"):
                if self.special(value, name):
                    return self.truth(self.call_special(value, name))
            return True
        return bool(value) if isinstance(value, SAFE) else True

    def expr_NamedExpr(self, node, scope):
        value = self.value(node.value, scope)
        self.assign(node.target, value, scope)
        return value

    def expr_Starred(self, node, scope):
        return self.value(node.value, scope)

    def expr_Await(self, node, scope):
        return self.value(node.value, scope)

    def expr_Yield(self, node, scope):
        value = self.value(node.value, scope) if node.value is not None else None
        made = self.yields[-1] if self.yields else []
        made.append(value)
        if len(made) > 100_000:
            raise Jump("return")
        return None

    def expr_YieldFrom(self, node, scope):
        value = self.value(node.value, scope)
        if self.yields:
            self.yields[-1].extend([value] if isinstance(value, Unknown) else itertools.islice(self.each(value), 100_000))
        return None

    yields = ()

    def rounds(self, generators, scope, make):
        """Run make for each round of a comprehension."""
        if not generators:
            make(scope)
            return
        first, *rest = generators
        items = self.value(first.iter, scope)
        for item in (Unknown(self.name_of(items) + "[]"),) if isinstance(items, (Unknown, Instance, File)) else self.each(items):
            self.assign(first.target, item, scope)
            if all(self.truth(self.value(test, scope)) is not False for test in first.ifs):
                self.rounds(rest, scope, make)

    def comprehension(self, node, scope, add):
        inner = Scope({}, scope, scope.owner, scope.this)
        self.rounds(node.generators, inner, add)

    def expr_ListComp(self, node, scope):
        made = []
        self.comprehension(node, scope, lambda inner: made.append(self.value(node.elt, inner)))
        return made

    def expr_GeneratorExp(self, node, scope):
        return iter(self.expr_ListComp(node, scope))

    def expr_SetComp(self, node, scope):
        return {item for item in self.expr_ListComp(node, scope) if self.hashable(item)}

    def expr_DictComp(self, node, scope):
        made = {}

        def add(inner):
            key = self.value(node.key, inner)
            if self.hashable(key):
                made[key] = self.value(node.value, inner)
        self.comprehension(node, scope, add)
        return made

    def each(self, items):
        """The items of anything known, each of which counts as a step."""
        if isinstance(items, File):
            items = items.content.splitlines(True) if items.content is not None else ()
        elif isinstance(items, Instance):
            items = self.call_special(items, "__iter__")
            if isinstance(items, (Unknown, Instance)):
                return
        for item in items:
            self.steps += 1
            if self.steps & 4095 == 0:
                self.look_at_clock()
            yield item

    def expr_Slice(self, node, scope):
        parts = [None if item is None else self.value(item, scope) for item in (node.lower, node.upper, node.step)]
        return Unknown("slice") if any(isinstance(item, Unknown) for item in parts) else slice(*parts)

    def expr_Subscript(self, node, scope):
        return self.subscript(self.value(node.value, scope), self.value(node.slice, scope))

    def subscript(self, owner, key):
        if isinstance(owner, Remote):
            return owner
        if isinstance(owner, Unknown) and owner.name in ("builtins", "__builtin__") and isinstance(key, str):
            return self.library_member(owner.name, key)
        if isinstance(owner, dict):
            if isinstance(key, Remote) and key.endpoint:
                handlers = [value for _, value in zip(range(50), owner.values()) if isinstance(value, (Function, Bound))]
                if handlers:
                    return Dispatch(key, handlers)
            if isinstance(key, Unknown):
                return key
            return owner[key]
        if isinstance(owner, Instance):
            return self.call_special(owner, "__getitem__", key)
        if isinstance(owner, SAFE) and not isinstance(key, Unknown):
            return owner[key]
        return Unknown(self.name_of(owner) + "[]")

    # Attributes

    def expr_Attribute(self, node, scope):
        return self.member(self.value(node.value, scope), node.attr)

    def member(self, owner, name):
        if isinstance(owner, Socket):
            return SocketCall(owner, name)
        if isinstance(owner, Remote):
            if name in ("status", "status_code", "ok", "headers"):
                return Unknown(f"{owner.name}.{name}")
            return Remote(f"{owner.name}.{name}", owner.endpoint, owner.condition, owner.channel)
        if isinstance(owner, Request) and name in ("full_url", "url"):
            return owner.endpoint
        if isinstance(owner, Unknown):
            return self.library_member(owner.name, name)
        if isinstance(owner, Instance):
            return self.instance_member(owner, name)
        if isinstance(owner, Parent):
            for base in owner.cls.bases:
                if isinstance(base, Class) and (found := base.find(name)) is not MISSING:
                    return Bound(found, owner.instance) if isinstance(found, Function) else found
            return Unknown(f"{self.name_of(owner.cls.outside() or 'object')}.{name}")
        if isinstance(owner, Class):
            found = owner.find(name)
            if found is MISSING:
                if name in ("__name__", "__qualname__"):
                    return owner.name
                outside = owner.outside()
                return Unknown(f"{self.name_of(outside) if outside is not None else owner.name}.{name}")
            return Bound(found, owner) if isinstance(found, Function) and found.kind == "classmethod" else found
        if isinstance(owner, Builtin):
            if owner.name in TYPES:
                return Real(f"{owner.name}.{name}", getattr(TYPES[owner.name], name)) if name[0] != "_" or name in DUNDERS else Unknown(name)
            return owner.name if name == "__name__" else owner if name == "__call__" else Unknown(f"{owner.name}.{name}")
        if isinstance(owner, Function):
            if name in owner.attributes:
                return owner.attributes[name]
            return owner.name if name == "__name__" else self.globals_of(owner.scope) if name == "__globals__" else owner \
                if name == "__call__" else Unknown(f"{owner.name}.{name}")
        if isinstance(owner, Error):
            return owner.args if name == "args" else Unknown(f"error.{name}")
        if isinstance(owner, PathText):
            return self.path_member(owner, name)
        if isinstance(owner, dict) and name == "get":
            return Real("dict.get", lambda key, default=None: self.subscript(owner, key) if isinstance(key, Remote) else owner.get(key, default))
        if isinstance(owner, SAFE):
            if name == "decode" and isinstance(owner, str):  # Python 2
                return Real("str.decode", lambda codec="utf-8", *_: codecs.decode(owner.encode("latin-1"), codec))
            if name == "__class__":
                return Builtin(type(owner).__name__)
            if name[0] == "_" and name not in DUNDERS or name in ("f_globals", "gi_frame"):
                return Unknown(f"value.{name}")
            found = getattr(owner, name)
            if callable(found):
                return Real(f"{type(owner).__name__}.{name}", found)
            return found if isinstance(found, SAFE) else Unknown(f"value.{name}")
        if isinstance(owner, File):
            return Unknown(f"file.{name}") if name not in ("name", "write", "read", "close", "flush", "readlines", "writelines", "readline") \
                else owner.path if name == "name" else Real(f"file.{name}", functools.partial(self.file_call, owner, name))
        return Unknown(f"{self.name_of(owner)}.{name}")

    def instance_member(self, owner, name):
        if name in owner.names:
            return owner.names[name]
        found = owner.cls.find(name)
        if found is not MISSING:
            if isinstance(found, Function):
                if found.kind == "property":
                    return self.call_function(found, [owner], {})
                return found if found.kind == "staticmethod" else Bound(found, owner.cls if found.kind == "classmethod" else owner)
            return found
        if name == "__class__":
            return owner.cls
        if name == "__dict__":
            return owner.names
        if (getter := owner.cls.find("__getattr__")) is not MISSING:
            return self.call(Bound(getter, owner), [name], {})
        outside = owner.cls.outside()
        if owner.loose:
            return Unknown(name)
        if outside is None and name not in ("__init__", "__str__"):
            raise AttributeError(f"'{owner.cls.name}' object has no attribute '{name}'")
        return Unknown(f"{self.name_of(outside) if outside is not None else owner.cls.name}().{name}")

    def library_member(self, owner, name):
        full = f"{owner}.{name}"
        if owner in ("builtins", "__builtin__"):
            if name in ("__dict__",):
                return {key: Builtin(key) for key in BUILTINS}
            return Builtin(name) if name in BUILTINS else Unknown(name)
        if full in self.constants:
            self.invented += full.startswith(("os.environ", "sys."))
            return self.constants[full]
        if name == "__dict__":
            return Unknown(full)
        if name == "__name__":
            return owner
        return Unknown(full)

    @staticmethod
    def special(owner, name):
        return owner.cls.find(name) is not MISSING

    def call_special(self, owner, name, *arguments):
        found = owner.cls.find(name)
        return Unknown(f"{owner.cls.name}.{name}") if found is MISSING else self.call(Bound(found, owner), list(arguments), {})

    def name_of(self, value):
        if isinstance(value, (Unknown, Builtin, Function, Class, Real, Error)):
            return value.name
        if isinstance(value, Bound):
            return self.name_of(value.function)
        return {Instance: "object", Code: "code", File: "file"}.get(type(value)) or (value if isinstance(value, str) and
                                                                                    len(value) < 60 else type(value).__name__)

    # Calls

    def expr_Call(self, node, scope):
        function = self.value(node.func, scope)
        arguments = self.elements(node.args, scope)
        keywords = {}
        for item in node.keywords:
            value = self.value(item.value, scope)
            if item.arg is None:
                keywords.update({str(key): held for key, held in value.items()} if isinstance(value, dict) else {})
            else:
                keywords[item.arg] = value
        if isinstance(function, Builtin):
            return self.builtin(function.name, arguments, keywords, scope)
        before = self.outside, len(self.codes), self.invented
        result = self.call(function, arguments, keywords)
        if isinstance(result, (str, bytes)) and before == (self.outside, len(self.codes), self.invented) and 0 < len(result) < 100_000:
            self.fold(node, result, function)
        return result

    def fold(self, node, value, function):
        """Remember what a call always gives, for the readable version."""
        if isinstance(value, str) and OPEN in value or isinstance(function, Real) and function.name == "file.read":
            return
        known = self.folded.get(id(node), MISSING)
        if known is MISSING:
            if len(self.folded) < MAX_FOLDED:
                self.folded[id(node)] = value
        elif known != value:
            self.folded[id(node)] = None

    def call(self, function, arguments, keywords):
        self.step()
        if isinstance(function, Dispatch):
            key = function.selector
            order = Remote(key.name, key.endpoint, True)
            for handler in function.handlers:
                self.on_order(order, lambda: self.maybe(lambda: self.call(handler, arguments, keywords)))
            return key
        if isinstance(function, SocketCall):
            return self.socket_call(function.owner, function.method, arguments)
        if isinstance(function, Remote):
            method = function.name.rpartition(".")[2]
            if function.channel and method in ("startswith", "endswith") and any(isinstance(arg, (str, bytes)) for arg in arguments):
                return Remote(function.name, function.endpoint, True)
            if function.endpoint == TELEGRAM_API and method in ("get_file", "download_file", "download_to_drive",
                                                                "download_to_memory", "download_as_bytearray"):
                self.note("request" if method == "get_file" else "download", TELEGRAM_API)
            return function
        if isinstance(function, Function):
            return self.call_function(function, arguments, keywords)
        if isinstance(function, Bound):
            inner = function.function
            if isinstance(inner, Function):
                return self.call_function(inner, [function.instance, *arguments], keywords)
            return self.call(inner, arguments, keywords)
        if isinstance(function, Real):
            return self.real(function.name, function.call, arguments, keywords)
        if isinstance(function, Unknown):
            return self.library(function.name, arguments, keywords)
        if isinstance(function, Builtin):
            return self.builtin(function.name, arguments, keywords, Scope(self.globals))
        if isinstance(function, Class):
            made = Instance(function)
            start = function.find("__init__")
            if isinstance(start, Function):
                self.call_function(start, [made, *arguments], keywords)
            elif function.outside() is not None:
                made.names["args"] = tuple(arguments)
            return made
        if isinstance(function, Instance):
            return self.call_special(function, "__call__", *arguments)
        return Unknown(f"{self.name_of(function)}()")

    def call_function(self, function, arguments, keywords, fill=False):
        if self.depth >= MAX_DEPTH:
            raise Raised(Error("RecursionError"))
        function.calls += 1
        node, names = function.node, dict(function.keywords)
        wanted = [item.arg for item in (*getattr(node.args, "posonlyargs", ()), *node.args.args)]
        names.update(zip(wanted[len(wanted) - len(function.defaults):], function.defaults))
        names.update(zip(wanted, arguments))
        if node.args.vararg:
            names[node.args.vararg.arg] = tuple(arguments[len(wanted):])
        others = {}
        for key, value in keywords.items():
            (names if key in wanted or any(item.arg == key for item in node.args.kwonlyargs) else others)[key] = value
        if node.args.kwarg:
            names[node.args.kwarg.arg] = others
        for name in (*wanted, *(item.arg for item in node.args.kwonlyargs)):
            if name not in names:
                if not fill and len(arguments) < len(wanted) and not isinstance(node, ast.Lambda) and function.owner is None:
                    raise TypeError(f"{function.name}() missing required argument: '{name}'")
                names[name] = Unknown(name)
        scope = Scope(names, function.scope, function.owner, arguments[0] if arguments else None)
        self.depth += 1
        try:
            if hasattr(function, "run"):
                return function.run(scope)
            if isinstance(node, ast.Lambda):
                return self.value(node.body, scope)
            if not hasattr(function, "generates"):
                function.generates = _yields(node)
            if function.generates:
                self.yields = [*self.yields, []]
            try:
                self.body(node.body, scope)
                result = None
            except Jump as jump:
                if jump.kind != "return":
                    raise
                result = jump.value
            finally:
                if function.generates:
                    *self.yields, made = self.yields
            return iter(made) if function.generates else result
        finally:
            self.depth -= 1

    def host(self, value):
        """A function of the program for a function of Python that calls it."""
        if isinstance(value, Builtin) and value.name in {**TYPES, **SIMPLE}:
            return lambda *arguments: self.builtin(value.name, list(arguments), {}, None)
        if isinstance(value, (Function, Bound, Real, Builtin, Class)):
            return lambda *arguments: self.call(value, list(arguments), {})
        return value

    def real(self, name, function, arguments, keywords):
        """Let Python calculate, where everything is known."""
        arguments = [self.host(item) for item in arguments]
        keywords = {key: self.host(item) for key, item in keywords.items()}
        if any(isinstance(item, (Unknown, Instance)) for item in (*arguments, *keywords.values())):
            if name in ("str.format", "str.join", "str.replace", "str.encode", "os.path.join"):
                arguments = [str(item) if isinstance(item, Unknown) else item for item in arguments]
                keywords = {key: str(item) if isinstance(item, Unknown) else item for key, item in keywords.items()}
            elif not name.startswith(("list.", "dict.", "set.", "file.", "itertools.", "json.dumps")):
                return next(item if isinstance(item, Unknown) else Unknown(self.name_of(item))
                            for item in (*arguments, *keywords.values()) if isinstance(item, (Unknown, Instance)))
        method = name.rpartition(".")[2]
        if method in ("ljust", "rjust", "center", "zfill", "to_bytes", "expandtabs") and arguments and isinstance(arguments[0], int) \
                and arguments[0] > MAX_VALUE:
            raise Cut
        if method == "replace" and len(arguments) > 1 and isinstance(arguments[1], (str, bytes)) and len(arguments[1]) > 1000:
            self.step(len(arguments[1]))
        if name in ("str.join", "bytes.join", "bytearray.join") and arguments:
            items = arguments[0]
            if isinstance(items, (Function, Builtin)):
                return Unknown("text")
            items = list(self.each(items))
            if any(isinstance(item, Unknown) for item in items):
                items = [str(item) for item in items]
            arguments = [items]
        if method == "format" and name.startswith("str."):
            arguments = [self.printable(item) for item in arguments]
        result = function(*arguments, **keywords)
        if isinstance(result, (str, bytes, bytearray)):
            self.step(len(result) >> 10)
            if len(result) > MAX_VALUE:
                raise Cut
        return result

    # Built-in functions

    def builtin(self, name, arguments, keywords, scope):
        self.step()
        handler = getattr(self, "builtin_" + name.strip("_"), None)
        if handler:
            return handler(arguments, keywords, scope)
        if name in ERRORS:
            return Error(name, arguments)
        unknown = next((item for item in arguments if isinstance(item, Unknown)), None)
        if name in TYPES or name in SIMPLE:
            if unknown is not None and not (name in ("list", "tuple", "zip", "enumerate", "dict") and len(arguments) > 1):
                if name == "str":
                    return str(unknown)
                return Unknown(unknown.name if name in ("list", "tuple", "sorted", "reversed", "bytes", "bytearray") else f"{name}({unknown.name})")
            if name in ("bytes", "bytearray", "range", "list", "tuple") and arguments and isinstance(arguments[0], int):
                if name in ("bytes", "bytearray") and arguments[0] > MAX_VALUE:
                    raise Cut
            if name == "str" and arguments and not isinstance(arguments[0], SAFE):
                return self.text(arguments[0])
            if name == "len" and arguments and isinstance(arguments[0], Instance):
                return self.call_special(arguments[0], "__len__")
            if name in ("list", "tuple", "set", "frozenset", "sorted", "sum", "min", "max", "any", "all", "dict") and arguments \
                    and not isinstance(arguments[0], PLAIN + (dict,)) or name in ("list", "tuple", "set") and arguments \
                    and isinstance(arguments[0], (range, bytes, str)):
                arguments = [list(self.each(arguments[0])), *arguments[1:]]
                if name in ("sum", "min", "max", "any", "all", "sorted") and any(isinstance(item, Unknown) for item in arguments[0]):
                    return Unknown(name)
            function = TYPES.get(name) or SIMPLE[name]
            return function(*[self.host(item) if name in ("sorted", "min", "max") else item for item in arguments],
                            **{key: self.host(value) if key == "key" else value for key, value in keywords.items()})
        return Unknown(f"{name}()")

    def builtin_print(self, arguments, keywords, scope):
        if isinstance(keywords.get("file"), File):
            self.file_call(keywords["file"], "write", " ".join(map(self.text, arguments)) + "\n")
        elif not self.doubt:
            self.events.printed(str(keywords.get("sep", " ") or "").join(self.text(item)[:2000] for item in arguments[:50]))

    def builtin_input(self, arguments, keywords, scope):
        self.outside += 1
        return Unknown("input()")

    def builtin_exit(self, arguments, keywords, scope):
        raise Jump("exit")

    builtin_quit = builtin_exit

    def builtin_exec(self, arguments, keywords, scope):
        code = arguments[0] if arguments else keywords.get("source", "")
        names = next((item for item in arguments[1:2] if isinstance(item, dict)), None)
        self.execute(code, Scope(names) if names is not None else Scope(self.globals_of(scope)) if scope.parent is None else scope, "exec")

    def builtin_eval(self, arguments, keywords, scope):
        names = next((item for item in arguments[1:2] if isinstance(item, dict)), None)
        return self.execute(arguments[0] if arguments else "", Scope(names) if names is not None else scope, "eval")

    def execute(self, code, scope, mode):
        """Run code that the program made. Each piece is a layer of its own."""
        if isinstance(code, Unknown):
            self.outside += 1
            self.note("unknown-code", code.endpoint or code.name if isinstance(code, Remote) else code.name)
            return Unknown("exec()")
        if isinstance(code, Code):
            if code.data is not None:
                from unpack_pyc import read_code
                if len(self.codes) >= MAX_CODE or self.level >= MAX_DEPTH:
                    raise Cut
                if code.data not in self.codes:
                    self.events.layer("compiled.pyc", code.data, "compiled code that the program runs", "python-bytecode", self.level)
                self.codes.add(code.data)
                self.level += 1
                try:
                    return read_code(code.data, "compiled.pyc", self, scope, getattr(self, "python_minor", None))
                finally:
                    self.level -= 1
            code, mode = code.text, code.mode
        text = decode(bytes(code)) if isinstance(code, (bytes, bytearray)) else str(code)
        if text not in self.codes and (mode == "exec" or len(text) > 60):
            if len(self.codes) >= MAX_CODE:
                raise Cut
            self.codes.add(text)
            self.events.layer("code.py", text.encode("utf-8", "surrogatepass"), "code that the program makes and runs", "python",
                              self.level)
        tree = ast.parse(text.strip(), mode="eval") if mode == "eval" else parse(text)
        if len(self.kept) < 20_000:
            self.kept.append(tree)
        self.level += 1
        if mode == "exec" or len(text) > 60:
            self.latest = max(self.latest, (self.level, len(text), tree), key=lambda item: item[:2])
        try:
            if mode == "eval":
                return self.value(tree.body, scope)
            if mode == "single" and tree.body and isinstance(tree.body[-1], ast.Expr):
                self.body(tree.body[:-1], scope)
                return self.value(tree.body[-1].value, scope)
            self.body(tree.body, scope)
            return None
        finally:
            self.level -= 1

    def builtin_compile(self, arguments, keywords, scope):
        source = arguments[0] if arguments else keywords.get("source")
        mode = arguments[2] if len(arguments) > 2 else keywords.get("mode", "exec")
        if isinstance(source, (Unknown, Code)):
            return source
        return Code(decode(bytes(source)) if isinstance(source, (bytes, bytearray)) else str(source), mode=mode)

    def builtin_import(self, arguments, keywords, scope):
        name = str(arguments[0]) if arguments else ""
        self.note_import(name)
        return Unknown(name if keywords.get("fromlist") or len(arguments) > 3 else name.partition(".")[0])

    def builtin_globals(self, arguments, keywords, scope):
        return self.globals_of(scope) if scope else self.globals

    def builtin_locals(self, arguments, keywords, scope):
        return scope.names

    def builtin_vars(self, arguments, keywords, scope):
        if not arguments:
            return scope.names
        return self.member(arguments[0], "__dict__") if not isinstance(arguments[0], Class) else arguments[0].names

    def builtin_dir(self, arguments, keywords, scope):
        if arguments and isinstance(arguments[0], (Unknown,)) and arguments[0].name == "builtins":
            return sorted(vars(builtins))
        return sorted(name for name in dir(arguments[0])) if arguments and isinstance(arguments[0], SAFE) else Unknown("dir()")

    def builtin_getattr(self, arguments, keywords, scope):
        owner, name, *default = arguments
        if isinstance(name, Unknown):
            return Unknown(f"{self.name_of(owner)}.{name}")
        try:
            return self.member(owner, str(name))
        except (AttributeError, Raised):
            if default:
                return default[0]
            raise

    def builtin_hasattr(self, arguments, keywords, scope):
        owner, name = arguments
        if isinstance(owner, Unknown) and owner.name in ("sys",) and name in ("_MEIPASS", "frozen", "real_prefix", "gettrace"):
            return name == "gettrace"
        try:
            return not isinstance(self.member(owner, str(name)), Unknown) or Unknown("hasattr()")
        except (AttributeError, Raised):
            return False

    def builtin_setattr(self, arguments, keywords, scope):
        self.set_member(arguments[0], str(arguments[1]), arguments[2])

    def builtin_delattr(self, arguments, keywords, scope):
        return None

    def builtin_isinstance(self, arguments, keywords, scope):
        value, kinds = arguments
        if isinstance(value, Unknown):
            return Unknown("isinstance()")
        for kind in kinds if isinstance(kinds, tuple) else (kinds,):
            if isinstance(kind, Builtin) and (kind.name == "object" or kind.name in TYPES and isinstance(value, TYPES[kind.name])
                                              or isinstance(value, Error) and value.name == kind.name):
                return True
            if isinstance(kind, Class) and isinstance(value, Instance):
                pending = [value.cls]
                while pending:
                    if (one := pending.pop()) is kind:
                        return True
                    pending += [base for base in one.bases if isinstance(base, Class)][:32]
        return False

    def builtin_issubclass(self, arguments, keywords, scope):
        return Unknown("issubclass()")

    def builtin_callable(self, arguments, keywords, scope):
        return isinstance(arguments[0], (Function, Bound, Builtin, Real, Class)) or isinstance(arguments[0], Unknown)

    def builtin_iter(self, arguments, keywords, scope):
        if len(arguments) > 1 or isinstance(arguments[0], (Unknown, Instance)):
            return Unknown("iter()")
        return self.each(arguments[0])

    def builtin_next(self, arguments, keywords, scope):
        if isinstance(arguments[0], (Unknown, Instance)):
            return self.call_special(arguments[0], "__next__") if isinstance(arguments[0], Instance) else Unknown("next()")
        return next(*arguments)

    def builtin_map(self, arguments, keywords, scope):
        function, *items = arguments
        if any(isinstance(item, Unknown) for item in items):
            self.call(function, [Unknown("item")] * len(items), {})
            return Unknown("map()")
        return iter([self.call(function, list(group), {}) for group in zip(*(self.each(item) for item in items))])

    def builtin_filter(self, arguments, keywords, scope):
        function, items = arguments
        if isinstance(items, Unknown):
            return items
        return iter([item for item in self.each(items) if self.truth(item if function is None else self.call(function, [item], {})) is not False])

    def builtin_repr(self, arguments, keywords, scope):
        return self.text(arguments[0], repr)

    def builtin_type(self, arguments, keywords, scope):
        value = arguments[0]
        if len(arguments) == 3:
            return Class(str(value), [base for base in arguments[1] if isinstance(base, (Class, Unknown))], dict(arguments[2]))
        if isinstance(value, Instance):
            return value.cls
        if isinstance(value, (Function, Code)):
            return Unknown("types.FunctionType" if isinstance(value, Function) else "types.CodeType")
        return Unknown("type()") if isinstance(value, Unknown) else Builtin(type(value).__name__)

    def builtin_object(self, arguments, keywords, scope):
        return Instance(Class("object", [], {}))

    def builtin_super(self, arguments, keywords, scope):
        owner = arguments[0] if arguments else scope.owner
        this = arguments[1] if len(arguments) > 1 else scope.this
        return Parent(owner, this) if isinstance(owner, Class) else Unknown("super()")

    def builtin_staticmethod(self, arguments, keywords, scope):
        return self.descriptor(arguments[0], "staticmethod")

    def builtin_classmethod(self, arguments, keywords, scope):
        return self.descriptor(arguments[0], "classmethod")

    def builtin_property(self, arguments, keywords, scope):
        return self.descriptor(arguments[0], "property")

    @staticmethod
    def descriptor(function, kind):
        if isinstance(function, Function):
            function.kind = kind
        return function

    def builtin_id(self, arguments, keywords, scope):
        return Unknown("id()")

    def builtin_pow(self, arguments, keywords, scope):
        if any(isinstance(item, Unknown) for item in arguments):
            return Unknown("pow()")
        return pow(*arguments) if len(arguments) > 2 else self.binary(ast.Pow, *arguments)

    def builtin_breakpoint(self, arguments, keywords, scope):
        return None

    builtin_help = builtin_breakpoint

    def builtin_open(self, arguments, keywords, scope):
        path = arguments[0] if arguments else keywords.get("file")
        mode = arguments[1] if len(arguments) > 1 else keywords.get("mode", "r")
        return self.open(path, mode if isinstance(mode, str) else "r")

    # Files

    def open(self, path, mode):
        self.outside += 1
        name = str(path)
        if "r" in mode or "+" in mode:
            self.resource(name)
        self.events.used("open")
        content = None
        if "w" not in mode and "x" not in mode:
            content = self.files.get(self.full(name).casefold())
            if content is not None and "b" not in mode and isinstance(content, bytes):
                content = decode(content)
            elif content is not None and "b" in mode and isinstance(content, str):
                content = content.encode("utf-8", "surrogatepass")
            if content is None and "r" in mode:
                self.note("read", name)
        made = File(name, mode, content)
        if "r" not in mode or "+" in mode:
            self.open_files.append(made)
            if "a" in mode:
                self.note("append", name)
        return made

    @staticmethod
    def full(path):
        return ntpath.normpath(ntpath.join(HOME + "\\Desktop", path))

    def file_call(self, file, name, *arguments):
        if name in ("write", "writelines"):
            value = arguments[0]
            file.written += list(self.each(value)) if name == "writelines" and not isinstance(value, Unknown) else [value]
            return None
        if name == "close":
            return self.close(file)
        if name == "flush":
            return None
        if file.content is None:
            return Unknown(f"file {file.path}" if name == "read" else "line")
        if isinstance(file.content, Remote):
            return file.content
        if name == "read":
            size = arguments[0] if arguments and isinstance(arguments[0], int) else -1
            start = file.position
            file.position = len(file.content) if size < 0 else start + size
            return file.content[start:file.position]
        if name == "readline":
            end = file.content.find("\n" if isinstance(file.content, str) else b"\n", file.position) + 1 or len(file.content)
            start, file.position = file.position, end
            return file.content[start:end]
        return file.content[file.position:].splitlines(True)

    def close(self, file):
        if file in self.open_files:
            self.open_files.remove(file)
            known = [item for item in file.written if isinstance(item, (str, bytes, bytearray))]
            data = b"".join(item.encode("utf-8", "surrogatepass") if isinstance(item, str) else bytes(item) for item in known)
            whole = len(known) == len(file.written) and not any(isinstance(item, str) and OPEN in item for item in known)
            remote = next((item for item in file.written if isinstance(item, Remote)), None)
            self.wrote(file.path, remote if remote is not None else data, whole and "a" not in file.mode, "a" in file.mode)

    def wrote(self, path, data, whole=True, appended=False):
        if not appended:
            self.note("write", path)
        self.startup_path(path)
        remote = isinstance(data, Remote)
        if remote and ADDRESS.match(data.endpoint):
            self.note("download", data.endpoint)
        self.files[self.full(path).casefold()] = data if whole or remote else None
        if data and whole and not remote:
            self.events.layer(ntpath.basename(path.replace("/", "\\")) or "file.bin", data, "file that the program writes", None,
                              self.level, path)

    def close_files(self):
        for file in list(self.open_files):
            self.close(file)

    def path_member(self, owner, name):
        parts = {"name": ntpath.basename(owner), "stem": ntpath.splitext(ntpath.basename(owner))[0], "suffix": ntpath.splitext(owner)[1],
                 "parent": PathText(ntpath.dirname(owner)), "parts": tuple(owner.split("\\"))}
        if name in parts:
            return parts[name]
        if name in ("resolve", "absolute", "expanduser"):
            return Real(f"path.{name}", lambda *_, **__: PathText(self.full(owner)))
        if name == "joinpath":
            return Real("path.joinpath", lambda *others: PathText(ntpath.join(owner, *map(str, others))))
        if name == "with_suffix":
            return Real("path.with_suffix", lambda ending: PathText(ntpath.splitext(owner)[0] + ending))
        if name == "open":
            return Real("path.open", lambda mode="r", *_, **__: self.open(owner, mode))
        if name in ("write_text", "write_bytes"):
            return Real("list.write", lambda data, *_, **__: self.wrote(str(owner), data.encode("utf-8", "surrogatepass") if isinstance(
                data, str) else data if isinstance(data, (bytes, Remote)) else b"", not isinstance(data, Unknown)))
        if name in ("read_text", "read_bytes"):
            return Real("path.read", lambda *_, **__: self.file_call(self.open(owner, "rb" if name == "read_bytes" else "r"), "read"))
        if hasattr(str, name):
            return Unknown(f"pathlib.Path().{name}")
        return PathCall(owner, name)

    # Calls to something outside

    def library(self, name, arguments, keywords):
        """What a call to a library gives. It only happens on paper."""
        if name == "os.getenv":
            self.invented += 1
            key = keywords.get("key", arguments[0] if arguments else "")
            default = keywords.get("default", arguments[1] if len(arguments) > 1 else None)
            return self.constants["os.environ"].get(key, default) if isinstance(key, str) else Unknown("os.getenv()")
        if name in REAL:
            self.invented += name.startswith(INVENTED)
            return self.real(name, REAL[name], arguments, keywords)
        special = self.special_call(name, arguments, keywords)
        if special is not MISSING:
            return special
        self.outside += 1
        plain = re.sub(r"\(\)|\[\]", "", name)
        if name.count("()") < 2:  # Further on it is only what someone does with the result.
            self.events.used(plain)
        if plain.startswith(("telegram.", "telebot.")):
            method = plain.rpartition(".")[2]
            if method in ("send_message", "send_document", "send_photo", "send_video", "send_file"):
                self.note("send", TELEGRAM_API)
            elif method in ("get_file", "download_file", "download_to_drive", "download_as_bytearray"):
                self.note("request" if method == "get_file" else "download", TELEGRAM_API)
                return Remote(f"{plain}()", TELEGRAM_API)
        for kind, pattern, wanted in ACTIONS:
            if pattern.fullmatch(plain):
                request = next((v for v in arguments[:1] if isinstance(v, Request)), None)
                verb = request.method if request else keywords.get("method", arguments[0] if arguments and plain.endswith(".request") else "")
                if kind == "request" and wanted == "url" and (str(verb).upper() in ("POST", "PUT", "PATCH") or
                        any(keywords.get(key) is not None for key in ("data", "body", "json", "files"))):
                    kind = "send"
                detail = self.short(request.endpoint) if request else self.detail(kind, wanted, plain, arguments, keywords)
                self.note(kind, detail)
                if kind in ("copy", "download", "read"):
                    for value in arguments[:2]:
                        self.resource(value)
                if kind == "copy" and len(arguments) >= 2:
                    self.startup_path(arguments[1])
                if kind == "registry" and re.search(r"(?i)\\CurrentVersion\\Run(?:Once)?(?:\\|$)", detail):
                    self.note("persist", detail)
                if kind == "run" and re.search(r"(?i)\bschtasks(?:\.exe)?\b[^&|\r\n]{0,300}\s/create\b", detail):
                    self.note("persist", detail)
                if kind == "run":
                    command = keywords.get("args", arguments[0] if arguments else "")
                    first = command[0] if isinstance(command, (tuple, list)) and command else command
                    if isinstance(first, str) and (match := re.match(r'\s*(?:"([^"]+)"|([^\s]+))', first)):
                        staged = self.files.get(self.full(match[1] or match[2]).casefold())
                        if isinstance(staged, Remote) and staged.endpoint:
                            self.note("unknown-code", f"{staged.endpoint} (downloaded file)")
                if kind in ("request", "send") and wanted == "url" and ADDRESS.match(detail):
                    return Remote(f"{plain}()", detail, channel=False)
                break
        if plain in SOCKETS or re.fullmatch(r"websockets?\.(?:\w+\.)*connect", plain):
            endpoint = "" if plain.endswith((".socket", ".WebSocket")) else self.detail("connect", "address", plain, arguments, keywords)
            return Socket("websocket" if plain.startswith("websocket") else "socket", endpoint)
        if plain == "asyncio.open_connection":
            endpoint = self.detail("connect", "address", plain, arguments, keywords)
            return Socket("asyncio.StreamReader", endpoint), Socket("asyncio.StreamWriter", endpoint)
        if plain in ("os.walk", "os.listdir", "glob.glob", "glob.iglob", "sqlite3.connect") and arguments:
            self.resource(arguments[0])
            return Unknown(f"{plain}({self.short(arguments[0], 110)})")
        if name.startswith(("os.walk(", "os.listdir(")) and plain.endswith((".endswith", ".startswith")) and arguments:
            for part in arguments[0] if isinstance(arguments[0], tuple) else arguments[:1]:
                self.resource(part)
        if plain.startswith("ctypes."):
            result = self.memory_call(plain, arguments)
            if result is not None:
                return result
        self.callbacks(name, arguments, keywords)
        return Unknown(f"{name}()")

    def socket_call(self, owner, method, args):
        self.outside += 1
        self.events.used(f"{owner.cls.name}.{method}")
        endpoint = owner.names["peer"]
        if method in ("connect", "connect_ex", "bind", "sendto"):
            address = self.detail("connect", "address", "", args[-1:] if method == "sendto" else args, {})
            if method in ("connect", "connect_ex"):
                owner.names["peer"] = address
            self.note("listen" if method == "bind" else "connect", address)
        elif method == "accept":
            return Socket(owner.cls.name), Unknown("remote address")
        elif method in ("send", "sendall", "send_bytes", "send_str", "send_json", "write"):
            self.note("send-data", endpoint)
        elif method in SOCKET_READ or method in ("receive", "receive_json", "receive_bytes"):
            received = Remote(f"{owner.cls.name}.{method}()", endpoint)
            return (received, Unknown("remote address")) if method == "recvfrom" else received
        return Unknown(f"{owner.cls.name}.{method}()")

    def startup_path(self, path):
        if isinstance(path, str) and re.search(r"(?i)[/\\]Start Menu[/\\]Programs[/\\]Startup[/\\]", path):
            self.note("persist", self.short(path))

    def memory_call(self, name, args):
        method = name.rpartition(".")[2]
        if method == "VirtualAlloc" and len(args) == 4:
            access = args[3]
            if isinstance(access, int) and access & 0xf0:
                self.note("shellcode", "Allocates executable memory")
            return Memory(isinstance(access, int) and bool(access & 0xf0))
        if not args or not isinstance(args[0], Memory):
            return None
        buffer = args[0]
        if method in ("memmove", "RtlMoveMemory", "RtlCopyMemory") and len(args) >= 3 and isinstance(args[1], (bytes, bytearray)):
            size = args[2]
            if isinstance(size, int) and 0 < size <= len(args[1]):
                buffer.names["bytes"] = bytes(args[1][:size])
        elif method == "VirtualProtect" and len(args) >= 3 and isinstance(args[2], int):
            buffer.names["executable"] = bool(args[2] & 0xf0)
            if buffer.names["executable"]:
                self.note("shellcode", "Makes a memory region executable")
        if buffer.names["executable"] and buffer.names["bytes"]:
            self.events.layer("memory.bin", buffer.names["bytes"], "data copied into executable memory", None, self.level)
        return buffer if method in ("cast", "c_void_p", "memmove") else None

    def callbacks(self, name, arguments, keywords):
        """Functions that a library gets, it may call: right away in a thread, or later as a handler."""
        given = [item for item in (*arguments, *keywords.values()) if isinstance(item, (Function, Bound))]
        for function in given:
            inner = function.function if isinstance(function, Bound) else function
            if not isinstance(inner, Function) or inner.calls >= 3:
                continue
            sure = name.endswith(("Thread", "Process", "Timer", "submit", "start_new_thread", "run_in_executor", "atexit.register"))
            sent = keywords.get("args", ())
            if name.endswith(("submit", "start_new_thread")) and len(arguments) > 1:
                sent = arguments[1:] if name.endswith("submit") else arguments[1]
            self.doubt += not sure
            try:
                known = list(sent) if sure and isinstance(sent, (tuple, list)) else []
                applied = ([function.instance] if isinstance(function, Bound) else []) + known
                if name.startswith("telegram.ext.") and "Handler" in name:
                    order = Remote("update from Telegram", TELEGRAM_API, True)
                    context = Unknown("telegram.ext.CallbackContext")
                    self.on_order(order, lambda: self.call_function(inner, [*applied, order, context], {}, fill=True))
                else:
                    self.call_function(inner, applied, {}, fill=True)
            except (Jump, Raised):
                pass
            finally:
                self.doubt -= not sure

    def install_hooks(self, keywords):
        hooks = keywords.get("cmdclass")
        if not isinstance(hooks, dict):
            return
        for command in ("install", "develop", "build", "build_py", "sdist", "bdist_wheel"):
            cls = hooks.get(command)
            if isinstance(cls, Class) and isinstance(handler := cls.find("run"), Function):
                self.maybe(lambda: self.call_function(handler, [Instance(cls, loose=True)], {}, fill=True))

    def detail(self, kind, wanted, name, arguments, keywords):
        values = [*arguments, *keywords.values()]
        if wanted == "none":
            return name.rpartition(".")[2] if kind in ("inject", "shellcode", "checks", "keys", "input") else ""
        if wanted == "url":
            named = keywords.get("url") or next((item for item in values if isinstance(item, str) and ADDRESS.match(item)), None) or \
                next((item for item in values if isinstance(item, (str, Unknown))), "")
            return self.short(named)
        if wanted == "address":
            first = keywords.get("host", arguments[0] if arguments else values[0] if values else "")
            second = keywords.get("port", values[1] if len(values) > 1 and isinstance(values[1], int) else None)
            if isinstance(first, (tuple, list)):
                return ":".join(self.short(item) for item in first[:2])
            return self.short(first) + (f":{second}" if second else "")
        if wanted == "command":
            first = keywords.get("args", values[0] if values else "")
            if isinstance(first, (list, tuple)):
                return subprocess.list2cmdline([self.short(item, 200_000) for item in first])
            if name.endswith(("ShellExecute", "ShellExecuteW", "ShellExecuteA")):
                return " ".join(self.short(item) for item in values[2:4] if isinstance(item, (str, Unknown)))
            return self.short(first, 200_000)
        if kind == "registry" and values:
            key, *rest = [self.short(item).strip(OPEN + CLOSE) for item in values]
            if name.endswith(("SetValueEx", "RegSetValueEx")) and len(rest) > 1:
                return f"{key}\\{rest[0]} = {rest[-1]}"
            return "\\".join([key, *rest[:1]])
        words = [self.short(item) for item in values if not isinstance(item, (Function, Bound, type(None)))]
        if kind == "copy" and len(words) > 1:
            return " to ".join(words[:2])
        if kind == "native":
            return f"{name.partition('.')[2]}({', '.join(words)})"[:500]
        return ", ".join(word for word in words if word)[:1000]

    def short(self, value, limit=1000):
        if isinstance(value, (bytes, bytearray)):
            value = value[:limit].decode("utf-8", "backslashreplace")
        return self.text(value)[:limit] if not isinstance(value, HOLDERS) else str(value)[:limit]

    def special_call(self, name, arguments, keywords):
        if name in ("time.sleep", "asyncio.sleep"):
            self.outside += 1
            return None
        if name in ("sys.exit", "os._exit", "os.abort"):
            raise Jump("exit")
        if LOADED.fullmatch(name):
            return self.builtin_import(arguments, {"fromlist": True}, None)
        if name in ("urllib.request.Request", "urllib2.Request"):
            url = keywords.get("url", arguments[0] if arguments else "")
            method = keywords.get("method") or ("POST" if keywords.get("data") or len(arguments) > 1 and arguments[1] is not None else "GET")
            return Request(url, method)
        if name in ("setuptools.setup", "distutils.core.setup"):
            self.install_hooks(keywords)
            return None
        if name in ("os.mkdir", "os.makedirs", "pathlib.Path.mkdir"):
            return None
        if name.startswith(("winreg.", "_winreg.")) and name.endswith(("OpenKey", "OpenKeyEx", "CreateKey", "CreateKeyEx", "ConnectRegistry")):
            self.outside += 1
            self.events.used(name)
            place = "\\".join(self.short(item).strip(OPEN + CLOSE) for item in arguments[:2])
            if "Create" in name:
                self.note("registry", place)
            return Unknown(place)
        if name == "marshal.loads":
            data = arguments[0] if arguments else None
            if not isinstance(data, (bytes, bytearray)):
                return Unknown("marshal.loads()")
            if data and data[0] & 127 == ord("c"):
                return Code(data=bytes(data))
            return Marshal(bytes(data), deadline=self.deadline).read()
        if name in ("ctypes.c_char_p", "ctypes.create_string_buffer") and arguments and isinstance(arguments[0], (bytes, bytearray)):
            return bytes(arguments[0])
        if name in ("ctypes.c_size_t", "ctypes.c_uint", "ctypes.c_ulong", "ctypes.c_int") and arguments and isinstance(arguments[0], int):
            return arguments[0]
        if name in ("types.FunctionType", "types.LambdaType") and arguments and isinstance(arguments[0], Code):
            return Real("code", lambda *_, **__: self.execute(arguments[0], Scope(self.globals), "exec"))
        if name in ("pathlib.Path", "pathlib.PurePath", "pathlib.WindowsPath"):
            return PathText(_join(*arguments)) if arguments else PathText(".")
        if name == "pathlib.Path.home":
            return PathText(HOME)
        if name == "pathlib.Path.cwd":
            return PathText(HOME + "\\Desktop")
        if name.startswith("random.") and name[7:] in ("seed", "randint", "choice", "random", "shuffle", "sample", "randrange", "choices",
                                                       "getrandbits", "uniform", "randbytes"):
            if name == "random.seed":
                self.seeded = True
                self.random.seed(*[item for item in arguments if not isinstance(item, Unknown)])
                return None
            return self.real(name, getattr(self.random, name[7:]), arguments, keywords)
        if name in ("os.path.exists", "os.path.isfile", "os.path.isdir"):
            path = str(arguments[0]) if arguments else ""
            self.resource(path)
            if self.full(path).casefold() in self.files and name != "os.path.isdir":
                return True
            return Unknown(name + "()")
        if name == "functools.partial" and arguments:
            first, *rest = arguments
            return Real("partial", lambda *more, **named: self.call(first, [*rest, *more], {**keywords, **named}))
        if name in ("functools.wraps", "functools.lru_cache", "functools.cache"):
            return Real("list.wrap", lambda function: function) if not (arguments and isinstance(arguments[0], Function)
                                                                       and name.endswith("cache")) else arguments[0]
        if name == "asyncio.to_thread" and arguments:
            return self.call(arguments[0], arguments[1:], keywords)
        if name.endswith(".run_in_executor") and len(arguments) >= 2:
            return self.call(arguments[1], arguments[2:], {})
        if name in ("threading.Thread", "threading.Timer"):
            target = keywords.get("target", keywords.get("function", arguments[1] if len(arguments) > 1 else None))
            at = 2 if name.endswith(".Timer") else 3
            args = keywords.get("args", arguments[at] if len(arguments) > at else ())
            kwargs = keywords.get("kwargs", arguments[at + 1] if len(arguments) > at + 1 else {})
            thread = Instance(Class(name, [], {}))
            run = Real("thread.run", lambda: self.call(target, list(args) if isinstance(args, (tuple, list)) else [],
                                                      kwargs if isinstance(kwargs, dict) else {}))
            thread.names.update(start=run, run=run, join=Real("thread.join", lambda *args: None))
            return thread
        if name == "argparse.ArgumentParser":
            return Arguments(self)
        if name in ("io.open", "codecs.open"):
            return self.builtin_open(arguments, keywords, None)
        if name in ("operator.attrgetter", "operator.methodcaller") and arguments and isinstance(arguments[0], str):
            first, *rest = arguments
            if name.endswith("attrgetter"):
                return Real("list.getter", lambda owner: functools.reduce(self.member, first.split("."), owner))
            return Real("list.caller", lambda owner: self.call(self.member(owner, first), rest, keywords))
        if name in ("operator.mul", "operator.pow", "operator.lshift"):
            return self.binary({"mul": ast.Mult, "pow": ast.Pow, "lshift": ast.LShift}[name[9:]], *arguments)
        return self.cipher_call(name, arguments, keywords)

    def cipher_call(self, name, arguments, keywords):
        """Decryption with the libraries that programs use for it."""
        plain = name.replace("Cryptodome.", "Crypto.")
        known = [bytes(item) for item in arguments if isinstance(item, (bytes, bytearray))]
        if plain == "cryptography.fernet.Fernet" and arguments and isinstance(arguments[0], (str, bytes)):
            key = arguments[0]
            return Cipher({"decrypt": lambda token, *_: _fernet(key, token)})
        if plain in ("Crypto.Cipher.ARC4.new", "Crypto.Cipher.ARC4.ARC4Cipher") and known:
            cipher = Rc4(known[0])
            return Cipher({"decrypt": lambda data: bytes(cipher.crypt(bytes(data))), "encrypt": lambda data: bytes(cipher.crypt(bytes(data)))})
        if plain == "Crypto.Cipher.AES.new" and known:
            mode = next((item.name.rpartition("_")[2].lower() for item in (*arguments, *keywords.values()) if isinstance(item, Unknown)
                         and "MODE_" in item.name), "ecb")
            iv = known[1] if len(known) > 1 else next((bytes(keywords[key]) for key in ("iv", "IV", "nonce")
                                                       if isinstance(keywords.get(key), (bytes, bytearray))), bytes(16))
            if mode in ("ecb", "cbc", "ctr", "gcm"):
                if mode == "gcm" and len(iv) == 12:
                    iv = iv + b"\0\0\0\2"
                elif mode == "ctr":
                    iv = iv.ljust(16, b"\0")
                return Cipher({"decrypt": lambda data: _aes(known[0], mode, iv, bytes(data)),
                               "decrypt_and_verify": lambda data, tag: _aes(known[0], mode, iv, bytes(data)),
                               "encrypt": lambda data: _aes(known[0], mode, iv, bytes(data), True)})
        if plain == "Crypto.Cipher.AES.AESCipher":
            return MISSING
        if plain.startswith("Crypto.Hash.") and plain.endswith(".new"):
            made = hashlib.new(plain.split(".")[2].lower())
            for item in known:
                made.update(item)
            return made
        return MISSING


class Arguments(Instance):
    """ArgumentParser with the arguments the program supplies or Peelback's empty command line."""

    def __init__(self, reader):
        super().__init__(Class("argparse.ArgumentParser", [], {}))
        self.reader, self.options, self.defaults = reader, [], {}
        self.names.update(add_argument=Real("argparse.add_argument", self.add), set_defaults=Real("argparse.set_defaults", self.defaults.update),
                          parse_args=Real("argparse.parse_args", self.parse),
                          parse_known_args=Real("argparse.parse_known_args", functools.partial(self.parse, known=True)))

    def add(self, *names, **options):
        if names and len(self.options) < 500 and all(isinstance(name, str) for name in names):
            self.options.append((names, options))

    def parse(self, args=None, namespace=None, known=False):
        argv = self.reader.constants["sys.argv"][1:] if args is None else args
        argv = list(self.reader.each(argv))
        result = namespace if isinstance(namespace, Instance) else Instance(Class("argparse.Namespace", [], {}))
        result.names.update(self.defaults)
        for names, options in self.options:
            self.reader.step()
            main = next((name for name in names if name.startswith("--")), names[0])
            dest = options.get("dest", main.lstrip("-").replace("-", "_"))
            action = options.get("action")
            default = options.get("default", False if action == "store_true" else True if action == "store_false" else None)
            value = result.names.get(dest, default)
            index = next((i for i, arg in enumerate(argv) if isinstance(arg, str) and arg.partition("=")[0] in names), None)
            if main.startswith("-") and index is not None:
                _, assigned, text = argv.pop(index).partition("=")
                if action in ("store_true", "store_false", "store_const"):
                    value = options.get("const") if action == "store_const" else action == "store_true"
                else:
                    value = text if assigned else argv.pop(index) if index < len(argv) else Unknown(dest)
            elif not main.startswith("-") and argv and isinstance(argv[0], str) and not argv[0].startswith("-"):
                value = argv.pop(0)
            convert = options.get("type")
            if isinstance(value, str) and callable(convert):
                value = convert(value)
            result.names[dest] = value
        return (result, argv) if known else result


class Cipher(Instance):
    """A decryption object. Only its own functions can be reached."""

    def __init__(self, functions):
        super().__init__(Class("cipher", [], {}))
        self.names = {name: Real(f"cipher.{name}", function) for name, function in functions.items()}


class PathCall(Unknown):
    """A method of a path that does something outside, such as unlink."""

    __slots__ = ()

    def __init__(self, path, name):
        super().__init__(f"pathlib.Path().{name}")


def _yields(node):
    pending = list(node.body)
    while pending:
        item = pending.pop()
        if isinstance(item, (ast.Yield, ast.YieldFrom)):
            return True
        if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            pending += ast.iter_child_nodes(item)
    return False


def decode(data):
    """The text of a source file, in the encoding that it names."""
    if data.startswith(codecs.BOM_UTF8):
        return data[3:].decode("utf-8", "replace")
    if data[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE):
        return data.decode("utf-16", "replace")
    named = re.match(rb"(?:[^\n]*\n)?[ \t\f]*#[^\n]*coding[:=][ \t]*([-\w.]+)", data[:400])
    for name in ((named[1].decode("ascii"),) if named else ()) + ("utf-8",):
        try:
            return data.decode(name)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("latin-1")


def parse(text):
    """The syntax tree. Python 2 code is brought into the form of Python 3 where this Python still has the tool for it."""
    text = text.replace("\0", "")
    try:
        return ast.parse(text)
    except SyntaxError as error:
        try:
            return ast.parse(textwrap.dedent(text).strip())
        except SyntaxError:
            pass
        try:
            from lib2to3 import pgen2, refactor
        except ImportError:
            raise error from None
        fixes = [f"lib2to3.fixes.fix_{name}" for name in ("print", "exec", "except", "raise", "repr", "ne", "numliterals", "has_key",
                                                         "unicode", "tuple_params")]
        try:
            return ast.parse(str(refactor.RefactoringTool(fixes).refactor_string(text + "\n", "script")))
        except (pgen2.parse.ParseError, pgen2.tokenize.TokenError, SyntaxError, AttributeError):
            raise error from None


class Folding(ast.NodeTransformer):
    """Puts the text in place of the calls that decode it."""

    def __init__(self, folded):
        self.folded, self.count = folded, 0

    def visit_Call(self, node):
        value = self.folded.get(id(node))
        if value is not None and len(value) <= 20_000:
            self.count += 1
            return ast.copy_location(ast.Constant(value), node)
        return self.generic_visit(node)


def readable(tree, folded):
    folding = Folding(folded)
    try:
        return ast.unparse(folding.visit(tree)), folding.count
    except (RecursionError, ValueError, AttributeError):
        return None, 0


def analyze(data, name, events, deadline):
    """Work through a program. events gets what is found on the way, so that a stop in between loses nothing."""
    text = decode(data)
    reader = Interpreter(text, name, events, deadline)
    events.place(reader.path)
    try:
        reader.run()
        reader.handover()
    except SyntaxError as error:
        events.note(f"This is not valid Python code: {error.msg}" + (f" in line {error.lineno}" if error.lineno else "") + ".")
        events.failed()
        return
    level, _, tree = reader.latest
    result, count = readable(tree, reader.folded)
    if result and (level or count or _dense(text)):
        events.readable("readable.py", result.encode("utf-8", "surrogatepass"))


def _dense(text):
    lines = text.splitlines() or [""]
    return max(map(len, lines)) > 500 or text.count(";") > 3 * len(lines)


# Compiled files. A marshal code record holds bytecode and its tables as ordinary data.
MAGICS = ((3000, 3132, "3.0 or 3.1"), (3141, 3180, "3.2"), (3190, 3230, "3.3"), (3250, 3310, "3.4"), (3320, 3351, "3.5"), (3360, 3379, "3.6"),
          (3390, 3394, "3.7"), (3400, 3413, "3.8"), (3420, 3425, "3.9"), (3430, 3439, "3.10"), (3450, 3495, "3.11"), (3500, 3531, "3.12"),
          (3550, 3571, "3.13"), (3600, 3630, "3.14"), (3650, 3700, "3.15"), (62011, 62211, "2.7 or older"))


def bytecode_version(data):
    if len(data) < 16 or data[2:4] != b"\r\n":
        return None
    magic = int.from_bytes(data[:2], "little")
    version = next((name for low, high, name in MAGICS if low <= magic <= high), None)
    if version is None and len(data) > 16 and data[4:8] in (bytes(4), b"\x01\0\0\0", b"\x03\0\0\0") and data[16] & 127 == ord("c"):
        return "version unknown"
    return version


class Compiled(dict):
    """A marshal code record, kept as data."""


class Marshal:
    """Read bounded marshal records without creating host code objects."""

    def __init__(self, data, version=None, deadline=math.inf):
        self.data, self.at, self.known, self.interned, self.codes = data, 0, [], [], []
        self.counts = (5,) if version and version >= 11 else (6,) if version and version >= 8 else ()
        self.deadline, self.objects = deadline, 0

    def take(self, size):
        if size < 0 or size > MAX_VALUE or self.at + size > len(self.data):
            raise ValueError("The marshal data is cut off")
        self.at += size
        return self.data[self.at - size:self.at]

    def long(self):
        return int.from_bytes(self.take(4), "little", signed=True)

    def read(self, depth=0):
        self.objects += 1
        if depth > 128 or self.objects > 400_000 or self.objects % 1024 == 0 and time.monotonic() > self.deadline:
            raise ValueError("The marshal data exceeds the reading limit")
        kind = self.take(1)[0]
        flag, kind = kind & 0x80, chr(kind & 0x7F)
        place = len(self.known)
        if flag:
            self.known.append(MISSING)
        value = self.one(kind, depth)
        if flag:
            self.known[place] = value
        return value

    def one(self, kind, depth):
        if kind in "NFTS.0":
            return {"N": None, "F": False, "T": True, ".": Ellipsis, "S": Error("StopIteration"), "0": MISSING}[kind]
        if kind == "i":
            return self.long()
        if kind == "I":
            return int.from_bytes(self.take(8), "little", signed=True)
        if kind == "l":
            count = self.long()
            if abs(count) * 15 > MAX_BITS:
                raise ValueError("The marshal integer exceeds the reading limit")
            raw, packed, value, bits = self.take(abs(count) * 2), bytearray(), 0, 0
            for digit, in struct.iter_unpack("<H", raw):
                if digit >= 32768:
                    raise ValueError("The marshal integer is damaged")
                value |= digit << bits
                bits += 15
                while bits >= 8:
                    packed.append(value & 255)
                    value >>= 8
                    bits -= 8
            packed.append(value)
            return int.from_bytes(packed, "little") * (-1 if count < 0 else 1)
        if kind in "gy":
            values = struct.unpack("<d" if kind == "g" else "<dd", self.take(8 if kind == "g" else 16))
            return values[0] if kind == "g" else complex(*values)
        if kind in "fx":
            values = [float(self.take(self.take(1)[0])) for _ in range(2 if kind == "x" else 1)]
            return values[0] if kind == "f" else complex(*values)
        if kind in "sutaAzZ":
            raw = self.take(self.take(1)[0] if kind in "zZ" else self.long())
            if kind == "s":
                return raw
            text = raw.decode("utf-8", "surrogatepass") if kind in "ut" else raw.decode("latin-1")
            if kind == "t":
                self.interned.append(text)
            return text
        if kind in "Rr":
            index, known = self.long(), self.interned if kind == "R" else self.known
            if not 0 <= index < len(known) or known[index] is MISSING:
                raise ValueError("The marshal reference is damaged or recursive")
            return known[index]
        if kind in ")([<>":
            count = self.take(1)[0] if kind == ")" else self.long()
            if not 0 <= count <= min(400_000 - self.objects, len(self.data) - self.at):
                raise ValueError("The marshal collection exceeds the reading limit")
            return {")": tuple, "(": tuple, "[": list, "<": set, ">": frozenset}[kind](self.read(depth + 1) for _ in range(count))
        if kind == "{":
            made = {}
            while (key := self.read(depth + 1)) is not MISSING:
                made[key] = self.read(depth + 1)
            return made
        if kind == ":":
            return slice(*(self.read(depth + 1) for _ in range(3)))
        if kind == "c":
            return self.code(depth)
        raise ValueError("The marshal data has an unknown part")

    def extra(self, code):
        """Read what a protector puts behind a code record. CPython puts nothing there."""

    def code(self, depth):
        start = self.at
        for count in self.counts or (5, 6, 4):
            self.at = start
            before = len(self.known), len(self.interned), len(self.codes)
            try:
                numbers = [self.long() for _ in range(count)]
                if any(n < 0 for n in numbers) or self.data[self.at] & 0x7f not in (ord("s"), ord("r")):
                    raise ValueError("Invalid code header")
                bytecode, consts, names, locals_, kinds = (self.read(depth + 1) for _ in range(5))
                if not isinstance(bytecode, bytes) or not isinstance(consts, tuple):
                    raise ValueError("Invalid code or constant table")
                name_types = (str, bytes) if count == 4 else (str,)
                if not all(isinstance(table, tuple) and all(isinstance(name, name_types) for name in table) for table in (names, locals_)):
                    raise ValueError("Invalid name table")
                names, locals_ = tuple(map(_word, names)), tuple(map(_word, locals_))
                modern = isinstance(kinds, bytes)
                if modern:
                    file, name, qualname = (self.read(depth + 1) for _ in range(3))
                    if count != 5 or len(kinds) != len(locals_):
                        raise ValueError("Invalid locals table")
                    free = tuple(n for n, k in zip(locals_, kinds) if k & 0x80)
                    cells = tuple(n for n, k in zip(locals_, kinds) if k & 0x40) + free
                else:
                    cellvars, file, name = (self.read(depth + 1) for _ in range(3))
                    free, qualname = kinds, name
                    if not all(isinstance(t, tuple) and all(isinstance(n, name_types) for n in t) for t in (cellvars, free)):
                        raise ValueError("Invalid closure table")
                    free = tuple(map(_word, free))
                    cells = tuple(map(_word, cellvars)) + free
                lineno = self.long()
                lines = self.read(depth + 1)
                exceptions = self.read(depth + 1) if modern else b""
                if not isinstance(lines, bytes) or not isinstance(exceptions, bytes) or not isinstance(name, name_types):
                    raise ValueError("Invalid code metadata")
                made = Compiled(code=bytecode, consts=consts, names=names, file=_word(file), name=_word(name), qualname=_word(qualname),
                                locals=locals_, free=free, cells=cells, modern=modern, layout=count, flags=numbers[-1],
                                args=numbers[0], posonly=numbers[1] if modern or count == 6 else 0,
                                kwonly=numbers[2] if modern or count == 6 else numbers[1], stack=numbers[-2],
                                line=lineno, lines=lines, exceptions=exceptions)
                self.extra(made)
                self.codes.append(made)
                return made
            except (ValueError, IndexError, TypeError):
                del self.known[before[0]:], self.interned[before[1]:], self.codes[before[2]:]
        raise ValueError("The compiled code has an unknown layout")


def _word(value):
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value if isinstance(value, str) else ""


def analyze_bytecode(data, name, events, deadline):
    from unpack_pyc import read_code

    reader = Interpreter(data, name, events, deadline)
    events.place(reader.path)
    try:
        read_code(data, name, reader, Scope(reader.globals), report=True)
    except Cut:
        events.note("The program does more than Peelback works through, so this list can be incomplete.")
    finally:
        reader.close_files()
        reader.describe_observations()
        reader.handover()
