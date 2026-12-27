"""Read Java classes and model their bytecode without a JVM or access to the host."""

import base64
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import hmac
import json
import math
import ntpath
import posixpath
import re
import shlex
import struct
import subprocess
import sys
import time
from urllib.parse import urlsplit
import zipfile
import zlib

from unpack_formats import ZIP_ERRORS, zip_end, zip_stream

MAGIC = b"\xca\xfe\xba\xbe"
MANIFEST = "META-INF/MANIFEST.MF"
MAX_DIRECTORY = 12 * 1024 * 1024
MAX_ENTRIES = 45_000
MAX_CLASS = 1024 * 1024
MAX_BLOB = 2 * 1024 * 1024
MAX_MEMBER = 64 * 1024 * 1024
MAX_LAYER = 16 * 1024 * 1024
MAX_TEXT = 1024 * 1024
MAX_STEPS = 1_500_000
# ponytail: Analyze bounded paths independently. Join states at branch targets if analysis needs wider coverage.
MAX_RUN = 800_000
MAX_DEPTH = 48
MAX_HEAP = 24 * 1024 * 1024
FILE_STREAMS = ("java/io/FileOutputStream", "java/io/FileWriter", "java/io/FileInputStream",
                "java/io/FileReader", "java/io/RandomAccessFile")
WRAPPED_OUTPUTS = ("java/io/BufferedOutputStream", "java/io/BufferedWriter", "java/io/OutputStreamWriter", "java/io/DataOutputStream")
CLASS_LOADERS = ("java/lang/ClassLoader", "java/net/URLClassLoader", "java/security/SecureClassLoader")
COLLECTIONS = ("java/util/HashMap", "java/util/LinkedHashMap", "java/util/Map", "java/util/ArrayList",
               "java/util/List", "java/util/Collection", "java/util/Arrays", "java/util/Collections",
               "java/util/Iterator", "java/util/Set", "java/lang/Iterable")
LIBRARIES = (
    "com/fasterxml/", "com/google/", "com/sun/", "com/mojang/", "com/intellij/", "com/ibm/", "io/netty/", "it/unimi/",
    "java/", "javax/", "jdk/", "kotlin/", "kotlinx/", "net/bytebuddy/", "org/apache/", "org/checkerframework/", "org/gradle/",
    "com/github/sarxos/webcam/", "com/github/kwhat/jnativehook/", "net/dv8tion/jda/", "org/javacord/", "org/jnativehook/",
    "org/opencv/", "org/telegram/", "org/intellij/", "org/jetbrains/", "org/junit/", "org/objectweb/asm/", "org/slf4j/",
    "org/springframework/", "okhttp3/", "okio/", "org/sqlite/", "net/fabricmc/fabric/", "scala/", "sun/",
)
PRIMITIVES = {"Long": "J", "Integer": "I", "Double": "D", "Float": "F", "Boolean": "Z",
              "Byte": "B", "Short": "S", "Character": "C", "Void": "V"}
OBFUSCATORS = (
    ("Zelix KlassMaster", ("zelix/",)),
    ("Allatori", ("com/allatori/",)),
    ("Stringer", ("com/licel/jfx/", "com/licel/stringer/")),
    ("ProGuard", ("proguard/",)),
    ("Paramorphism", ("paramorphism/", "site/hackery/paramorphism/")),
    ("Skidfuscator", ("dev/skidfuscator/",)),
    ("Bozar", ("io/github/vimasig/bozar/",)),
    ("Radon", ("me/itzsomebody/radon/",)),
)
ENTRIES = frozenset((
    "main", "premain", "agentmain", "onLoad", "onEnable", "onInitialize", "onInitializeClient", "onInitializeServer",
    "initialize", "start", "load", "preInit", "init", "postInit",
))
PARSE_ERRORS = (IndexError, KeyError, ValueError, TypeError, struct.error, RecursionError)


def archive_of(data):
    end = zip_end(data)
    if end < 0 or end + 22 > len(data):
        return None
    count, size = struct.unpack_from("<HI", data, end + 10)
    directory_end = end
    if size == 0xffffffff or count == 0xffff:
        if not data.startswith(b"PK\x06\x06", end - 76):
            return None
        count, size = struct.unpack_from("<QQ", data, end - 44)
        directory_end -= 76
    if not 0 < size <= min(MAX_DIRECTORY, directory_end) or count > MAX_ENTRIES:
        return None
    if data.count(b"PK\x01\x02", directory_end - size, directory_end) > MAX_ENTRIES:
        return None
    try:
        archive = zipfile.ZipFile(zip_stream(data, end))
        if len(archive.infolist()) <= MAX_ENTRIES:
            return archive
        archive.close()
    except ZIP_ERRORS:
        pass
    return None


def is_jar(data, name):
    archive = archive_of(data)
    if archive is None:
        return False
    with archive:
        names = archive.namelist()
        return (name.lower().endswith(".jar") or MANIFEST in names) and any(item.rstrip("/").endswith(".class") for item in names)


def member(data, info, limit, prefix=False):
    """Read stored and deflated members by their directory records. Java's ZIP reader ignores the CRC."""
    if not isinstance(info, zipfile.ZipInfo) or info.flag_bits & 1 or not prefix and info.file_size > limit:
        return None
    if info.compress_size > (MAX_MEMBER if prefix else min(MAX_MEMBER, limit * 2 + 65536)):
        return None
    at = info.header_offset
    if at < 0 or at + 30 > len(data) or not data.startswith(b"PK\x03\x04", at):
        return None
    name_size, extra_size = struct.unpack_from("<HH", data, at + 26)
    start = at + 30 + name_size + extra_size
    stop = start + info.compress_size
    if stop > len(data):
        return None
    if info.compress_type == 0:
        return data[start:min(stop, start + limit)] if info.compress_size == info.file_size else None
    if info.compress_type == 8:
        try:
            inflater = zlib.decompressobj(-15)
            source = memoryview(data)[start:min(stop, start + 65536) if prefix else stop]
            blob = inflater.decompress(source, limit if prefix else info.file_size + 1)
            if prefix or inflater.eof and len(blob) == info.file_size:
                return blob
        except zlib.error:
            pass
    return None


def modified_utf8(data):
    text = data.replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass")
    if any(0xd800 <= ord(c) <= 0xdfff for c in text):
        return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")
    return text


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, size):
        end = self.at + size
        if end > len(self.data):
            raise ValueError("Truncated class")
        value = self.data[self.at:end]
        self.at = end
        return value

    def unpack(self, fmt):
        value = struct.unpack_from(">" + fmt, self.data, self.at)
        self.at += struct.calcsize(">" + fmt)
        return value[0] if len(value) == 1 else value


@dataclass
class Method:
    owner: str
    name: str
    desc: str
    flags: int
    locals: int = 0
    stack: int = 0
    code: bytes = b""
    catches: tuple = ()

    @property
    def key(self):
        return self.owner, self.name, self.desc


@dataclass
class Class:
    name: str
    version: int
    parent: str
    interfaces: tuple
    pool: list
    fields: dict
    methods: dict
    bootstraps: tuple
    annotations: tuple = ()

    def utf(self, index):
        tag, value = self.pool[index]
        if tag != 1:
            raise ValueError("Expected a UTF-8 constant")
        return value

    def class_name(self, index):
        if not index:
            return ""
        tag, value = self.pool[index]
        if tag != 7:
            raise ValueError("Expected a class constant")
        return self.utf(value)

    def signature(self, index):
        tag, name, desc = self.pool[index]
        if tag != 12:
            raise ValueError("Expected a name and type")
        return self.utf(name), self.utf(desc)

    def reference(self, index):
        tag, owner, pair = self.pool[index]
        if tag not in (9, 10, 11):
            raise ValueError("Expected a member reference")
        return self.class_name(owner), *self.signature(pair)

    def constant(self, index):
        tag, *value = self.pool[index]
        if tag in (3, 4):
            return value[0]
        if tag in (5, 6):
            return Wide(value[0])
        if tag in (8, 16):
            return self.utf(value[0])
        if tag == 7:
            return Klass(self.class_name(index))
        if tag == 15:
            return Handle(value[0], self.reference(value[1]))
        return unknown("constant")


def read_class(data):
    if len(data) > MAX_CLASS or not data.startswith(MAGIC):
        raise ValueError("Invalid class")
    r = Reader(data)
    r.take(6)
    version, count = r.unpack("HH")
    if version < 45 or not count or count > len(data) // 3:
        raise ValueError("Invalid class header")
    pool = [None]
    formats = {3: "i", 4: "f", 5: "q", 6: "d", 7: "H", 8: "H", 9: "HH", 10: "HH", 11: "HH",
               12: "HH", 15: "BH", 16: "H", 17: "HH", 18: "HH", 19: "H", 20: "H"}
    while len(pool) < count:
        tag = r.unpack("B")
        if tag == 1:
            value = modified_utf8(r.take(r.unpack("H")))
        else:
            value = r.unpack(formats[tag])
        pool.append((tag, *value) if isinstance(value, tuple) else (tag, value))
        if tag in (5, 6):
            pool.append(None)
    if len(pool) != count:
        raise ValueError("Invalid constant pool")
    klass = Class("", version, "", (), pool, {}, {}, ())
    _, this, parent = r.unpack("HHH")
    klass.name, klass.parent = klass.class_name(this), klass.class_name(parent)
    klass.interfaces = tuple(klass.class_name(r.unpack("H")) for _ in range(r.unpack("H")))

    def attributes(reader):
        for _ in range(reader.unpack("H")):
            name, size = reader.unpack("HI")
            yield klass.utf(name), reader.take(size)

    for _ in range(r.unpack("H")):
        flags, name, desc = r.unpack("HHH")
        const = 0
        for attr, body in attributes(r):
            if attr == "ConstantValue":
                const = struct.unpack(">H", body)[0]
        klass.fields[klass.utf(name), klass.utf(desc)] = flags, const
    for _ in range(r.unpack("H")):
        flags, name, desc = r.unpack("HHH")
        item = Method(klass.name, klass.utf(name), klass.utf(desc), flags)
        for attr, body in attributes(r):
            if attr == "Code":
                code = Reader(body)
                item.stack, item.locals, size = code.unpack("HHI")
                if size > 65535:
                    raise ValueError("Code exceeds the class file limit")
                item.code = code.take(size)
                item.catches = tuple(code.unpack("HHHH") for _ in range(code.unpack("H")))
                for _ in attributes(code):
                    pass
        klass.methods[item.name, item.desc] = item
    for attr, body in attributes(r):
        if attr == "BootstrapMethods":
            methods = Reader(body)
            klass.bootstraps = tuple((methods.unpack("H"), tuple(methods.unpack("H") for _ in range(methods.unpack("H"))))
                                     for _ in range(methods.unpack("H")))
        elif attr in ("RuntimeVisibleAnnotations", "RuntimeInvisibleAnnotations"):
            try:
                klass.annotations += annotation_names(klass, body)
            except PARSE_ERRORS:
                pass
    return klass


def annotation_names(klass, data):
    reader = Reader(data)

    def annotation(depth):
        if depth > 24:
            raise ValueError("Annotation depth exceeds limit")
        name, elements = reader.unpack("HH")
        for _ in range(elements):
            reader.take(2)
            element(depth + 1)
        return klass.utf(name)

    def element(depth):
        if depth > 24:
            raise ValueError("Annotation value depth exceeds limit")
        tag = reader.take(1)
        if tag == b"@":
            annotation(depth + 1)
        elif tag == b"[":
            for _ in range(reader.unpack("H")):
                element(depth + 1)
        elif tag == b"e":
            reader.take(4)
        elif tag in b"BCDFIJSZsc":
            reader.take(2)
        else:
            raise ValueError("Invalid annotation element")

    return tuple(annotation(0) for _ in range(reader.unpack("H")))


def manifest(data):
    out = {}
    previous = None
    for line in data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n"):
        if not line:
            break
        if line.startswith(b" ") and previous:
            out[previous] += line[1:]
        else:
            key, has_value, value = line.partition(b": ")
            previous = key.lower() if has_value else None
            if previous:
                out[previous] = value
    return {k.decode("ascii", "replace"): v.decode("utf-8", "replace").strip() for k, v in out.items()}


def class_path(path):
    path = path.rstrip("/")
    for prefix in ("BOOT-INF/classes/", "WEB-INF/classes/"):
        if path.startswith(prefix):
            path = path[len(prefix):]
    return path


def archive_meta(read, events):
    headers = manifest(read(MANIFEST) or read("META-INF/MANIFEST") or b"")
    roots = {}
    for key, title, methods in (
        ("main-class", "Main class", ("main",)),
        ("start-class", "Application class", ("main",)),
        ("premain-class", "Java agent (premain)", ("premain",)),
        ("agent-class", "Java agent (agentmain)", ("agentmain",)),
        ("launcher-agent-class", "Launcher agent", ("agentmain",)),
        ("fmlcoreplugin", "Forge coremod", ("getASMTransformerClass", "injectData", "getModContainerClass", "getSetupClass")),
    ):
        if value := headers.get(key):
            events.note(f"{title}: {value[:250]}.")
            if len(value) <= 250:
                roots.setdefault(value.replace(".", "/"), set()).update(methods)
    for file, title in (("fabric.mod.json", "Fabric mod"), ("META-INF/mods.toml", "Forge mod"),
                        ("mcmod.info", "Forge mod"), ("plugin.yml", "Bukkit plugin"), ("bungee.yml", "BungeeCord plugin")):
        blob = read(file)
        if blob is None:
            continue
        text = blob.decode("utf-8-sig", "replace")
        label = ""
        if file.endswith((".json", ".info")):
            try:
                info = json.loads(text)
                if isinstance(info, dict) and isinstance(info.get("modList"), list):
                    info = info["modList"]
                if isinstance(info, list):
                    info = info[0] if info else {}
                if isinstance(info, dict):
                    label = info.get("name") or info.get("id") or info.get("modid") or ""
                    entrypoints = info.get("entrypoints")
                    if isinstance(entrypoints, dict):
                        for role, entries in entrypoints.items():
                            hook = {"main": "onInitialize", "client": "onInitializeClient", "server": "onInitializeServer"}.get(role)
                            for entry in entries if isinstance(entries, list) else (entries,):
                                value = entry.get("value") if isinstance(entry, dict) else entry
                                if isinstance(value, str):
                                    owner, sep, method = value.partition("::")
                                    if len(roots) < 100 and len(owner) <= 250:
                                        roots.setdefault(owner.replace(".", "/"), set()).add(method if sep else hook or "onInitialize")
            except (ValueError, RecursionError):
                pass
        else:
            if hit := re.search(r"(?m)^[ \t]*(?:name[ \t]*:|(?:displayName|modId)[ \t]*=)[ \t]*([^\r\n#]+)", text):
                label = hit[1].strip(" \"'")
            if hit := re.search(r"(?m)^[ \t]*main[ \t]*:[ \t]*[\"']?([\w.$]{1,250})(?![\w.$])", text):
                roots.setdefault(hit[1].replace(".", "/"), set()).update(("onLoad", "onEnable"))
        label = str(label)[:150] if isinstance(label, (str, int)) else ""
        events.note(f"{title}{': ' + label if label else ''}.")
    return roots


@dataclass(frozen=True)
class Unknown:
    name: str
    text: str = ""


@dataclass(frozen=True)
class Wide:
    value: object


@dataclass(frozen=True)
class Klass:
    name: str


@dataclass(frozen=True)
class Ref:
    index: int
    owner: str


@dataclass(frozen=True)
class Handle:
    kind: int
    target: tuple


@dataclass(frozen=True)
class FieldHandle:
    owner: str
    name: str
    desc: str
    flags: int


def descriptor_type(name):
    return name if len(name) == 1 or name.startswith("[") else "L" + name + ";"


def unknown(label):
    return Unknown(label[:120])


def number(value):
    return value.value if isinstance(value, Wide) else value


def typed(value, desc):
    if desc in ("J", "D") and not isinstance(value, Wide):
        return Wide(value)
    return value


def signed(value, bits):
    return (int(value) + (1 << (bits - 1))) % (1 << bits) - (1 << (bits - 1))


def default(desc):
    if desc.startswith(("J", "D")):
        return Wide(0)
    return None if not desc or desc.startswith(("L", "[")) else 0


def signature(desc):
    if len(desc) > 4096:
        raise ValueError("Method descriptor exceeds limit")
    return short_signature(desc) if len(desc) < 256 else parse_signature(desc)


@lru_cache(maxsize=512)
def short_signature(desc):
    return parse_signature(desc)


def parse_signature(desc):
    if not desc.startswith("(") or ")" not in desc:
        raise ValueError("Invalid method descriptor")
    args, returns = desc[1:].split(")", 1)
    fields = re.findall(r"\[{0,255}(?:L[^;]+;|[BCDFIJSZ])", args)
    if "".join(fields) != args or not returns:
        raise ValueError("Invalid method descriptor")
    return fields, returns


def display(value):
    if isinstance(value, Unknown):
        return (value.text or "‹" + value.name + "›")[:2000]
    if isinstance(value, Klass):
        return value.name.replace("/", ".")
    if isinstance(value, Ref):
        return "‹" + value.owner.rsplit("/", 1)[-1] + "›"
    if isinstance(value, Wide):
        return display(value.value)
    if value is None:
        return "null"
    if isinstance(value, (str, int, float, bool)):
        return str(value)[:2000]
    return "‹value›"


def path_text(value):
    return display(value) if isinstance(value, Unknown) else value


def path_tools(value):
    return ntpath if "\\" in value or re.match(r"^[A-Za-z]:", value) else posixpath


CALLING = object()


class StopRun(Exception):
    pass


class JavaError(Exception):
    def __init__(self, owner):
        self.owner = owner


@dataclass
class Frame:
    method: Method
    locals: list
    stack: list
    pc: int = 0
    last: int = 0
    resume: object = None
    def clone(self):
        return Frame(self.method, self.locals.copy(), self.stack.copy(), self.pc, self.last, self.resume)


class State:
    def __init__(self, may=False):
        self.may = may
        self.frames, self.heap, self.statics, self.initialized, self.links = [], [], {}, set(), {}
        self.branches, self.downloads = {}, {}

    def fork(self):
        fork = State(True)
        fork.frames = [frame.clone() for frame in self.frames]
        fork.heap = [value.copy() if isinstance(value, (list, bytearray, dict)) else value for value in self.heap]
        fork.statics, fork.initialized, fork.links = self.statics.copy(), self.initialized.copy(), self.links.copy()
        fork.branches = self.branches.copy()
        fork.downloads = self.downloads.copy()
        return fork

    def object(self, owner, value=None):
        if len(self.heap) >= 60000:
            raise StopRun
        ref = Ref(len(self.heap), owner)
        self.heap.append(value)
        return ref

    def get(self, value):
        return self.heap[value.index] if isinstance(value, Ref) else value

    def set(self, ref, value):
        if isinstance(ref, Ref):
            self.heap[ref.index] = value

    def value(self, value):
        if isinstance(value, Ref) and value.owner in ("java/lang/String", "java/lang/StringBuilder", "java/lang/StringBuffer"):
            return self.get(value)
        return value


def as_bytes(state, value, limit=MAX_BLOB):
    raw = state.get(value)
    if isinstance(raw, (bytes, bytearray)) and len(raw) <= limit:
        return bytes(raw)
    if isinstance(raw, list) and len(raw) <= limit and all(isinstance(item, int) for item in raw):
        return bytes(item & 255 for item in raw)
    return None


def char_string(values):
    raw = b"".join(struct.pack("<H", int(value) & 65535) for value in values)
    return raw.decode("utf-16-le", "surrogatepass")


def charset(value):
    name = value.lower().replace("_", "-") if isinstance(value, str) else "utf-8"
    aliases = {"utf8": "utf-8", "iso8859-1": "latin-1", "iso-8859-1": "latin-1", "us-ascii": "ascii"}
    name = aliases.get(name, name)
    return name if name in ("ascii", "latin-1", "utf-8", "utf-16", "utf-16-le", "utf-16-be", "utf-16le", "utf-16be") else "utf-8"


def text_value(state, value, desc=""):
    value = state.value(value)
    if desc == "Z" and isinstance(value, int):
        return "true" if value else "false"
    if desc == "C" and isinstance(value, int):
        return chr(value & 65535)
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, Wide)) or value is None:
        return display(value)
    return value if isinstance(value, Unknown) else unknown("text")


def inflater(data, window):
    return zlib.decompressobj(window).decompress(data, MAX_BLOB + 1)


def operand_size(op):
    if op in (0x10, 0x12, 0xbc, 0xa9) or 0x15 <= op <= 0x19 or 0x36 <= op <= 0x3a:
        return 1
    if op in (0x11, 0x13, 0x14, 0x84, 0xbb, 0xbd, 0xc0, 0xc1, 0xc6, 0xc7) or 0x99 <= op <= 0xa8 or 0xb2 <= op <= 0xb8:
        return 2
    if op == 0xc5:
        return 3
    return 4 if op in (0xb9, 0xba, 0xc8, 0xc9) else 0


OPERANDS = tuple(map(operand_size, range(256)))


def instruction(code, at):
    op = code[at]
    end = at + 1 + OPERANDS[op]
    if op in (0xaa, 0xab):
        base = (at + 4) & ~3
        if op == 0xaa:
            _, low, high = struct.unpack_from(">iii", code, base)
            if high < low:
                raise ValueError("Invalid tableswitch")
            end = base + 12 + 4 * (high - low + 1)
        else:
            _, count = struct.unpack_from(">ii", code, base)
            if count < 0:
                raise ValueError("Invalid lookupswitch")
            end = base + 8 + 8 * count
    elif op == 0xc4:
        end = at + (6 if code[at + 1] == 0x84 else 4)
    if end > len(code):
        raise ValueError("Truncated instruction")
    return op, end


def integer_div(a, b):
    if not b:
        raise JavaError("java/lang/ArithmeticException")
    quotient = abs(a) // abs(b)
    return -quotient if (a < 0) != (b < 0) else quotient


def float_value(value, single):
    if not single:
        return value
    try:
        return struct.unpack(">f", struct.pack(">f", value))[0]
    except OverflowError:
        return math.copysign(math.inf, value)


def arithmetic(op, a, b):
    a, b = number(a), number(b)
    if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
        return Wide(unknown("number")) if op % 2 else unknown("number")
    if op >= 0x78:
        bits = 32 if not op % 2 else 64
        if op <= 0x7d:
            count = int(b) % bits
            if op <= 0x79:
                value = int(a) << count
            elif op <= 0x7b:
                value = int(a) >> count
            else:
                value = (int(a) % (1 << bits)) >> count
        elif op <= 0x7f:
            value = int(a) & int(b)
        elif op <= 0x81:
            value = int(a) | int(b)
        else:
            value = int(a) ^ int(b)
        value = signed(value, bits)
        return Wide(value) if bits == 64 else value
    kind = (op - 0x60) % 4
    action = (op - 0x60) // 4
    if action == 0:
        value = a + b
    elif action == 1:
        value = a - b
    elif action == 2:
        value = a * b
    elif kind < 2:
        quotient = integer_div(int(a), int(b))
        value = quotient if action == 3 else int(a) - quotient * int(b)
    elif not b:
        value = math.nan if action == 4 or not a or math.isnan(a) else math.copysign(math.inf, a * math.copysign(1, b))
    elif action == 3:
        value = a / b
    else:
        try:
            value = math.fmod(a, b)
        except ValueError:
            value = math.nan
    value = signed(value, 32 if kind == 0 else 64) if kind < 2 else float_value(value, kind == 2)
    return Wide(value) if kind % 2 else value


def convert(op, value):
    value = number(value)
    if not isinstance(value, (int, float)):
        return Wide(unknown("number")) if op in (0x85, 0x87, 0x8a, 0x8c, 0x8d, 0x8f) else unknown("number")
    if op in (0x86, 0x89, 0x90):
        return float_value(float(value), True)
    if op in (0x87, 0x8a, 0x8d):
        return Wide(float(value))
    if op in (0x8b, 0x8c, 0x8e, 0x8f):
        size = 64 if op in (0x8c, 0x8f) else 32
        value = 0 if math.isnan(value) else int(max(-(1 << (size - 1)), min(value, (1 << (size - 1)) - 1)))
        return Wide(value) if size == 64 else value
    if op == 0x85:
        return Wide(int(value))
    if op == 0x92:
        return int(value) & 65535
    return signed(value, {0x91: 8, 0x93: 16}.get(op, 32))


def dup(op, stack):
    take = stack.pop
    a = take()
    if op == 0x59:
        stack.extend((a, a))
    elif op == 0x5f:
        stack.extend((a, take()))
    else:
        pair = [a] if isinstance(a, Wide) or op < 0x5c else [take(), a]
        middle = []
        if op in (0x5a, 0x5b, 0x5d, 0x5e):
            b = take()
            middle = [take(), b] if op in (0x5b, 0x5e) and not isinstance(b, Wide) else [b]
        stack.extend(pair + middle + pair)


def layer_format(name, blob):
    if blob.startswith(MAGIC) and len(blob) >= 8 and int.from_bytes(blob[6:8], "big") >= 45:
        return "java-class"
    if blob.startswith(b"MZ"):
        return "pe"
    if blob.startswith(b"\x7fELF"):
        return "elf"
    if blob[:4].hex() in ("feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabf"):
        return "mach-o"
    if blob.startswith(b"PK") or name.lower().endswith(".jar"):
        if is_jar(blob, name):
            return "java"
        if blob.startswith(b"PK"):
            return "zip"
    if blob.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    if b"\0" not in blob[:4096]:
        ending = posixpath.splitext(name)[1].lower()
        if blob.startswith(b"#!") and re.search(rb"python|\b(?:bun|node|deno)\b", blob[:200].partition(b"\n")[0]):
            return "python" if b"python" in blob[:200].partition(b"\n")[0] else "javascript"
        return {".py": "python", ".pyw": "python", ".js": "javascript", ".cjs": "javascript", ".mjs": "javascript"}.get(ending)
    return None


def counts_as_hidden(data):
    sample = data[:16384]
    if len(sample) < 128:
        return False
    n = len(sample)
    return -sum((f / n) * math.log2(f / n) for f in Counter(sample).values()) > 7.1


EXTERNAL_TYPES = (
    ("clipboard", ("java/awt/datatransfer/Clipboard",)),
    ("camera", ("com/github/sarxos/webcam/", "org/opencv/videoio/VideoCapture")),
    ("keys", ("org/jnativehook/", "com/github/kwhat/jnativehook/")),
    ("registry", ("com/sun/jna/platform/win32/Advapi32",)),
    ("native", ("com/sun/jna/", "java/lang/foreign/", "jdk/incubator/foreign/")),
    ("send", ("net/dv8tion/jda/", "org/javacord/", "org/telegram/telegrambots/", "com/pengrad/telegrambot/")),
)
EXTERNAL_EXCEPTIONS = {
    "java/lang/ArithmeticException": "java/lang/RuntimeException",
    "java/lang/NullPointerException": "java/lang/RuntimeException",
    "java/lang/ArrayIndexOutOfBoundsException": "java/lang/IndexOutOfBoundsException",
    "java/lang/IndexOutOfBoundsException": "java/lang/RuntimeException",
    "java/lang/NegativeArraySizeException": "java/lang/RuntimeException",
    "java/lang/IllegalArgumentException": "java/lang/RuntimeException",
    "java/lang/RuntimeException": "java/lang/Exception",
    "java/io/EOFException": "java/io/IOException",
    "java/io/IOException": "java/lang/Exception",
    "javax/crypto/BadPaddingException": "java/security/GeneralSecurityException",
    "javax/crypto/IllegalBlockSizeException": "java/security/GeneralSecurityException",
    "java/security/GeneralSecurityException": "java/lang/Exception",
    "java/lang/Exception": "java/lang/Throwable",
    "java/lang/Error": "java/lang/Throwable",
}
TYPE_PARENTS = {
    **EXTERNAL_EXCEPTIONS,
    "java/security/SecureClassLoader": "java/lang/ClassLoader",
    "java/net/URLClassLoader": "java/security/SecureClassLoader",
    "javax/net/ssl/SSLSocket": "java/net/Socket",
}


class VM:
    def __init__(self, data, members, sources, roots, events, deadline, name):
        self.data, self.members, self.sources, self.roots = data, members, sources, roots
        self.name = name.replace("\\", "/").rsplit("/", 1)[-1][:240]
        self.events, self.deadline = events, deadline
        self.loaded, self.bad, self.cost = OrderedDict(), set(), 0
        self.defined, self.defined_bytes = {}, 0
        self.layers, self.paths, self.called, self.texts = set(), set(), set(), {}
        self.used, self.steps, self.heap_bytes = set(), MAX_STEPS, 0
        self.forks, self.next_forks, self.limited = deque(), 0, False
        self.launches = {}
        self.actions, self.referenced = set(), {}

    def budget(self, count):
        self.heap_bytes += count
        if self.heap_bytes > MAX_HEAP:
            raise StopRun

    def load(self, owner):
        if owner in self.loaded:
            self.loaded.move_to_end(owner)
            return self.loaded[owner][0]
        if owner in self.bad or owner not in self.sources and owner not in self.defined:
            return None
        item = self.sources.get(owner)
        blob = self.defined.get(owner)
        if blob is None:
            blob = self.data if item is True else member(self.data, item, MAX_CLASS)
        try:
            klass = read_class(blob) if blob is not None else None
        except PARSE_ERRORS:
            klass = None
        if klass is None or len(klass.name) > 1024:
            self.bad.add(owner)
            return None
        if klass.name != owner:
            if not isinstance(item, zipfile.ZipInfo):
                return None
            self.sources.setdefault(klass.name, item)
        cost = len(blob) + len(klass.pool) * 160 + (len(klass.methods) + len(klass.fields)) * 420
        while self.loaded and self.cost + cost > 36 * 1024 * 1024:
            _, (_, old_cost) = self.loaded.popitem(last=False)
            self.cost -= old_cost
        self.loaded[owner] = klass, cost
        self.cost += cost
        return klass

    def used_name(self, owner, name):
        if len(self.used) < 3000:
            text = (owner + "/" + name).replace("/", ".")[:200]
            if text not in self.used:
                self.used.add(text)
                self.events.used(text)

    def note_text(self, frame, value):
        if not isinstance(value, str) or not value or len(self.texts) >= 1600 and frame.method.key not in self.texts:
            return
        notes = self.texts.setdefault(frame.method.key, {})
        if len(notes) < 16:
            notes[value[:300]] = None

    def layer(self, path, blob, what, written=False, forced=None, library=False):
        if not blob or len(blob) > min(MAX_LAYER, getattr(self.events, "room", MAX_LAYER)) or len(self.layers) >= 200:
            return
        marker = hashlib.sha256(blob).digest()
        if (marker, written) in self.layers:
            return
        self.layers.add((marker, written))
        name = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1][:180] or "data.bin"
        options = {"library": True} if library else {}
        self.events.layer(name, blob, what if written else f"{what}: {path[:250]}",
                          forced or layer_format(name, blob), path=path[:1000] if written else None, **options)

    def resource(self, owner, path, relative):
        if not isinstance(path, str) or len(path) > 3000:
            return unknown("resource")
        path = path.removeprefix("/") if path.startswith("/") else (posixpath.join(posixpath.dirname(owner), path) if relative else path)
        info = self.members.get(path) or self.members.get("BOOT-INF/classes/" + path) or self.members.get("WEB-INF/classes/" + path)
        data = member(self.data, info, MAX_BLOB)
        if data is None and isinstance(info, zipfile.ZipInfo):
            return unknown("resource " + path)
        if data is not None and path not in self.paths and len(self.paths) < 200:
            self.paths.add(path)
            if not path.lower().endswith((".class", ".png", ".gif", ".jpeg", ".jpg", ".ico", ".webp", ".bmp", ".svg")):
                kind = layer_format(path, data)
                # A native file may be written under a better name. List unused members after execution.
                if not path.startswith(LIBRARIES) and kind not in ("pe", "elf", "mach-o") and (kind or counts_as_hidden(data)):
                    self.layer(path, data, "Resource read from the JAR")
        return data

    def define(self, blob):
        if not blob:
            return unknown("defined class")
        try:
            klass = read_class(blob)
        except PARSE_ERRORS:
            return unknown("defined class")
        if klass.name not in self.defined and self.defined_bytes + len(blob) <= 4 * MAX_BLOB and len(self.defined) < 100:
            self.defined[klass.name] = blob
            self.defined_bytes += len(blob)
            self.bad.discard(klass.name)
            if klass.name in self.loaded:
                _, cost = self.loaded.pop(klass.name)
                self.cost -= cost
        self.layer(klass.name + ".class", blob, "Class defined by the program", forced="java-class")
        method_refs(self, klass)
        return Klass(klass.name)

    def lookup(self, owner, name, desc=None):
        pending, seen = deque([owner]), set()
        while pending and len(seen) < 40:
            owner = pending.popleft()
            if not owner or owner in seen:
                continue
            seen.add(owner)
            klass = self.load(owner)
            if klass is not None:
                if desc is None:
                    match = next((method for (member_name, _), method in klass.methods.items() if member_name == name), None)
                else:
                    match = klass.methods.get((name, desc))
                if match is not None:
                    return match
                if name not in ("<init>", "<clinit>"):
                    pending.extend((klass.parent, *klass.interfaces))
        return None

    def derives(self, owner, base):
        seen = set()
        while owner and owner not in seen and len(seen) < 40:
            if owner == base:
                return True
            seen.add(owner)
            klass = self.load(owner)
            owner = klass.parent if klass else TYPE_PARENTS.get(owner)
        return False

    def frame(self, state, method, args, receiver=None, resume=None):
        if len(state.frames) >= MAX_DEPTH or method.locals > 4096 or method.stack > 4096:
            raise StopRun
        descs, _ = signature(method.desc)
        values = [] if method.flags & 8 else [receiver]
        for desc, value in zip(descs, args):
            values.append(typed(value, desc))
            if desc in ("J", "D"):
                values.append(None)
        locals_ = values + [None] * max(0, method.locals - len(values))
        if len(self.called) < 10000:
            self.called.add(method.key)
        state.frames.append(Frame(method, locals_, [], resume=resume))

    def initialize(self, state, owner):
        chain, seen = [], set()
        klass = self.load(owner)
        while klass and klass.name not in state.initialized and klass.name not in seen and len(chain) < MAX_DEPTH:
            seen.add(klass.name)
            chain.append(klass)
            klass = self.load(klass.parent)
        for klass in reversed(chain):
            state.initialized.add(klass.name)
            method = klass.methods.get(("<clinit>", "()V"))
            if method and method.code:
                self.frame(state, method, ())
                return True
        return False

    def field(self, owner, name, desc):
        klass = self.load(owner)
        seen = set()
        while klass and klass.name not in seen and len(seen) < 40:
            seen.add(klass.name)
            if (name, desc) in klass.fields:
                _, const = klass.fields[name, desc]
                return klass.name, klass.constant(const) if const else default(desc)
            klass = self.load(klass.parent)
        if owner == "java/nio/file/StandardOpenOption":
            return owner, name
        if owner.startswith("java/lang/") and name == "TYPE" and owner[10:] in PRIMITIVES:
            return owner, Klass(PRIMITIVES[owner[10:]])
        if owner == "java/nio/charset/StandardCharsets":
            return owner, name
        if (owner, name) in (("java/lang/System", "out"), ("java/lang/System", "err")):
            return owner, Klass("java/io/PrintStream")
        return owner, typed(unknown(owner.replace("/", ".") + "." + name), desc)

    def complete(self, state, value, has_value):
        frame = state.frames.pop()
        if not state.frames:
            return
        caller = state.frames[-1]
        if isinstance(frame.resume, tuple):
            purpose, arg = frame.resume
            if purpose == "constructor":
                value, has_value = arg, True
            elif purpose == "bootstrap":
                values, wanted = arg
                callsite = state.get(value)
                if isinstance(callsite, Handle):
                    value = self.invoke_handle(state, callsite, values)
                    if value is CALLING:
                        return
                elif isinstance(callsite, tuple) and len(callsite) == 2 and callsite[0] == "constant":
                    value = callsite[1]
                else:
                    value = unknown("dynamic call")
                has_value = wanted
        if frame.resume == "boxed":
            value = number(value)
        if has_value or frame.resume == "boxed":
            self.note_text(caller, state.value(value))
            caller.stack.append(value)

    def handle_error(self, state, owner):
        while state.frames:
            frame = state.frames[-1]
            klass = self.load(frame.method.owner)
            for start, stop, target, catch in frame.method.catches:
                if start <= frame.last < stop and (not catch or self.derives(owner, klass.class_name(catch))):
                    frame.stack[:] = [state.object(owner)]
                    frame.pc = target
                    return
            state.frames.pop()

    def split(self, state, targets):
        frame = state.frames[-1]
        state.may = True
        key = frame.method.key, frame.last
        if key in state.branches:
            if state.branches[key] == 2:
                for target in targets:
                    if target > frame.last and frame.pc > frame.last:
                        frame.pc = max(frame.pc, target)
                        break
            state.branches[key] += 1
            return
        if len(state.branches) >= 512:
            self.limited = True
            return
        state.branches[key] = 1
        seen = set()
        for target in targets:
            if target in seen:
                continue
            seen.add(target)
            if target == frame.pc:
                continue
            fork = self.fork_state(state)
            if fork is None:
                self.limited = True
                break
            fork.frames[-1].pc = target
            self.forks.append(fork)

    def fork_state(self, state):
        if self.next_forks >= 14 or len(self.forks) >= 6:
            return None
        size = sys.getsizeof(state.heap)
        size += sum(sys.getsizeof(value) for value in state.heap if isinstance(value, (bytearray, list, dict)))
        size += 256 * len(state.frames) + sum(8 * (len(item.locals) + len(item.stack)) for item in state.frames)
        if self.heap_bytes + size > MAX_HEAP:
            return None
        self.budget(size)
        self.next_forks += 1
        return state.fork()

    def new_array(self, state, desc, size):
        if not isinstance(size, int):
            return unknown("array")
        if size < 0:
            raise JavaError("java/lang/NegativeArraySizeException")
        if size > (MAX_BLOB if desc == "[B" else 120_000):
            return unknown("large array")
        self.budget(80 + (size if desc == "[B" else size * 40))
        value = bytearray(size) if desc == "[B" else [default(desc[1:])] * size
        return state.object(desc, value)

    def external_action(self, kind, detail, state):
        self.actions.add(kind)
        self.events.action(kind, detail, state.may)
        if kind == "read" and isinstance(detail, str) and re.search(
                r"(?:[\\/](?:Google[\\/]Chrome|Chromium|Microsoft[\\/]Edge|BraveSoftware|Mozilla[\\/]Firefox)[\\/]).*?"
                r"(?:[\\/](?:Login Data|logins\.json|cookies\.sqlite|Cookies|Local State))$", detail, re.I):
            self.actions.add("secrets")
            self.events.action("secrets", detail, state.may)

    def report_references(self):
        for kind, detail in self.referenced.items():
            if kind not in self.actions:
                self.events.action(kind, detail, may=True)

    def write(self, state, path, blob, append=False):
        if isinstance(path, Unknown) and path.text:
            path = path.text
        if isinstance(path, str) and len(path) <= 2000:
            prior = state.links.get(path) or b""
            extra = len(prior) if append else 0
            if blob is not None and extra + len(blob) <= MAX_BLOB:
                self.budget(len(blob) + extra + 128)
                state.links[path] = prior + blob if append else blob
            else:
                state.links.pop(path, None)
        elif blob:
            self.layer("data.bin", blob, "File written by Java code")
        self.external_action("append" if append else "write", self.detail(state, path, "write"), state)
        if isinstance(path, str) and re.search(r"(?:^|[\\/])Programs[\\/]Startup(?:[\\/]|$)", path, re.I):
            self.external_action("persist", path, state)

    def close_files(self, state):
        for path, blob in state.links.items():
            if time.monotonic() >= self.deadline:
                self.limited = True
                break
            self.layer(display(path) if isinstance(path, Unknown) else path, blob, "File written by Java code", written=True)

    def run(self, method, may=False, launch_args=None):
        if not method.code or time.monotonic() >= self.deadline or self.steps <= 0:
            return
        self.heap_bytes = self.next_forks = 0
        self.forks.clear()
        descs, _ = signature(method.desc)
        first = State(may)
        vals = [unknown("argument " + str(i + 1)) for i, _ in enumerate(descs)]
        if launch_args is not None and descs == ["[Ljava/lang/String;"]:
            vals[0] = first.object("[Ljava/lang/String;", list(launch_args))
        receiver = None if method.flags & 8 else first.object(method.owner, {})
        try:
            self.frame(first, method, vals, receiver)
            if receiver is not None and method.name != "<init>" and method.name in self.roots.get(method.owner, ()):
                constructor = self.lookup(method.owner, "<init>", "()V")
                if constructor is not None and constructor.code and not constructor.flags & 8:
                    self.frame(first, constructor, (), receiver)
        except StopRun:
            self.limited = True
            return
        self.forks.append(first)
        run_limit = MAX_RUN if not may or launch_args is not None else 32000
        count = 0
        while self.forks and count < run_limit:
            state = self.forks.popleft()
            visits = {}
            try:
                while state.frames:
                    if not count & 63 and time.monotonic() >= self.deadline:
                        raise StopRun
                    if count >= run_limit or self.steps <= 0:
                        raise StopRun
                    self.steps -= 1
                    count += 1
                    frame = state.frames[-1]
                    if frame.method.name == "<clinit>":
                        state.initialized.add(frame.method.owner)
                    elif frame.method.owner not in state.initialized and self.initialize(state, frame.method.owner):
                        continue
                    # Only backward jumps revisit a block often enough to matter.
                    if frame.pc <= frame.last:
                        spot = frame.method.key, frame.pc
                        visits[spot] = visits.get(spot, 0) + 1
                        if visits[spot] > 25000:
                            raise StopRun
                    try:
                        self.step(state, frame)
                    except JavaError as exc:
                        self.handle_error(state, exc.owner)
            except StopRun:
                self.limited = True
            except PARSE_ERRORS + (OverflowError, zlib.error):
                pass
            self.close_files(state)
        if self.forks:
            self.limited = True
            self.forks.clear()

    def step(self, state, frame):
        code = frame.method.code
        at = frame.last = frame.pc
        if at < 0 or at >= len(code):
            raise ValueError("Invalid instruction address")
        op, frame.pc = instruction(code, at)
        stack, locals_ = frame.stack, frame.locals
        if len(stack) > frame.method.stack:
            raise ValueError("Stack exceeds the class file limit")
        pop, push = stack.pop, stack.append
        index = code[at + 1] if OPERANDS[op] else 0
        pair = int.from_bytes(code[at + 1:at + 3], "big") if OPERANDS[op] >= 2 else index
        if op == 0:
            return
        if op == 1:
            push(None)
        elif 2 <= op <= 8:
            push(op - 3)
        elif op in (9, 10, 14, 15):
            push(Wide(op - 9 if op < 14 else float(op - 14)))
        elif 11 <= op <= 13:
            push(float(op - 11))
        elif op in (0x10, 0x11):
            push(signed(pair, 8 if op == 0x10 else 16))
        elif 0x12 <= op <= 0x14:
            klass = self.load(frame.method.owner)
            value = klass.constant(pair)
            if klass.pool[pair][0] == 17:
                value = self.dynamic(state, klass, pair, ())
            self.note_text(frame, value)
            if value is not CALLING:
                if klass.pool[pair][0] == 17:
                    _, _, sig = klass.pool[pair]
                    value = typed(value, klass.signature(sig)[1])
                push(value)
        elif 0x15 <= op <= 0x2d:
            push(locals_[index if op <= 0x19 else (op - 0x1a) % 4])
        elif 0x2e <= op <= 0x35:
            offset, array = pop(), state.get(pop())
            if array is None:
                raise JavaError("java/lang/NullPointerException")
            if isinstance(offset, int) and isinstance(array, (bytearray, bytes, list)):
                if not 0 <= offset < len(array):
                    raise JavaError("java/lang/ArrayIndexOutOfBoundsException")
                push(signed(array[offset], 8) if op == 0x33 and isinstance(array, (bytearray, bytes)) else array[offset])
            else:
                push(typed(unknown("array element"), "J" if op in (0x2f, 0x31) else "I"))
        elif 0x36 <= op <= 0x4e:
            locals_[index if op <= 0x3a else (op - 0x3b) % 4] = pop()
        elif 0x4f <= op <= 0x56:
            value, offset, ref = pop(), pop(), pop()
            array = state.get(ref)
            if array is None:
                raise JavaError("java/lang/NullPointerException")
            if isinstance(offset, int) and isinstance(array, (list, bytearray)):
                if not 0 <= offset < len(array):
                    raise JavaError("java/lang/ArrayIndexOutOfBoundsException")
                if isinstance(array, bytearray):
                    if isinstance(value, int):
                        array[offset] = value & 255
                    else:
                        state.set(ref, unknown("array bytes"))
                else:
                    if isinstance(value, int) and op in (0x55, 0x56):
                        value = value & 65535 if op == 0x55 else signed(value, 16)
                    array[offset] = value
        elif op in (0x57, 0x58):
            if not isinstance(pop(), Wide) and op == 0x58:
                pop()
        elif 0x59 <= op <= 0x5f:
            dup(op, stack)
        elif 0x74 <= op <= 0x77:
            value = number(pop())
            if isinstance(value, (int, float)):
                value = signed(-value, 32 if op == 0x74 else 64) if op < 0x76 else -value
                push(Wide(value) if op % 2 else value)
            else:
                push(Wide(unknown("number")) if op % 2 else unknown("number"))
        elif 0x60 <= op <= 0x83:
            right, left = pop(), pop()
            push(arithmetic(op, left, right))
        elif op == 0x84:
            locals_[index] = arithmetic(0x60, locals_[index], signed(code[at + 2], 8))
        elif 0x85 <= op <= 0x93:
            push(convert(op, pop()))
        elif 0x94 <= op <= 0x98:
            right, left = number(pop()), number(pop())
            if not isinstance(left, (int, float)) or not isinstance(right, (int, float)):
                push(unknown("comparison"))
            elif math.isnan(left) or math.isnan(right):
                push(1 if op in (0x96, 0x98) else -1)
            else:
                push((left > right) - (left < right))
        elif 0x99 <= op <= 0xa6 or op in (0xc6, 0xc7):
            right = pop() if 0x9f <= op <= 0xa6 else None if op >= 0xc6 else 0
            left = pop()
            if isinstance(left, Unknown) or isinstance(right, Unknown):
                self.split(state, (at + signed(pair, 16),))
            else:
                test = op - 0x99 if op <= 0x9e else op - 0x9f if op <= 0xa4 else int(op in (0xa6, 0xc7))
                if (left == right if test == 0 else left != right if test == 1 else
                        left < right if test == 2 else left >= right if test == 3 else left > right if test == 4 else left <= right):
                    frame.pc = at + signed(pair, 16)
        elif op in (0xa7, 0xa8, 0xc8, 0xc9):
            if op in (0xa8, 0xc9):
                push(frame.pc)
            frame.pc = at + int.from_bytes(code[at + 1:at + 1 + OPERANDS[op]], "big", signed=True)
        elif op == 0xa9:
            frame.pc = locals_[index]
        elif op in (0xaa, 0xab):
            self.switch(state, frame, op, at, pop())
        elif 0xac <= op <= 0xb1:
            self.complete(state, pop() if op != 0xb1 else None, op != 0xb1)
        elif 0xb2 <= op <= 0xb5:
            owner, name, desc = self.load(frame.method.owner).reference(pair)
            declared, value = self.field(owner, name, desc)
            if op <= 0xb3 and self.initialize(state, declared):
                frame.pc = at
            elif op == 0xb2:
                push(state.statics.get((declared, name, desc), value))
            elif op == 0xb3:
                self.budget(64)
                state.statics[declared, name, desc] = pop()
            else:
                assigned = pop() if op == 0xb5 else None
                receiver = state.get(pop())
                if receiver is None:
                    raise JavaError("java/lang/NullPointerException")
                if op == 0xb4:
                    push(receiver.get((declared, name, desc), value) if isinstance(receiver, dict) else unknown(name))
                elif isinstance(receiver, dict):
                    self.budget(64)
                    receiver[declared, name, desc] = assigned
        elif 0xb6 <= op <= 0xba:
            klass = self.load(frame.method.owner)
            if op == 0xba:
                _, _, desc_pair = klass.pool[pair]
                _, desc = klass.signature(desc_pair)
                descs, returns = signature(desc)
                args = [pop() for _ in descs][::-1]
                value = self.dynamic(state, klass, pair, args, descs)
            else:
                owner, name, desc = klass.reference(pair)
                descs, returns = signature(desc)
                if op == 0xb8:
                    target_class = owner
                    if owner == "java/lang/Class" and name == "forName" and descs:
                        actual = state.value(stack[-len(descs)])
                        if isinstance(actual, str) and (len(descs) == 1 or len(descs) == 3 and stack[-2] == 1):
                            target_class = actual.replace(".", "/")
                    if self.initialize(state, target_class):
                        frame.pc = at
                        return
                args = [pop() for _ in descs][::-1]
                receiver = None if op == 0xb8 else pop()
                if op != 0xb8 and receiver is None:
                    raise JavaError("java/lang/NullPointerException")
                dispatch = receiver.owner if op in (0xb6, 0xb9) and isinstance(receiver, Ref) else owner
                modeled = owner.startswith(("okhttp3/", "org/apache/http/")) or owner == "org/apache/commons/codec/binary/Base64"
                method = None if modeled else self.lookup(dispatch, name, desc) or self.lookup(owner, name, desc)
                if method and method.code:
                    self.frame(state, method, args, receiver)
                    return
                if method and method.flags & 0x100:
                    self.external_action("native", owner.replace("/", ".") + "." + name, state)
                    value = unknown(name)
                else:
                    value = self.library(state, frame, owner, name, descs, args, receiver)
            if value is CALLING:
                return
            self.note_text(frame, state.value(value))
            if returns != "V":
                push(typed(value, returns))
        elif op == 0xbb:
            owner = self.load(frame.method.owner).class_name(pair)
            if self.initialize(state, owner):
                frame.pc = at
            else:
                self.budget(256)
                push(state.object(owner, {}))
        elif op in (0xbc, 0xbd):
            if op == 0xbc:
                if not 4 <= index <= 11:
                    raise ValueError("Invalid array type")
                desc = "[" + "ZCFDBSIJ"[index - 4]
            else:
                owner = self.load(frame.method.owner).class_name(pair)
                desc = "[" + (owner if owner.startswith("[") else "L" + owner + ";")
            push(self.new_array(state, desc, pop()))
        elif op == 0xbe:
            array = state.get(pop())
            if array is None:
                raise JavaError("java/lang/NullPointerException")
            push(len(array) if isinstance(array, (list, bytes, bytearray)) else unknown("array length"))
        elif op == 0xbf:
            exc = pop()
            owner = "java/lang/NullPointerException" if exc is None else "java/lang/Throwable"
            raise JavaError(exc.owner if isinstance(exc, Ref) else owner)
        elif op == 0xc0:
            return
        elif op == 0xc1:
            value = pop()
            owner = self.load(frame.method.owner).class_name(pair)
            push(unknown("object type") if isinstance(value, Unknown) else int(value is not None and (
                isinstance(value, Ref) and (self.derives(value.owner, owner) or value.owner.startswith("[") and owner == "java/lang/Object")
                or isinstance(value, str) and owner in ("java/lang/String", "java/lang/Object", "java/lang/CharSequence"))))
        elif op in (0xc2, 0xc3):
            if pop() is None:
                raise JavaError("java/lang/NullPointerException")
        elif op == 0xc4:
            self.wide(frame, code, at)
        elif op == 0xc5:
            desc = self.load(frame.method.owner).class_name(pair)
            dims = code[at + 3]
            if not 1 <= dims <= 12:
                raise StopRun
            sizes = [pop() for _ in range(dims)][::-1]
            push(self.multi_array(state, desc, sizes))
        else:
            raise ValueError("Unsupported instruction")

    def wide(self, frame, code, at):
        op, index = struct.unpack_from(">BH", code, at + 1)
        if 0x15 <= op <= 0x19:
            frame.stack.append(frame.locals[index])
        elif 0x36 <= op <= 0x3a:
            frame.locals[index] = frame.stack.pop()
        elif op == 0x84:
            frame.locals[index] = arithmetic(0x60, frame.locals[index], struct.unpack_from(">h", code, at + 4)[0])
        elif op == 0xa9:
            frame.pc = frame.locals[index]

    def multi_array(self, state, desc, sizes):
        array = self.new_array(state, desc, sizes[0])
        if len(sizes) > 1 and isinstance(array, Ref):
            slots = state.get(array)
            for i in range(len(slots)):
                slots[i] = self.multi_array(state, desc[1:], sizes[1:])
        return array

    def switch(self, state, frame, op, at, key):
        code = frame.method.code
        base = (at + 4) & ~3
        default, first = struct.unpack_from(">ii", code, base)
        frame.pc = at + default
        if op == 0xaa:
            high = struct.unpack_from(">i", code, base + 8)[0]
            if isinstance(key, int) and first <= key <= high:
                frame.pc = at + struct.unpack_from(">i", code, base + 12 + 4 * (key - first))[0]
            if isinstance(key, Unknown):
                self.split(state, (at + struct.unpack_from(">i", code, base + 12 + 4 * i)[0] for i in range(high - first + 1)))
        elif isinstance(key, Unknown):
            self.split(state, (at + struct.unpack_from(">i", code, base + 12 + 8 * i)[0] for i in range(first)))
        elif isinstance(key, int):
            start, stop = 0, first
            while start < stop:
                middle = (start + stop) // 2
                test, jump = struct.unpack_from(">ii", code, base + 8 + 8 * middle)
                if test == key:
                    frame.pc = at + jump
                    break
                if test < key:
                    start = middle + 1
                else:
                    stop = middle

    def dynamic(self, state, klass, pair, args, descs=()):
        tag, index, sig = klass.pool[pair]
        name, desc = klass.signature(sig)
        handle, indexes = klass.bootstraps[index]
        handle = klass.constant(handle)
        if not isinstance(handle, Handle):
            return unknown(name)
        owner, method, target_desc = handle.target
        if owner == "java/lang/invoke/StringConcatFactory":
            values = [text_value(state, value, kind) for value, kind in zip(args, descs)]
            if method == "makeConcatWithConstants" and indexes:
                recipe = klass.constant(indexes[0])
                constants = iter(klass.constant(i) for i in indexes[1:])
                values = iter(values)
                parts = [next(values, "") if c == "\x01" else next(constants, "") if c == "\x02" else c for c in recipe]
            else:
                parts = values
            return self.join(parts)
        if owner == "java/lang/invoke/ConstantBootstraps" and method == "nullConstant":
            return None
        if owner == "java/lang/invoke/ConstantBootstraps" and method == "primitiveClass":
            return Klass(name)
        if owner == "java/lang/invoke/LambdaMetafactory" and len(indexes) >= 2:
            target = klass.constant(indexes[1])
            if isinstance(target, Handle):
                return state.object("lambda", (target, tuple(args)))
        target = self.lookup(owner, method, target_desc)
        if target and target.code:
            params = [Klass("java/lang/invoke/MethodHandles$Lookup"), name, Klass(desc) if tag == 17 else desc]
            params.extend(klass.constant(i) for i in indexes)
            resume = ("bootstrap", (args, signature(desc)[1] != "V")) if tag == 18 else None
            self.frame(state, target, params, resume=resume)
            return CALLING
        return unknown(name)

    def join(self, parts):
        if all(isinstance(value, (str, Unknown)) for value in parts):
            uncertain = any(isinstance(value, Unknown) for value in parts)
            parts = [display(value) if isinstance(value, Unknown) else value for value in parts]
            size = sum(len(value) for value in parts)
            if size <= MAX_BLOB:
                self.budget(size * 2 + 64)
                result = "".join(parts)
                return Unknown("combined text", result[:2000]) if uncertain else result
        return unknown("combined text")

    def bytes_value(self, state, blob):
        if blob is None or len(blob) > MAX_BLOB:
            return unknown("bytes")
        self.budget(len(blob) + 64)
        return state.object("[B", bytearray(blob))

    def buffer(self, state, owner, value):
        data = value[0] if isinstance(value, tuple) and value else value
        self.budget(len(data) + 64 if isinstance(data, (bytes, str)) else 64)
        return state.object(owner, value)

    def string_call(self, state, owner, name, descs, args, receiver):
        value = state.value(receiver)
        arg = args[0] if args else None
        if name == "<init>":
            raw = as_bytes(state, arg)
            if not args or descs == ["I"]:
                value = ""
            elif descs[0] == "[C" and isinstance(chars := state.get(arg), list):
                section = chars[args[1]:args[1] + args[2]] if len(args) == 3 else chars
                value = char_string(section) if all(isinstance(c, int) for c in section) else unknown("characters")
            elif raw is not None:
                if len(args) >= 3 and descs[1:3] == ["I", "I"]:
                    raw = raw[args[1]:args[1] + args[2]]
                value = raw.decode(charset(args[-1] if descs[-1].startswith("L") else None), "replace")
            else:
                value = text_value(state, arg)
            self.budget(len(value) * 2 + 64 if isinstance(value, str) else 64)
            state.set(receiver, value)
            return value
        if name in ("append", "appendCodePoint") and args:
            part = text_value(state, arg, descs[0])
            if name == "appendCodePoint" and isinstance(arg, int) and 0 <= arg <= 0x10ffff:
                part = chr(arg)
            if descs[0] == "[C" and isinstance(chars := state.get(arg), list):
                part = char_string(chars) if all(isinstance(c, int) for c in chars) else unknown("characters")
            if len(args) >= 3 and isinstance(part, str) and all(isinstance(n, int) for n in args[1:3]):
                end = args[1] + args[2] if descs[0] == "[C" else args[2]
                part = part[args[1]:end]
            state.set(receiver, self.join((value, part)))
            return receiver
        if name in ("valueOf", "copyValueOf") and args:
            if descs[0] == "[C" and isinstance(chars := state.get(arg), list):
                chars = chars[args[1]:args[1] + args[2]] if len(args) == 3 else chars
                return char_string(chars) if all(isinstance(c, int) for c in chars) else unknown("characters")
            return text_value(state, arg, descs[0])
        if isinstance(value, Unknown) and value.text:
            if name in ("toString", "intern", "trim", "strip"):
                return value
            if name == "concat":
                return self.join((value, arg))
            if name == "replace" and len(args) == 2:
                old, new = (text_value(state, item, kind) for item, kind in zip(args, descs))
                if isinstance(old, str) and isinstance(new, str) and len(new) <= 100:
                    return Unknown(value.name, value.text.replace(old, new)[:2000])
        if isinstance(value, str):
            if name in ("toString", "intern"):
                return value
            if name == "getBytes":
                return self.bytes_value(state, value.encode(charset(arg), "replace"))
            if name == "setLength" and isinstance(arg, int) and 0 <= arg <= MAX_BLOB:
                self.budget(arg * 2 + 64)
                state.set(receiver, value[:arg].ljust(arg, "\0"))
                return None
            if name == "setCharAt" and len(args) == 2 and isinstance(arg, int) and isinstance(args[1], int):
                if 0 <= arg < len(value):
                    self.budget(len(value) * 2 + 64)
                    state.set(receiver, value[:arg] + chr(args[1] & 65535) + value[arg + 1:])
                return None
            if name in ("length", "charAt", "toCharArray"):
                raw = value.encode("utf-16-le", "surrogatepass")
                if name == "length":
                    return len(raw) // 2
                if name == "charAt" and isinstance(arg, int):
                    if not 0 <= arg < len(raw) // 2:
                        raise JavaError("java/lang/IndexOutOfBoundsException")
                    return struct.unpack_from("<H", raw, arg * 2)[0]
                if name == "toCharArray":
                    self.budget(len(raw) * 20 + 64)
                    return state.object("[C", [n for n, in struct.iter_unpack("<H", raw)])
            if name == "hashCode":
                value_hash = 0
                for n, in struct.iter_unpack("<H", value.encode("utf-16-le", "surrogatepass")):
                    value_hash = signed(31 * value_hash + n, 32)
                return value_hash
            if name == "isEmpty":
                return int(not value)
            if name in ("equals", "equalsIgnoreCase", "startsWith", "endsWith", "contains", "indexOf", "lastIndexOf"):
                if isinstance(arg, int) and name in ("indexOf", "lastIndexOf") and 0 <= arg <= 0x10ffff:
                    arg = chr(arg)
                if isinstance(arg, str):
                    if name == "startsWith":
                        return int(value.startswith(arg, args[1] if len(args) > 1 and isinstance(args[1], int) else 0))
                    if name == "endsWith":
                        return int(value.endswith(arg))
                    if name == "contains":
                        return int(arg in value)
                    if name == "indexOf":
                        return value.find(arg, args[1] if len(args) > 1 and isinstance(args[1], int) else 0)
                    if name == "lastIndexOf":
                        return value.rfind(arg, 0, args[1] + len(arg)) if len(args) > 1 and isinstance(args[1], int) else value.rfind(arg)
                    return int(value.casefold() == arg.casefold() if name == "equalsIgnoreCase" else value == arg)
                if name == "equals" and not isinstance(arg, Unknown):
                    return 0
            if name == "substring" and args and all(isinstance(n, int) for n in args):
                start, end = args[0], args[1] if len(args) > 1 else len(value)
                raw = value.encode("utf-16-le", "surrogatepass")
                if len(args) == 1:
                    end = len(raw) // 2
                if not 0 <= start <= end <= len(raw) // 2:
                    raise JavaError("java/lang/IndexOutOfBoundsException")
                self.budget((end - start) * 4)
                return raw[start * 2:end * 2].decode("utf-16-le", "surrogatepass")
            if name == "replace" and len(args) == 2:
                old, new = (text_value(state, item, kind) for item, kind in zip(args, descs))
                if isinstance(old, str) and isinstance(new, str) and len(value) + (len(value) + 1) * len(new) <= 2 * MAX_BLOB:
                    result = value.replace(old, new)
                    self.budget(len(result) * 2)
                    return result
            if name == "concat":
                return self.join((value, arg))
            if name == "reverse":
                self.budget(len(value) * 2)
                state.set(receiver, value[::-1])
                return receiver
            if name in ("trim", "strip", "toLowerCase", "toUpperCase"):
                result = {"trim": str.strip, "strip": str.strip, "toLowerCase": str.lower, "toUpperCase": str.upper}[name](value)
                self.budget(len(result) * 4)
                return result
        if name == "format" and len(args) in (2, 3):
            fmt, values = args[-2], state.get(args[-1])
            if isinstance(fmt, str) and isinstance(values, list):
                return self.format_string(state, fmt, values)
        return unknown(owner.rsplit("/", 1)[-1] + "." + name)

    def format_string(self, state, fmt, values):
        if len(fmt) > 16_384:
            return unknown("formatted text")
        parts, offset, index = [], 0, 0
        for match in re.finditer(r"%(?:(\d{1,3})\$)?([%nsdbx])", fmt):
            text = fmt[offset:match.start()]
            if "%" in text:
                return unknown("formatted text")
            parts.append(text)
            offset = match.end()
            kind = match[2]
            if kind in ("%", "n"):
                parts.append("%" if kind == "%" else "\n")
                continue
            at = int(match[1]) - 1 if match[1] else index
            if not match[1]:
                index += 1
            word = number(state.value(values[at])) if 0 <= at < len(values) else unknown("format argument")
            if kind == "x" and isinstance(word, int):
                parts.append(format(word % (1 << 64), "x"))
            elif kind == "b" and not isinstance(word, Unknown):
                parts.append("true" if word is not None and word is not False else "false")
            else:
                parts.append(text_value(state, word))
        if "%" in fmt[offset:]:
            return unknown("formatted text")
        parts.append(fmt[offset:])
        return self.join(parts)

    def crypto(self, state, owner, name, args, receiver, arg):
        obj = state.get(receiver)
        if owner in ("javax/crypto/spec/SecretKeySpec", "javax/crypto/spec/IvParameterSpec", "javax/crypto/spec/GCMParameterSpec"):
            if name == "<init>":
                offset = int(owner.endswith("GCMParameterSpec"))
                raw = as_bytes(state, args[offset]) if len(args) > offset else None
                if raw is not None and len(args) >= offset + 3 and all(isinstance(n, int) for n in args[offset + 1:offset + 3]):
                    start, length = args[offset + 1:offset + 3]
                    raw = raw[start:start + length]
                state.set(receiver, (raw, arg) if offset else raw)
            elif name in ("getIV", "getEncoded"):
                return self.bytes_value(state, obj[0] if isinstance(obj, tuple) else obj)
        if owner == "javax/crypto/spec/PBEKeySpec" and name == "<init>" and len(args) >= 4:
            chars = state.get(arg)
            salt = as_bytes(state, args[1], 4096)
            if isinstance(chars, list) and all(isinstance(c, int) for c in chars) and salt is not None:
                pwd = char_string(chars[:2048]).encode("utf-8", "replace")
                state.set(receiver, (pwd, salt, args[2], args[3]))
            return None
        if owner == "javax/crypto/SecretKeyFactory":
            if name == "getInstance" and isinstance(arg, str):
                return state.object(owner, arg.upper())
            if name == "generateSecret" and isinstance(obj, str) and obj.startswith("PBKDF2WITHHMAC"):
                spec = state.get(arg)
                alg = obj.removeprefix("PBKDF2WITHHMAC").lower()
                if isinstance(spec, tuple) and len(spec) == 4 and alg in ("sha1", "sha224", "sha256", "sha384", "sha512"):
                    pwd, salt, repeat, bits = spec
                    if isinstance(repeat, int) and isinstance(bits, int) and 1 <= repeat <= 200_000 and 8 <= bits <= 512 and not bits % 8:
                        data = hashlib.pbkdf2_hmac(alg, pwd, salt, repeat, bits // 8)
                        return state.object("javax/crypto/spec/SecretKeySpec", data)
        if name == "getEncoded" and owner == "javax/crypto/SecretKey" and isinstance(obj, bytes):
            return self.bytes_value(state, obj)
        if owner == "java/security/MessageDigest":
            if name == "getInstance" and isinstance(arg, str):
                algorithm = arg.lower().replace("-", "")
                if algorithm in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3256", "sha3512"):
                    algorithm = "sha3_" + algorithm[4:] if algorithm.startswith("sha3") and len(algorithm) > 4 else algorithm
                    return state.object(owner, (algorithm, b""))
            if isinstance(obj, tuple) and len(obj) == 2:
                algorithm, data = obj
                if name == "reset":
                    state.set(receiver, (algorithm, b""))
                elif name in ("update", "digest"):
                    raw = as_bytes(state, arg) if args else b""
                    if name == "update" and isinstance(arg, int):
                        raw = bytes([arg & 255])
                    if raw is not None and name == "update" and len(args) == 3:
                        raw = raw[args[1]:args[1] + args[2]]
                    if data is None or raw is None or len(data) + len(raw) > MAX_BLOB:
                        state.set(receiver, (algorithm, None))
                    elif name == "update":
                        self.budget(len(data) + len(raw))
                        state.set(receiver, (algorithm, data + raw))
                    elif len(args) <= 1:
                        state.set(receiver, (algorithm, b""))
                        digest = hashlib.new(algorithm, data)
                        digest.update(raw)
                        return self.bytes_value(state, digest.digest())
        if owner == "javax/crypto/Cipher":
            if name == "getInstance" and isinstance(arg, str):
                return state.object(owner, (arg.upper(), None, None, None, b""))
            if isinstance(obj, tuple) and len(obj) == 5:
                algorithm, mode, key, iv, aad = obj
                if name == "init" and len(args) >= 2:
                    spec = state.get(args[2]) if len(args) > 2 else None
                    iv = spec if isinstance(spec, tuple) and len(spec) == 2 else as_bytes(state, args[2], 64) if len(args) > 2 else None
                    state.set(receiver, (algorithm, arg, as_bytes(state, args[1], 64), iv, b""))
                if name == "updateAAD" and len(args) == 1 and (raw := as_bytes(state, arg, 16384)) is not None:
                    if len(aad) + len(raw) <= 16384:
                        self.budget(len(aad) + len(raw))
                        state.set(receiver, (algorithm, mode, key, iv, aad + raw))
                    return None
                if name == "doFinal" and 0 < len(args) <= 3:
                    raw = as_bytes(state, args[0], MAX_BLOB)
                    if raw is not None and len(args) == 3 and all(isinstance(n, int) for n in args[1:]):
                        raw = raw[args[1]:args[1] + args[2]]
                    if raw is not None and mode in (1, 2) and key:
                        result = self.cipher(algorithm, mode, key, iv, raw, aad)
                        if result is not None:
                            fmt = layer_format("", result)
                            if mode == 2 and fmt in ("java", "pe", "elf", "mach-o"):
                                self.layer("decrypted." + {"java": "jar", "pe": "exe", "elf": "so", "mach-o": "dylib"}[fmt],
                                           result, "Data decrypted by Java code", forced=fmt)
                            return self.bytes_value(state, result)
        return unknown(owner.rsplit("/", 1)[-1] + "." + name)

    def cipher(self, algorithm, mode, key, iv, data, aad=b""):
        from unpack_python import _aes, _pad, _unpad
        parts = algorithm.split("/")
        family, block, padding = (parts + ["ECB", "PKCS5PADDING"])[0:3] if len(parts) == 1 else (parts + ["NOPADDING"])[0:3]
        if family == "AES" and len(key) in (16, 24, 32) and block == "GCM" and padding == "NOPADDING":
            if isinstance(iv, tuple) and isinstance(iv[0], bytes) and len(iv[0]) == 12 and iv[1] in (96, 104, 112, 120, 128):
                return gcm(key, iv[0], iv[1] // 8, data, aad, mode == 1, self.deadline)
            return None
        if family == "AES" and len(key) in (16, 24, 32) and block in ("CBC", "ECB", "CTR"):
            size = 16
        elif family == "DES" and len(key) == 8 and block in ("CBC", "ECB") and len(data) <= 16 * 1024:
            size = 8
        else:
            return None
        if block != "ECB" and (iv is None or len(iv) != size) or padding not in ("NOPADDING", "PKCS5PADDING", "PKCS7PADDING"):
            return None
        encrypt = mode == 1
        padded = padding != "NOPADDING"
        if encrypt and padded:
            data = _pad(data, size)
        if block != "CTR" and len(data) % size:
            raise JavaError("javax/crypto/IllegalBlockSizeException")
        if size == 16:
            work = []
            chain = iv
            for at in range(0, len(data), 16384):
                if time.monotonic() >= self.deadline:
                    raise StopRun
                chunk = data[at:at + 16384]
                result = _aes(key, block.lower(), chain, chunk, encrypt)
                work.append(result)
                if block == "CBC":
                    chain = result[-16:] if encrypt else chunk[-16:]
                elif block == "CTR":
                    chain = ((int.from_bytes(chain, "big") + (len(chunk) + 15) // 16) % (1 << 128)).to_bytes(16, "big")
            plain = b"".join(work)
        else:
            plain = des(key, block, iv, data, encrypt, self.deadline)
        try:
            return _unpad(plain, size) if padded and not encrypt else plain
        except ValueError:
            raise JavaError("javax/crypto/BadPaddingException") from None

    def stream(self, state, owner, name, args, receiver):
        arg = args[0] if args else None
        obj = state.get(receiver)
        if owner in ("java/util/jar/JarInputStream", "java/util/zip/ZipInputStream"):
            if name == "<init>":
                stream = state.get(arg)
                blob = stream[0][stream[1]:] if isinstance(stream, tuple) and len(stream) >= 2 and isinstance(stream[0], bytes) else None
                archive = archive_of(blob) if blob is not None else None
                if archive is not None:
                    with archive:
                        entries = tuple(archive.infolist()[:1000])
                    state.set(receiver, (b"", 0, blob, entries, 0))
                return None
            if name in ("getNextEntry", "getNextJarEntry"):
                if isinstance(obj, tuple) and len(obj) == 5:
                    _, _, blob, entries, at = obj
                    if at >= len(entries):
                        return None
                    info = entries[at]
                    content = member(blob, info, MAX_BLOB)
                    self.budget(len(content) if content is not None else 0)
                    state.set(receiver, (content, 0, blob, entries, at + 1))
                    return state.object("java/util/zip/ZipEntry", info.filename)
                return unknown("ZIP entry")
        if name == "<init>":
            if owner == "java/io/ByteArrayOutputStream":
                state.set(receiver, b"")
            elif owner == "java/util/zip/Inflater":
                state.set(receiver, (b"", 0, -15 if arg == 1 else 15))
            elif owner in ("java/io/ByteArrayInputStream", "java/io/BufferedInputStream", "java/util/zip/GZIPInputStream",
                           "java/util/zip/InflaterInputStream", "java/io/DataInputStream", "java/io/BufferedReader", "java/io/InputStreamReader"):
                data = state.get(arg)
                if isinstance(data, tuple):
                    data = data[0][data[1]:] if isinstance(data[0], bytes) else None
                else:
                    data = as_bytes(state, arg)
                    if data is not None and owner == "java/io/ByteArrayInputStream" and len(args) >= 3:
                        data = data[args[1]:args[1] + args[2]]
                if isinstance(data, bytes) and owner in ("java/util/zip/GZIPInputStream", "java/util/zip/InflaterInputStream"):
                    try:
                        data = inflater(data, 31 if owner.endswith("GZIPInputStream") else 15)
                    except zlib.error:
                        raise JavaError("java/io/IOException") from None
                    self.budget(len(data))
                state.set(receiver, (data if data is not None and len(data) <= MAX_BLOB else None, 0))
            return None
        if name == "setInput" and owner == "java/util/zip/Inflater" and isinstance(obj, tuple):
            data = as_bytes(state, arg)
            if data is not None and len(args) == 3:
                data = data[args[1]:args[1] + args[2]]
            if data is not None:
                try:
                    data = inflater(data, obj[2])
                    self.budget(len(data))
                except zlib.error:
                    data = None
            state.set(receiver, (data if data is not None and len(data) <= MAX_BLOB else None, 0, obj[2]))
            return None
        if isinstance(obj, tuple) and len(obj) >= 2 and isinstance(obj[0], bytes):
            data, at, *other = obj
            if name == "available":
                return len(data) - at
            if name == "readLine":
                if at >= len(data):
                    return None
                end = data.find(b"\n", at)
                end = len(data) if end == -1 else end
                state.set(receiver, (data, end + 1, *other))
                return data[at:end].rstrip(b"\r").decode("utf-8", "replace")
            if name == "finished":
                return int(at >= len(data))
            if name == "readInt":
                if at + 4 > len(data):
                    raise JavaError("java/io/EOFException")
                state.set(receiver, (data, at + 4, *other))
                return struct.unpack_from(">i", data, at)[0]
            if name in ("readAllBytes", "readNBytes") and (not args or isinstance(arg, int)):
                stop = min(len(data), at + arg) if args else len(data)
                state.set(receiver, (data, stop, *other))
                return self.bytes_value(state, data[at:stop])
            if name == "read" and not args:
                state.set(receiver, (data, min(len(data), at + 1), *other))
                return data[at] if at < len(data) else -1
            if name in ("read", "inflate", "readNBytes", "readFully") and isinstance(array := state.get(arg), bytearray):
                start, size = (args[1], args[2]) if len(args) == 3 else (0, len(array))
                if not all(isinstance(n, int) for n in (start, size)):
                    return unknown("read length")
                if not 0 <= start <= start + size <= len(array):
                    raise JavaError("java/lang/IndexOutOfBoundsException")
                count = min(size, len(data) - at)
                if count < size and name == "readFully":
                    raise JavaError("java/io/EOFException")
                array[start:start + count] = data[at:at + count]
                state.set(receiver, (data, at + count, *other))
                return count if count or name in ("inflate", "readNBytes") or not size else -1
            if name == "transferTo" and isinstance(arg, Ref):
                data = data[at:]
                self.output(state, arg.owner, arg, data)
                state.set(receiver, (obj[0], len(obj[0]), *other))
                return Wide(len(data))
        if owner == "java/io/ByteArrayOutputStream":
            if name == "toByteArray":
                return self.bytes_value(state, obj if isinstance(obj, bytes) else None)
            if name == "toString" and isinstance(obj, bytes):
                return obj.decode(charset(arg), "replace")
            if name == "size" and isinstance(obj, bytes):
                return len(obj)
            if name == "reset":
                state.set(receiver, b"")
                return None
            if name == "writeTo" and isinstance(arg, Ref):
                self.output(state, arg.owner, arg, obj if isinstance(obj, bytes) else None)
                return None
        return unknown(owner.rsplit("/", 1)[-1] + "." + name)

    def output(self, state, owner, receiver, blob):
        obj = state.get(receiver)
        if owner == "java/io/ByteArrayOutputStream":
            if isinstance(obj, bytes) and blob is not None and len(obj) + len(blob) <= MAX_BLOB:
                self.budget(len(obj) + len(blob))
                state.set(receiver, obj + blob)
            else:
                state.set(receiver, unknown("output bytes"))
        elif isinstance(obj, tuple) and len(obj) == 3 and obj[0] == "file":
            _, path, append = obj
            self.write(state, path, blob, append)
            state.set(receiver, ("file", path, True))
        elif isinstance(obj, tuple) and obj and obj[0] == "remote":
            self.external_action("send-data", display(obj[1]), state)
        elif owner != "java/io/PrintStream":
            self.external_action("send-data", "‹stream›", state)

    def invoke_handle(self, state, handle, values, boxed=False):
        owner, name, desc = handle.target
        args = list(values)
        receiver = args.pop(0) if handle.kind in (5, 7, 9) and args else None
        dispatch = receiver.owner if handle.kind in (5, 9) and isinstance(receiver, Ref) else owner
        target = self.lookup(dispatch, name, desc)
        if target and target.code:
            if handle.kind == 8:
                receiver = state.object(owner, {})
                self.frame(state, target, args, receiver, resume=("constructor", receiver))
            else:
                self.frame(state, target, args, receiver, resume="boxed" if boxed else None)
            return CALLING
        if not owner.startswith(("java/lang/reflect/", "java/lang/invoke/")):
            descs, _ = signature(desc)
            if handle.kind == 8:
                receiver = state.object(owner, {})
                self.library(state, state.frames[-1], owner, name, descs, args, receiver)
                return receiver
            if external_kind(owner, name) or owner.startswith(("java/lang/", "java/nio/", "java/net/", "javax/crypto/", "okhttp3/")):
                return self.library(state, state.frames[-1], owner, name, descs, args, receiver)
        return unknown(owner.rsplit("/", 1)[-1] + "." + name)

    def reflection(self, state, frame, owner, name, args, receiver):
        arg = args[0] if args else None
        obj = state.get(receiver)
        if owner == "java/lang/invoke/MethodHandles" and name == "constant" and len(args) == 2:
            return ("constant", args[1])
        if owner == "java/lang/invoke/MethodHandles" and name in ("dropArguments", "explicitCastArguments"):
            return arg
        if owner == "java/lang/invoke/MethodHandle" and name in ("asType", "asCollector", "asVarargsCollector", "asFixedArity"):
            return receiver
        if owner == "java/lang/Class":
            if name == "forName" and isinstance(arg, str):
                return Klass(arg.replace(".", "/"))
            if isinstance(receiver, Klass):
                actual = receiver.name
                if name == "getName":
                    return actual.replace("/", ".")
                if name == "getSimpleName":
                    return actual.rsplit("/", 1)[-1].rsplit("$", 1)[-1]
                if name in ("getDeclaredMethods", "getMethods", "getDeclaredFields", "getFields", "getDeclaredConstructors", "getConstructors"):
                    klass = self.load(actual)
                    if klass is not None:
                        if "Fields" in name:
                            values = [FieldHandle(actual, field_name, desc, flags) for (field_name, desc), (flags, _) in list(klass.fields.items())[:1000]]
                            kind = "Field"
                        else:
                            constructor = "Constructors" in name
                            values = [Handle(8 if constructor else 6 if item.flags & 8 else 5, item.key)
                                      for item in list(klass.methods.values())[:1000]
                                      if (item.name == "<init>" if constructor else not item.name.startswith("<"))]
                            kind = "Constructor" if constructor else "Method"
                        self.budget(len(values) * 160)
                        return state.object(f"[Ljava/lang/reflect/{kind};", values)
                if name in ("getField", "getDeclaredField") and isinstance(arg, str):
                    klass = self.load(actual)
                    if klass is not None:
                        for (field_name, desc), (flags, _) in klass.fields.items():
                            if field_name == arg:
                                return FieldHandle(actual, field_name, desc, flags)
                if name in ("getMethod", "getDeclaredMethod", "getConstructor", "getDeclaredConstructor"):
                    constructor = name.endswith("Constructor")
                    params = state.get(arg if constructor else args[1]) if len(args) > (0 if constructor else 1) else None
                    method_name = "<init>" if constructor else arg
                    if isinstance(method_name, str):
                        expected = None
                        if isinstance(params, list) and all(isinstance(p, Klass) for p in params):
                            expected = [descriptor_type(p.name) for p in params]
                        klass = self.load(actual)
                        methods = (item for item in klass.methods.values() if item.name == method_name) if klass else ()
                        target = next((item for item in methods if expected is None or signature(item.desc)[0] == expected), None)
                        _, returns = signature(target.desc) if target else ((), "V")
                        if target or expected is not None:
                            desc = target.desc if target else "(" + "".join(expected) + ")" + returns
                            return Handle(8 if constructor else 6 if target and target.flags & 8 else 5, (actual, method_name, desc))
                if name == "newInstance":
                    return self.invoke_handle(state, Handle(8, (actual, "<init>", "()V")), ())
        if isinstance(receiver, (FieldHandle, Handle)) and owner.startswith("java/lang/reflect/"):
            if isinstance(receiver, Handle):
                class_name, member_name, desc = receiver.target
                method = self.lookup(class_name, member_name, desc)
                if name == "getModifiers":
                    return method.flags if method else (8 if receiver.kind == 6 else 0)
                if name == "getReturnType":
                    return Klass(signature(desc)[1].removeprefix("L").removesuffix(";"))
                if name == "getParameterCount":
                    return len(signature(desc)[0])
            else:
                class_name, member_name, desc = receiver.owner, receiver.name, receiver.desc
                if name == "getModifiers":
                    return receiver.flags
                if name == "getType":
                    return Klass(desc.removeprefix("L").removesuffix(";"))
                if name == "get":
                    owner, value = self.field(class_name, member_name, desc)
                    if receiver.flags & 8:
                        return state.statics.get((owner, member_name, desc), value)
                    obj = state.get(arg)
                    return obj.get((owner, member_name, desc), value) if isinstance(obj, dict) else unknown("field")
            if name == "getName":
                return member_name
            if name == "getDeclaringClass":
                return Klass(class_name)
        if owner == "java/lang/reflect/Modifier" and name == "isStatic" and isinstance(arg, int):
            return int(bool(arg & 8))
        if name in ("invoke", "newInstance") and isinstance(receiver, Handle):
            params = state.get(args[-1]) if args else None
            values = params if isinstance(params, list) else ()
            if receiver.kind in (5, 7, 9) and args:
                values = [arg, *values]
            return self.invoke_handle(state, receiver, values, boxed=True)
        if owner == "java/lang/invoke/MethodHandles" and name in ("lookup", "publicLookup"):
            return Klass("java/lang/invoke/MethodHandles$Lookup")
        if owner == "java/lang/invoke/MethodType" and name == "methodType" and isinstance(arg, Klass):
            rest = state.get(args[1]) if len(args) > 1 else []
            rest = rest if isinstance(rest, list) else args[1:]
            if all(isinstance(item, Klass) for item in rest):
                types = [descriptor_type(item.name) for item in (*rest, arg)]
                return "(" + "".join(types[:-1]) + ")" + types[-1]
        if owner == "java/lang/invoke/MethodHandles$Lookup" and name in ("findStatic", "findVirtual", "findSpecial", "findConstructor"):
            if isinstance(arg, Klass):
                method_name = "<init>" if name == "findConstructor" else args[1] if len(args) > 1 else None
                desc = args[1 if name == "findConstructor" else 2] if len(args) > (1 if name == "findConstructor" else 2) else None
                if isinstance(method_name, str) and isinstance(desc, str):
                    kind = {"findStatic": 6, "findVirtual": 5, "findSpecial": 7, "findConstructor": 8}[name]
                    return Handle(kind, (arg.name, method_name, desc))
        if owner == "java/lang/invoke/MethodHandle" and name in ("invoke", "invokeExact", "invokeWithArguments"):
            if isinstance(receiver, tuple) and receiver[0] == "constant":
                return receiver[1]
            if not isinstance(receiver, Handle):
                return unknown(name)
            unpacked = state.get(arg)
            return self.invoke_handle(state, receiver, unpacked if name == "invokeWithArguments" and isinstance(unpacked, list) else args)
        if owner in ("java/lang/invoke/ConstantCallSite", "java/lang/invoke/MutableCallSite"):
            if name in ("<init>", "setTarget") and isinstance(arg, (Handle, tuple)):
                state.set(receiver, arg)
            if name in ("getTarget", "dynamicInvoker") and isinstance(obj, (Handle, tuple)):
                return obj
        return unknown(name)

    def class_loader(self, state, owner, name, args, receiver):
        arg = args[0] if args else None
        if name in ("defineClass", "defineHiddenClass"):
            for at, value in enumerate(args):
                if isinstance(value, Ref) and value.owner == "java/nio/ByteBuffer":
                    value = state.get(value)
                blob = as_bytes(state, value)
                if blob is not None:
                    if len(args) > at + 2 and all(isinstance(n, int) for n in args[at + 1:at + 3]):
                        offset, size = args[at + 1:at + 3]
                        blob = blob[offset:offset + size]
                    defined = self.define(blob)
                    if isinstance(defined, Klass):
                        return defined
                    break
            self.external_action("unknown-code", "‹class bytes›", state)
            return unknown("defined class")
        if name in ("<init>", "newInstance") and owner == "java/net/URLClassLoader":
            locations = state.get(arg)
            locations = tuple(state.get(value) for value in locations) if isinstance(locations, list) else ()
            if name == "<init>":
                state.set(receiver, locations)
            else:
                return state.object(owner, locations)
        if name == "addURL" and isinstance(receiver, Ref):
            locations = state.get(receiver)
            if isinstance(locations, tuple) and len(locations) < 32:
                state.set(receiver, locations + (state.get(arg),))
        if name in ("loadClass", "findClass") and isinstance(arg, str):
            target = arg.replace(".", "/")
            if self.load(target):
                return Klass(target)
            if name == "loadClass" and isinstance(receiver, Ref):
                override = self.lookup(receiver.owner, "findClass", "(Ljava/lang/String;)Ljava/lang/Class;")
                if override is not None and override.code:
                    self.frame(state, override, (arg,), receiver)
                    return CALLING
            locations = state.get(receiver)
            for url in locations[:16] if isinstance(locations, tuple) else ():
                if not isinstance(url, str):
                    continue
                location = url.removeprefix("jar:")
                if location.startswith(("http:", "https:", "ftp:")):
                    self.external_action("download", location, state)
                    continue
                path = location[2:] if location.startswith("!/") else location.removeprefix("file:").partition("!")[0]
                nested = state.links.get(path) or self.resource("", path.lstrip("/"), False)
                if isinstance(nested, bytes) and (archive := archive_of(nested)) is not None:
                    with archive:
                        try:
                            info = archive.getinfo(target + ".class")
                        except KeyError:
                            continue
                        return self.define(member(nested, info, MAX_CLASS))
            self.external_action("unknown-code", arg, state)
            return Klass(target)
        return unknown(name)

    def detail(self, state, arg, kind):
        value = state.get(arg)
        if isinstance(value, list):
            return " ".join(display(state.value(word)) for word in value[:40])[:2000]
        if isinstance(value, (str, int, float, Unknown)):
            return display(value)
        label = {"run": "command", "read": "path", "write": "path", "request": "address", "connect": "address"}.get(kind, kind)
        return "‹" + label + "›"

    def library(self, state, frame, owner, name, descs, args, receiver):
        args = [state.value(value) for value in args]
        arg = args[0] if args else None
        obj = state.get(receiver)
        if isinstance(receiver, Ref) and receiver.owner == "lambda" and isinstance(obj, tuple):
            handle, captured = obj
            return self.invoke_handle(state, handle, (*captured, *args))
        if owner == "java/lang/Thread" or name in ("start", "run") and self.derives(owner, "java/lang/Thread"):
            if name == "<init>":
                target = next((value for kind, value in zip(descs, args) if kind == "Ljava/lang/Runnable;"), receiver)
                if target is not receiver:
                    state.set(receiver, target)
                return None
            if name == "currentThread":
                return Klass(owner)
            if name in ("start", "run"):
                target = obj if isinstance(obj, Ref) else receiver
                if name == "start" and frame.method.owner != owner and isinstance(target, Ref):
                    fork = self.fork_state(state)
                    if fork is not None:
                        fork.may = state.may
                        if self.call_runnable(fork, target) is CALLING:
                            fork.frames = [fork.frames[-1]]
                            self.forks.appendleft(fork)
                        return None
                return self.call_runnable(state, target)
            if name in ("sleep", "join", "setDaemon", "setName"):
                return None
        if (owner, name) in (("java/lang/Thread", "getStackTrace"), ("java/lang/Throwable", "getStackTrace")):
            chain = [(item.method.owner, item.method.name) for item in reversed(state.frames)]
            if owner == "java/lang/Thread":
                chain.insert(0, (owner, name))
            self.budget(len(chain) * 128)
            return state.object("[Ljava/lang/StackTraceElement;", [state.object("java/lang/StackTraceElement", row) for row in chain])
        if owner == "java/lang/StackTraceElement" and isinstance(obj, tuple):
            if name == "getClassName":
                return obj[0].replace("/", ".")
            if name == "getMethodName":
                return obj[1]
        if (owner, name) in (("javax/swing/SwingUtilities", "invokeLater"), ("java/awt/EventQueue", "invokeLater")):
            return self.call_runnable(state, arg)
        if owner.startswith("java/util/concurrent/") and name in ("submit", "execute", "runAsync") and args:
            if descs[0] == "Ljava/lang/Runnable;":
                return self.call_runnable(state, arg, name != "execute")
        if owner == "java/lang/Class" and name == "getProtectionDomain":
            return Klass("java/security/ProtectionDomain")
        if owner == "java/security/ProtectionDomain" and name == "getCodeSource":
            return Klass("java/security/CodeSource")
        if owner == "java/security/CodeSource" and name == "getLocation":
            return state.object("java/net/URL", "file:" + self.name)
        if owner in ("java/util/jar/JarFile", "java/util/zip/ZipFile"):
            if name == "<init>":
                path = path_text(state.get(arg))
                blob = self.local_bytes(state, path)
                if blob is None and path == self.name:
                    blob = self.data
                state.set(receiver, blob)
                return None
            if name in ("getJarEntry", "getEntry") and isinstance(obj, bytes) and isinstance(arg, str):
                archive = archive_of(obj)
                if archive:
                    with archive:
                        if arg in archive.NameToInfo:
                            return state.object("java/util/zip/ZipEntry", arg)
                return None
            if name == "getInputStream" and isinstance(obj, bytes):
                entry_name = state.get(arg)
                if isinstance(entry_name, Ref):
                    entry_name = state.get(entry_name)
                if isinstance(entry_name, str):
                    archive = archive_of(obj)
                    blob = None
                    if archive:
                        with archive:
                            blob = member(obj, archive.NameToInfo.get(entry_name), MAX_BLOB)
                    return self.buffer(state, "java/io/InputStream", (blob, 0)) if isinstance(blob, bytes) else unknown("ZIP entry")
            return unknown(name)
        if owner in ("java/util/zip/ZipEntry", "java/util/jar/JarEntry") and isinstance(obj, str):
            if name == "getName":
                return obj
            if name == "isDirectory":
                return int(obj.endswith("/"))
        if owner in ("java/util/Properties", "com/google/gson/Gson", "com/google/gson/JsonParser", "com/google/gson/JsonObject",
                     "com/google/gson/JsonElement", "com/google/gson/JsonPrimitive"):
            return self.config(state, owner, name, args, receiver)
        if owner in ("java/lang/String", "java/lang/StringBuilder", "java/lang/StringBuffer", "java/lang/AbstractStringBuilder"):
            return self.string_call(state, owner, name, descs, args, receiver)
        if owner == "java/lang/Object":
            if name == "getClass":
                actual = receiver.owner if isinstance(receiver, Ref) else "java/lang/String"
                return unknown("class") if isinstance(receiver, Unknown) else Klass(actual)
            if name == "<init>":
                return None
        if owner == "java/lang/Character" and name in ("toUpperCase", "toLowerCase") and isinstance(arg, int):
            value = chr(arg & 65535)
            return ord((value.upper() if name == "toUpperCase" else value.lower())[0])
        if owner in ("java/lang/Integer", "java/lang/Long", "java/lang/Byte", "java/lang/Short", "java/lang/Character",
                     "java/lang/Float", "java/lang/Double", "java/lang/Boolean"):
            if name == "valueOf":
                return arg
            if name.endswith("Value") and receiver is not None:
                return receiver
            if name == "toString":
                return text_value(state, arg if args else receiver, descs[0] if descs else "")
            if name == "toHexString" and isinstance(number(arg), int):
                return format(number(arg) % (1 << (64 if owner.endswith("Long") else 32)), "x")
            if name.startswith("parse") and isinstance(arg, str) and len(arg) <= 128:
                try:
                    if name in ("parseFloat", "parseDouble"):
                        value = float(arg)
                        return Wide(value) if name == "parseDouble" else float_value(value, True)
                    if name == "parseBoolean":
                        return int(arg.lower() == "true")
                    value = int(arg, args[1] if len(args) > 1 else 10)
                    return Wide(signed(value, 64)) if owner.endswith("Long") else signed(value, 32)
                except ValueError:
                    raise JavaError("java/lang/IllegalArgumentException") from None
        if owner == "java/lang/Math" and all(isinstance(number(value), (int, float)) for value in args):
            if name in ("min", "max"):
                return (min if name == "min" else max)(args, key=number)
            if name == "abs" and args:
                return Wide(abs(arg.value)) if isinstance(arg, Wide) else abs(arg)
        if owner == "java/util/Base64" and name.startswith("get"):
            verb = "Decoder" if name.endswith("Decoder") else "Encoder"
            if name.endswith(verb):
                return state.object("java/util/Base64$" + verb, "url" if "Url" in name else "mime" if "Mime" in name else "")
        if owner.startswith("java/util/Base64$") and name in ("decode", "encode", "encodeToString", "withoutPadding"):
            if name == "withoutPadding":
                return state.object(owner, (obj or "") + "-no-pad")
            raw = arg.encode("utf-8", "replace") if isinstance(arg, str) and len(arg) <= MAX_BLOB else as_bytes(state, arg)
            if raw is not None and len(args) == 1:
                alt = b"-_" if isinstance(obj, str) and obj.startswith("url") else None
                try:
                    if name == "decode":
                        return self.bytes_value(state, base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=alt))
                    result = base64.b64encode(raw, altchars=alt)
                    if isinstance(obj, str) and obj.endswith("-no-pad"):
                        result = result.rstrip(b"=")
                    if name == "encodeToString":
                        self.budget(len(result))
                        return result.decode("ascii")
                    return self.bytes_value(state, result)
                except ValueError:
                    raise JavaError("java/lang/IllegalArgumentException") from None
        if owner in ("javax/xml/bind/DatatypeConverter", "org/apache/commons/codec/binary/Base64"):
            raw = arg.encode("utf-8", "replace") if isinstance(arg, str) else as_bytes(state, arg)
            if raw is not None:
                try:
                    if name in ("parseBase64Binary", "decodeBase64"):
                        return self.bytes_value(state, base64.b64decode(raw + b"=" * (-len(raw) % 4)))
                    if name in ("printBase64Binary", "encodeBase64String"):
                        self.budget(len(raw) * 2)
                        return base64.b64encode(raw).decode("ascii")
                    if name == "parseHexBinary":
                        return self.bytes_value(state, bytes.fromhex(raw.decode("ascii")))
                except ValueError:
                    raise JavaError("java/lang/IllegalArgumentException") from None
        if owner.startswith("javax/crypto/") or owner == "java/security/MessageDigest":
            return self.crypto(state, owner, name, args, receiver, arg)
        if owner in COLLECTIONS or owner == "java/lang/System" and name == "arraycopy":
            return self.collection(state, owner, name, args, receiver)
        if name in ("getResource", "getResourceAsStream", "getSystemResource", "getSystemResourceAsStream") and owner in (
                "java/lang/Class", "java/lang/ClassLoader", "java/lang/Module", "java/net/URLClassLoader"):
            relative = isinstance(receiver, Klass) and owner == "java/lang/Class"
            resource_owner = receiver.name if relative else frame.method.owner
            data = self.resource(resource_owner, arg, relative)
            if isinstance(data, bytes):
                if name in ("getResource", "getSystemResource"):
                    path = arg.lstrip("/")
                    if relative and not arg.startswith("/"):
                        path = posixpath.join(posixpath.dirname(resource_owner), path)
                    return state.object("java/net/URL", "jar:!/" + path)
                return self.buffer(state, "java/io/InputStream", (data, 0))
            return data
        if owner == "java/lang/Class" and name == "getModule":
            return Klass("java/lang/Module")
        if name in ("getClassLoader", "getContextClassLoader", "getSystemClassLoader", "getPlatformClassLoader"):
            return Klass("java/lang/ClassLoader")
        if name in ("defineClass", "defineHiddenClass") or owner in CLASS_LOADERS or (
                name == "loadClass" and self.derives(owner, "java/lang/ClassLoader")):
            return self.class_loader(state, owner, name, args, receiver)
        if owner == "java/lang/Class" or owner.startswith(("java/lang/reflect/", "java/lang/invoke/")):
            return self.reflection(state, frame, owner, name, args, receiver)
        if owner == "java/nio/ByteBuffer":
            if name == "wrap" and isinstance(state.get(arg), bytearray):
                return state.object(owner, arg)
            if name == "allocate":
                return state.object(owner, self.new_array(state, "[B", arg))
            if name == "array" and isinstance(obj, Ref):
                return obj
        if owner in ("java/nio/file/Paths", "java/nio/file/Path") and name in (
                "get", "of", "resolve", "resolveSibling", "getParent", "getFileName", "toAbsolutePath", "normalize", "toFile", "toString"):
            return self.path_call(state, owner, name, args, receiver)
        if owner == "java/io/File" and name in ("<init>", "toPath", "toString", "getPath", "getAbsolutePath", "getCanonicalPath", "getName",
                                             "getParent", "getParentFile", "toURI"):
            return self.path_call(state, owner, name, args, receiver)
        if owner in ("java/nio/file/Files", "java/io/File") and name == "createTempFile" and len(args) >= 2:
            pieces = [path_text(state.get(word)) for word in args[:3]]
            parent, prefix, suffix = (pieces if descs[0] == "Ljava/nio/file/Path;" else ["‹temp folder›", *pieces[:2]])
            if isinstance(parent, str) and isinstance(prefix, str):
                path = path_tools(parent).join(parent, prefix + "‹temporary›" + (suffix if isinstance(suffix, str) else ""))
                return state.object("java/io/File" if owner == "java/io/File" else "java/nio/file/Path", path)
        if owner == "java/nio/file/Files" and name in ("readAllBytes", "readString", "newInputStream"):
            path = path_text(state.get(arg))
            self.external_action("read", self.detail(state, path, "read"), state)
            raw = self.local_bytes(state, path)
            if raw is not None:
                if name == "readString":
                    return raw.decode(charset(args[1] if len(args) > 1 else None), "replace")
                if name == "newInputStream":
                    return self.buffer(state, "java/io/InputStream", (raw, 0))
                return self.bytes_value(state, raw)
            if name == "newInputStream" and isinstance(path, str) and path in state.downloads:
                return state.object("java/io/InputStream", ("remote", state.downloads[path]))
            return unknown("file contents")
        if owner == "java/nio/file/Files" and name in ("write", "writeString") and len(args) >= 2:
            data = args[1].encode("utf-8", "replace") if name == "writeString" and isinstance(args[1], str) else as_bytes(state, args[1])
            path = state.get(arg)
            options = state.get(args[-1])
            self.write(state, path, data, isinstance(options, list) and "APPEND" in options)
            return arg
        if owner == "java/nio/file/Files" and name == "copy" and len(args) >= 2 and descs[0] == "Ljava/io/InputStream;":
            src = state.get(arg)
            path = state.get(args[1])
            raw = src[0][src[1]:] if isinstance(src, tuple) and len(src) >= 2 and isinstance(src[0], bytes) else None
            if isinstance(src, tuple) and len(src) == 2 and src[0] == "remote":
                state.downloads[display(path)] = src[1]
            self.write(state, path, raw)
            return Wide(len(raw)) if raw is not None else unknown("length written")
        if owner == "java/nio/file/Files" and name in ("copy", "move") and len(args) >= 2:
            source, destination = display(state.get(arg)), display(state.get(args[1]))
            if source in state.downloads:
                state.downloads[destination] = state.downloads[source]
            if source in state.links:
                self.write(state, destination, state.links[source])
            self.external_action("copy", f"{source} to {destination}", state)
            return args[1]
        if owner in FILE_STREAMS:
            if name == "<init>":
                path = state.get(arg)
                output = owner.endswith(("OutputStream", "Writer")) or (
                    owner.endswith("RandomAccessFile") and len(args) > 1 and args[1] != "r")
                append = output and len(args) > 1 and args[1] == 1
                if output:
                    state.set(receiver, ("file", path, append))
                else:
                    raw = self.local_bytes(state, path_text(path))
                    if raw is not None:
                        self.budget(len(raw))
                        state.set(receiver, (raw, 0))
                kind = "append" if append else "write" if output else "read"
                self.external_action(kind, self.detail(state, path, "write" if output else "read"), state)
                return None
        if owner == "java/nio/file/Files" and name in ("newOutputStream", "newBufferedWriter"):
            path = state.get(arg)
            self.external_action("write", self.detail(state, path, "write"), state)
            return state.object("java/io/OutputStream", ("file", path, False))
        if name == "<init>" and owner in WRAPPED_OUTPUTS:
            state.set(receiver, state.get(arg))
            return None
        if name in ("write", "writeBytes", "writeUTF", "writeInt", "append") and isinstance(receiver, Ref) and (
                owner.startswith("java/io/") or receiver.owner.startswith("java/io/")):
            data = as_bytes(state, arg)
            raw = state.get(arg)
            if isinstance(raw, tuple) and len(raw) == 2 and raw[0] == "remote":
                self.download_output(state, receiver, raw[1])
            if isinstance(arg, int):
                data = struct.pack(">i", signed(arg, 32)) if name == "writeInt" else bytes([arg & 255])
            elif isinstance(arg, str):
                data = arg.encode("utf-8", "replace")
                if name == "writeUTF" and len(data) < 65536:
                    data = struct.pack(">H", len(data)) + data
            if data is not None and name in ("write", "append") and len(args) == 3 and all(isinstance(n, int) for n in args[1:]):
                data = data[args[1]:args[1] + args[2]]
            self.output(state, receiver.owner if isinstance(receiver, Ref) else owner, receiver, data)
            return receiver
        if owner.startswith(("java/util/zip/", "java/util/jar/")) or owner.startswith("java/io/") and ("Stream" in owner or "Reader" in owner):
            if owner == "java/io/PrintStream" and name in ("print", "println") and args and isinstance(arg, (str, int, float, Wide)):
                self.events.printed(display(arg))
                return None
            if name in ("read", "readAllBytes", "readNBytes", "transferTo") and isinstance(obj, Unknown):
                return obj
            if isinstance(obj, tuple) and len(obj) == 2 and obj[0] == "remote":
                if name == "transferTo" and isinstance(arg, Ref):
                    self.download_output(state, arg, obj[1])
                    return unknown("download length")
                if name == "read" and isinstance(arg, Ref):
                    state.set(arg, obj)
                    return unknown("read length")
            return self.stream(state, owner, name, args, receiver)
        if owner == "java/lang/Runtime" and name == "getRuntime":
            return Klass(owner)
        if owner == "java/lang/ProcessBuilder":
            if name == "<init>" or name == "command" and args:
                state.set(receiver, state.get(arg))
                return receiver
            if name == "start":
                self.command(state, obj)
                return unknown("process")
            if name == "environment":
                return state.object("java/util/Map", {})
            if name in ("directory", "redirectInput", "redirectOutput", "redirectError", "redirectErrorStream", "inheritIO") and (args or name == "inheritIO"):
                return receiver
        if owner == "java/lang/ProcessBuilder$Redirect":
            return unknown("redirect")
        if owner == "java/lang/Runtime" and name == "exec":
            self.command(state, state.get(arg))
            return unknown("process")
        if owner.startswith("okhttp3/"):
            if owner.endswith("Request$Builder"):
                if name == "url":
                    state.set(receiver, state.get(arg))
                if name == "build":
                    return state.object("okhttp3/Request", obj)
                return receiver
            if name == "newCall":
                return state.object("okhttp3/Call", state.get(arg))
            if name in ("execute", "enqueue") and owner.endswith("Call"):
                self.external_action("request", self.detail(state, obj, "request"), state)
                return state.object("okhttp3/Response", obj)
            if owner.endswith("Response") and name == "body":
                return state.object("okhttp3/ResponseBody", obj)
            if name in ("byteStream", "bytes", "string") and owner.endswith("ResponseBody"):
                self.external_action("download", self.detail(state, obj, "download"), state)
                return state.object("java/io/InputStream", ("remote", obj)) if name == "byteStream" else unknown("response body")
            if name in ("build", "<init>", "newBuilder"):
                return receiver if name == "<init>" else state.object("okhttp3/OkHttpClient", None)
            if isinstance(receiver, Ref) and owner.endswith("Builder"):
                return receiver
            return unknown(name)
        if owner in ("java/net/URL", "java/net/URI"):
            if name in ("<init>", "create"):
                value = state.get(arg)
                if len(args) == 2 and isinstance(value, str) and isinstance(args[1], str):
                    from urllib.parse import urljoin
                    value = urljoin(value, args[1])
                elif len(args) in (3, 4) and isinstance(value, str) and isinstance(args[1], str):
                    port = ":" + str(args[2]) if len(args) == 4 and args[2] != -1 else ""
                    value = value + "://" + args[1] + port + display(args[-1])
                if name == "<init>":
                    state.set(receiver, value)
                    return None
                return state.object(owner, value)
            if name in ("toURL", "toURI"):
                return state.object("java/net/URL" if name == "toURL" else "java/net/URI", obj)
            if name in ("toString", "toExternalForm"):
                return obj
            if name in ("getHost", "getPort", "getPath", "getQuery", "getProtocol", "getScheme") and isinstance(obj, str):
                parsed = urlsplit(obj)
                return {"getHost": parsed.hostname, "getPort": parsed.port or -1, "getPath": parsed.path,
                        "getQuery": parsed.query or None, "getProtocol": parsed.scheme, "getScheme": parsed.scheme}[name]
            if name == "openConnection":
                return state.object("java/net/URLConnection", obj)
            if name == "openStream" and isinstance(obj, str) and obj.startswith("jar:!/"):
                data = self.resource("", obj[6:], False)
                if isinstance(data, bytes):
                    return self.buffer(state, "java/io/InputStream", (data, 0))
        if owner in ("java/net/Socket", "javax/net/ssl/SSLSocket") and name == "connect" and args:
            endpoint = state.get(arg)
            state.set(receiver, endpoint)
            self.external_action("connect", self.detail(state, endpoint, "connect"), state)
            return None
        if owner in ("java/net/Socket", "javax/net/ssl/SSLSocket") and name in ("getInputStream", "getOutputStream"):
            stream = "java/io/InputStream" if name == "getInputStream" else "java/io/OutputStream"
            return state.object(stream, ("remote", obj))
        if owner.startswith("java/net/") and name in ("getInputStream", "openStream", "getOutputStream", "getResponseCode", "getContent"):
            target = obj if isinstance(obj, (str, Unknown)) else unknown("address")
            kind = {"getResponseCode": "request", "getOutputStream": "send-data"}.get(name, "download")
            self.external_action(kind, display(target), state)
            if name in ("getInputStream", "openStream", "getOutputStream"):
                return state.object("java/io/OutputStream" if name == "getOutputStream" else "java/io/InputStream", ("remote", target))
            return unknown("response")
        if name == "<init>" and owner in (
                "java/net/InetSocketAddress", "java/net/Socket", "java/net/ServerSocket", "java/net/DatagramSocket"):
            if args:
                host = state.get(arg)
                endpoint = (display(host) if host is not None else "‹host›") + (
                    ":" + display(args[1]) if len(args) > 1 and isinstance(args[1], int) else "")
                state.set(receiver, endpoint)
                if owner != "java/net/InetSocketAddress":
                    self.external_action("listen" if owner != "java/net/Socket" else "connect", endpoint, state)
            return None
        if owner == "java/net/InetAddress":
            if name == "getByName" and isinstance(arg, (str, Unknown)):
                self.external_action("connect", display(arg), state)
                return state.object(owner, arg)
            if name == "getLocalHost":
                return state.object(owner, unknown("local computer"))
            if name in ("getHostName", "getHostAddress"):
                return obj
        if owner in ("javax/net/ssl/SSLSocketFactory", "javax/net/SocketFactory") and name == "createSocket":
            addr = state.get(arg)
            if len(args) >= 2 and isinstance(args[1], int):
                endpoint = display(addr) + ":" + str(args[1])
                self.external_action("connect", endpoint, state)
                return state.object("javax/net/ssl/SSLSocket", endpoint)
            if len(args) >= 3 and isinstance(args[2], int) and isinstance(args[1], (str, Unknown)):
                return state.object("javax/net/ssl/SSLSocket", display(args[1]) + ":" + str(args[2]))
            return state.object("javax/net/ssl/SSLSocket", unknown("address"))
        if owner == "java/net/http/HttpRequest" and name == "newBuilder" or owner == "java/net/http/HttpClient" and name == "newHttpClient":
            return state.object(owner + "$Builder", state.get(arg))
        if owner == "java/net/http/HttpRequest$Builder":
            if name == "uri":
                state.set(receiver, state.get(arg))
            return state.object("java/net/http/HttpRequest", obj) if name == "build" else receiver
        if owner.startswith("java/net/http/HttpClient") and name in ("send", "sendAsync"):
            self.external_action("request", self.detail(state, arg, "request"), state)
            return unknown("response")
        if owner == "java/lang/System" and name in ("getenv", "getProperty"):
            self.external_action("checks", display(arg), state)
            return unknown(arg) if isinstance(arg, str) else unknown("system setting")
        if owner == "java/lang/System" and name in ("nanoTime", "currentTimeMillis"):
            return Wide(unknown("time"))
        if owner in ("java/lang/System", "java/lang/Runtime") and name in ("load", "loadLibrary"):
            path = path_text(state.get(arg))
            self.external_action("native", self.detail(state, path, "native"), state)
            if isinstance(path, str):
                raw = self.local_bytes(state, path)
                if raw is not None and layer_format(path, raw) in ("pe", "elf", "mach-o"):
                    self.layer(path, raw, "Native library loaded by Java code", written=True)
            return None
        if owner in ("java/io/File", "java/nio/file/Files") and name in ("exists", "isFile", "isRegularFile", "length", "size"):
            path = display(obj if owner == "java/io/File" else state.get(arg))
            if path in state.links:
                length = len(state.links[path])
                return Wide(length) if name in ("length", "size") else 1
            if path in state.downloads and name not in ("length", "size"):
                return 1
        if kind := external_kind(owner, name):
            target = obj if isinstance(obj, (str, Unknown)) and owner.startswith(("java/net/", "java/io/File")) else arg
            self.external_action(kind, self.detail(state, target, kind), state)
            return unknown(name)
        return unknown(owner.rsplit("/", 1)[-1] + "." + name)

    def call_runnable(self, state, target, returns=False):
        if isinstance(target, Ref):
            value = state.get(target)
            if target.owner == "lambda" and isinstance(value, tuple):
                handle, captured = value
                return self.invoke_handle(state, handle, captured, boxed=returns)
            method = self.lookup(target.owner, "run", "()V")
            if method and method.code:
                self.frame(state, method, (), target, resume="boxed" if returns else None)
                return CALLING
        return None

    def download_output(self, state, ref, address):
        target = state.get(ref)
        if isinstance(target, tuple) and len(target) == 3 and target[0] == "file":
            state.downloads[display(target[1])] = address

    def local_bytes(self, state, path):
        if not isinstance(path, str):
            return None
        if path in state.links:
            return state.links[path]
        return self.data if path == self.name and len(self.data) <= MAX_BLOB else None

    def config(self, state, owner, name, args, receiver):
        arg = args[0] if args else None
        value = state.get(receiver)
        if owner == "java/util/Properties":
            if name == "load":
                source = state.get(arg)
                if isinstance(source, tuple) and len(source) >= 2 and isinstance(source[0], bytes):
                    rows = {}
                    for line in source[0][source[1]:source[1] + 131072].decode("latin-1").splitlines():
                        match = re.match(r"^\s*([^#!\s:=][^\s:=]*)\s*[:=]?\s*(.*)$", line)
                        if match:
                            rows[match[1]] = match[2]
                    self.budget(sum(len(key) + len(val) + 80 for key, val in rows.items()))
                    state.set(receiver, rows)
                return None
            if name == "getProperty" and isinstance(value, dict):
                return value.get(arg, args[1] if len(args) > 1 else None)
        if name in ("parse", "parseString", "fromJson") and isinstance(arg, str) and len(arg) <= 131072:
            try:
                result = json.loads(arg)
                self.budget(len(arg) * 8)
                return state.object("com/google/gson/JsonObject", result)
            except (ValueError, RecursionError):
                return unknown("JSON data")
        if name == "getAsJsonObject":
            return receiver
        if name in ("get", "has") and isinstance(value, dict) and isinstance(arg, str):
            if name == "has":
                return int(arg in value)
            return state.object("com/google/gson/JsonElement", value[arg]) if arg in value else None
        if name == "getAsString" and isinstance(value, (str, int, float)):
            return str(value)
        if name in ("getAsInt", "getAsLong") and isinstance(value, (str, int, float)):
            n = int(value)
            return Wide(signed(n, 64)) if name == "getAsLong" else signed(n, 32)
        return unknown(name)

    def command(self, state, value):
        words = value if isinstance(value, list) else [value]
        argv = [display(state.value(word)) for word in words[:40]]
        if isinstance(value, list) and argv:
            windows = re.search(r"(?i)^[a-z]:|\\|(?:\.exe|\.cmd|\.bat)$", argv[0])
            detail = subprocess.list2cmdline(argv) if windows else shlex.join(argv)
            launcher = ntpath.basename(argv[0]).lower().removesuffix(".exe")
            if launcher == "cmd" and len(argv) == 3 and argv[1].lower() in ("/c", "/k", "/r"):
                detail = subprocess.list2cmdline(argv[:2]) + " " + argv[2]
            if launcher in ("java", "javaw"):
                self.java_command(state, argv)
        else:
            detail = argv[0] if argv and value is not None else "‹command›"
        self.external_action("run", detail, state)
        for word in argv:
            if word in state.downloads:
                self.external_action("unknown-code", f"{display(state.downloads[word])} (saved to {word})", state)
        if re.search(r"(?:^|[\s/\\\"])(?:reg(?:\.exe)?)(?:[\"\s]|$)", detail, re.I):
            self.used_name("reg.exe", "registry")
            if re.search(r"\b(?:add|delete|import|restore|copy)\b", detail, re.I):
                self.external_action("registry", detail, state)
            if re.search(r"\\(?:Run(?:Once)?|Startup)(?:[\\\"\s]|$)", detail, re.I):
                self.external_action("persist", detail, state)
        if re.search(r"\bschtasks(?:\.exe)?\b.*(?:/create\b|/sc\s+onlogon\b)", detail, re.I):
            self.external_action("persist", detail, state)

    def java_command(self, state, words):
        for i in range(1, len(words) - 1):
            if words[i] == "-jar":
                if ntpath.basename(words[i + 1]) == self.name:
                    owners = [root for root, methods in self.roots.items() if "main" in methods]
                else:
                    return
                args = tuple(words[i + 2:])
                break
            if words[i] in ("-cp", "-classpath", "--class-path") and i + 2 < len(words):
                if self.name not in {ntpath.basename(part) for part in words[i + 1].replace(";", ":").split(":")}:
                    return
                owners = [words[i + 2].replace(".", "/")]
                args = tuple(words[i + 3:])
                break
        else:
            return
        for owner in owners[:8]:
            if owner in self.sources and len(self.launches) < 20:
                key = owner, args
                self.launches[key] = self.launches.get(key, True) and state.may

    def path_call(self, state, owner, name, args, receiver):
        arg = state.get(args[0]) if args else None
        obj = state.get(receiver)
        arg, obj = path_text(arg), path_text(obj)
        tools = path_tools(obj) if isinstance(obj, str) else path_tools(arg) if isinstance(arg, str) else posixpath
        if name in ("toPath", "toFile"):
            return state.object("java/io/File" if name == "toFile" else "java/nio/file/Path", obj)
        if name in ("getPath", "getAbsolutePath", "getCanonicalPath", "toString"):
            return obj
        if name == "toURI" and isinstance(obj, str):
            return state.object("java/net/URI", "file:" + obj)
        if name in ("getParent", "getParentFile", "getName", "getFileName", "toAbsolutePath", "normalize"):
            if not isinstance(obj, str):
                return unknown("path")
            if name in ("getParent", "getParentFile"):
                obj = tools.dirname(obj)
            elif name in ("getName", "getFileName"):
                obj = tools.basename(obj)
            elif name == "normalize":
                obj = tools.normpath(obj)
            if name == "getName" or owner == "java/io/File" and name == "getParent":
                return obj
            return state.object(owner, obj)
        path = arg
        if name in ("get", "of", "<init>") and len(args) > 1:
            others = state.get(args[1])
            others = others if isinstance(others, list) else [others]
            parts = [arg, *(path_text(state.get(part)) for part in others[:64])]
            valid = all(isinstance(item, str) for item in parts) and sum(map(len, parts)) <= MAX_BLOB
            if valid:
                tools = ntpath if any(path_tools(part) is ntpath for part in parts) else tools
                path = tools.join(*parts)
            else:
                path = unknown("path")
        if name in ("resolve", "resolveSibling"):
            path = unknown("path")
            if isinstance(obj, str) and isinstance(arg, str) and len(obj) + len(arg) <= MAX_BLOB:
                tools = path_tools(obj + arg)
                path = tools.join(tools.dirname(obj) if name == "resolveSibling" else obj, arg)
        if args and isinstance(args[0], Ref) and args[0].owner == "java/net/URI" and isinstance(path, str) and path.startswith("file:"):
            path = path.removeprefix("file:")
        if name == "<init>":
            state.set(receiver, path)
            return None
        return state.object(owner, path)

    def collection(self, state, owner, name, args, receiver):
        arg = args[0] if args else None
        obj = state.get(receiver)
        if name == "iterator" and isinstance(obj, list):
            return state.object("java/util/Iterator", (receiver, 0))
        if owner == "java/util/Iterator" and isinstance(obj, tuple) and len(obj) == 2:
            source, at = obj
            values = state.get(source)
            if isinstance(values, list):
                if name == "hasNext":
                    return int(at < len(values))
                if name == "next" and at < len(values):
                    state.set(receiver, (source, at + 1))
                    return values[at]
        if name == "<init>":
            if owner == "java/util/ArrayList":
                state.set(receiver, [])
            return None
        if owner == "java/util/Arrays" and name in ("copyOf", "copyOfRange"):
            data = state.get(arg)
            if isinstance(data, (bytes, bytearray, list)) and all(isinstance(n, int) for n in args[1:]):
                start, stop = (args[1], args[2]) if name == "copyOfRange" else (0, args[1])
                if isinstance(arg, Ref) and 0 <= start <= len(data) and 0 <= stop - start <= (MAX_BLOB if arg.owner == "[B" else 120_000):
                    out = self.new_array(state, arg.owner, stop - start)
                    dest = state.get(out)
                    chunk = data[start:stop]
                    dest[:len(chunk)] = chunk
                    return out
        if owner == "java/util/Arrays" and name == "fill" and len(args) in (2, 4):
            values = state.get(arg)
            if isinstance(values, (list, bytearray)):
                start, stop = (0, len(values)) if len(args) == 2 else args[1:3]
                if isinstance(start, int) and isinstance(stop, int) and 0 <= start <= stop <= len(values):
                    if isinstance(values, list):
                        values[start:stop] = [args[-1]] * (stop - start)
                    elif isinstance(args[-1], int):
                        values[start:stop] = bytes([args[-1] & 255]) * (stop - start)
            return None
        if owner == "java/lang/System" and name == "arraycopy" and len(args) == 5:
            source, start, target, off, length = args
            source, target = state.get(source), state.get(target)
            if isinstance(source, (list, bytearray)) and isinstance(target, type(source)) and all(
                    isinstance(n, int) for n in (start, off, length)):
                if not 0 <= start <= start + length <= len(source) or not 0 <= off <= off + length <= len(target):
                    raise JavaError("java/lang/ArrayIndexOutOfBoundsException")
                target[off:off + length] = source[start:start + length]
            return None
        if owner in ("java/util/Arrays", "java/util/List", "java/util/Collections") and name in ("asList", "of", "singletonList"):
            values = state.get(arg)
            values = values if name == "asList" and isinstance(values, list) else args
            self.budget(len(values) * 16 + 128)
            return state.object("java/util/ArrayList", list(values))
        if isinstance(obj, (dict, list)):
            if name == "size":
                return len(obj)
            if name == "isEmpty":
                return int(not obj)
            if name == "clear":
                obj.clear()
                return None
        if isinstance(obj, dict) and not isinstance(arg, Unknown):
            if name == "get":
                return obj.get(arg)
            if name == "getOrDefault" and len(args) > 1:
                return obj.get(arg, args[1])
            if name == "containsKey":
                return int(arg in obj)
            if name == "put" and len(args) > 1:
                old = obj.get(arg)
                self.budget(80)
                obj[arg] = args[1]
                return old
        if isinstance(obj, list):
            if name == "add":
                self.budget(16)
                if len(args) == 1:
                    obj.append(arg)
                elif len(args) == 2 and isinstance(arg, int):
                    obj.insert(arg, args[1])
                return 1
            if name == "contains":
                return int(arg in obj)
            if name in ("get", "set") and isinstance(arg, int):
                if not 0 <= arg < len(obj):
                    raise JavaError("java/lang/IndexOutOfBoundsException")
                old = obj[arg]
                if name == "set":
                    obj[arg] = args[1]
                return old
        return unknown(name)


def external_kind(owner, name):
    if owner in ("java/lang/System", "java/lang/Runtime") and name in ("load", "loadLibrary"):
        return "native"
    if owner == "java/lang/System":
        if name in ("getenv", "getProperty", "getProperties"):
            return "checks"
        if name == "exit":
            return "end-process"
    if owner == "java/lang/Runtime" and name == "halt" or owner == "java/lang/Process" and name.startswith("destroy"):
        return "end-process"
    if owner == "java/lang/ProcessHandle":
        if name in ("allProcesses", "info"):
            return "checks"
        if name.startswith("destroy"):
            return "end-process"
    if owner.startswith("java/lang/management/") and name in ("getInputArguments", "getRuntimeMXBean", "getOperatingSystemMXBean"):
        return "checks"
    if owner.startswith("oshi/") and name.startswith(("getComputer", "getProcessor", "getOperatingSystem", "getMemory", "getHardware")):
        return "checks"
    if owner.startswith("com/sun/jna/platform/win32/") and name == "IsDebuggerPresent":
        return "checks"
    if owner in ("java/io/File", "java/nio/file/Files"):
        if name.startswith("delete"):
            return "delete"
        if name in ("copy", "move", "renameTo"):
            return "copy"
        if name.startswith(("read", "newInputStream", "newBufferedReader", "list", "exists", "is", "length", "size", "lastModified")):
            return "read"
        if name.startswith(("create", "mkdir")):
            return "write"
    if owner == "java/awt/Toolkit" and name == "getSystemClipboard":
        return "clipboard"
    if owner == "java/awt/Robot":
        if "ScreenCapture" in name or name == "getPixelColor":
            return "screen"
        if name.startswith(("key", "mouse")):
            return "input"
    if owner.startswith("java/net/"):
        if name in ("getInputStream", "openStream"):
            return "download"
        if name == "getOutputStream":
            return "send-data"
        if name in ("connect", "getByName", "getAllByName"):
            return "connect"
        if name in ("accept", "bind"):
            return "listen"
        if name in ("send", "sendAsync"):
            return "send"
    if name != "<init>":
        for kind, prefixes in EXTERNAL_TYPES:
            if any(owner.startswith(prefix) for prefix in prefixes):
                if kind == "registry" and not name.lower().startswith(("regset", "regdelete", "regcreate", "registryset", "registrycreate",
                                                                        "registrydelete", "regrestore", "regreplace", "regcopy")):
                    return None
                return kind


def type_words(desc):
    dims = len(desc) - len(desc.lstrip("["))
    desc = desc[dims:]
    if desc.startswith("L") and desc.endswith(";"):
        desc = desc[1:-1].replace("/", ".")
    return {"V": "void", "Z": "boolean", "B": "byte", "C": "char", "S": "short", "I": "int",
            "J": "long", "F": "float", "D": "double"}.get(desc, desc)[:180] + "[]" * min(32, dims)


def render_class(vm, klass):
    lines = ["class " + klass.name.replace("/", ".")[:250] + " {"]
    for (name, desc), (flags, const) in klass.fields.items():
        try:
            literal = klass.constant(const) if const else None
        except PARSE_ERRORS:
            literal = unknown("invalid constant")
        shown = json.dumps(display(literal), ensure_ascii=True) if isinstance(literal, str) else display(literal)
        initial = " = " + shown[:300] if const else ""
        lines.append("  " + ("static " if flags & 8 else "") + type_words(desc) + " " + name[:120] + initial + ";")
        if len(lines) >= 600:
            break
    for method in klass.methods.values():
        if len(lines) >= 600 or time.monotonic() >= vm.deadline:
            lines.append("  // Listing limit reached")
            break
        try:
            args, returns = signature(method.desc)
            name = method.name[:120]
            prefix = "static " if method.flags & 8 else ""
            declaration = "  " + prefix + type_words(returns) + " " + name + "(" + ", ".join(map(type_words, args[:32])) + ")"
            notes = vm.texts.get(method.key, {})
            calls, texts = {}, {}
            at = 0
            while at < min(len(method.code), 8192):
                op, end = instruction(method.code, at)
                if 0xb6 <= op <= 0xb9 and len(calls) < 32:
                    owner, target, _ = klass.reference(int.from_bytes(method.code[at + 1:at + 3], "big"))
                    calls[(owner + "/" + target).replace("/", ".")[:250]] = None
                elif 0x12 <= op <= 0x14 and len(texts) < 16:
                    value = klass.constant(int.from_bytes(method.code[at + 1:at + OPERANDS[op] + 1], "big"))
                    if isinstance(value, str) and value:
                        texts[value[:300]] = None
                at = end
            lines.append(declaration + (" {" if method.code else ";"))
            for text in dict.fromkeys((*notes, *texts)):
                lines.append("    // Text: " + json.dumps(text, ensure_ascii=True))
            lines.extend("    // Calls: " + called for called in calls)
            if method.code:
                lines.append("  }")
        except PARSE_ERRORS:
            continue
    lines.append("}")
    return "\n".join(lines)


def method_refs(vm, klass):
    interesting = {}
    for record in klass.pool:
        if record is None:
            continue
        tag = record[0]
        if tag in (10, 11) or tag == 15:
            try:
                _, owner, pair = klass.pool[record[2]] if tag == 15 else record
                target, _ = klass.signature(pair)
                vm.used_name(klass.class_name(owner), target)
            except PARSE_ERRORS:
                pass
    for method in klass.methods.values():
        if time.monotonic() >= vm.deadline:
            break
        at = 0
        while at < min(len(method.code), 8192):
            try:
                op, end = instruction(method.code, at)
                if 0xb6 <= op <= 0xb9:
                    owner, target, _ = klass.reference(int.from_bytes(method.code[at + 1:at + 3], "big"))
                    if sensitive_call(owner, target):
                        interesting[method.key] = None
                    kind = external_kind(owner, target)
                    if (owner, target) in (("java/lang/Runtime", "exec"), ("java/lang/ProcessBuilder", "start")):
                        kind = "run"
                    if kind in ("screen", "camera", "keys", "clipboard", "secrets", "run", "native"):
                        vm.referenced.setdefault(kind, f"{owner.replace('/', '.')}.{target} (bytecode reference)")
                at = end
            except PARSE_ERRORS:
                break
    return interesting


def sensitive_call(owner, name):
    return external_kind(owner, name) in ("screen", "camera", "keys", "clipboard", "registry", "native", "download", "connect", "send") or (
        (owner, name) in (("java/lang/Runtime", "exec"), ("java/lang/ProcessBuilder", "start"), ("okhttp3/Call", "execute"))
        or name in ("defineClass", "defineHiddenClass", "loadClass", "getResourceAsStream"))


def platform_bundle(data, deadline):
    """Only group self-contained Fabric library bundles with no application classes."""
    archive = archive_of(data)
    if archive is None:
        return False
    with archive:
        names = archive.namelist()
        if "fabric.mod.json" not in names:
            return False
        info = archive.getinfo("fabric.mod.json")
        try:
            meta = json.loads(member(data, info, 32768) or b"{}")
        except (ValueError, RecursionError):
            return False
        if not isinstance(meta, dict) or not isinstance(meta.get("id"), str) or not meta["id"].startswith("fabric-"):
            return False
        own_classes = any(name.rstrip("/").endswith(".class") for name in names)
        jars = [name for name in names if name.lower().endswith(".jar")]
        if own_classes or not 8 <= len(jars) <= 100 or any(not item.startswith("META-INF/jars/") for item in jars):
            return False
        for path in jars:
            if time.monotonic() >= deadline:
                return False
            blob = member(data, archive.getinfo(path), MAX_BLOB)
            nested = archive_of(blob) if blob else None
            if nested is None:
                return False
            with nested:
                entries = nested.namelist()
                if any(name.rstrip("/").endswith(".class") and not name.startswith("net/fabricmc/fabric/")
                       and not name.endswith("/module-info.class") and name != "module-info.class" for name in entries) or any(
                        name.lower().endswith((".jar", ".exe", ".dll", ".so", ".dylib", ".ps1", ".bat", ".sh")) for name in entries):
                    return False
        return True


def is_library(name, roots):
    if not name.startswith(LIBRARIES):
        return False
    for root in roots:
        prefix = root.rpartition("/")[0]
        if name == root or prefix and name.startswith(prefix + "/"):
            return False
    return True


def java_version(major):
    return "Java 1." + str(major - 44) if major <= 48 else "Java " + str(major - 44)


def analyze(data, name, events, deadline):
    sources, resources = {}, {}
    class_count, duplicates = 0, 0
    if data.startswith(MAGIC):
        try:
            klass = read_class(data)
        except PARSE_ERRORS:
            events.note("The Java class is damaged.")
            events.failed()
            return
        sources[klass.name], class_count = True, 1
    else:
        archive = archive_of(data)
        if archive is None:
            events.note("The JAR directory is damaged or over the directory limit.")
            events.failed()
            return
        with archive:
            for info in archive.infolist():
                path = info.filename
                duplicates += int(path in resources)
                resources[path] = info
                class_file = class_path(path)
                if class_file.endswith(".class") and not class_file.startswith("META-INF/versions/"):
                    sources[class_file[:-6]] = info
                class_count += int(class_file.endswith(".class"))
    roots = archive_meta(lambda path: member(data, resources.get(path), 128 * 1024), events)
    if not sources:
        events.note("No Java classes could be found.")
        return
    if not data.startswith(MAGIC):
        suffix = "class entry" if class_count == 1 else "class entries"
        events.note(f"The JAR contains {class_count:,} {suffix}.")
    if duplicates:
        events.note(f"The JAR has {duplicates:,} duplicate entries. The last entry with a given name is used.")
    short = sum(re.fullmatch(r"[a-z]{1,2}", owner.rsplit("/", 1)[-1]) is not None for owner in sources)
    if len(sources) >= 20 and short >= .8 * len(sources):
        events.note("Most class names are one or two letters, a sign of name obfuscation.")
    for title, prefixes in OBFUSCATORS:
        if any(owner.startswith(prefixes) for owner in sources):
            events.note(f"The JAR contains classes named for {title}.")
    libs = set()
    versions = set()
    vm = VM(data, resources, sources, roots, events, deadline, name)
    now = time.monotonic()
    parse_stop = now + max(0, (deadline - now) * .55)
    run_stop = deadline - min(2, max(0, (deadline - now) * .15))
    order = sorted(sources, key=lambda owner: (owner not in roots, not owner.endswith(("Main", "Launcher", "Plugin", "Mod"))))
    mains, entry_points, starts, later, listing, focused = [], [], [], [], [], {}
    vm.deadline = run_stop
    for owner in order:
        if time.monotonic() >= parse_stop:
            vm.limited = True
            break
        if not data.startswith(MAGIC) and is_library(owner, roots):
            libs.add(next(prefix for prefix in LIBRARIES if owner.startswith(prefix)).rstrip("/").replace("/", "."))
            if len(libs) > 1 or versions:
                continue
            klass = vm.load(owner)
            if klass:
                versions.add(klass.version)
            continue
        klass = vm.load(owner)
        if klass is None:
            continue
        versions.add(klass.version)
        if len(listing) < 1800:
            listing.append(owner)
        if "Lnet/minecraftforge/fml/common/Mod;" in klass.annotations or "Lcpw/mods/fml/common/Mod;" in klass.annotations:
            if len(roots) < 120 and owner not in roots:
                roots[owner] = {"<init>", "preInit", "init", "postInit"}
                events.note(f"Forge mod class: {owner.replace('/', '.')[:200]}.")
        if len(focused) < 400:
            focused.update(method_refs(vm, klass))
        for method in klass.methods.values():
            if not method.code:
                continue
            if method.name in roots.get(owner, ()):
                try:
                    vm.run(method)
                except PARSE_ERRORS:
                    pass
            elif method.name == "main" and method.flags & 8 and method.desc == "([Ljava/lang/String;)V" and len(mains) < 32:
                mains.append(method.key)
            elif method.name == "<clinit>" and len(starts) < 80:
                starts.append(method.key)
            elif method.name in ENTRIES and len(entry_points) < 64:
                entry_points.append(method.key)
            elif len(later) < 800:
                later.append(method.key)
    followed = set()
    for owner, name, desc in dict.fromkeys((*mains, *entry_points, *focused, *starts, *later)):
        if time.monotonic() >= run_stop or vm.steps <= 0:
            vm.limited = True
            break
        if (owner, name, desc) in vm.called:
            continue
        method = vm.lookup(owner, name, desc)
        if method:
            try:
                main = name == "main" and method.flags & 8 and desc == "([Ljava/lang/String;)V"
                if main and not roots:
                    events.note(f"Main method: {owner.replace('/', '.')[:200]}.")
                vm.run(method, not main or bool(roots))
                while time.monotonic() < run_stop and len(followed) < 20:
                    next_launch = next((key for key in vm.launches if key not in followed), None)
                    if next_launch is None:
                        break
                    target, args = next_launch
                    followed.add(next_launch)
                    entry = vm.lookup(target, "main", "([Ljava/lang/String;)V")
                    if entry is not None:
                        vm.run(entry, vm.launches[next_launch], args)
            except PARSE_ERRORS:
                pass
    vm.deadline = deadline
    extensions = (".jar", ".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".ps1", ".vbs", ".sh", ".py", ".pyw", ".cjs", ".mjs", ".js")
    skip = (".class", ".png", ".gif", ".jpeg", ".jpg", ".ico", ".webp", ".bmp", ".svg", ".sf", ".rsa", ".dsa")
    for path, info in resources.items():
        if time.monotonic() >= deadline or len(vm.layers) >= 200:
            break
        if path.startswith(LIBRARIES) or path.lower().rstrip("/").endswith(skip) or path.endswith("/"):
            continue
        named = path.lower().endswith(extensions)
        if not named:
            head = member(data, info, 4, prefix=True)
            if not head or not head.startswith((b"MZ", b"PK\x03\x04", b"#!", b"\x7fELF")):
                continue
        blob = member(data, info, min(MAX_LAYER, getattr(events, "room", MAX_LAYER)))
        if blob and (named or layer_format(path, blob) in ("java", "pe", "elf", "python", "javascript")):
            bundled = path.lower().endswith(".jar") and platform_bundle(blob, deadline)
            vm.layer(path, blob, "Bundled Fabric libraries" if bundled else "Member of the JAR", library=bundled)
    if versions:
        low, high = min(versions), max(versions)
        events.note(f"Class versions: {java_version(low)}" + (f" through {java_version(high)}." if low != high else "."))
    if vm.bad:
        events.note(f"Peelback could not read {len(vm.bad):,} damaged or oversized {'class' if len(vm.bad) == 1 else 'classes'}.")
    if vm.limited:
        events.note("Peelback reached a Java analysis limit. Some behavior may be missing.")
    vm.report_references()
    lines = ["Libraries: " + ", ".join(sorted(libs))] if libs else []
    size = 0
    for owner in dict.fromkeys((*roots, *vm.defined, *(key[0] for key in focused), *listing)):
        if size >= MAX_TEXT or time.monotonic() >= deadline:
            break
        if klass := vm.load(owner):
            block = render_class(vm, klass)
            lines.append(block)
            size += len(block.encode("utf-8", "backslashreplace"))
    if lines:
        out = "\n\n".join(lines).encode("utf-8", "backslashreplace")
        events.readable("readable.txt", out[:MAX_TEXT].decode("utf-8", "ignore").encode("utf-8") + b"\n")


# DES tables for the single-DES transformations offered by older Java providers.
DES_IP = (
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
)
DES_FP = tuple(DES_IP.index(i) + 1 for i in range(1, 65))
DES_PC1 = (
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
)
DES_PC2 = (
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
)
DES_E = (32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
         16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1)
DES_P = (16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25)
DES_S = (
    "e4d12fb83a6c5907 0f74e2d1a6cb9538 41e8d62bfc973a50 fc8249175b3ea06d",
    "f18e6b34972dc05a 3d47f28ec01a69b5 0e7ba4d158c6932f d8a13f42b67c05e9",
    "a09e63f51dc7b428 d709346a285ecbf1 d6498f30b12c5ae7 1ad069874fe3b52c",
    "7de3069a1285bc4f d8b56f03472c1ae9 a690cb7df13e5284 3f06a1d8945bc72e",
    "2c417ab6853fd0e9 eb2c47d150fa3986 421bad78f9c5630e b8c71e2d6f09a453",
    "c1af92680d34e75b af427c9561de0b38 9ef528c3704a1db6 432c95fabe17608d",
    "4b2ef08d3c975a61 d0b7491ae35c2f86 14bdc37eaf680592 6bd814a7950fe23c",
    "d2846fb1a93e50c7 1fd8a374c56b0e92 7b419ce206adf358 21e74a8dfc90356b",
)
DES_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)


def permute(data, bits, table):
    result = 0
    for i in table:
        result = (result << 1) | ((data >> (bits - i)) & 1)
    return result


def gcm(key, iv, tag_size, data, aad, encrypt, deadline):
    from unpack_python import _aes

    def multiply(x, y):
        out = 0
        for bit in range(127, -1, -1):
            if x >> bit & 1:
                out ^= y
            y = (y >> 1) ^ (0xe1000000000000000000000000000000 if y & 1 else 0)
        return out

    def counter(data):
        output = []
        for at in range(0, len(data), 16384):
            if time.monotonic() >= deadline:
                raise StopRun
            iv_counter = iv + (2 + at // 16).to_bytes(4, "big")
            output.append(_aes(key, "gcm", iv_counter, data[at:at + 16384]))
        return b"".join(output)

    if not encrypt and len(data) < tag_size:
        raise JavaError("javax/crypto/BadPaddingException")
    ciphertext = counter(data) if encrypt else data[:-tag_size]
    h = int.from_bytes(_aes(key, "ecb", None, bytes(16), True), "big")
    checksum = 0
    for group in (aad, ciphertext, struct.pack(">QQ", len(aad) * 8, len(ciphertext) * 8)):
        for at in range(0, len(group), 16):
            if not at & 4095 and time.monotonic() >= deadline:
                raise StopRun
            block = int.from_bytes(group[at:at + 16].ljust(16, b"\0"), "big")
            checksum = multiply(checksum ^ block, h)
    mask = _aes(key, "ecb", None, iv + b"\0\0\0\1", True)
    tag = (int.from_bytes(mask, "big") ^ checksum).to_bytes(16, "big")[:tag_size]
    if encrypt:
        return ciphertext + tag
    if not hmac.compare_digest(tag, data[-tag_size:]):
        raise JavaError("javax/crypto/BadPaddingException")
    return counter(ciphertext)


def des(key, mode, iv, data, encrypt, deadline):
    key = permute(int.from_bytes(key, "big"), 64, DES_PC1)
    mask = (1 << 28) - 1
    left, right = key >> 28, key & mask
    keys = []
    for shift in DES_SHIFTS:
        left = ((left << shift) | (left >> (28 - shift))) & mask
        right = ((right << shift) | (right >> (28 - shift))) & mask
        keys.append(permute((left << 28) | right, 56, DES_PC2))
    if not encrypt:
        keys.reverse()
    tables = [bytes(int(c, 16) for c in table.replace(" ", "")) for table in DES_S]
    last = int.from_bytes(iv or b"", "big")
    out = bytearray()
    for at in range(0, len(data), 8):
        if not at & 511 and time.monotonic() >= deadline:
            raise StopRun
        chunk = int.from_bytes(data[at:at + 8], "big")
        word = chunk ^ last if mode == "CBC" and encrypt else chunk
        word = permute(word, 64, DES_IP)
        left, right = word >> 32, word & 0xffffffff
        for subkey in keys:
            mixed = permute(right, 32, DES_E) ^ subkey
            joined = 0
            for i, table in enumerate(tables):
                box = (mixed >> (42 - 6 * i)) & 63
                row = ((box & 32) >> 4) | (box & 1)
                joined = (joined << 4) | table[row * 16 + ((box >> 1) & 15)]
            left, right = right, left ^ permute(joined, 32, DES_P)
        word = permute((right << 32) | left, 64, DES_FP)
        if mode == "CBC":
            word = word if encrypt else word ^ last
            last = word if encrypt else chunk
        out.extend(word.to_bytes(8, "big"))
    return bytes(out)
