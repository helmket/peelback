"""Recognize PyArmor bootstrap metadata without loading native modules."""

import ast
import hashlib
from itertools import islice
import ntpath
import re
import struct


LIMIT = "PyArmor protects code that Peelback could not see."
MISSING = "The key is in pyarmor_runtime.pyd (or .so), which is missing. Put the script and that file into one ZIP."
OTHER = "The runtime library that this script names is missing. The upload holds another one, so Peelback tried the key in that."
OPENED = "Peelback removed the protection with the key in the runtime library. Local variable names are not the original ones."
MAX_RUNTIMES = 32
MAX_PAYLOADS = 16
MODERN = re.compile(r"pyarmor_runtime(?:_[0-9]{6})?")
LEGACY = re.compile(r"_?pytransform(?:_v[a-z0-9]+_[0-9]+)?")
NATIVE = re.compile(r"(?P<module>pyarmor_runtime|_?pytransform(?:_v[a-z0-9]+_[0-9]+)?)(?:\.[\w-]+)?\.(?:so|pyd|dll|dylib)")
HEADER = re.compile(rb"PY[0-9]{6}")
# The start of the certificate that every runtime library holds, masked with 0xF1 there.
CERTIFICATE = bytes.fromhex("3082010a0282010100")
CERTIFICATE_SIZE = 270


def runtime_name(path):
    return NATIVE.fullmatch(ntpath.basename(path).casefold())


def runtime_file(path, data):
    return bool(runtime_name(path) and data.startswith((b"MZ", b"\x7fELF", b"\xfe\xed\xfa", b"\xcf\xfa\xed\xfe",
                                                        b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")))


def runtime_entries(disk):
    """Keep bounded references to runtime file entries in an extraction."""
    return dict(islice(((key, item) for key, item in disk.items() if runtime_file(item["path"], item["data"])), MAX_RUNTIMES))


def runtime_key(data):
    """The key that a PyArmor 8 or 9 runtime library opens its scripts with, or one sentence that says why it cannot be read.

    This only finds and hashes bytes of the library. Nothing of it is loaded.
    """
    at = data.find(b"pyarmor-vax-")
    while at >= 0 and not (data[at + 12:at + 18].isdigit()):
        at = data.find(b"pyarmor-vax-", at + 1)
    if at < 0x2C:
        if b"UPX!" in data:
            return "The runtime library is packed with UPX, so Peelback could not read the key in it."
        return "The runtime library is wrapped by another protector or is not PyArmor 8 or 9, so Peelback could not read its key."
    block = bytearray(data[at - 0x2C:at - 0x2C + (1 << 20)])

    def number(where):
        return struct.unpack_from("<I", block, where)[0]

    try:
        if block[0x5C] & 1:
            return "The runtime library expects an outer key file, and Peelback cannot open scripts that need one."
        if number(0x4C):
            flag, target = 0x60 + number(0x48), 0x60 + number(0x50)
            length = int.from_bytes(block[flag + 1:flag + 4], "little")
            if block[flag] == 1 and length <= 4096:
                for index in range(length):
                    block[target + index] ^= block[flag + 4 + index]
        record = 0x60 + number(0x58)
        second = bytes(block[0x60 + number(0x50):][:number(0x54)])
        third = bytes(block[record + 0x20:][:number(record + 4)])
    except (IndexError, struct.error):
        return "The key data in the runtime library is damaged."
    for mask in (0xF1, 0):
        place = data.find(bytes(value ^ mask for value in CERTIFICATE))
        certificate = bytes(value ^ mask for value in data[place:place + CERTIFICATE_SIZE])
        if place >= 0 and len(certificate) == CERTIFICATE_SIZE:
            break
    else:
        return "The key data in the runtime library has a layout that Peelback does not know."
    if len(third) < 12 or not second or len(second) > 4096 or len(third) > 4096:
        return "The key data in the runtime library is damaged."
    key = hashlib.md5(bytes(block[0x2C:0x40]) + second + third + certificate).hexdigest()
    return {"key": key, "mix": third[:12].hex()}


def ordinary(names):
    """Whether these are only the names that PyArmor itself writes, so that nothing else stands around the call."""
    return all(name in ("__pyarmor__", "pyarmor", "__name__", "__file__") or MODERN.fullmatch(name.rsplit(".", 1)[-1])
               or LEGACY.fullmatch(name.rsplit(".", 1)[-1]) for name in names)


def marker(names, constants, computed=False):
    """A bootstrap name and byte payload together identify the wrapper. computed is for a payload that no constant holds as a whole."""
    modules = sorted({name.rsplit(".", 1)[-1] for name in names})
    runtime = any(MODERN.fullmatch(name) for name in modules)
    modern = next((name for name in modules if MODERN.fullmatch(name) and name != "pyarmor_runtime"), None)
    legacy = next((name for name in modules if LEGACY.fullmatch(name) and name != "_pytransform"), None)
    payloads = [value for value in constants if type(value) is bytes and len(value) > 8]
    if ("__pyarmor__" in names or runtime) and any(HEADER.match(value) for value in payloads):
        return modern or "pyarmor_runtime", "8 or 9"
    if payloads and not modern and "__file__" in names and ("__pyarmor__" in names or legacy and "pyarmor" in names):
        return legacy or "pytransform", "legacy"
    if computed and runtime and "__pyarmor__" in names:
        return modern or "pyarmor_runtime", "8 or 9"
    return None


def source_marker(tree):
    """The wrapper, wherever its call and its payload stand. Returns it, all constants, and whether some payload is no plain constant."""
    names, constants, calls = set(), [], []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update((getattr(node, "module", None) or "", *(item.name for item in node.names)))
        elif isinstance(node, (ast.Name, ast.Attribute)):
            names.add(node.id if isinstance(node, ast.Name) else node.attr)
        elif isinstance(node, ast.Constant):
            constants.append(node.value)
        elif isinstance(node, ast.Call) and "__pyarmor__" in (getattr(node.func, "id", None), getattr(node.func, "attr", None)):
            calls.append(len(node.args) > 2 and isinstance(node.args[2], ast.Constant))
    computed = not all(calls) or not calls and not any(type(value) is bytes and HEADER.match(value) for value in constants)
    found = marker(names, constants, computed)
    return found and (found, constants, computed)


def report(found, constants, events, deadline, computed=False):
    """Say what the wrapper is, and take the protection off when the key is there. Returns the compiled code of each payload that opened."""
    module, version = found
    wrapper = f"PyArmor wrapper found ({'legacy format' if version == 'legacy' else 'version ' + version + ' format'})."
    context = getattr(events, "context", {})
    written = {path: data for path, data in context.get("files", {}).items() if runtime_file(path, data)}
    modern = MODERN.fullmatch(module)
    for path in (*context.get("pyarmor_runtimes", ()), *written):
        parts = ntpath.normpath(path).casefold().split("\\")
        native = runtime_name(path)
        if native and (modern and native["module"] == "pyarmor_runtime" and (module in parts[:-1] or module == "pyarmor_runtime")
                       or not modern and native["module"].lstrip("_") == module.lstrip("_")):
            events.note(f"{wrapper} The input contains the expected runtime filename ({ntpath.basename(path)}).")
            break
    else:
        missing = (OTHER if context.get("pyarmor_keys") or written else MISSING) if modern else "The runtime file (_pytransform.so or .dll) was missing. Include both in one ZIP to check the match."
        events.note(f"{wrapper} {missing}")
    if version == "legacy":
        events.note("Peelback does not open this older format (PyArmor 7 and before).")
        events.note(LIMIT)
        return {}
    keys = [*context.get("pyarmor_keys", ()), *(runtime_key(data) for data in written.values())]
    usable = [key for key in keys if isinstance(key, dict)]
    payloads = list(dict.fromkeys(value for value in constants if type(value) is bytes and HEADER.match(value)))
    opened, closed = {}, computed or not payloads or len(payloads) > MAX_PAYLOADS
    if usable:
        from unpack_pyarmor_code import open_script
        for payload in payloads[:MAX_PAYLOADS]:
            try:
                opened[payload], notes = open_script(payload, usable, deadline)
            except ValueError as error:
                events.note(str(error))
                closed = True
                continue
            events.note(OPENED)
            for note in notes:
                events.note(note)
            closed = closed or bool(notes)
            events.layer("unprotected.pyc", opened[payload], "code that PyArmor protected", "python-bytecode")
    elif keys:
        events.note(keys[0])
    if closed or not usable:
        events.note(LIMIT)
    return opened
