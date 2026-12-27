"""Recognize PyArmor bootstrap metadata without loading native modules."""

import ast
import hashlib
from itertools import islice
import ntpath
import re
import struct


LIMIT = "PyArmor protects code that Peelback could not see."
MISSING = "The key is in pyarmor_runtime.pyd (or .so), which was not in this upload. Put both into one ZIP."
OPENED = "Peelback removed the protection with the key in the runtime library. Local variable names are not the original ones."
MAX_RUNTIMES = 32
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


def marker(names, constants):
    """A bootstrap name and byte payload together identify the wrapper."""
    if "__pyarmor__" not in names and "pyarmor" not in names:
        return None
    modules = sorted({name.rsplit(".", 1)[-1] for name in names})
    modern = next((name for name in modules if MODERN.fullmatch(name) and name != "pyarmor_runtime"), None)
    legacy = next((name for name in modules if LEGACY.fullmatch(name) and name != "_pytransform"), None)
    if "__pyarmor__" not in names and not (legacy and "pyarmor" in names):
        return None
    payloads = [value for value in constants if type(value) is bytes and len(value) > 8]
    if any(HEADER.match(value) for value in payloads):
        return modern or "pyarmor_runtime", "8 or 9"
    if payloads and not modern:
        return legacy or "pytransform", "legacy"
    return None


def source_marker(tree):
    names = set()
    for stmt in tree.body[:64]:
        if isinstance(stmt, ast.ImportFrom):
            names.update((stmt.module or "", *(item.name for item in stmt.names)))
        call = stmt.value if isinstance(stmt, ast.Expr) else None
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name) or len(call.args) not in (3, 4):
            continue
        main, file, payload = call.args[:3]
        if (call.func.id in ("__pyarmor__", "pyarmor") and isinstance(main, ast.Name) and main.id == "__name__"
                and isinstance(file, ast.Name) and file.id == "__file__" and isinstance(payload, ast.Constant)):
            if found := marker(names | {call.func.id}, (payload.value,)):
                return found, payload.value
    return None


def report(found, constants, events, deadline):
    """Say what the wrapper is, and take the protection off when the key is there. Returns the compiled code then, else None."""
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
        missing = MISSING if modern else "The runtime file (_pytransform.so or .dll) was missing. Include both in one ZIP to check the match."
        events.note(f"{wrapper} {missing}")
    if version == "legacy":
        events.note("Peelback does not open this older format (PyArmor 7 and before).")
        events.note(LIMIT)
        return None
    keys = [*context.get("pyarmor_keys", ()), *(runtime_key(data) for data in written.values())]
    usable = [key for key in keys if isinstance(key, dict)]
    payload = next((value for value in constants if type(value) is bytes and HEADER.match(value)), None)
    if usable and payload:
        from unpack_pyarmor_code import open_script
        try:
            data, notes = open_script(payload, usable, deadline)
        except ValueError as error:
            events.note(str(error))
        else:
            events.note(OPENED)
            for note in notes:
                events.note(note)
            if notes:
                events.note(LIMIT)
            events.layer("unprotected.pyc", data, "code that PyArmor protected", "python-bytecode")
            return data
    elif keys:
        events.note(next(key for key in keys if isinstance(key, str)))
    events.note(LIMIT)
    return None
