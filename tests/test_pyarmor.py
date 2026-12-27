"""Offline recognition of hand-made PyArmor wrappers and runtime names."""

import ast
import importlib.util
import json
import marshal
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
import warnings
import zipfile

from tests.test_cli import pe_fixture, pyinstaller
from tests.rebuild_pyarmor_samples import compare
from unpack_pyarmor import CERTIFICATE, CERTIFICATE_SIZE, LIMIT, OPENED, runtime_key
from unpack_pyarmor_code import MIX_NOTE, ctr, nonce_mask, restore
from unpack_pyc import OPS, Unsupported
from unpack_source import read

ROOT = Path(__file__).resolve().parent.parent
SOURCE = (b"from pyarmor_runtime_000000 import __pyarmor__\n"
          b"__pyarmor__(__name__, __file__, b'PY000000 fixture')\n")
RUNTIME_PATH = "pyarmor_runtime_000000/pyarmor_runtime.so"
RUNTIME = b"\x7fELF" + bytes(60)


def compiled(source):
    return marshal.dumps(compile(source, "entry.py", "exec"))


def runtime(seed=b"key", masked=True):
    """A made-up runtime library: only the places that hold the key, with nothing that could run."""
    block = bytearray(0x400)
    block[0x2C:0x40] = b"pyarmor-vax-000000\0\0"
    second, third = seed.ljust(24, b"2"), seed.ljust(16, b"3")
    flag, second_at, record = 0x100, 0x140, 0x180
    struct.pack_into("<3I", block, 0x48, flag, int(masked), second_at)
    struct.pack_into("<2I", block, 0x54, len(second), record)
    struct.pack_into("<I", block, 0x60 + record + 4, len(third))
    block[0x60 + record + 0x20:0x60 + record + 0x20 + len(third)] = third
    block[0x60 + second_at:0x60 + second_at + len(second)] = second
    if masked:  # The library keeps the second part under a mask that lies in front of it.
        mask = bytes(range(1, len(second) + 1))
        block[0x60 + flag:0x60 + flag + 4 + len(mask)] = b"\1" + len(mask).to_bytes(3, "little") + mask
        for index, value in enumerate(mask):
            block[0x60 + second_at + index] ^= value
    certificate = CERTIFICATE.ljust(CERTIFICATE_SIZE, b"\x55")
    return b"\x7fELF" + bytes(60) + bytes(block) + bytes(value ^ 0xF1 for value in certificate)


def protect(source, library, minor=sys.version_info.minor):
    """A script in the format of PyArmor 8 and 9, made here from the same source with the wrapper written out.

    The module's own code is encrypted a second time, as PyArmor does it for each function.
    """
    keys = runtime_key(library)
    key = bytes.fromhex(keys["key"])
    # The first bytes of the code stand encrypted at its end, and a descriptor among the constants says so.
    begin, place, descriptor = 14, 2, bytes(range(100, 120))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        code = compile(source.replace("DESCRIPTOR", repr(descriptor)), "<frozen sample>", "exec")
    raw, index = code.co_code, code.co_consts.index(descriptor)
    dump = marshal.dumps(code.replace(co_flags=code.co_flags | 0x20000000))
    at = dump.index(raw)
    own = bytes(range(50, 62))
    body = raw[begin:] + raw[:begin]
    head = (bytes(place) + own).ljust(begin, b"\0")
    stored = head + ctr(key, own, body)
    about = descriptor[:8] + bytes((2 | 8, place, 0, begin)) + struct.pack("<I", len(body)) + descriptor[16:]
    dump = dump[:at - 4] + struct.pack("<I", len(stored)) + stored + dump[at + len(raw):]
    dump = dump.replace(descriptor, about) + bytes((6, 1 << 2, 0, 0, 0, 0, index))
    plain = struct.pack("<2I", 16, 0) + bytes(8) + dump
    payload = bytearray(64)
    payload[:8], payload[9:11] = b"PY000000", bytes((3, minor))
    struct.pack_into("<2I", payload, 28, 64, len(plain))
    payload[36:40], payload[44:52] = b"\0\1\2\3", bytes(range(4, 12))
    outer = bytes(payload[36:40] + payload[44:52])
    return (b"from pyarmor_runtime_000000 import __pyarmor__\n__pyarmor__(__name__, __file__, "
            + repr(bytes(payload) + ctr(key, outer, plain)).encode() + b")\n")


WRAPPED = """'__pyarmor_enter_1__'(DESCRIPTOR)
try:
    import os
    def greet(name, loud=False):
        '__pyarmor_enter_2__'(b'')
        try:
            for part in name:
                if part == ' ':
                    return 'two words'
            if loud:
                print(name)
            return name
        finally:
            '__pyarmor_exit_2__'(b'')
    os.system('echo ' + globals()['greet']('you'))
finally:
    '__pyarmor_exit_1__'(b'')
"""
OPTIONS = """'__pyarmor_enter_1__'(DESCRIPTOR)
import os
def greet(name, loud=False):
    '__pyarmor_enter_2__'(b'')
    for part in name:
        if part == ' ':
            return 'two words'
    if loud:
        '__pyarmor_assert_3__'(print)(name)
    return name
'__pyarmor_assert_4__'(os.system)('echo ' + '__pyarmor_assert_5__'('__pyarmor_assert_6__'(globals)()['greet'])('you'))
"""
CLEAR = """import os
def greet(name, loud=False):
    for part in name:
        if part == ' ':
            return 'two words'
    if loud:
        print(name)
    return name
os.system('echo ' + globals()['greet']('you'))
"""


@unittest.skipUnless(11 <= sys.version_info.minor <= 13, "The wrapper is written here as Python 3.11 to 3.13 compile it")
class Opening(unittest.TestCase):
    """Scripts that are protected here, with the key next to them."""

    def opened(self, source, library, key=None):
        found = read(protect(source, library), "python", "entry.py", 10,
                     context={"pyarmor_runtimes": [RUNTIME_PATH], "pyarmor_keys": [runtime_key(key or library)]})
        return found, next((item["data"] for item in found.layers if item["name"] == "unprotected.pyc"), None)

    def test_the_wrapper_goes_and_the_code_comes_back(self):
        for name, source in (("wrap", WRAPPED), ("no wrap, checked calls", OPTIONS)):
            for masked in (True, False):
                with self.subTest(name=name, masked=masked):
                    found, data = self.opened(source, runtime(masked=masked))
                    self.assertIn(OPENED, found.notes)
                    self.assertNotIn(LIMIT, found.notes)
                    self.assertIsNotNone(data, found.notes)
                    exact, total, wrong = compare(CLEAR, data)
                    self.assertEqual((exact, wrong), (total, []))
                    self.assertIn("os.system", found.used)
                    self.assertEqual([item["action"] for item in found.actions], ["run"])

    def test_code_in_the_place_of_a_marker_stays(self):
        for source, step in ((WRAPPED.replace("'__pyarmor_enter_2__'(b'')", "'__pyarmor_enter_2__'(os.system('echo inside'))"), "echo inside"),
                             ("'__pyarmor_enter_1__'(DESCRIPTOR)\nimport os\nx = '__pyarmor_assert_1__'\nos.system('echo inside' if x else 'echo no')\n",
                              "echo inside")):
            found, _ = self.opened(source, runtime())
            self.assertIn(("run", step), [(item["action"], item["detail"]) for item in found.actions])
            self.assertIn(LIMIT, found.notes)

    def test_every_payload_and_the_code_around_them_is_read(self):
        library = runtime()
        one, two = (protect(WRAPPED.replace("'echo '", word), library).decode() for word in ("'one '", "'two '"))
        start, call = one.splitlines()
        payload = call[call.index("b"):-1]
        second = f"{one}{two.splitlines()[1]}\n"
        nested = f"{start}\ndef later():\n    {call}\nlater()\n"
        named = f"{start}\nheld = {payload}\n__pyarmor__(__name__, __file__, held)\n"
        body = ast.literal_eval(two.splitlines()[1].split("__file__, ")[1][:-1])
        turned = f"{one}__pyarmor__(__name__, __file__, {body[::-1]!r}[::-1])\n"
        split = f"{start}\nheld = {payload[:6]}{payload[-1]}\nheld += b{payload[1]}{payload[6:]}\n__pyarmor__(__name__, __file__, held)\n"
        many = one + "".join(f"__pyarmor__(__name__, __file__, b'PY000000 {number}')\n" for number in range(16))
        for name, source, steps, limit in (
                ("ordinary", one, ["one you"], False), ("two", second, ["one you", "two you"], False),
                ("before", "import os\nos.system('beside')\n" + one, ["one you", "beside"], False),
                ("after", one + "import os\nos.system('beside')\n", ["one you", "beside"], False),
                ("nested", nested, ["one you"], False), ("variable", named, ["one you"], None),
                ("computed", split, [], True), ("one computed", turned, ["one you"], True), ("too many", many, ["one you"], True)):
            code = importlib.util.MAGIC_NUMBER + bytes(12) + compiled(source)
            for data, form in ((source.encode(), "python"), (code, "python-bytecode")):
                with self.subTest(name=name, form=form):
                    found = read(data, form, "entry.py", 10,
                                 context={"pyarmor_runtimes": [RUNTIME_PATH], "pyarmor_keys": [runtime_key(library)]})
                    self.assertEqual([item["detail"] for item in found.actions], steps, found.notes)
                    if limit is not None:
                        self.assertEqual(LIMIT in found.notes, limit, found.notes)

    def test_constants_that_start_like_encrypted_ones(self):
        library = runtime()
        key, mix = (bytes.fromhex(runtime_key(library)[name]) for name in ("key", "mix"))
        source = WRAPPED.replace("    os.system(", "    held = b'\\x82hello world', b'\\x81short'\n    os.system(")
        found, data = self.opened(source, library)
        self.assertIn(MIX_NOTE, found.notes)
        self.assertIn(LIMIT, found.notes)
        self.assertIn(b"\x82hello world", data)
        # With a text that the option encrypted, the others are encrypted, too.
        text, blob = (mark + ctr(key, mix, plain) for mark, plain in ((b"\x81", b"http://example.org/"), (b"\x82", b"\0\1\2data")))
        found, data = self.opened(WRAPPED.replace("    os.system(", f"    held = {text!r}, {blob!r}\n    os.system("), library)
        self.assertNotIn(MIX_NOTE, found.notes)
        for plain in (b"http://example.org/", b"\0\1\2data"):
            self.assertIn(plain, data)
        # Short texts count together: one of them can look readable by chance.
        for words, known in (((b"calc", b"start"), True), ((b"calc",), False)):
            secret = [b"\x81" + ctr(key, mix, word) for word in words]
            found, data = self.opened(WRAPPED.replace("    os.system(", f"    held = {secret!r}\n    os.system("), library)
            self.assertEqual([word in data for word in words], [known] * len(words))
            self.assertEqual([MIX_NOTE in found.notes, LIMIT in found.notes], [not known] * 2)

    def test_the_wrong_key_says_so(self):
        found, data = self.opened(WRAPPED, runtime(), runtime(b"other"))
        self.assertIsNone(data)
        self.assertIn(LIMIT, found.notes)
        self.assertTrue(any("from another build" in note for note in found.notes), found.notes)

    def test_damaged_scripts_and_libraries_end_with_a_sentence(self):
        script, library = protect(WRAPPED, runtime()), runtime()
        payload = ast.literal_eval(script.split(b"__file__, ")[1][:-2].decode())
        for cut in (20, 63, 64, 90, len(payload) // 2, len(payload) - 1):
            text = script.replace(repr(payload).encode(), repr(payload[:cut]).encode())
            found = read(text, "python", "entry.py", 10, context={"pyarmor_runtimes": [RUNTIME_PATH], "pyarmor_keys": [runtime_key(library)]})
            self.assertTrue(found.done, cut)
            self.assertIn(LIMIT, found.notes)
        for cut in range(64, len(library), 97):
            self.assertIsInstance(runtime_key(library[:cut]), str)
        for note, data in (("UPX", b"UPX!" + bytes(99)), ("outer key", library[:64 + 0x5C] + b"\1" + library[65 + 0x5C:])):
            self.assertIn(note, runtime_key(data))

    def test_a_function_with_an_unknown_wrapper_is_named(self):
        source = WRAPPED.replace("        '__pyarmor_enter_2__'(b'')\n", "        '__pyarmor_enter_2__'(b'')\n        '__pyarmor_enter_2__'(b'')\n")
        found, data = self.opened(source, runtime())
        self.assertIsNotNone(data)
        self.assertIn("Peelback could not take all of the protection off 1 function.", found.notes)
        self.assertIn(LIMIT, found.notes)


class Wrapper(unittest.TestCase):
    def code(self, minor, extra=()):
        """A wrapped function, written by hand as each version compiles it, with extra steps where only the wrapper's own belong."""
        call = [("PUSH_NULL", 0), ("LOAD_CONST", 1), ("CALL", 1)] if minor == 13 else [("LOAD_CONST", 1), ("CALL_FUNCTION", 1)]
        enter, leave = ([("LOAD_CONST", index), *call, ("POP_TOP", 0)] for index in (0, 2))
        end = [("LOAD_CONST", 3), ("RETURN_VALUE", 0)]
        body = [("LOAD_NAME", 0), ("POP_TOP", 0)]
        if minor == 13:
            parts = enter, [("RESUME", 0), *body, *leave, *end], [("PUSH_EXC_INFO", 0), *leave, ("RERAISE", 0)], [
                ("COPY", 3), ("POP_EXCEPT", 0), *extra, ("RERAISE", 1)]
        else:
            body = [*body, ("POP_BLOCK", 0), *leave, *end]
            parts = [*enter, ("SETUP_FINALLY", len(body) * (2 if minor == 9 else 1))], body, [*leave, *extra, ("RERAISE", 0)]
        ops, raw, starts = {name: (number, count) for number, (name, count) in OPS[minor].items()}, b"", []
        for part in parts:
            starts.append(len(raw) // 2)
            raw += b"".join(bytes((ops[name][0], arg)) + bytes(2 * ops[name][1]) for name, arg in part)
        table = b""
        if minor == 13:  # The handler catches what the body raises, and the clean-up what the handler raises.
            _, first, handler, cleanup = starts
            table = bytes((128 | first, handler - first, handler, 0, 128 | handler, cleanup - handler, cleanup, 3))
        return {"code": raw, "consts": ("__pyarmor_enter_1__", b"", "__pyarmor_exit_1__", None), "names": ("body", "hidden"), "locals": (),
                "cells": (), "free": (), "args": 0, "posonly": 0, "kwonly": 0, "flags": 64, "stack": 6, "exceptions": table, "lines": b""}

    def test_a_step_in_the_handler_of_the_wrapper_is_not_dropped(self):
        reader = SimpleNamespace(step=lambda count=1: None)
        for minor in (9, 10, 13):
            with self.subTest(minor=minor):
                code = self.code(minor)
                restore(code, minor, reader)
                self.assertEqual((code["consts"], code["exceptions"]), ((None,), b""))
                hidden = [("LOAD_NAME", 1), *([("PUSH_NULL", 0), ("CALL", 0)] if minor == 13 else [("CALL_FUNCTION", 0)]), ("POP_TOP", 0)]
                with self.assertRaises(Unsupported):
                    restore(self.code(minor, hidden), minor, reader)


class Cipher(unittest.TestCase):
    def test_counter_mode_matches_the_published_vector(self):
        # Test case 3 of the GCM specification, whose counter also begins with 2.
        key, nonce = bytes.fromhex("feffe9928665731c6d6a8f9467308308"), bytes.fromhex("cafebabefacedbaddecaf888")
        plain = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72")
        secret = bytes.fromhex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e")
        for size in (0, 1, 16, 17, 32):
            self.assertEqual(ctr(key, nonce, plain[:size]), secret[:size])

    def test_nonce_program(self):
        # Two registers get a number each, are added, and the sum goes to two places of the nonce.
        program = bytes(16) + b"\7\x08" + struct.pack("<i", 1000) + b"\7\x18" + struct.pack("<i", 24) + b"\2\1" + b"\x09\0" + b"\x0b\0\4"
        self.assertEqual(nonce_mask(program), struct.pack("<3I", 1024, 1024, 0))
        with self.assertRaises(ValueError):
            nonce_mask(bytes(16) + b"\x63\0")


class PyArmor(unittest.TestCase):
    def test_source_and_bytecode_markers(self):
        legacy = (b"from pytransform import pyarmor_runtime\npyarmor_runtime()\n"
                  b"__pyarmor__(__name__, __file__, b'PYARMOR fixture', 1)\n")
        for code, version in ((SOURCE, "version 8 or 9"), (legacy, "legacy")):
            bytecode = importlib.util.MAGIC_NUMBER + bytes(12) + compiled(code)
            for data, form in ((code, "python"), (bytecode, "python-bytecode")):
                with self.subTest(version=version, form=form):
                    result = read(data, form, "entry.py", 4)
                    self.assertTrue(result.done, result.notes)
                    self.assertIn(version, result.notes[0])
                    self.assertIn("missing", result.notes[0])
                    self.assertIn(LIMIT, result.notes)
                    self.assertFalse(result.actions)

        for code in (b"# __pyarmor__\nprint('PY000000')", b"import pyarmor_runtime_000000\nprint('hello')",
                     SOURCE.replace(b"PY000000 fixture", b"PY0")):
            self.assertNotIn(LIMIT, read(code, "python", "entry.py", 4).notes)

    def test_sibling_runtime_in_zip_folder_and_pyinstaller(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / "entry.zip"
            batch = root / "batch"
            (batch / RUNTIME_PATH).parent.mkdir(parents=True)
            (batch / RUNTIME_PATH).write_bytes(RUNTIME)
            (batch / "entry.py").write_bytes(SOURCE)
            pe = root / "entry.exe"
            payload = pyinstaller([(b"entry", compiled(SOURCE)), (RUNTIME_PATH.encode(), RUNTIME)])
            payload = payload[:-68] + struct.pack(">I", 300 + sys.version_info.minor) + payload[-64:]
            pe.write_bytes(pe_fixture() + payload)
            for path in (RUNTIME_PATH, RUNTIME_PATH.replace("000000", "000001")):
                with zipfile.ZipFile(archive, "w") as members:
                    members.writestr(path, RUNTIME)
                    members.writestr("entry.py", SOURCE)
                self.check_case(archive, root / ("zip-" + path.split("/")[0]), path == RUNTIME_PATH)
            self.check_case(batch, root / "batch-out", True)
            if 8 <= sys.version_info.minor <= 14:
                self.check_case(pe, root / "pe-out", True)

    def check_case(self, source, out, matched):
        command = [sys.executable, "-B", str(ROOT / "unpack.py"), str(source), "--recursive", "--unpack-only", "-o", str(out)]
        process = subprocess.run(command, capture_output=True, text=True, timeout=30,
                                 env={**os.environ, "PEELBACK_UNSAFE_HOST_CLI": "1"})
        self.assertEqual(process.returncode, 0, process.stderr)
        folder = "items" if source.is_dir() else "scripts"
        reports = [json.loads(path.read_text()) for path in (out / folder).glob("*/report.json")]
        script, = [report for report in reports if report["format"] in ("python", "python-bytecode")]
        self.assertEqual(script["status"], "partial")
        self.assertIn("limit", script["score"])
        self.assertIn(LIMIT, script["about"]["text"])
        expected = "expected runtime filename" if matched else "is missing"
        self.assertIn(expected, " ".join(script["about"]["text"]))


if __name__ == "__main__":
    unittest.main()
