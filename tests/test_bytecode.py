"""Harmless inputs for Peelback's CPython wordcode reader."""

import base64
import importlib.util
import json
import marshal
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace

from tests.test_source import done, read
from unpack_source import language_of


VERSION = sys.version_info.minor
MAGIC = getattr(importlib.util, "MAGIC_NUMBER", b"\0\0\r\n")
PAYLOAD = "import subprocess\nsubprocess.run(['echo', 'decoded'])\n"


def pyc(text, file="fixture.py"):
    return MAGIC + bytes(12) + marshal.dumps(compile(text, file, "exec"))


def inspect(data):
    return read(data, "python-bytecode", "fixture.pyc")


class Bytecode(unittest.TestCase):
    @unittest.skipUnless(8 <= VERSION <= 14, "CPython 3.8 to 3.14")
    def test_registered_callback_retains_server_context(self):
        found = inspect(pyc("""
from pathlib import Path
from telegram.ext import MessageHandler
def handle(update, context):
    if update.message.text == 'status':
        Path('fixture.txt').write_text('ready')
MessageHandler(None, handle)
"""))
        self.assertIn(("write", "fixture.txt"), done(found, may=True), found.notes)
        self.assertTrue(any("On order from https://api.telegram.org" in note for note in found.notes), found.notes)

    def test_old_wordcode_and_extended_arg(self):
        names = marshal.dumps(("input", "exec"), 2)
        consts = marshal.dumps((None,) * 256 + (PAYLOAD,), 2)
        for minor, magic in ((8, 3413), (10, 3439)):
            with self.subTest(minor=minor):
                # Jump over the exec call when input is false. 3.10 addresses words instead of bytes.
                program = bytes((101, 0, 131, 0, 114, 16 if minor == 8 else 8, 101, 1, 144, 1, 100, 0, 131, 1, 1, 0,
                                 100, 0, 83, 0))
                empty = marshal.dumps((), 2)
                data = (struct.pack("<H", magic) + b"\r\n" + bytes(12) + b"c" + struct.pack("<6i", 0, 0, 0, 0, 2, 64)
                        + marshal.dumps(program, 2) + consts + names + empty * 3 + marshal.dumps("fixture.py", 2)
                        + marshal.dumps("<module>", 2) + struct.pack("<i", 1) + marshal.dumps(b"", 2))
                found = inspect(data)
                self.assertEqual(done(found, may=True), [("run", "echo decoded")], found.notes)
                self.assertEqual(found.layers[0]["data"], PAYLOAD.encode())
                self.assertIn("exec(", found.readable[1].decode())

    @unittest.skipUnless(8 <= VERSION <= 14, "CPython 3.8 to 3.14")
    def test_layers_files_and_readable(self):
        payload = base64.b64encode(zlib.compress(PAYLOAD.encode()))
        source = ("import base64, zlib, subprocess\n"
                  "def decode(data):\n    return zlib.decompress(base64.b64decode(data[::-1]))\n"
                  f"exec(decode({payload[::-1]!r}))\n"
                  "with open('fixture.txt', 'w') as out:\n    out.write(f'file {21 * 2}')\n"
                  "with open('fixture.txt') as other:\n    subprocess.run(['echo', other.read()])\n")
        found = inspect(pyc(source))
        self.assertEqual(done(found), [("run", "echo decoded"), ("write", "fixture.txt"), ("run", 'echo "file 42"')], found.notes)
        self.assertEqual([(x["format"], x["path"], x["data"]) for x in found.layers if x["format"] or x["path"]],
                         [("python", None, PAYLOAD.encode()), (None, "fixture.txt", b"file 42")])
        file, listing = found.readable
        self.assertEqual(file, "readable.txt")
        for part in (b"def decode", b"def <module>", b"out = 'fixture.txt'", b"subprocess.run(['echo', 'file 42'])"):
            self.assertIn(part, listing)

    @unittest.skipUnless(8 <= VERSION <= 14, "CPython 3.8 to 3.14")
    def test_marshal_exec_uses_current_scope(self):
        inner = "import subprocess\nsubprocess.run(['echo', message])"
        data = marshal.dumps(compile(inner, "layer.py", "exec"))
        source = f"import marshal\nmessage = 'outer scope'\nexec(marshal.loads({data!r}))"
        for found in (read(source), inspect(pyc(source))):
            self.assertIn(("run", 'echo "outer scope"'), done(found), found.notes)
            self.assertTrue(any(layer["format"] == "python-bytecode" and layer["data"] == data for layer in found.layers))

    @unittest.skipUnless(8 <= VERSION <= 14, "CPython 3.8 to 3.14")
    def test_conditions_calls_and_exceptions(self):
        found = inspect(pyc("""
import requests
import subprocess
def wrap(f):
    return lambda *a, **kw: f(*a, **kw)
@wrap
def unpack(label='left', *, end='right'):
    return '-'.join(part for part in (label, end))
if input():
    subprocess.run(['echo', unpack(end='one')])
else:
    subprocess.run(['echo', unpack('two')])
requests.get('https://example.org/a')
try:
    raise LookupError('test')
except Exception:
    subprocess.run(['echo', 'caught'])
"""))
        self.assertEqual(set(done(found, may=True)), {("run", "echo left-one"), ("run", "echo two-right")}, found.notes)
        self.assertEqual(done(found), [("request", "https://example.org/a"), ("run", "echo caught")], found.notes)

    @unittest.skipUnless(8 <= VERSION <= 14, "CPython 3.8 to 3.14")
    def test_uncertain_assignments_and_async(self):
        found = inspect(pyc("""
import asyncio
import subprocess
if input():
    label = 'a'
else:
    label = 'b'
async def run(value):
    await asyncio.sleep(0)
    subprocess.run(['echo', value])
asyncio.run(run(label))
"""))
        self.assertEqual(set(done(found, may=True)), {("run", "echo a"), ("run", "echo b")}, found.notes)
        self.assertEqual(done(found), [])

    @unittest.skipUnless(8 <= VERSION <= 14, "CPython 3.8 to 3.14")
    def test_async_loops_and_what_follows_them(self):
        found = inspect(pyc("""
import asyncio, subprocess
async def names():
    yield 'one'
    await asyncio.sleep(0)
    yield 'two'
async def run(source):
    async for name in names():
        subprocess.run(['echo', name])
    subprocess.run(['echo', *[name async for name in names()]])
    async for name in source.lines():
        subprocess.run(['echo', name])
    subprocess.run(['echo', 'last'])
asyncio.run(run(asyncio.Queue()))
"""))
        self.assertEqual(done(found)[:3], [("run", "echo one"), ("run", "echo two"), ("run", "echo one two")], found.notes)
        self.assertIn("echo last", [item["detail"] for item in found.actions])
        self.assertFalse(any("could not follow" in note for note in found.notes), found.notes)

    @unittest.skipUnless(8 <= VERSION <= 14, "CPython 3.8 to 3.14")
    def test_uncertain_paths_keep_mutable_values_apart(self):
        found = inspect(pyc("""
import subprocess
command = ['echo']
alias = command
if input():
    alias.append('left')
else:
    command.append('right')
subprocess.run(command)
"""))
        self.assertEqual(set(done(found, may=True)), {("run", "echo left"), ("run", "echo right")}, found.notes)
        self.assertEqual(done(found), [])

    @unittest.skipUnless(8 <= VERSION <= 14, "CPython 3.8 to 3.14")
    def test_fallback_for_unknown_version_opcodes_and_pyarmor(self):
        original = pyc("import os\nos.system('echo text')\n")
        unknown = b'\xaa\xbb' + original[2:]
        self.assertEqual(language_of(unknown), "python-bytecode")
        source = compile("import os\nos.system('echo text')\n", "fixture.py", "exec")
        record = marshal.dumps(source)
        # Change the first opcode in the stored byte string to a value absent from the table.
        damaged = MAGIC + bytes(12) + record.replace(source.co_code, b'\xfe' + source.co_code[1:], 1)
        for data in (unknown, damaged):
            found = inspect(data)
            self.assertEqual(found.readable[0], "strings.txt")
            self.assertEqual(sum("could not follow" in note for note in found.notes), 1)
            self.assertIn(b"echo text", found.readable[1])
            self.assertEqual(found.actions, [])
        protected = inspect(pyc("from pyarmor_runtime_000000 import __pyarmor__\n"
                                "__pyarmor__(__name__, __file__, b'PY000000 fixture')"))
        self.assertTrue(any("PyArmor" in note for note in protected.notes))
        self.assertEqual(protected.readable[0], "strings.txt")

    @unittest.skipUnless(8 <= VERSION <= 14, "CPython 3.8 to 3.14")
    def test_pyz_entry_modules_and_legacy_key(self):
        from unpack import member_payloads

        entries, data = [], bytearray(b"PYZ\0" + MAGIC + bytes(9))
        for name, file, text in (
                ("pkg", "pkg/__init__.py", "from . import app"),
                ("pkg.app", "pkg/app.py", "import requests\nrequests.get('https://example.org/pyz')"),
                ("requests", "requests/__init__.py", "import os\nos.system('echo library')"),
                ("unrelated", "unrelated.py", "pass")):
            stored = zlib.compress(pyc(text, file)[16:])
            entries.append((name, (int(name == "pkg"), len(data), len(stored))))
            data.extend(stored)
        data[8:12] = struct.pack(">I", len(data))
        data.extend(marshal.dumps(entries))
        scripts = pyc("from pkg import app\nimport requests\n" + PAYLOAD)[16:]
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            member = stage / "wrappers" / "pyinstaller"
            member.mkdir(parents=True)
            (member / "main").write_bytes(scripts)
            (member / "pyi_rth_example").write_bytes(scripts)
            (member / "PYZ-00.pyz").write_bytes(data)
            wrapper = {"python_version": 300 + VERSION, "items": [
                {"path": n, "name": n, "type": t} for n, t in (("main", "s"), ("pyi_rth_example", "s"), ("PYZ-00.pyz", "z"))]}
            opts = SimpleNamespace()
            payloads = list(member_payloads(wrapper, "pyinstaller", stage, opts, 2))
            self.assertEqual([p.name for p in payloads], ["main.pyc", "pkg.pyc", "pkg.app.pyc"])
            self.assertEqual(done(inspect(payloads[-1].data)), [("request", "https://example.org/pyz")])
            wrapper["legacy_pyz_key"] = True
            payload, = member_payloads(wrapper, "pyinstaller", stage, opts, 2)
            self.assertEqual(payload.name, "main.pyc")
            self.assertEqual(done(inspect(payload.data)), [("run", "echo decoded")])

    def test_bad_marshal_stays_bounded(self):
        found = inspect(MAGIC + bytes(12) + b"c" + bytes(24) + b"s" + struct.pack("<i", 0x7fffffff))
        self.assertTrue(found.failed, found.notes)
        self.assertFalse(found.ended)

    @unittest.skipUnless(8 <= VERSION <= 14, "CPython 3.8 to 3.14")
    def test_cli_reads_pyinstaller_main(self):
        from tests.test_cli import ROOT, pe_fixture, pyinstaller

        archive = pyinstaller([(b"main", pyc(PAYLOAD)[16:])])
        archive = archive[:-68] + struct.pack(">I", 300 + VERSION) + archive[-64:]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, out = root / "fixture.exe", root / "result"
            source.write_bytes(pe_fixture() + archive)
            result = subprocess.run([sys.executable, "-B", str(ROOT / "unpack.py"), str(source), "--recursive", "--unpack-only",
                                     "-o", str(out)],
                                    env={**os.environ, "PEELBACK_UNSAFE_HOST_CLI": "1"}, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            files = list((out / "scripts").glob("*/report.json"))
            self.assertEqual(len(files), 1)
            report = json.loads(files[0].read_text())
            self.assertEqual(report["behavior"], [{"kind": "run", "detail": "echo decoded", "may": False}])
            self.assertEqual(report["code_result"]["path"], "readable.txt")
