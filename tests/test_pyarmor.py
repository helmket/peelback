"""Offline recognition of hand-made PyArmor wrappers and runtime names."""

import importlib.util
import json
import marshal
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

from tests.test_cli import pe_fixture, pyinstaller
from unpack_pyarmor import LIMIT
from unpack_source import read

ROOT = Path(__file__).resolve().parent.parent
SOURCE = (b"from pyarmor_runtime_000000 import __pyarmor__\n"
          b"__pyarmor__(__name__, __file__, b'PY000000 fixture')\n")
RUNTIME_PATH = "pyarmor_runtime_000000/pyarmor_runtime.so"
RUNTIME = b"\x7fELF" + bytes(60)


def compiled(source):
    return marshal.dumps(compile(source, "entry.py", "exec"))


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
        expected = "expected runtime filename" if matched else "was missing"
        self.assertIn(expected, " ".join(script["about"]["text"]))


if __name__ == "__main__":
    unittest.main()
