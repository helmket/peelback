import os
import contextlib
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import unpack
import unpack_integrity
from unpack_diff import diff_bytes
from unpack_formats import FormatError
# These tests run the internal CLI on the host with synthetic fixtures only.
os.environ["PEELBACK_UNSAFE_HOST_CLI"] = "1"


CLI = Path(__file__).resolve().parents[1] / "unpack.py"


class SessionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.input = self.root / "file name.gz"
        self.input.write_bytes(gzip.compress(b"replay me"))
        self.first = self.root / "first"
        self.second = self.root / "second"

    def cli(self, *args, code=0):
        result = subprocess.run([sys.executable, "-B", str(CLI), *map(str, args)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return result

    def test_replay_inputs_settings_archive_and_password(self):
        secret = self.root / "private-password-file"
        secret.write_bytes(b"password-not-for-the-report")
        result = self.cli(self.input, "--format", "gzip", "--max-depth", 2, "--no-backends",
                          "--xor-key", 42, "--xor-key", 43, "--password-file", secret, "-o", self.first)
        self.assertIn("Verified ", result.stderr)
        saved = (self.first / "session.json").read_bytes()
        self.assertNotIn(secret.name.encode(), saved)
        self.assertNotIn(secret.read_bytes(), saved)
        self.assertNotIn(sha256(secret.read_bytes()).hexdigest().encode(), saved)
        session = json.loads(saved)
        self.assertEqual(session["options"]["xor_key"], [42, 43])
        self.assertEqual(session["sources"]["unpack.py"], sha256(CLI.read_bytes()).hexdigest())
        self.assertFalse((self.first / "scripts.zip").exists())
        self.cli("--replay", self.first, self.input, "-o", self.second, code=2)
        self.assertFalse(self.second.exists())
        self.cli("--replay", self.first, self.input, "--password-file", secret, "-o", self.second)
        for name in ("session.json", "report.json"):
            self.assertEqual((self.first / name).read_bytes(), (self.second / name).read_bytes())
        self.assertFalse(unpack_integrity.verify(self.second)["errors"])

    def test_changed_input_and_untrusted_paths_cannot_be_replayed(self):
        self.cli(self.input, "-o", self.first)
        manifest = self.first / "session.json"
        self.input.write_bytes(b"changed")
        args = ["--replay", manifest, self.input, "-o", self.second]
        self.assertIn("SHA-256", self.cli(*args, code=2).stderr)
        saved = json.loads(manifest.read_bytes())
        saved["options"]["upx"] = "unexpected.exe"
        manifest.write_text(json.dumps(saved), encoding="utf-8")
        self.assertIn("Invalid session options", self.cli(*args, code=2).stderr)
        self.assertFalse(self.second.exists())

    def test_batch_replay_detects_added_file(self):
        source = self.root / "batch"
        source.mkdir()
        self.input.rename(source / "example.gz")
        self.cli(source, "--max-depth", 1, "-o", self.first)
        self.cli(source, "--replay", self.first, "-o", self.second)
        (source / "added").write_bytes(b"new")
        self.cli(source, "--replay", self.first, "-o", self.root / "third", code=2)

    def test_batch_does_not_index_its_password_file(self):
        batch = self.root / "batch"
        batch.mkdir()
        self.input.rename(batch / "file.gz")
        password = batch / "secret.txt"
        password.write_bytes(b"private")
        self.cli(batch, "--password-file", password, "-o", self.first)
        self.assertEqual(json.loads((self.first / "report.json").read_bytes())["total_files"], 1)
        self.assertNotIn(sha256(b"private").hexdigest().encode(), (self.first / "session.json").read_bytes())
        self.cli(password, "--password-file", password, "-o", self.second, code=2)

    def test_empty_password_file_is_an_error(self):
        password = self.root / "pass"
        password.write_bytes(b"\r\n")
        self.assertIn("empty", self.cli(self.input, "--password-file", password, "-o", self.first, code=2).stderr)

    def test_only_one_line_end_is_taken_off_a_password(self):
        password = self.root / "pass"
        for written, used in ((b"a", b"a"), (b"a\n", b"a"), (b"a\r\n", b"a"), (b"a\n\r\n", b"a\n"), (b"a\r\r\n", b"a\r")):
            password.write_bytes(written)
            with self.subTest(written=written), patch.object(unpack, "analyze", side_effect=FormatError("stop")) as analyze, \
                    patch.object(sys, "argv", ["unpack.py", str(self.input), "--password-file", str(password), "-o", str(self.first)]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                unpack.main()
            self.assertEqual(analyze.call_args.args[6], used)

    def test_older_session_defaults_missing_limits(self):
        self.cli(self.input, "-o", self.first)
        path = self.first / "session.json"
        session = json.loads(path.read_bytes())
        for key in ("time_limit", "max_output"):
            del session["options"][key]
        session["sources"] = {"unpack.py": sha256(b"an earlier release").hexdigest()}
        path.write_text(json.dumps(session))
        run = self.cli(self.input, "--replay", self.first, "-o", self.second)
        self.assertIn("Peelback has changed since the saved session", run.stderr)

    def test_corruption_between_index_and_publish_aborts(self):
        write = unpack_integrity.write_index

        def corrupt(root, *args):
            write(root, *args)
            (root / "summary.md").write_bytes(b"changed")

        with patch.object(sys, "argv", ["unpack.py", str(self.input), "-o", str(self.first)]), \
                patch.object(unpack_integrity, "write_index", corrupt), \
                contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as exc:
            unpack.main()
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("summary.md", err.getvalue())
        self.assertFalse(self.first.exists())

    def test_byte_diff_across_blocks_and_empty_files(self):
        a, b = self.root / "a", self.root / "b"
        a.touch()
        b.touch()
        self.assertTrue(diff_bytes(a, b)["identical"])
        a.write_bytes(b"a" * (1024 * 1024 + 1))
        b.write_bytes(b"a" * (1024 * 1024 - 1) + b"xxend")
        self.cli("--diff-bytes", a, b, "-o", self.first)
        diff = json.loads((self.first / "diff.json").read_bytes())
        self.assertEqual((diff["different"], diff["extra"]), (2, 3))
        self.assertEqual(diff["first_difference"], 1048575)
        self.assertEqual(diff["last_difference"], 1048579)
        self.cli("--diff-bytes", a, b, "--replay", self.first, "-o", self.second)
        self.assertEqual((self.first / "diff.md").read_bytes(), (self.second / "diff.md").read_bytes())
        self.assertFalse(unpack_integrity.verify(self.first)["errors"])
