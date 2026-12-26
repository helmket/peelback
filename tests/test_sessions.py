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
from unpack_diff import diff_bytes, diff_reports, render_diff_markdown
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

    def test_batch_replay_explains_unverifiable_inputs(self):
        batch = self.root / "batch"
        batch.mkdir()
        (batch / "unreadable").write_bytes(b"not read")
        self.input.rename(batch / self.input.name)
        read = unpack.read_input

        def read_input(path):
            if path.name == "unreadable":
                raise PermissionError("cannot read")
            return read(path)

        with patch.object(sys, "argv", ["unpack.py", str(batch), "-o", str(self.first)]), \
                patch.object(unpack, "read_input", side_effect=read_input), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(unpack.main(), 0)
        run = self.cli(batch, "--replay", self.first, "-o", self.second, code=2)
        self.assertIn("without a saved SHA-256 for every input", run.stderr)

    def test_replay_detects_changed_files_in_external_directories(self):
        from tests.test_cli import pe_fixture, vmp_fixture

        self.input.write_bytes(pe_fixture())
        sidecar = self.root / "vmp"
        vmp_fixture(sidecar, self.input.read_bytes())
        sys32 = self.root / "sys32"
        sys32.mkdir()
        dll = sys32 / "Kernel32.DLL"
        dll.write_bytes(pe_fixture())
        args = [self.input, "--vmpunpack-output", sidecar, "--sys32", sys32]
        self.cli(*args, "-o", self.first)
        session_path = self.first / "session.json"
        saved = json.loads(session_path.read_bytes())
        replay = [*args, "--replay", self.first, "-o", self.second]
        for path in (sidecar / "unpacked.meta", dll):
            original = path.read_bytes()
            path.write_bytes(original + b"changed")
            self.assertIn("External inputs differ", self.cli(*replay, code=2).stderr)
            path.write_bytes(original)
        saved["external"]["vmpunpack_output"] = "directory"
        saved["external"]["sys32"] = "directory"
        session_path.write_text(json.dumps(saved))
        self.assertIn("did not record the contents", self.cli(*replay).stderr)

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

    def test_diff_of_batch_reports_without_an_input_size(self):
        batch = self.root / "batch"
        batch.mkdir()
        self.input.rename(batch / self.input.name)
        self.cli(batch, "-o", self.first)
        self.cli("--diff", self.first, self.first, "-o", self.second)
        self.assertIn(str(batch.resolve()), (self.second / "diff.md").read_text())

    def test_report_diff_markdown_lists_import_hash_changes(self):
        for path, digest in ((self.first, "1" * 32), (self.second, "2" * 32)):
            path.write_text(json.dumps({"format": "pe", "input": {"name": "test.exe", "size": 100}, "imphash": digest}))
        markdown = render_diff_markdown(diff_reports(self.first, self.second))
        for digest in ("1" * 32, "2" * 32):
            self.assertIn(digest, markdown)

    def test_report_diff_keeps_separate_sections_with_the_same_name(self):
        for path, entropy in ((self.first, 0.0), (self.second, 1.0)):
            path.write_text(json.dumps({"format": "pe", "input": {"name": "test.exe", "size": 100},
                                       "section_entropies": [
                                           {"section": ".text", "entropy": entropy, "raw_size": 100},
                                           {"section": ".text", "entropy": 0.0, "raw_size": 20}]}))
        changed, = diff_reports(self.first, self.second)["sections"]["changed"]
        self.assertEqual((changed["section"], changed["entropy_delta"]), (".text #1", 1.0))

    @unittest.skipIf(os.name == "nt", "Windows has no such file names")
    def test_diff_markdown_keeps_names_on_one_line(self):
        path = self.root / "first` file\n# not a heading"
        path.touch()
        self.cli("--diff-bytes", path, self.input, "-o", self.first)
        markdown = (self.first / "diff.md").read_text()
        self.assertIn("first' file # not a heading", markdown)
        self.assertNotIn("\n# not a heading", markdown)

    def test_report_diff_rejects_unreadable_or_oversized_json(self):
        self.first.write_bytes(b"\xff")
        with self.assertRaisesRegex(FormatError, "Could not read JSON report"):
            diff_reports(self.first, self.first)
        with self.first.open("wb") as stream:
            stream.truncate(128 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(FormatError, "exceeds 128 MiB"):
            diff_reports(self.first, self.first)

    def test_report_diff_refuses_fields_of_the_wrong_kind(self):
        good = {"format": "pe", "input": {"name": "a.exe", "size": 1},
                "section_entropies": [{"section": ".text", "entropy": 1.0, "raw_size": 5}]}
        self.first.write_text(json.dumps(good))
        for document in ({}, {"format": "pe"}, {"format": "integrity-v1", "input": {}, "artifacts": []}, {"format": 5, "input": {}}, []):
            self.second.write_text(json.dumps(document))
            with self.assertRaisesRegex(FormatError, "Not a Peelback report"):
                diff_reports(self.first, self.second)
        for field, value in (("section_entropies", [None]), ("section_entropies", [{"section": ".text"}]),
                             ("section_entropies", [{"section": ".text", "entropy": 9.0, "raw_size": "x"}]),
                             ("input", {"name": "a.exe", "size": "x"}), ("input", {"sha256": "unavailable"}), ("input", {"sha256": False}),
                             ("tls_callbacks", ["x"]), ("yara_matches", [5]),
                             ("capabilities", [{"abilities": [{}]}]), ("fingerprints", [["x"]]), ("fingerprints", "UPX"), ("fingerprints", [5]), ("iocs", {"urls": 5})):
            with self.subTest(field=field, value=value):
                self.second.write_text(json.dumps({**good, field: value}))
                for pair in ((self.first, self.second), (self.second, self.first)):
                    with self.assertRaisesRegex(FormatError, "Cannot compare these reports"):
                        render_diff_markdown(diff_reports(*pair))

    def test_diff_session_hashes_the_reports_actually_compared(self):
        document = {"format": "pe", "input": {"name": "fixture.exe", "size": 10}}
        self.first.write_text(json.dumps(document))
        original_hash = sha256(self.first.read_bytes()).hexdigest()

        def changed(*paths):
            result = diff_reports(*paths)
            self.first.write_text(json.dumps({**document, "status": "changed"}))
            return result

        with patch.object(unpack.unpack_diff, "diff_reports", side_effect=changed), \
                patch.object(sys, "argv", ["unpack.py", "--diff", str(self.first), str(self.first), "-o", str(self.second)]), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(unpack.main(), 0)
        session = json.loads((self.second / "session.json").read_bytes())
        self.assertEqual(session["inputs"], [original_hash, original_hash])
