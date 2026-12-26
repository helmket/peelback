import os
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from unpack_integrity import verify, write_index
# These tests run the internal CLI on the host with synthetic fixtures only.
os.environ["PEELBACK_UNSAFE_HOST_CLI"] = "1"


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.result = self.root / "results"
        self.result.mkdir()
        self.content = self.result / "example.txt"
        self.content.write_bytes(b"hello world")

    def test_cli_missing_and_changed(self):
        other = self.result / "empty.txt"
        other.touch()
        write_index(self.result)
        command = [sys.executable, "-B", str(Path(__file__).resolve().parents[1] / "unpack.py"),
                   "--verify", str(self.result)]
        output = json.loads(subprocess.check_output(command))
        self.assertEqual(output["matched"], 2)
        self.assertEqual(subprocess.run([*command, "--recursive"], capture_output=True).returncode, 2)
        self.content.write_bytes(b"hello earth")
        other.unlink()
        proc = subprocess.run(command, capture_output=True)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(len(json.loads(proc.stdout)["errors"]), 2)

    @unittest.skipIf(os.name == "nt", "Windows needs a privilege for symbolic links")
    def test_index_catches_added_files_and_equal_symlink_targets(self):
        duplicate = self.result / "copy.txt"
        duplicate.write_bytes(self.content.read_bytes())
        write_index(self.result)
        self.content.unlink()
        self.content.symlink_to(duplicate.name)
        (self.result / "extra.txt").touch()
        result = verify(self.result)
        self.assertEqual(result["matched"], 1)
        self.assertEqual([error["path"] for error in result["errors"]], ["example.txt"])
        self.assertEqual(result["not_indexed"], ["extra.txt"])

    def test_legacy_section_hash_and_invalid_ranges(self):
        record = dict(path="example.txt", file_offset=6, size=5,
                      sha256=hashlib.sha256(b"world").hexdigest())
        outside = self.root / "outside"
        outside.write_bytes(self.content.read_bytes())
        report = self.result / "report.json"
        report.write_text(json.dumps({"recovered_sections": [
            record, dict(record, path="../outside"), dict(record, file_offset=-1),
            dict(record, file_offset=7), dict(record, file_offset=0)]}))
        result = verify(report)
        self.assertEqual(result["matched"], 1)
        self.assertEqual(len(result["errors"]), 4)

    def test_a_file_that_was_not_kept_is_not_missed(self):
        gone = {"path": "gone.bin", "size": 1, "sha256": "0" * 64, "retained": False}
        kept = {"path": "example.txt", "sha256": hashlib.sha256(b"hello world").hexdigest()}
        (self.result / "report.json").write_text(json.dumps({
            "format": "pe", "rebuilt_pe": kept, "network": gone, "wrappers": {"overlay": gone}}))
        checked = verify(self.result / "report.json")
        self.assertEqual((checked["errors"], checked["matched"]), ([], 1))

    def test_batch_output_includes_child_files(self):
        source = self.root / "input"
        source.mkdir()
        (source / "greeting.txt").write_bytes(b"plain text")
        output = self.root / "generated"
        subprocess.run([sys.executable, "-B", str(Path(__file__).resolve().parents[1] / "unpack.py"),
                        str(source), "-o", str(output)], check=True, capture_output=True)
        self.assertFalse(verify(output)["errors"])
        child = next(p for p in output.rglob("report.json") if p.parent != output)
        child.write_bytes(b"")
        self.assertEqual(len(verify(output)["errors"]), 1)

    def test_report_verifies_wrapper_members_and_backend_artifacts(self):
        item = {"path": "app.py", "sha256": hashlib.sha256(b"expected").hexdigest()}
        report = self.result / "report.json"
        report.write_text(json.dumps({"wrappers": {"pyinstaller": {"items": [item]}},
                                      "backends": [{"backend": "ilspy", "artifacts": [
                                          {"name": "app.cs", "sha256": item["sha256"]}]}]}))
        self.assertEqual([error["path"] for error in verify(report)["errors"]],
                         ["wrappers/pyinstaller/app.py", "backends/ilspy/app.cs"])
