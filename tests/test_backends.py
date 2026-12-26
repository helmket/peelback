import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import unpack_backends  # noqa: E402
import unpack_yara  # noqa: E402
from unpack_formats import FormatError  # noqa: E402


class BackendLimitTests(unittest.TestCase):
    def test_yara_cli_errors_are_reported(self):
        from subprocess import CompletedProcess

        with patch.dict(sys.modules, yara=None), patch("unpack_yara.shutil.which", return_value="yara"), \
                patch("unpack_yara.collect_rule_files", return_value=[Path("bad.yar")]), \
                patch("unpack_yara.subprocess.run", return_value=CompletedProcess([], 1, "", "invalid rule")):
            result = unpack_yara.scan_targets([("sample.exe", b"sample")])
        self.assertEqual(result["status"], "failed")
        self.assertIn("invalid rule", result["error"])

    def test_yara_scans_a_small_target_after_an_oversized_target(self):
        with patch.dict(sys.modules, yara=object()), patch("unpack_yara.MAX_YARA_BYTES", 4), \
                patch("unpack_yara.MAX_YARA_TARGETS", 1), \
                patch("unpack_yara.collect_rule_files", return_value=[Path("test.yar")]), \
                patch("unpack_yara._scan_with_python", return_value={"status": "completed"}) as scan:
            result = unpack_yara.scan_targets([("input", b"large"), ("embedded", b"MZ")])
        self.assertEqual(result["targets_skipped"], 1)
        self.assertEqual(scan.call_args.args[1], [("embedded", b"MZ")])

    def test_backend_over_memory_limit_is_stopped(self):
        work = Path(tempfile.mkdtemp())
        hog = "b = bytearray(400 * 1024 * 1024); import time; time.sleep(30)"
        with self.assertRaisesRegex(FormatError, "MiB limit"):
            unpack_backends.invoke([sys.executable, "-c", hog], work, work / "log", 30, 100)

    def test_backend_under_limits_completes(self):
        work = Path(tempfile.mkdtemp())
        unpack_backends.invoke([sys.executable, "-c", "print('ok')"], work, work / "log", 30, 100)
        self.assertIn(b"ok", (work / "log").read_bytes())

    def test_backend_timeout_is_enforced(self):
        work = Path(tempfile.mkdtemp())
        with self.assertRaisesRegex(FormatError, "timed out"):
            unpack_backends.invoke([sys.executable, "-c", "import time; time.sleep(30)"], work, work / "log", 1, 0)


if __name__ == "__main__":
    unittest.main()
