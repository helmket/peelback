import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import unpack_backends  # noqa: E402
from unpack_formats import FormatError  # noqa: E402


class BackendLimitTests(unittest.TestCase):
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
