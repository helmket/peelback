"""Run with an external virtualenv's Python after installing the official PyArmor trial.

Pass a scratch directory outside the repository. The protected files are temporary.
"""

import argparse
from importlib.metadata import version
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
import tempfile


ROOT = Path(__file__).resolve().parent.parent
SAMPLES = {
    "hello.py": "print('hello')\n",
    "request.py": "from urllib.request import urlopen\nprint(urlopen('https://example.org').status)\n",
    "loop.py": "class Counter:\n    def bump(self, n):\n        return n + 1\nfor i in range(3):\n    print(Counter().bump(i))\n",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    args = parser.parse_args()
    scratch = args.scratch.resolve()
    if scratch == ROOT or ROOT in scratch.parents or sys.prefix == sys.base_prefix:
        parser.error("Use a scratch directory and virtualenv outside the repository.")
    pyarmor = Path(sysconfig.get_path("scripts"), "pyarmor.exe" if os.name == "nt" else "pyarmor")
    release = version("pyarmor")
    sys.path.insert(0, str(ROOT))
    from unpack_pyarmor import LIMIT, runtime_file, runtime_name
    from unpack_source import read

    with tempfile.TemporaryDirectory(prefix="pyarmor-", dir=scratch) as work:
        folder = Path(work)
        for name, source in SAMPLES.items():
            (folder / name).write_text(source, encoding="utf-8")
        command = ["obfuscate", "--exact", "--output"] if release.startswith("7.") else ["gen", "-O"]
        subprocess.run([str(pyarmor), *command, "protected", *SAMPLES], cwd=folder, check=True, timeout=90,
                       env={**os.environ, "PYARMOR_HOME": str(folder / "pyarmor-home"), "TMPDIR": work, "TMP": work, "TEMP": work})
        protected = folder / "protected"
        paths = []
        for path in protected.rglob("*"):
            if path.is_file() and runtime_name(path.name):
                with path.open("rb") as stream:
                    if runtime_file(path.name, stream.read(4)):
                        paths.append(path.relative_to(protected).as_posix())
        found = [read((protected / name).read_bytes(), "python", name, context={"pyarmor_runtimes": paths}) for name in SAMPLES]
        detected = sum(LIMIT in result.notes for result in found)
        matched = sum(any("expected runtime filename" in note for note in result.notes) for result in found)
        print(f"PyArmor {release}, Python {sys.version.split()[0]}, detected {detected}/{len(found)}, matched {matched}/{len(found)}")
        return int(detected != len(found) or matched != len(found))


if __name__ == "__main__":
    raise SystemExit(main())
