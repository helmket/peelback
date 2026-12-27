"""Builds jsrun, the JavaScript engine of Peelback, from the pinned release of QuickJS-ng and jsrun.c.

python tools/jsrun/build.py [FOLDER] puts the program and the licence of QuickJS-ng into FOLDER, or next to this file.
"""

import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile

VERSION = "v0.19.0"
SOURCE = (f"https://github.com/quickjs-ng/quickjs/releases/download/{VERSION}/quickjs-amalgam.zip",
          "755a7a2f1c432402e31d7b7e903be09ce30d73a3be6ed4c9f219e1c0621946c7")
LICENCE = (f"https://raw.githubusercontent.com/quickjs-ng/quickjs/{VERSION}/LICENSE",
           "96f73f9d2a16c21a36b418f06073be26e7d6d5e7c1bc99756b21a4f2c74ef171")


def fetch(url, expected):
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read()
            break
        except OSError:  # A busy server answers a little later.
            if attempt == 3:
                raise
            time.sleep(5)
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"Checksum mismatch: {url}")
    return data


def main():
    here = Path(__file__).resolve().parent
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else here
    compiler = os.environ.get("CC") or next(filter(shutil.which, ("cc", "gcc", "clang")), None)
    if not compiler:
        raise SystemExit("This needs a C compiler such as gcc or clang")
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        with zipfile.ZipFile(io.BytesIO(fetch(*SOURCE))) as archive:
            for name in ("quickjs-amalgam.c", "quickjs.h"):
                Path(folder, name).write_bytes(archive.read(name))
        subprocess.run([compiler, "-O2", "-DNDEBUG", "-D_GNU_SOURCE", "-I", folder, "-o", str(target / "jsrun"), str(here / "jsrun.c"),
                        str(Path(folder, "quickjs-amalgam.c")), "-lm", "-lpthread"], check=True)
    if target != here:
        (target / "LICENSE").write_bytes(fetch(*LICENCE))


if __name__ == "__main__":
    main()
