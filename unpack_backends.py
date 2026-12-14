"""Local adapters for optional PE analysis programs."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from unpack_formats import FormatError


BACKENDS = ("vmpunpack", "mergen", "novmp")
TOOLS = Path(__file__).resolve().parent / "tools"
MAX_ARTIFACT = 512 * 1024 * 1024
MAX_VTIL_OUTPUTS = 1024


def executable(path, backend):
    windows = sys.platform == "win32"
    if backend == "mergen":
        names = ("lifter.exe", "lifter-windows-iced.exe", "lifter-windows-zydis.exe") if windows else ("lifter",)
    else:
        names = ("NoVmp.exe",) if windows else ("NoVmp", "novmp")
    if path is not None:
        if path.is_file() and os.access(path, os.X_OK) and (not windows or path.suffix.lower() == ".exe"):
            return str(path.resolve())
        raise FormatError(f"Backend executable is unavailable at {path}")
    for name in names:
        local = TOOLS / backend / name
        if local.is_file() and os.access(local, os.X_OK):
            return str(local)
    for name in names:
        found = shutil.which(name)
        if found:
            return str(Path(found).resolve())
    raise FormatError(f"Could not find {', '.join(names)} in tools/{backend} or on PATH. Pass --{backend} to set its path.")


def invoke(command, work, log, timeout):
    with log.open("wb") as stream:
        try:
            proc = subprocess.run(
                command, cwd=work, stdin=subprocess.DEVNULL, stdout=stream,
                stderr=subprocess.STDOUT, timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise FormatError(f"Backend timed out after {timeout} seconds") from exc
    if proc.returncode:
        raise FormatError(f"Backend exited with status {proc.returncode}; see its log")


def publish(source, destination, names):
    artifacts = []
    total = 0
    for name in names:
        path = source / name
        if path.is_symlink() or not path.is_file():
            continue
        size = path.stat().st_size
        if not size:
            continue
        total += size
        if total > MAX_ARTIFACT:
            raise FormatError("Backend artifacts exceed the output limit")
        target = destination / name
        with path.open("rb") as inp, target.open("xb") as out:
            digest = hashlib.sha256()
            copied = 0
            for chunk in iter(lambda: inp.read(1024 * 1024), b""):
                copied += len(chunk)
                if copied > size:
                    raise FormatError(f"Backend output grew during export: {name}")
                out.write(chunk)
                digest.update(chunk)
        if copied != size:
            raise FormatError(f"Backend output changed during export: {name}")
        artifacts.append({"name": name, "size": size, "sha256": digest.hexdigest()})
    return artifacts


def lift(name, opts, source, work, destination, va):
    if name == "mergen":
        binary = executable(opts.mergen, "mergen")
        invoke([binary, source.name, hex(va)], work, destination / "backend.log", opts.backend_timeout)
        return publish(work, destination, ("output.ll", "output_no_opts.ll"))

    binary = executable(opts.novmp, "novmp")
    command = [binary, source.name]
    if opts.novmp_rva:
        command.extend(["-vms", *map(hex, opts.novmp_rva)])
    if opts.novmp_section:
        command.extend(["-sections", *opts.novmp_section])
    if opts.novmp_base is not None:
        command.extend(["-base", hex(opts.novmp_base)])
    invoke(command, work, destination / "backend.log", opts.backend_timeout)
    routines = work / "vms"
    if routines.is_symlink():
        raise FormatError("NoVmp returned an unexpected output directory symlink")
    names = sorted(p.name for p in routines.glob("*.vtil"))
    if len(names) > MAX_VTIL_OUTPUTS:
        raise FormatError("NoVmp returned too many routines")
    return publish(routines, destination, names)


def vmpunpack(opts, source, work, destination, require_hash):
    if opts.vmpunpack_output:
        out = opts.vmpunpack_output.resolve()
    else:
        if os.name != "nt":
            raise FormatError("vmpunpack requires its Windows x64 runner and emulation root")
        entry = (opts.vmpunpack or TOOLS / "vmpunpack").resolve()
        if entry.is_dir():
            entry = entry / "vmpunpack" / "vmpunpack.py"
        if not entry.is_file():
            raise FormatError("Cannot find the vmpunpack Python entry point")
        out = work / "result"
        command = [sys.executable, str(entry), str(source), "-o", str(out),
                   "--timeout", str(opts.backend_timeout)]
        if opts.vmpunpack_oep is not None:
            command.extend(["--oep", hex(opts.vmpunpack_oep)])
        invoke(command, work, destination / "backend.log", opts.backend_timeout + 30)

    iocs = out / "iocs.txt"
    if not iocs.is_file() or iocs.is_symlink():
        raise FormatError("vmpunpack output is missing its source SHA-256 record in iocs.txt")
    with iocs.open("rb") as stream:
        header = stream.read(4096)
    match = re.search(rb"(?m)^# sha256: ([0-9a-fA-F]{64})\r?$", header)
    if not match or match.group(1).decode().lower() != require_hash:
        raise FormatError("vmpunpack output was produced from a different input")
    images = sorted(p.name for p in out.glob("*.unpacked.exe") if p.is_file())
    if len(images) != 1:
        raise FormatError("Expected exactly one vmpunpack reconstructed PE")
    names = ["unpacked.bin", "unpacked.meta", images[0], "iocs.txt"]
    if any((out / name).is_symlink() or not (out / name).is_file() or
           not (out / name).stat().st_size for name in names):
        raise FormatError("vmpunpack output is incomplete")
    return images[0], publish(out, destination, names)
