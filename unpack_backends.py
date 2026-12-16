"""Local adapters for optional PE analysis programs."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from unpack_formats import FormatError


BACKENDS = ("vmpunpack", "unicorn", "mergen", "novmp", "ilspy")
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


DEFAULT_MEMORY_MB = 4096
MEMORY_POLL_SECONDS = 0.5


def _resident_bytes(pid):
    """Return a process's resident memory in bytes, or None when it cannot be read."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (name, ctypes.c_size_t) for name in (
                    "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
                    "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(0x1000 | 0x0010, False, pid)
        if not handle:
            return None
        try:
            counters = Counters()
            counters.cb = ctypes.sizeof(counters)
            if not kernel32.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return None
            return counters.WorkingSetSize
        finally:
            kernel32.CloseHandle(handle)
    try:
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    value = out.stdout.strip()
    return int(value) * 1024 if value.isdigit() else None


def invoke(command, work, log, timeout, memory_mb=None):
    """Run a backend with a time limit and a resident-memory limit (memory_mb, 0 disables it)."""
    limit = (DEFAULT_MEMORY_MB if memory_mb is None else memory_mb) * 1024 * 1024
    with log.open("wb") as stream:
        proc = subprocess.Popen(command, cwd=work, stdin=subprocess.DEVNULL, stdout=stream,
                                stderr=subprocess.STDOUT)
        deadline = time.monotonic() + timeout
        peak = 0
        try:
            while True:
                try:
                    proc.wait(timeout=MEMORY_POLL_SECONDS)
                    break
                except subprocess.TimeoutExpired:
                    pass
                if time.monotonic() >= deadline:
                    raise FormatError(f"Backend timed out after {timeout} seconds")
                if limit:
                    used = _resident_bytes(proc.pid) or 0
                    peak = max(peak, used)
                    if used > limit:
                        raise FormatError(f"Backend stopped after using {used // (1024 * 1024)} MiB, over the "
                                          f"{limit // (1024 * 1024)} MiB limit (--backend-memory)")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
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
        invoke([binary, source.name, hex(va)], work, destination / "backend.log", opts.backend_timeout,
               getattr(opts, "backend_memory", None))
        return publish(work, destination, ("output.ll", "output_no_opts.ll"))

    binary = executable(opts.novmp, "novmp")
    command = [binary, source.name]
    if opts.novmp_rva:
        command.extend(["-vms", *map(hex, opts.novmp_rva)])
    if opts.novmp_section:
        command.extend(["-sections", *opts.novmp_section])
    if opts.novmp_base is not None:
        command.extend(["-base", hex(opts.novmp_base)])
    invoke(command, work, destination / "backend.log", opts.backend_timeout, getattr(opts, "backend_memory", None))
    routines = work / "vms"
    if routines.is_symlink():
        raise FormatError("NoVmp returned an unexpected output directory symlink")
    names = sorted(p.name for p in routines.glob("*.vtil"))
    if len(names) > MAX_VTIL_OUTPUTS:
        raise FormatError("NoVmp returned too many routines")
    return publish(routines, destination, names)


def vmp_entry(path=None):
    entry = (path or TOOLS / "vmpunpack").resolve()
    return entry / "vmpunpack" / "vmpunpack.py" if entry.is_dir() else entry


def vmp_setup_problem():
    if os.name != "nt":
        return "The live vmpunpack engine requires Windows x64. Supply its output to import it."
    entry = vmp_entry()
    root = entry.parent.parent
    emuroot = root / "emu_root" / "root"
    if not (entry.is_file() and (root / "sogen" / "analyzer.exe").is_file() and
            (emuroot / "registry").is_dir() and (emuroot / "filesys").is_dir()):
        return "The vmpunpack engine is not configured. Run tools/vmpunpack/setup.cmd."
    return None


def vmpunpack(opts, source, work, destination, require_hash, import_dir):
    if import_dir:
        out = import_dir.resolve()
    else:
        if os.name != "nt":
            raise FormatError("vmpunpack requires its Windows x64 runner and emulation root")
        entry = vmp_entry(opts.vmpunpack)
        if not entry.is_file():
            raise FormatError("Cannot find the vmpunpack Python entry point")
        out = work / "result"
        command = [sys.executable, str(entry), str(source), "-o", str(out),
                   "--timeout", str(opts.backend_timeout)]
        if opts.vmpunpack_oep is not None:
            command.extend(["--oep", hex(opts.vmpunpack_oep)])
        invoke(command, work, destination / "backend.log", opts.backend_timeout + 30,
               getattr(opts, "backend_memory", None))

    names = vmp_artifact_names(out, require_hash)
    return names[2], publish(out, destination, names)


def vmp_artifact_names(out, require_hash):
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
    return names
