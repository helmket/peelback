"""Local adapters for optional PE analysis programs."""

from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

from unpack_formats import FormatError


BACKENDS = ("vmpunpack", "unicorn", "mergen", "novmp", "ilspy")
TOOLS = Path(__file__).resolve().parent / "tools"
# The Windows files of the emulator in the container, downloaded by the user into a volume.
EMULATION_ROOT = TOOLS.parent / "vmpunpack-root" / "root"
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
    if sys.platform == "linux":
        try:
            pages = int(Path(f"/proc/{pid}/statm").read_text().split()[1])
        except (OSError, ValueError, IndexError):
            return None
        return pages * os.sysconf("SC_PAGE_SIZE")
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


def worker_memory():
    """Leave space for the report and the worker inside the shared memory limit."""
    cgroup = Path("/sys/fs/cgroup")
    try:
        limit = int((cgroup / "memory.max").read_text())
        used = int((cgroup / "memory.current").read_text())
    except (OSError, ValueError):
        return 0
    return min(512, (limit - used) // (1024 * 1024) - 256)


def _landlock_abi():
    import ctypes

    return ctypes.CDLL(None).syscall(444, 0, 0, 1)


def _confine_native(work, binary):
    """Confine the backend that executes VM handlers as native machine code."""
    import ctypes as c
    import errno

    libc = c.CDLL(None, use_errno=True)
    seccomp = c.CDLL("libseccomp.so.2")
    # landlock_create_ruleset, landlock_add_rule, landlock_restrict_self on Linux x64.
    rights = (1 << 15) - 1
    allowed = c.c_uint64(rights)
    rules = libc.syscall(444, c.byref(allowed), c.sizeof(allowed), 0)
    if rules < 0:
        raise OSError(c.get_errno(), "Landlock ruleset")

    class PathRule(c.Structure):
        _pack_ = 1
        _fields_ = [("access", c.c_uint64), ("fd", c.c_int)]

    try:
        for path, access in ((work, rights & ~1), (binary, 5), ("/dev/null", 6)):
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = PathRule(access, fd)
                if libc.syscall(445, rules, 1, c.byref(rule), 0) < 0:
                    raise OSError(c.get_errno(), "Landlock path rule")
            finally:
                os.close(fd)
        if libc.syscall(446, rules, 0) < 0:
            raise OSError(c.get_errno(), "Landlock restrict self")
    finally:
        os.close(rules)

    seccomp.seccomp_init.restype = c.c_void_p
    seccomp.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
    seccomp.seccomp_rule_add.argtypes = [c.c_void_p, c.c_uint32, c.c_int, c.c_uint]
    seccomp.seccomp_load.argtypes = [c.c_void_p]
    seccomp.seccomp_release.argtypes = [c.c_void_p]
    context = seccomp.seccomp_init(0x00050000 | errno.EPERM)
    if not context:
        raise OSError("Could not allocate the NoVmp seccomp filter")
    try:
        for name in (b"execve", b"read", b"write", b"writev", b"close", b"openat", b"fstat", b"newfstatat",
                     b"statx", b"lseek", b"pread64", b"access", b"readlink", b"readlinkat", b"getrandom", b"ioctl", b"mmap",
                     b"munmap", b"mprotect", b"madvise", b"mremap", b"brk", b"arch_prctl", b"set_tid_address",
                     b"set_robust_list", b"rseq", b"getpid", b"gettid", b"futex", b"rt_sigprocmask",
                     b"rt_sigaction", b"rt_sigreturn", b"clock_gettime", b"getcwd", b"getdents64", b"mkdir",
                     b"mkdirat", b"unlink", b"unlinkat", b"rename", b"renameat", b"renameat2", b"exit", b"exit_group"):
            number = seccomp.seccomp_syscall_resolve_name(name)
            if number >= 0 and seccomp.seccomp_rule_add(context, 0x7FFF0000, number, 0) < 0:
                raise OSError("Could not configure the NoVmp seccomp filter")
        if seccomp.seccomp_load(context) < 0:
            raise OSError("Could not enable the NoVmp seccomp filter")
    finally:
        seccomp.seccomp_release(context)


def invoke(command, work, log, timeout, memory_mb=None, *, stdout=None, file_limit=None, env=None, reserve=0):
    """Run a backend with a time limit and a resident-memory limit (memory_mb, 0 disables it).

    The worker also passes file_limit, the largest file the backend may write. reserve is address space the
    backend claims without using it, on top of the data limit.
    """
    limit = (DEFAULT_MEMORY_MB if memory_mb is None else memory_mb) * 1024 * 1024
    options = {}
    if file_limit:
        import resource

        def limit_child():
            resource.setrlimit(resource.RLIMIT_DATA, (limit + reserve, limit + reserve))
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_limit, file_limit))
            if Path(command[0]).name == "NoVmp":
                resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
                _confine_native(work, command[0])

        options["preexec_fn"] = limit_child
        options["env"] = {**os.environ, "TMPDIR": str(work), "HOME": str(work), **(env or {})}
    with ExitStack() as files:
        stream = files.enter_context(log.open("wb"))
        output = files.enter_context(stdout.open("xb")) if stdout else stream
        proc = subprocess.Popen(command, cwd=work, stdin=subprocess.DEVNULL, stdout=output,
                                stderr=stream, start_new_session=(os.name != "nt"), **options)
        deadline = time.monotonic() + timeout
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise FormatError(f"Backend timed out after {timeout:g} seconds")
                try:
                    proc.wait(timeout=min(remaining, MEMORY_POLL_SECONDS))
                    break
                except subprocess.TimeoutExpired:
                    pass
                if limit:
                    used = _resident_bytes(proc.pid) or 0
                    if used > limit:
                        raise FormatError(f"Backend stopped after using {used // (1024 * 1024)} MiB, over the "
                                          f"{limit // (1024 * 1024)} MiB limit (--backend-memory)")
        finally:
            if os.name != "nt":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            elif proc.poll() is None:
                proc.kill()
            proc.wait()
    if proc.returncode:
        raise FormatError(f"Backend exited with status {proc.returncode}; see its log")


def publish(source, destination, names, room=MAX_ARTIFACT):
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
        if total > room:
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


def lift(name, opts, source, work, destination, va, *, worker=False, room=MAX_ARTIFACT):
    memory = getattr(opts, "backend_memory", None)
    file_limit = room if worker else None
    if name == "mergen":
        binary = executable(opts.mergen, "mergen")
        invoke([binary, source.name, hex(va)], work, destination / "backend.log", opts.backend_timeout,
               memory, file_limit=file_limit)
        return publish(work, destination, ("output.ll", "output_no_opts.ll"), room)

    binary = executable(opts.novmp, "novmp")
    # Asked here because an error raised between fork and exec loses its text.
    if worker and _landlock_abi() < 3:
        raise FormatError("NoVmp was not run: confining it needs Linux Landlock ABI 3 or later")
    command = [binary, source.name]
    if opts.novmp_rva:
        command.extend(["-vms", *map(hex, opts.novmp_rva)])
    if opts.novmp_section:
        command.extend(["-sections", *opts.novmp_section])
    if opts.novmp_base is not None:
        command.extend(["-base", hex(opts.novmp_base)])
    invoke(command, work, destination / "backend.log", opts.backend_timeout, memory, file_limit=file_limit)
    routines = work / "vms"
    if routines.is_symlink():
        raise FormatError("NoVmp returned an unexpected output directory symlink")
    names = sorted(p.name for p in routines.glob("*.vtil"))
    if len(names) > MAX_VTIL_OUTPUTS:
        raise FormatError("NoVmp returned too many routines")
    return publish(routines, destination, names, room)


def vmp_entry(path=None):
    entry = (path or TOOLS / "vmpunpack").resolve()
    return entry / "vmpunpack" / "vmpunpack.py" if entry.is_dir() else entry


def vmp_setup_problem():
    if os.name != "nt":
        if not (TOOLS / "sogen" / "analyzer").is_file():
            return "vmpunpack is left out of this image"
        if not (EMULATION_ROOT / "registry").is_dir():
            return ("The Windows files vmpunpack needs are not downloaded. Run once: "
                    "docker compose run --rm vmpunpack-root")
        return None
    entry = vmp_entry()
    root = entry.parent.parent
    emuroot = root / "emu_root" / "root"
    if not (entry.is_file() and (root / "sogen" / "analyzer.exe").is_file() and
            (emuroot / "registry").is_dir() and (emuroot / "filesys").is_dir()):
        return "The vmpunpack engine is not configured. Run tools/vmpunpack/setup.cmd."
    return None


def vmp_worker(source, work, destination, timeout, memory, room):
    """Run the vmpunpack driver on the engine built into the container image."""
    # The volume is read-only, and the driver puts the sample inside the root: link every file into a private tree.
    root = work / "root"
    shutil.copytree(EMULATION_ROOT, root, copy_function=os.symlink)
    if not (root / "api-set.bin").exists():
        os.symlink(TOOLS / "sogen" / "api-set.bin", root / "api-set.bin")
    out = work / "result"
    command = [sys.executable, "-E", "-B", str(vmp_entry()), str(source), "-o", str(out), "--sogen",
               str(TOOLS / "sogen"), "--emuroot", str(root), "--timeout", str(max(1, int(timeout) - 3))]
    # The emulator's JIT reserves over 1 GiB and touches little of it. The container memory limit bounds real use.
    invoke(command, work, destination / "backend.log", timeout, memory, file_limit=room, reserve=2 << 30)
    names = vmp_artifact_names(out, hashlib.sha256(source.read_bytes()).hexdigest())
    return publish(out, destination, names, room)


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
