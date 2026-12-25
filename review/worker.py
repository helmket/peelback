"""Single-use Linux worker. Claim one job from the queue, unpack it, then exit.

Compose restarts the container after every job, so each upload starts with a fresh
process tree and an empty /tmp. The worker has no network interface besides loopback.
"""

from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from zipfile import ZipFile


LIMIT = 128 * 1024 * 1024
JOB_TIMEOUT = 110
ANALYSIS_TIME = 85  # After this, layers are saved without analysis. The rest covers one that is still running.
MAX_FILES = 1000
MIN_LIFETIME = 11  # Docker resets its restart backoff after 10 seconds of uptime.
JOBS = Path(os.environ.get("PEELBACK_JOBS", "/jobs"))
INVALID = 20
TOO_LARGE = 21
NOT_ISOLATED = 22
CANCELLED = 23
TIMED_OUT = 124
JOB_NAME = frozenset("0123456789abcdef")


def isolated():
    # Verify the effective Linux restrictions before reading any untrusted input.
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    scratch = os.ST_NODEV | os.ST_NOSUID | os.ST_NOEXEC
    if (os.geteuid() != 65532 or os.getegid() != 65532 or int(status["CapBnd"], 16)
            or int(status["NoNewPrivs"]) != 1 or int(status["Seccomp"]) != 2
            or not os.statvfs("/").f_flag & os.ST_RDONLY
            or os.statvfs("/tmp").f_flag & scratch != scratch
            or Path("/var/run/docker.sock").exists()):
        return False
    for _, name in socket.if_nameindex():
        flags = int((Path("/sys/class/net") / name / "flags").read_text(), 16)
        if flags & 1 and name != "lo":
            return False
    return True


def valid_id(job_id):
    return len(job_id) == 32 and set(job_id) <= JOB_NAME


def claim(jobs=None):
    """Atomically move the oldest queued job into claimed/. Only one worker wins the rename."""
    jobs = jobs or JOBS
    queued = []
    for path in (jobs / "inbox").glob("*.job"):
        try:
            if valid_id(path.stem):
                queued.append((path.stat().st_mtime, path))
        except FileNotFoundError:
            continue
    for _, path in sorted(queued):
        target = jobs / "claimed" / path.name
        try:
            os.rename(path, target)
        except FileNotFoundError:
            continue
        return path.stem, target
    return None


def finish(jobs, job_id, code, archive=None):
    done = jobs / "done"
    if archive is not None and code == 0:
        os.replace(archive, done / f"{job_id}.zip")
    else:
        temporary = done / f"{job_id}.err.part"
        temporary.write_text(str(code))
        os.replace(temporary, done / f"{job_id}.err")


def cancelled(jobs, job_id):
    return (jobs / "cancel" / job_id).exists()


def limited_result(bundle, output, files, input_name):
    """Keep a small report and the primary result when the complete result cannot be sent."""
    doc = json.loads((output / "report.json").read_text(encoding="utf-8"))
    result = {"format": doc.get("format", "unknown"), "input": doc.get("input") or {"name": input_name},
              "status": "partial", "transport_limited": True, "analysis_status": doc.get("status")}
    index = {"format": "integrity-v1", "input": {"name": "Output folder"}, "artifacts": []}
    kept = set()
    for key in ("final_result", "rebuilt_pe", "analysis_image", "section_map", "extraction"):
        item = doc.get(key) or {}
        relative = item.get("path")
        if relative not in files or relative == "report.json" or len(kept) + 2 >= MAX_FILES:
            continue
        if relative not in kept and sum(files[path] for path in kept | {relative}) > LIMIT - min(LIMIT // 2, 64 * 1024):
            continue
        result[key] = dict(item)
        kept.add(relative)
    if "rebuilt_pe" in result and doc.get("sections_without_file_data"):
        result["sections_without_file_data"] = doc["sections_without_file_data"]
    if final := result.get("final_result"):
        layers = doc.get("layers") or []
        prior = next((layer for layer in layers if layer["id"] == final.get("layer")), {})
        result["layers"] = [{key: prior[key] for key in ("name", "depth", "origin", "run", "launch_uncertain") if key in prior}]
        result["layers"][0].update(id=0, parent=None)
        for key in ("analysis_layer", "uncertain_layer"):
            final.pop(key, None)
        final["layer"] = 0
    result["warnings"] = [f"Worker output limit: {len(files.keys() - kept - {'report.json', 'integrity.json'})} files and "
                          "the full analysis report were left out."]
    report = json.dumps(result, separators=(",", ":")).encode()
    for relative in sorted(kept):
        path = output / relative
        with path.open("rb") as stream:
            digest = sha256()
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        index["artifacts"].append({"path": relative, "size": files[relative], "sha256": digest.hexdigest()})
    index["artifacts"].append({"path": "report.json", "size": len(report), "sha256": sha256(report).hexdigest()})
    manifest = json.dumps(index, separators=(",", ":")).encode()
    if sum(files[path] for path in kept) + len(report) + len(manifest) > LIMIT:
        report = json.dumps({"format": result["format"], "input": {"name": input_name},
                             "status": "partial", "transport_limited": True,
                             "warnings": ["Worker output limit: all artifacts and the full analysis report were left out."]}).encode()
        kept.clear()
        manifest = b""
    bundle.writestr("report.json", report)
    if manifest:
        bundle.writestr("integrity.json", manifest)
    for relative in sorted(kept):
        bundle.write(output / relative, relative)


def analyze(jobs, job_id, claimed, root):
    with claimed.open("rb") as stream:
        line = stream.readline(242)
        name = line[:-1].decode("utf-8", "replace")
        if not line.endswith(b"\n") or not name or name in (".", "..") or Path(name).name != name:
            return INVALID, None
        source = root / "input" / name
        source.parent.mkdir()
        with source.open("xb") as target:
            shutil.copyfileobj(stream, target, 1024 * 1024)
    # Keep the empty claim as an in-progress marker for the web container.
    os.truncate(claimed, 0)
    if not 0 < source.stat().st_size <= LIMIT:
        return INVALID, None
    output = root / "result"
    cli = Path(__file__).resolve().parent.parent / "unpack.py"
    command = [sys.executable, "-E", "-B", str(cli), str(source),
               "--unpack-only", "--recursive", "--backend-timeout", "45", "--time-limit", str(ANALYSIS_TIME),
               "--max-output", "110", "-o", str(output)]
    env = {"PEELBACK_WORKER": "1", "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(root)}
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, cwd=root, env=env)
    deadline = time.monotonic() + JOB_TIMEOUT
    while process.poll() is None:
        if cancelled(jobs, job_id):
            process.kill()
            process.wait()
            return CANCELLED, None
        if time.monotonic() >= deadline:
            process.kill()
            process.wait()
            return TIMED_OUT, None
        time.sleep(0.1)
    if process.returncode not in (0, 1) or not (output / "report.json").is_file():
        return INVALID, None
    files, logs = {}, []
    for path in output.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            return INVALID, None
        if path.is_file():
            relative = path.relative_to(output).as_posix()
            size = path.stat().st_size
            if path.name == "backend.log" and "backends" in Path(relative).parts[:-1]:
                logs.append((relative, size))
            else:
                files[relative] = size
    archive = jobs / "done" / f"{job_id}.zip.part"
    total = sum(files.values())
    if total > LIMIT or len(files) > MAX_FILES:
        with ZipFile(archive, "w") as bundle:
            limited_result(bundle, output, files, name)
        return 0, archive
    files = list(files)
    omitted = set()
    for relative, size in sorted(logs):
        if total + size <= LIMIT and len(files) < MAX_FILES:
            files.append(relative)
            total += size
        else:
            omitted.add(relative)
    with ZipFile(archive, "w") as bundle:
        for relative in sorted(files):
            path = output / relative
            if omitted and relative == "integrity.json":
                index = json.loads(path.read_text(encoding="utf-8"))
                index["artifacts"] = [item for item in index["artifacts"] if item["path"] not in omitted]
                index["logs_omitted"] = sorted(omitted)
                bundle.writestr(relative, json.dumps(index, separators=(",", ":")))
            else:
                bundle.write(path, relative)
    return 0, archive


def run_once(jobs=None, poll=0.2):
    jobs = jobs or JOBS
    while True:
        job = claim(jobs)
        if job:
            break
        time.sleep(poll)
    job_id, claimed = job
    # Bound the whole job even if something below hangs. SIGALRM ends the process.
    signal.alarm(JOB_TIMEOUT + 30)
    with tempfile.TemporaryDirectory(dir=os.environ.get("PEELBACK_SCRATCH", "/tmp")) as directory:
        try:
            code, archive = analyze(jobs, job_id, claimed, Path(directory))
        except (OSError, UnicodeError):
            code, archive = INVALID, None
        finish(jobs, job_id, code, archive)
    claimed.unlink(missing_ok=True)
    marker = jobs / "cancel" / job_id
    if marker.exists():  # Nobody will collect this result any more.
        for path in (jobs / "done").glob(f"{job_id}.*"):
            path.unlink(missing_ok=True)
        marker.unlink(missing_ok=True)
    return code


def main():
    started = time.monotonic()
    if not isolated():
        # Never touch the queue without the expected restrictions. Wait so Docker
        # does not restart a misconfigured worker in a tight loop.
        time.sleep(30)
        return NOT_ISOLATED
    code = run_once()
    signal.alarm(0)
    # Exit after one job. Compose starts a fresh container for the next one.
    time.sleep(max(0.0, MIN_LIFETIME - (time.monotonic() - started)))
    return code


if __name__ == "__main__":
    sys.exit(main())
