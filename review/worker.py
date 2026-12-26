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
from urllib.parse import unquote_to_bytes
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from unpack_triage import render_summary_markdown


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


def mark_left_out(node, base, left_out):
    """Mark each reference in a report to a file that is not sent, and keep everything else as it was.

    base is the folder that the paths of this part of the report start from: that of the report itself, of one
    backend for what it dumped and wrote, and of one wrapper for its members.
    """
    if isinstance(node, list):
        for item in node:
            mark_left_out(item, base, left_out)
        return
    if not isinstance(node, dict):
        return
    for key in ("pe_report", "report"):
        if isinstance(node.get(key), str) and base + node[key] in left_out:
            del node[key]
            node.pop(key + "_sha256", None)
            node[key + "_omitted"] = True
    if isinstance(node.get("path"), str) and base + node["path"] in left_out:
        node["retained"] = False
    for key, value in node.items():
        if key == "backends" and isinstance(value, list):
            for record in value:
                folder = f"{base}backends/{record['backend']}/"
                mark_left_out(record.get("dumped_payloads"), folder, left_out)
                for item in record.get("artifacts") or ():
                    path = base + item["path"] if item.get("path") else folder + item["name"]
                    if path in left_out:
                        item["retained"] = False
        elif key == "wrappers" and isinstance(value, dict):
            for kind, wrapper in value.items():
                mark_left_out(wrapper.get("items"), f"{base}wrappers/{kind}/", left_out)
                if isinstance(wrapper.get("path"), str) and base + wrapper["path"] in left_out:
                    wrapper["retained"] = False
        else:
            mark_left_out(value, base, left_out)


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode()


def limited_reports(output, files, kept, nested, digests=None, fallback=None):
    """The reports for a result with only the kept files, by path, and the size of everything together."""
    from unpack_integrity import child_reports, file_digest, references

    digests = digests if digests is not None else {}
    left_out = files.keys() - {*kept, "report.json", "integrity.json"}
    docs = {}
    for relative in ["report.json", *(path for path in kept if path in nested)]:
        if fallback is not None:
            docs[relative] = fallback
            continue
        base = relative[:relative.rfind("/") + 1]
        report = json.loads((output / relative).read_text(encoding="utf-8"))
        mark_left_out(report, base, left_out)
        if (report.get("rebuilt_pe") or {}).get("retained") is False:
            report["rebuild_omitted"] = True
        if "integrity" in report:
            report["integrity"]["matched"] = sum(1 for _ in references(report))
        quality = report.get("reconstruction_quality") or {}
        if criteria := quality.get("criteria"):
            if (report.get("rebuilt_pe") or {}).get("retained") is False:
                criteria["rebuilt_file_matches"] = False
            if any(section.get("retained") is False for section in report.get("recovered_sections", ())):
                criteria["all_sections_match"] = False
            quality["score"] = sum(criteria.values())
        if relative == "report.json":
            report["transport_limited"] = True
            report["warnings"] = [f"Worker output limit: {len(left_out)} files were left out.", *(report.get("warnings") or [])]
        docs[relative] = report
    reports = {relative: compact(report) for relative, report in docs.items() if relative != "report.json"}
    for record, key in child_reports(docs["report.json"]):
        if key + "_sha256" in record:
            record[key + "_sha256"] = sha256(reports[record[key]]).hexdigest()
    reports["report.json"] = compact(docs["report.json"])
    for relative, report in docs.items():
        base = relative[:relative.rfind("/") + 1]
        summary = base + "summary.md"
        if summary in kept:
            reports[summary] = render_summary_markdown(report, lambda path: docs[base + path]).encode(
                "utf-8", "backslashreplace")
    index = {"format": "integrity-v1", "input": {"name": "Output folder"}, "artifacts": []}
    for relative in sorted({*kept, "report.json"}):
        if relative in reports:
            size, digest = len(reports[relative]), sha256(reports[relative]).hexdigest()
        else:
            if relative not in digests:
                digests[relative] = file_digest(output / relative)
            size, digest = files[relative], digests[relative]
        index["artifacts"].append({"path": relative, "size": size, "sha256": digest})
    reports["integrity.json"] = compact(index)
    return reports, sum(item["size"] for item in index["artifacts"]) + len(reports["integrity.json"])


def limited_result(bundle, output, files, input_name):
    """Send marked reports and the files that fit, the primary results first."""
    doc = json.loads((output / "report.json").read_text(encoding="utf-8"))
    layers = doc.get("layers") or []
    primary = [(doc.get(key) or {}).get("path")
               for key in ("final_result", "rebuilt_pe", "analysis_image", "section_map", "extraction")]
    nested = dict.fromkeys(layer["pe_report"] for layer in layers if layer.get("pe_report"))
    summaries = {path[:-len("report.json")] + "summary.md": path for path in nested}
    wanted = [path for path in dict.fromkeys(
        [*primary, *nested, "summary.md", *(layer.get("path") for layer in layers), *sorted(files)])
        if path in files and path not in ("report.json", "integrity.json")]
    digests, required, required_size = {}, [], 0
    # Reserve primary files against measured report and index sizes before spending space on other files.
    for relative in dict.fromkeys(primary):
        if relative in wanted and len(required) + 2 < MAX_FILES and required_size + files[relative] <= LIMIT:
            _, size = limited_reports(output, files, [*required, relative], nested, digests)
            if size <= LIMIT:
                required.append(relative)
                required_size += files[relative]
    room = LIMIT - len(compact(doc))
    kept, total = dict.fromkeys(required), required_size
    for relative in wanted:
        if relative in primary or len(kept) + 2 >= MAX_FILES:
            continue
        if relative in summaries and summaries[relative] not in kept:
            continue
        if total + files[relative] <= room:
            kept[relative] = None
            total += files[relative]

    while True:
        reports, size = limited_reports(output, files, kept, nested, digests)
        if size <= LIMIT:
            break
        if len(kept) == len(required):
            kept.clear()
            source = {key: value for key, value in (doc.get("input") or {}).items() if key in ("size", "sha256")}
            fallback = {"format": doc.get("format", "unknown"), "input": {"name": input_name, **source},
                        "status": "partial", "transport_limited": True,
                        "warnings": ["Worker output limit: full report and all artifacts omitted."]}
            reports, size = limited_reports(output, files, kept, nested, digests, fallback)
            if size > LIMIT:
                del fallback["input"]["name"]
                reports, _ = limited_reports(output, files, kept, nested, digests, fallback)
            break
        entries = json.loads(reports["integrity.json"])["artifacts"]
        costs = {item["path"]: item["size"] + len(compact(item)) + 1 for item in entries}
        while len(kept) > len(required) and size > LIMIT:
            relative, _ = kept.popitem()
            size -= costs[relative]
    for relative, data in reports.items():
        bundle.writestr(relative, data)
    for relative in sorted(set(kept) - reports.keys()):
        bundle.write(output / relative, relative)


def analyze(jobs, job_id, claimed, root):
    with claimed.open("rb") as stream:
        line = stream.readline(1024)  # A name of 240 bytes and a password of 256, each as %XX.
        name, _, password = line[:-1].decode("utf-8", "replace").partition("\t")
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
               "--unpack-only", "--recursive", "--results-only", "--backend-timeout", "45", "--time-limit", str(ANALYSIS_TIME),
               "--max-output", "110", "-o", str(output)]
    if password:
        secret = root / "password"
        secret.write_bytes(unquote_to_bytes(password) + b"\r\n")  # The command line takes off one line end.
        command += ["--password-file", str(secret)]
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
    files = {}
    for path in output.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            return INVALID, None
        if path.is_file():
            files[path.relative_to(output).as_posix()] = path.stat().st_size
    archive = jobs / "done" / f"{job_id}.zip.part"
    with ZipFile(archive, "w") as bundle:
        if sum(files.values()) > LIMIT or len(files) > MAX_FILES:
            limited_result(bundle, output, files, name)
        else:
            for relative in sorted(files):
                bundle.write(output / relative, relative)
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
