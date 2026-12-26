"""Optional YARA rule scanning adapter (supports yara-python and yara CLI with graceful fallback)."""

from pathlib import Path
import shutil
import subprocess
import tempfile

from unpack_formats import FormatError


MAX_YARA_TARGETS = 48
MAX_YARA_BYTES = 32 * 1024 * 1024


def collect_rule_files(explicit_path=None):
    if explicit_path is not None:
        p = Path(explicit_path)
        if not p.exists():
            raise FormatError(f"YARA rule path does not exist: {p}")
        if p.is_file():
            return [p]
        if p.is_dir():
            rules = sorted(
                f for f in p.rglob("*")
                if f.is_file() and f.suffix.lower() in (".yar", ".yara")
            )
            if not rules:
                raise FormatError(f"No .yar or .yara rule files found in {p}")
            return rules[:64]
        raise FormatError(f"Unsupported YARA rule path: {p}")

    default_dir = Path(__file__).resolve().parent / "rules"
    if default_dir.is_dir():
        return sorted(
            f for f in default_dir.rglob("*")
            if f.is_file() and f.suffix.lower() in (".yar", ".yara")
        )[:64]
    return []


def _scan_with_python(rule_files, targets):
    import yara  # type: ignore

    filepaths = {f"r{idx}_{p.stem}": str(p) for idx, p in enumerate(rule_files)}
    compiled = yara.compile(filepaths=filepaths)
    matches = []
    for label, blob in targets:
        for hit in compiled.match(data=bytes(blob), timeout=15):
            matches.append({
                "target": label,
                "rule": hit.rule,
                "tags": list(hit.tags),
                "namespace": hit.namespace,
            })
    return {
        "engine": "yara-python",
        "status": "completed",
        "rule_files": [p.name for p in rule_files],
        "matches": matches,
    }


def _scan_with_cli(yara_bin, rule_files, targets):
    matches = []
    with tempfile.TemporaryDirectory(prefix="unpack-yara-") as tmp_dir:
        tmp = Path(tmp_dir)
        staged = []
        for idx, (label, blob) in enumerate(targets):
            p = tmp / f"target-{idx:03d}.bin"
            p.write_bytes(bytes(blob))
            staged.append((label, p))
        for rule_path in rule_files:
            for label, target_path in staged:
                proc = subprocess.run(
                    [yara_bin, "-g", str(rule_path), str(target_path)],
                    capture_output=True, text=True, timeout=15, check=False,
                )
                if proc.returncode != 0:
                    raise FormatError(proc.stderr.strip() or f"YARA exited with status {proc.returncode}")
                for line in proc.stdout.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    parts = line.split(" ", 2)
                    rule_name = parts[0]
                    tags = []
                    if len(parts) >= 2 and parts[1].startswith("[") and parts[1].endswith("]"):
                        raw_tags = parts[1][1:-1].strip()
                        tags = [t for t in raw_tags.split(",") if t]
                    matches.append({
                        "target": label,
                        "rule": rule_name,
                        "tags": tags,
                        "namespace": rule_path.stem,
                    })
    return {
        "engine": "yara-cli",
        "status": "completed",
        "rule_files": [p.name for p in rule_files],
        "matches": matches,
    }


def scan_targets(targets, explicit_path=None):
    """Run YARA rules against (label, bytes) pairs if rules & engine are available."""
    rule_files = collect_rule_files(explicit_path)
    if not rule_files:
        return None
    eligible = [(name, blob) for name, blob in targets if len(blob) <= MAX_YARA_BYTES][:MAX_YARA_TARGETS]
    skipped = {"targets_skipped": len(targets) - len(eligible)} if len(eligible) < len(targets) else {}
    try:
        import yara  # noqa: F401
        has_py = True
    except ImportError:
        has_py = False

    if has_py:
        try:
            return {**_scan_with_python(rule_files, eligible), **skipped}
        except Exception as exc:
            return {
                "engine": "yara-python",
                "status": "failed",
                "rule_files": [p.name for p in rule_files],
                "error": str(exc),
                "matches": [],
            }

    yara_bin = shutil.which("yara")
    if yara_bin:
        try:
            return {**_scan_with_cli(yara_bin, rule_files, eligible), **skipped}
        except (FormatError, OSError, subprocess.SubprocessError) as exc:
            return {
                "engine": "yara-cli",
                "status": "failed",
                "rule_files": [p.name for p in rule_files],
                "error": str(exc),
                "matches": [],
            }

    return {
        "engine": "none",
        "status": "skipped",
        "rule_files": [p.name for p in rule_files],
        "reason": "Neither yara-python ('pip install yara-python') nor the yara CLI is installed",
        "matches": [],
    }
