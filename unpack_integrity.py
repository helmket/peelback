"""Checksums for saved outputs. No target code is loaded or executed."""

from hashlib import sha256
from importlib import metadata
import json
from pathlib import Path
import platform
import re
import stat

from unpack_formats import FormatError


def file_digest(path, offset=0, length=None):
    digest = sha256()
    with path.open("rb") as stream:
        stream.seek(offset)
        while length is None or length:
            chunk = stream.read(1024 * 1024 if length is None else min(length, 1024 * 1024))
            if not chunk:
                if length:
                    raise ValueError("unexpected end of file")
                break
            digest.update(chunk)
            if length is not None:
                length -= len(chunk)
    return digest.hexdigest()


def versions():
    result = {"python": platform.python_version(), "system": platform.system()}
    for name in ("unicorn", "yara-python", "pefile", "capstone"):
        try:
            result[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            result[name] = None
    return result


def write_index(root, settings=None, scripts=None, environment=None):
    artifacts = []
    for file in sorted(root.rglob("*")):
        if file.is_symlink():
            raise FormatError("Cannot index a symbolic link in the output")
        if file.is_file():
            artifacts.append({"path": file.relative_to(root).as_posix(),
                              "size": file.stat().st_size, "sha256": file_digest(file)})
    if scripts is None:
        scripts = {p.name: file_digest(p) for p in sorted(Path(__file__).parent.glob("unpack*.py"))}
    index = {"format": "integrity-v1", "input": {"name": "Output folder"},
             "versions": environment or versions(), "script_sha256": scripts, "settings": settings or {},
             "artifacts": artifacts}
    with (root / "integrity.json").open("x", encoding="utf-8") as out:
        json.dump(index, out, indent=2)
        out.write("\n")


def child_reports(report):
    """The records of programs and files inside that have a report of their own, with the key of its path."""
    for name, key in (("layers", "pe_report"), ("items", "report")):
        yield from ((record, key) for record in report.get(name, ()) if record.get(key))


def references(report):
    """Every file that a report says is there."""
    if report.get("format") == "integrity-v1":
        yield from report["artifacts"]
    else:
        yield from (item for item in _references(report) if item.get("retained") is not False)


def _references(report):
    for key in ("input", "analysis_image", "rebuilt_pe", "section_map", "final_result", "code_result"):
        item = report.get(key)
        if item and item.get("path") and (key != "input" or item.get("sha256")):
            yield item
    for key in ("recovered_sections", "layers", "embedded_pe", "gzip_resources", "qml", "drivers", "annotations"):
        for item in report.get(key, ()):
            if item.get("path") or key == "recovered_sections":
                yield item
    for item in (report.get("resources") or {}).get("rcdata", ()):
        if item.get("path"):
            yield item
    manifest = (report.get("resources") or {}).get("manifest") or {}
    if manifest.get("path") and manifest.get("sha256"):
        yield manifest
    for record, key in child_reports(report):
        if record.get(key + "_sha256"):
            yield {"path": record[key], "sha256": record[key + "_sha256"]}
    for layer in report.get("layers", ()):
        if (result := layer.get("result")) and result.get("path"):
            yield result
    overlay = (report.get("wrappers") or {}).get("overlay") or {}
    if overlay.get("path"):
        yield overlay
    for kind in ("asar", "pyinstaller"):
        for item in ((report.get("wrappers") or {}).get(kind) or {}).get("items", ()):
            if item.get("path") and item.get("sha256"):
                yield {**item, "path": f"wrappers/{kind}/{item['path']}"}
    managed = report.get("dotnet") or {}
    for key in ("costura_extracted", "inflated", "embedded_images"):
        for item in managed.get(key, ()):
            if item.get("path"):
                yield item
    for backend in report.get("backends", ()):
        for item in backend.get("artifacts", ()):
            if item.get("sha256") and (item.get("path") or item.get("name")):
                yield {**item, "path": item.get("path") or f"backends/{backend['backend']}/{item['name']}"}
        if backend.get("backend") == "unicorn":
            for item in backend.get("dumped_payloads", ()):
                if item.get("path") and item.get("sha256"):
                    yield {**item, "path": "backends/unicorn/" + item["path"]}
    if (report.get("network") or {}).get("sha256"):
        yield report["network"]


def check_file(root, item, seen):
    relative = item["path"].replace("\\", "/")
    parts = relative.split("/")
    if any(p in ("", ".", "..") or ":" in p for p in parts):
        raise ValueError("invalid relative path")
    path = root
    for part in parts:
        path /= part
        if stat.S_ISLNK(path.lstat().st_mode):
            raise ValueError("symbolic link in output folder")
    path = path.resolve(strict=True)
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError("not a file inside the output folder")
    expected = item["sha256"]
    if not isinstance(expected, str) or not re.fullmatch("[a-fA-F0-9]{64}", expected):
        raise ValueError("invalid SHA-256")
    actual = path.stat().st_size
    offset = item.get("file_offset", 0)
    size = item["size"] if "file_offset" in item else item.get("size", actual)
    if (type(offset) is not int or type(size) is not int or min(offset, size) < 0
            or offset + size > actual or ("file_offset" not in item and actual != size)):
        raise ValueError("size or section range mismatch")
    key = (path, offset, size)
    if key not in seen:
        seen[key] = file_digest(path, offset, size)
    if seen[key] != expected.lower():
        raise ValueError("SHA-256 mismatch")


class IntegrityError(Exception):
    """A staged artifact failed verification, including within a nested report."""


def assess_report(root, report):
    """Check original artifact references before taking the final folder snapshot."""
    seen = {}
    verified = set()
    matched = 0
    for item in references(report):
        try:
            check_file(root, item, seen)
            verified.add(id(item))
            matched += 1
        except (OSError, ValueError, KeyError, RuntimeError) as exc:
            raise IntegrityError(f"Integrity check failed for {item.get('path')}: {exc}") from exc
    report["integrity"] = {"matched": matched, "errors": []}
    sections = report.get("recovered_sections")
    if not (report.get("rebuilt_pe") or sections):
        return
    quality = report.setdefault("reconstruction_quality", {})
    criteria = {
        "rebuilt_file_matches": id(report.get("rebuilt_pe")) in verified,
        "all_sections_match": bool(sections) and not report.get("sections_without_file_data") and
                              all(id(section) in verified for section in sections),
        "complete_imports": quality.get("imports", {}).get("complete") is True,
        "relocation_test": quality.get("image_base", {}).get("relocation_round_trip_verified") is True,
        "windows_load_test": quality.get("normal_windows_loading_verified") is True,
    }
    quality.update(criteria=criteria, score=sum(criteria.values()), maximum=len(criteria))


def verify(target):
    target = target.resolve()
    if target.is_dir():
        index = target / "integrity.json"
        target = index if index.exists() or index.is_symlink() else target / "report.json"
        if target.is_symlink():
            raise FormatError("The verification report is a symbolic link")
    if not target.is_file() or target.stat().st_size > 128 * 1024 * 1024:
        raise FormatError("Expected a report or integrity index up to 128 MiB")
    errors, extra, seen = [], [], {}
    matched = 0
    try:
        report = json.loads(target.read_text(encoding="utf-8-sig"))
        for item in references(report):
            try:
                check_file(target.parent, item, seen)
            except (OSError, ValueError, KeyError, RuntimeError) as exc:
                errors.append({"path": item.get("path"), "error": str(exc)})
            else:
                matched += 1
        if report.get("format") == "integrity-v1":
            indexed = {item["path"] for item in report["artifacts"]}
            for path in target.parent.rglob("*"):
                relative = path.relative_to(target.parent).as_posix()
                if path != target and relative not in indexed and (path.is_symlink() or path.is_file()):
                    extra.append(relative)
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError) as exc:
        raise FormatError(f"Invalid verification report: {exc}") from exc
    if not matched and not errors:
        raise FormatError("No local artifact hashes to verify in this report")
    return {"report": target.name, "matched": matched, "errors": errors, "not_indexed": sorted(extra)}
