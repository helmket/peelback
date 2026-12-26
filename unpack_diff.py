"""Report diff mode: compare two unpacker reports or output directories across builds."""

from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path

from unpack_formats import FormatError
from unpack_triage import _code


def diff_bytes(old_path, new_path):
    """Compare at equal offsets, keeping memory and the JSON report bounded."""
    paths = (old_path, new_path)
    if not all(p.is_file() for p in paths):
        raise FormatError("--diff-bytes requires two regular files")
    digests = (sha256(), sha256())
    lengths = [0, 0]
    different = 0
    first = last = None
    with old_path.open("rb") as left, new_path.open("rb") as right:
        while True:
            a, b = left.read(1024 * 1024), right.read(1024 * 1024)
            if not a and not b:
                break
            if a != b:
                for i, (x, y) in enumerate(zip(a, b), lengths[0]):
                    if x != y:
                        different += 1
                        last = i
                        if first is None:
                            first = i
            for j, block in enumerate((a, b)):
                lengths[j] += len(block)
                digests[j].update(block)
    extra = abs(lengths[0] - lengths[1])
    if extra:
        if first is None:
            first = min(lengths)
        last = max(lengths) - 1
    return {
        "format": "byte-diff", "lengths": lengths, "compared": min(lengths),
        "different": different, "extra": extra, "first_difference": first,
        "last_difference": last, "identical": first is None,
        "files": [{"name": p.name, "size": size, "sha256": digest.hexdigest()}
                  for p, size, digest in zip(paths, lengths, digests)],
    }


def render_byte_diff(result):
    lines = ["# Peelback binary comparison", ""]
    for side, item in zip(("Old", "New"), result["files"]):
        lines.append(f"- {side} {_code(item['name'])} ({item['size']:,} bytes), SHA-256 `{item['sha256']}`")
    lines.extend(["", f"{result['different']:,} of {result['compared']:,} overlapping bytes differ.",
                  f"{result['extra']:,} trailing bytes have no counterpart."])
    if result["identical"]:
        lines.append("The files are identical.")
    else:
        lines.append(f"First difference at `{result['first_difference']:#x}`, "
                     f"last at `{result['last_difference']:#x}` (zero-based offsets).")
    return "\n".join(lines) + "\n"


def load_report(path):
    p = Path(path)
    if p.is_dir():
        p = p / "report.json"
    if not p.is_file():
        raise FormatError(f"Report file not found: {p}")
    if p.stat().st_size > 128 * 1024 * 1024:
        raise FormatError(f"Report exceeds 128 MiB: {p}")
    try:
        raw = p.read_bytes()
        data = json.loads(raw.decode("utf-8-sig"))
    except (OSError, ValueError, RecursionError) as exc:
        raise FormatError(f"Could not read JSON report {p}: {exc}") from exc
    if not (isinstance(data, dict) and isinstance(data.get("format"), str) and isinstance(data.get("input"), dict)):
        raise FormatError(f"Not a Peelback report: {p}")
    return data, p, sha256(raw).hexdigest()


@contextmanager
def _expected_fields():
    """The reports come from the user, so any field in them can hold any kind of value."""
    try:
        yield
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError, ValueError) as exc:
        raise FormatError(f"Cannot compare these reports, a field is missing or of the wrong kind: {exc!r}") from exc


def _set_diff(old_iter, new_iter):
    old_s = set(old_iter)
    new_s = set(new_iter)
    return {
        "added": sorted(new_s - old_s),
        "removed": sorted(old_s - new_s),
    }


def _driver_key(drv):
    fname = (drv.get("version_info") or {}).get("OriginalFilename") or drv.get("path") or "driver.sys"
    flag = (drv.get("known_byovd") or {}).get("family") or "unknown"
    return f"{fname} [{flag}] ({drv.get('sha256', '')[:12]})"


def _sections(report):
    counts, sections = {}, {}
    for item in report.get("section_entropies") or ():
        name = item["section"]
        counts[name] = counts.get(name, 0) + 1
        sections[name, counts[name]] = item
    return sections


def diff_reports(old_path, new_path):
    old_rep, old_file, old_hash = load_report(old_path)
    new_rep, new_file, new_hash = load_report(new_path)
    with _expected_fields():
        return _diff_reports(old_rep, old_file, old_hash, new_rep, new_file, new_hash)


def _diff_reports(old_rep, old_file, old_hash, new_rep, new_file, new_hash):
    old_in = old_rep.get("input") or {}
    new_in = new_rep.get("input") or {}

    old_secs, new_secs = _sections(old_rep), _sections(new_rep)

    def section_label(key):
        name, number = key
        return f"{name} #{number}" if (name, 2) in old_secs or (name, 2) in new_secs else name

    entropy_changes = []
    for key in sorted(old_secs.keys() & new_secs.keys()):
        old, new = old_secs[key], new_secs[key]
        delta = round(new["entropy"] - old["entropy"], 3)
        if abs(delta) >= 0.05 or old["raw_size"] != new["raw_size"]:
            entropy_changes.append({
                "section": section_label(key),
                "old_entropy": old["entropy"],
                "new_entropy": new["entropy"],
                "entropy_delta": delta,
                "old_raw_size": old["raw_size"],
                "new_raw_size": new["raw_size"],
            })

    old_iocs = old_rep.get("iocs") or {}
    new_iocs = new_rep.get("iocs") or {}
    ioc_diff = {}
    for key in ("urls", "ipv4", "devices", "registry", "pdbs"):
        d = _set_diff(old_iocs.get(key) or (), new_iocs.get(key) or ())
        if d["added"] or d["removed"]:
            ioc_diff[key] = d

    old_dn = old_rep.get("dotnet") or {}
    new_dn = new_rep.get("dotnet") or {}

    return {
        "format": "diff",
        "old": {
            "report": str(old_file),
            "report_sha256": old_hash,
            "name": old_in.get("name") or old_in.get("path"),
            "sha256": old_in.get("sha256"),
            "size": old_in.get("size"),
            "status": old_rep.get("status"),
        },
        "new": {
            "report": str(new_file),
            "report_sha256": new_hash,
            "name": new_in.get("name") or new_in.get("path"),
            "sha256": new_in.get("sha256"),
            "size": new_in.get("size"),
            "status": new_rep.get("status"),
        },
        "identical_sha256": bool(old_in.get("sha256") and old_in.get("sha256") == new_in.get("sha256")),
        "imphash_changed": old_rep.get("imphash") != new_rep.get("imphash"),
        "old_imphash": old_rep.get("imphash"),
        "new_imphash": new_rep.get("imphash"),
        "fingerprints": _set_diff(old_rep.get("fingerprints") or (), new_rep.get("fingerprints") or ()),
        "capabilities": _set_diff(
            *([item["can"] for area in rep.get("capabilities") or () for item in area.get("abilities", ())]
              for rep in (old_rep, new_rep)),
        ),
        "exports": _set_diff(
            (e["name"] for e in ((old_rep.get("exports") or {}).get("exports") or ())),
            (e["name"] for e in ((new_rep.get("exports") or {}).get("exports") or ())),
        ),
        "crypto_constants": _set_diff(
            (f"{c['algorithm']} ({c['section']})" for c in old_rep.get("crypto_constants") or ()),
            (f"{c['algorithm']} ({c['section']})" for c in new_rep.get("crypto_constants") or ()),
        ),
        "tls_callbacks": _set_diff(
            (hex(r) for r in old_rep.get("tls_callbacks") or ()),
            (hex(r) for r in new_rep.get("tls_callbacks") or ()),
        ),
        "sections": {
            "added": [section_label(key) for key in sorted(new_secs.keys() - old_secs.keys())],
            "removed": [section_label(key) for key in sorted(old_secs.keys() - new_secs.keys())],
            "changed": entropy_changes,
        },
        "drivers": _set_diff(
            (_driver_key(d) for d in old_rep.get("drivers") or ()),
            (_driver_key(d) for d in new_rep.get("drivers") or ()),
        ),
        "embedded_pe": _set_diff(
            (f"{e.get('kind')} ({e.get('sha256', '')[:12]})" for e in old_rep.get("embedded_pe") or ()),
            (f"{e.get('kind')} ({e.get('sha256', '')[:12]})" for e in new_rep.get("embedded_pe") or ()),
        ),
        "qml": _set_diff(
            (f"{q.get('path')} ({q.get('sha256', '')[:12]})" for q in old_rep.get("qml") or ()),
            (f"{q.get('path')} ({q.get('sha256', '')[:12]})" for q in new_rep.get("qml") or ()),
        ),
        "iocs": ioc_diff,
        "recovered_strings": _set_diff(
            (s["value"] for s in old_rep.get("recovered_strings") or ()),
            (s["value"] for s in new_rep.get("recovered_strings") or ()),
        ),
        "dotnet": {
            "pinvokes": _set_diff(old_dn.get("pinvokes") or (), new_dn.get("pinvokes") or ()),
            "assembly_refs": _set_diff(old_dn.get("assembly_refs") or (), new_dn.get("assembly_refs") or ()),
        },
        "yara_matches": _set_diff(
            (f"{m['rule']} @ {m['target']}" for m in old_rep.get("yara_matches") or ()),
            (f"{m['rule']} @ {m['target']}" for m in new_rep.get("yara_matches") or ()),
        ),
    }


def render_diff_markdown(diff):
    with _expected_fields():
        return _diff_markdown(diff)


def _diff_markdown(diff):
    lines = ["# Peelback Report Diff", ""]
    for label, item in (("Old", diff["old"]), ("New", diff["new"])):
        digest = (item.get("sha256") or "")[:16]
        size = item.get("size")
        details = ([f"{size:,} B"] if size is not None else []) + ([f"sha256={digest}"] if digest else [])
        details.append(f"status={item['status']}")
        lines.append(f"- **{label}:** {_code(item['name'])} ({', '.join(map(_code, details))})")
    identical = diff["identical_sha256"] if all(diff[side]["sha256"] for side in ("old", "new")) else "unavailable"
    lines.append(f"- **Identical SHA-256:** `{identical}`")
    if diff["imphash_changed"]:
        old_hash, new_hash = diff["old_imphash"] or "none", diff["new_imphash"] or "none"
        lines.append(f"- **Import hash:** {_code(old_hash)} to {_code(new_hash)}")

    def emit_list(title, d):
        if not d or (not d.get("added") and not d.get("removed")):
            return
        lines.extend(["", f"## {title}", ""])
        for item in d.get("added", ()):
            lines.append(f"- `+` {_code(item)}")
        for item in d.get("removed", ()):
            lines.append(f"- `-` {_code(item)}")

    emit_list("Fingerprints", diff["fingerprints"])
    emit_list("What the program can do", diff["capabilities"])
    emit_list("PE Exports", diff.get("exports"))
    emit_list("Crypto Constants (FindCrypt)", diff.get("crypto_constants"))
    emit_list("TLS Callbacks", diff.get("tls_callbacks"))
    emit_list("Kernel Drivers / BYOVD", diff["drivers"])
    emit_list("Embedded PEs", diff["embedded_pe"])
    emit_list("QML Resources", diff["qml"])
    emit_list("YARA Matches", diff["yara_matches"])

    sec = diff["sections"]
    if sec.get("added") or sec.get("removed") or sec.get("changed"):
        lines.extend(["", "## PE Section Changes", ""])
        for s in sec.get("added", ()):
            lines.append(f"- `+` section {_code(s)}")
        for s in sec.get("removed", ()):
            lines.append(f"- `-` section {_code(s)}")
        for ch in sec.get("changed", ()):
            lines.append(
                f"- `~` {_code(ch['section'])}: entropy `{ch['old_entropy']:.2f}` -> `{ch['new_entropy']:.2f}` "
                f"(`{ch['entropy_delta']:+.2f}`), raw_size `{ch['old_raw_size']:#x}` -> `{ch['new_raw_size']:#x}`"
            )

    if diff["iocs"]:
        lines.extend(["", "## IOC Changes", ""])
        for cat, d in diff["iocs"].items():
            for item in d.get("added", ()):
                lines.append(f"- `+` [{cat}] {_code(item)}")
            for item in d.get("removed", ()):
                lines.append(f"- `-` [{cat}] {_code(item)}")

    emit_list("Recovered Stack / XOR Strings", diff["recovered_strings"])
    emit_list(".NET P/Invokes", diff["dotnet"]["pinvokes"])
    emit_list(".NET AssemblyRefs", diff["dotnet"]["assembly_refs"])
    lines.append("")
    return "\n".join(lines)
