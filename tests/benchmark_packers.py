"""Measure rebuilt executables against their originals across the packed-PE dataset.

Reads <packer>_<name>.exe and <name>-original.exe pairs from a samples directory. For each pair it
reports the entry point, the share of original section bytes recovered, the import table and the resources.
It runs the CLI as the worker does and checks the program that the web app would offer.
A result is exact when the entry point is the same, all original regular and delay imports are there,
and at least 95% of each executable section matches. Resource matches are counted separately.
Samples are only read and emulated, never run.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from unpack import PE  # noqa: E402
from unpack_formats import FormatError  # noqa: E402
from unpack_triage import parse_delay_imports, parse_pe_imports, resource_items  # noqa: E402


def read_rva(data, pe, rva, size):
    out = bytearray(size)
    for s in pe.sections:
        start, end = max(rva, s.rva), min(rva + size, s.rva + s.raw_size)
        if start < end:
            offset = s.raw_offset + start - s.rva
            chunk = data[offset:offset + end - start]
            out[start - rva:start - rva + len(chunk)] = chunk
    return bytes(out)


def import_set(data, pe, parse=parse_pe_imports):
    found = parse(data, pe)
    return {(dll.lower(), str(name)) for dll, names in found.items() for name in names}


def resources(data, pe):
    return {(str(kind), str(name), str(language)): bytes(blob) for kind, name, language, blob in resource_items(data, pe)}


def matching(a, b):
    if a == b:
        return len(a)
    return sum(x == y for x, y in zip(a, b))


def measure(packed, original, timeout):
    row = {"sample": packed.name}
    with tempfile.TemporaryDirectory(prefix="peelback-bench-") as tmp:
        out = Path(tmp) / "out"
        env = {**os.environ, "PEELBACK_UNSAFE_HOST_CLI": "1"}
        try:
            run = subprocess.run([sys.executable, "-B", str(ROOT / "unpack.py"), str(packed), "-o", str(out),
                                  "--unpack-only", "--recursive", "--backend-timeout", str(timeout),
                                  "--time-limit", "85", "--max-output", "110"],
                                 cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout + 40)
        except subprocess.TimeoutExpired:
            return {**row, "result": "timeout"}
        if not (out / "report.json").is_file():
            return {**row, "result": "no-report", "error": run.stderr[-200:]}
        report = json.loads((out / "report.json").read_text())
        row["status"] = report["status"]
        backend = next((b for b in report.get("backends") or [] if b.get("backend") == "unicorn"), {})
        row["reason"] = backend.get("reason") or backend.get("error")
        row["unmodeled"] = backend.get("unimplemented_apis") or {}
        row["faults"] = {**(backend.get("model_errors") or {}), **{k: backend[k] for k in ("emulator_error",) if k in backend}}
        result = report.get("final_result") or report.get("rebuilt_pe") or report.get("extraction") or {}
        if not result.get("path"):
            return {**row, "result": "no-rebuild"}
        data, base = (out / result["path"]).read_bytes(), original.read_bytes()
    old = PE.parse(base)
    try:
        new = PE.parse(data)
    except FormatError as exc:
        return {**row, "result": "invalid-pe", "error": str(exc)}
    if (new.machine, new.is_dll) != (old.machine, old.is_dll):
        return {**row, "result": "wrong-pe-type"}
    row["oep"] = new.entry_rva == old.entry_rva
    row["oep_rva"], row["expected_rva"] = new.entry_rva, old.entry_rva
    row["sections"] = {}
    total = same = 0
    code = True
    for index, s in enumerate(old.sections):
        if s.name == ".reloc" or not s.raw_size:
            continue
        size = min(s.virtual_size or s.raw_size, s.raw_size)
        good = matching(base[s.raw_offset:s.raw_offset + size], read_rva(data, new, s.rva, size))
        row["sections"][f"{index} {s.name}"] = round(100 * good / size, 2)
        code = code and (not s.flags & 0x20000000 or good >= 0.95 * size)
        total, same = total + size, same + good
    row["bytes"] = round(100 * same / max(total, 1), 2)
    # Packers move resources around, so compare what the program would find instead of the section.
    before, after = resources(base, old), resources(data, new)
    row["resources"] = [sum(after.get(key) == blob for key, blob in before.items()), len(before)]
    row["lost_resources"] = [f"{kind}/{name} {len(before[kind, name])} {len(after.get((kind, name), b''))}"
                             for kind, name in before if after.get((kind, name)) != before[kind, name]][:4]
    want, have = import_set(base, old), import_set(data, new)
    row["imports"] = [len(want & have), len(want), len(have - want)]
    row["missing_imports"] = sorted(map(list, want - have))[:8]
    row["extra_imports"] = sorted(map(list, have - want))[:8]
    delay_want, delay_have = import_set(base, old, parse_delay_imports), import_set(data, new, parse_delay_imports)
    row["delay_imports"] = [len(delay_want & delay_have), len(delay_want), len(delay_have - delay_want)]
    row["missing_delay_imports"] = sorted(map(list, delay_want - delay_have))[:8]
    exact = row["oep"] and code and want <= have and delay_want <= delay_have
    row["result"] = "exact" if exact else "entry-only" if row["oep"] else "wrong-entry"
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path)
    parser.add_argument("--only", help="comma-separated filename prefixes")
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    parser.add_argument("--json", type=Path, help="write the full rows here")
    args = parser.parse_args()
    only = tuple(args.only.split(",")) if args.only else None
    pairs = []
    for packed in sorted(args.samples.glob("*_*.exe")):
        original = args.samples / (packed.stem.rsplit("_", 1)[1] + "-original.exe")
        if original.is_file() and (not only or packed.name.startswith(only)):
            pairs.append((packed, original))
    with ThreadPoolExecutor(args.jobs) as pool:
        rows = list(pool.map(lambda pair: measure(*pair, args.timeout), pairs))
    for row in rows:
        imports = row.get("imports")
        print(f"{row['sample']:32s} {row['result']:12s} {row.get('status') or '':18s} "
              f"bytes {row.get('bytes', 0):6.2f}%  "
              f"imports {f'{imports[0]}/{imports[1]} +{imports[2]}' if imports else '-'}  "
              f"resources {'/'.join(map(str, row.get('resources') or '-'))}")
    counts = {}
    for row in rows:
        counts[row["result"]] = counts.get(row["result"], 0) + 1
    print(f"{len(rows)} samples: " + ", ".join(f"{v} {k}" for k, v in sorted(counts.items())))
    faults = {name: text for row in rows for name, text in row.get("faults", {}).items()}
    for name, text in sorted(faults.items()):
        print(f"emulator fault in {name}: {text}")
    if args.json:
        args.json.write_text(json.dumps(rows, indent=1))


if __name__ == "__main__":
    main()
