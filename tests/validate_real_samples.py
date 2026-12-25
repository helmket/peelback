"""Run the unpacker against locally downloaded, paired real PE samples.

The script intentionally fails until every listed pair has a verified entry.
Sample binaries are not distributed with this repository.
"""

import os
import argparse
import http.client
import io
from urllib.parse import quote, urlsplit
import zipfile
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from unpack import PE  # noqa: E402
# Developer validation of known benign sample pairs runs the internal CLI on the host.
os.environ["PEELBACK_UNSAFE_HOST_CLI"] = "1"


# family, packed filename, packed SHA-256, original filename
SAMPLES = (
    ("ASPack", "aspack_AccessEnum.exe", "32f4d855b5005bf76a57973d3757ec88eb2443b158b0df40ecd540fc11791f34", "AccessEnum-original.exe"),
    ("MPRESS", "mpress_AccessEnum.exe", "cfbc9e21c22a2a7dd1c32b878c27ab6717d80f18194ff8fa6566f1365b17b2d0", "AccessEnum-original.exe"),
    ("MPRESS", "mpress_Autologon.exe", "db68f669ab20ff07703a7f48a9ac15faf24f3d37991d842b14caf05a98740cce", "Autologon-original.exe"),
    ("PECompact", "pecompact_AccessEnum.exe", "0f3dcd7de819326ce46f25988fe6e74850bf527a265a3cf26d96652fff9c1de0", "AccessEnum-original.exe"),
    ("PECompact", "pecompact_Autologon.exe", "4354fd329995dbfe1a2a2381eda9d459215a505253d6f763a8d9c750a1578ed7", "Autologon-original.exe"),
    ("Petite", "petite_AccessEnum.exe", "e57db6fded2a4ff64039fb40ed6449e7514938527f3b3597052a0784215b3882", "AccessEnum-original.exe"),
    ("Petite", "petite_7z.exe", "b2179e39f4a9201a0cf56d8695da19226cab1c433b8fd2bfe40b5a58295a75a2", "7z-original.exe"),
    ("UPack", "winupack_ADExplorer.exe", "d9bc272d96ec01fb02f07c6bbf176e82c9675ed617a5aac268dfbdc89697443f", "ADExplorer-original.exe"),
    ("UPack", "winupack_Cacheset.exe", "4838bd59b1d771c814216d7b7032634251f02ff4ffcc5105d1feca44e78ca676", "Cacheset-original.exe"),
    ("UPack", "winupack_Autologon.exe", "e3bfcb52a9c63e594af9277faa2d835da801357c1a82422fb6ebe1e802f81463", "Autologon-original.exe"),
    ("Enigma Protector", "test64-protected.exe", "77487241fdca6652e44f8d91191a6c6a3d460492027591bd2e7c294fb6a69cc8", "test64-original.exe"),
)

ORIGINAL_HASHES = {
    "7z-original.exe": "7654647fb2c29fdcd87cc336438932cbc2aa4507b8a9697e75714a13e63ab514",
    "ADExplorer-original.exe": "bb45d8ffe245c361c04cca44d0df6e6bd7596cabd70070ffe0d9f519e3b620ea",
    "AccessEnum-original.exe": "a4cc61f6c7ed716e4622e12b75f05ea17e79a45f0d8bd6855c340a30ec882b47",
    "Autologon-original.exe": "324c64d24818a0be63a43a8df678b88dca4f8959841f91f4875cc6ed0e93f549",
    "Cacheset-original.exe": "86ccaefa38445954555385ceb21d206b98175791d5f0895b0efabf0d4e40a675",
    "test64-original.exe": "6202bbba937390618feb14446ee720bfc48534bb8694776f5b00908ccae3dde1",
}


def entry_bytes(data):
    pe = PE.parse(data)
    offset = pe.file_offset(pe.entry_rva, 32)
    if offset is None:
        raise ValueError("entry point has no file bytes")
    return pe.entry_rva, data[offset:offset + 32]


def run_endpoint(endpoint, packed_path, destination):
    """Send the sample to a running Peelback deployment and unpack its ZIP for checking."""
    url = urlsplit(endpoint)
    client = http.client.HTTPConnection(url.netloc, timeout=200)
    origin = f"{url.scheme}://{url.netloc}"
    try:
        client.request("POST", "/api/unpack", body=packed_path.read_bytes(), headers={
            "Origin": origin, "Content-Type": "application/octet-stream",
            "X-Peelback-File": quote(packed_path.name)})
        response = client.getresponse()
        body = response.read()
    finally:
        client.close()
    if response.status != 200:
        return f"endpoint returned {response.status}: {body[:120]!r}"
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        archive.extractall(destination)
    return None


def validate_one(family, name, digest, original_name, samples_dir, output_dir, timeout, endpoint=None):
    packed_path = samples_dir / name
    original_path = samples_dir / original_name
    if not packed_path.is_file() or not original_path.is_file():
        return f"FAIL {family:17s} {name}: missing packed or original file"
    packed = packed_path.read_bytes()
    if sha256(packed).hexdigest() != digest:
        return f"FAIL {family:17s} {name}: packed SHA-256 differs from manifest"
    original = original_path.read_bytes()
    if sha256(original).hexdigest() != ORIGINAL_HASHES[original_name]:
        return f"FAIL {family:17s} {name}: original SHA-256 differs from manifest"
    expected_rva, expected_code = entry_bytes(original)
    run_dir = Path(tempfile.mkdtemp(prefix=packed_path.stem + "-", dir=output_dir))
    destination = run_dir / "unpacked"
    if endpoint:
        error = run_endpoint(endpoint, packed_path, destination)
        if error:
            return f"FAIL {family:17s} {name}: {error}"
    else:
        try:
            subprocess.run(
                [sys.executable, "-B", str(ROOT / "unpack.py"), str(packed_path),
                 "-o", str(destination), "--backend-timeout", str(timeout)],
                cwd=ROOT, capture_output=True, text=True, timeout=timeout + 30,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return f"FAIL {family:17s} {name}: unpack command timed out"
    report_path = destination / "report.json"
    if not report_path.is_file():
        return f"FAIL {family:17s} {name}: no report.json"
    report = json.loads(report_path.read_text())
    image = report.get("analysis_image") or {}
    if image.get("origin") != "unicorn":
        return f"FAIL {family:17s} {name}: no Unicorn image, status {report.get('status')}"
    actual_rva = image.get("entry_rva")
    rebuilt_path = destination / "images" / "rebuilt.exe"
    if not rebuilt_path.is_file():
        return f"FAIL {family:17s} {name}: no rebuilt PE"
    try:
        rebuilt_rva, actual_code = entry_bytes(rebuilt_path.read_bytes())
    except Exception as exc:
        return f"FAIL {family:17s} {name}: invalid rebuilt entry, {exc}"
    if (actual_rva, rebuilt_rva, actual_code) != (expected_rva, expected_rva, expected_code):
        return (f"FAIL {family:17s} {name}: entry mismatch, expected {expected_rva:#x}, "
                f"reported {actual_rva}, rebuilt {rebuilt_rva:#x}, "
                f"bytes match {actual_code == expected_code}")
    return f"PASS {family:17s} {name}: OEP {expected_rva:#x}, 32 entry bytes match"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples_dir", type=Path, help="directory containing manifest filenames")
    parser.add_argument("output_dir", type=Path, help="directory for unpacker evidence")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--endpoint", help="validate through a running deployment, e.g. http://localhost:8275")
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    results = [validate_one(*sample, args.samples_dir, args.output_dir, args.timeout, args.endpoint)
               for sample in SAMPLES]
    print("\n".join(results))
    print(f"{sum(item.startswith('PASS') for item in results)}/{len(results)} real pairs validated")
    return 0 if all(item.startswith("PASS") for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
