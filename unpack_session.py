"""Peelback run provenance. Saved paths are never opened on replay."""

from hashlib import sha256
import importlib
import json
from pathlib import Path
import sys

from unpack_formats import FormatError
import unpack_integrity as integrity


ROOT = Path(__file__).resolve().parent
VERSION = "1.0.0"
SCHEMA = "peelback-session/1"
# Only non-path options may come from a saved run. Reparse them with the CLI
# parser so choices, numeric bounds and conflict checks apply on every replay.
FLAGS = ("recursive", "no_backends", "unpack_only")
VALUES = ("format", "max_depth", "backend_timeout", "backend_memory", "dump_layout",
          "decode_xor", "lift_va", "novmp_base", "vmpunpack_oep", "time_limit", "max_output")
ADDED = {"time_limit", "max_output"}  # Absent from sessions saved by earlier versions.
REPEATED = ("xor_key", "backend", "novmp_rva", "novmp_section")
EXTERNAL = ("dump", "yara", "password_file", "upx", "libarchive", "mergen", "novmp",
            "vmpunpack", "vmpunpack_output", "sys32", "ilspy")


def dependency_status():
    installed = integrity.versions()
    checks = {}
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = line.partition("#")[0].strip()
        if not line:
            continue
        name, expected = line.split("==")
        actual = installed.get(name)
        item = {"expected": expected, "installed": actual, "ok": actual == expected}
        try:
            importlib.import_module({"yara-python": "yara"}.get(name, name))
        except (ImportError, OSError) as exc:
            item.update(ok=False, error=str(exc))
        checks[name] = item
    return {"peelback": VERSION, "python": installed["python"], "packages": checks}


def options(opts):
    return {key: getattr(opts, key) for key in FLAGS + VALUES + REPEATED}


def arguments(settings):
    known = set(FLAGS + VALUES + REPEATED)
    if not isinstance(settings, dict) or not known - ADDED <= set(settings) <= known:
        raise FormatError("Invalid session options")
    args = []
    for key in FLAGS + VALUES + REPEATED:
        value = settings.get(key)
        flag = "--" + key.replace("_", "-")
        if key in FLAGS:
            if type(value) is not bool:
                raise FormatError(f"Invalid session flag {flag}")
            if value:
                args.append(flag)
        elif value is not None:
            values = value if key in REPEATED else [value]
            if not isinstance(values, list) or any(type(v) not in (str, int) for v in values):
                raise FormatError(f"Invalid session value for {flag}")
            args.extend(f"{flag}={v}" for v in values)
    return args


def external_inputs(opts):
    result = {}
    for key in EXTERNAL:
        path = getattr(opts, key)
        if path is None:
            continue
        # Neither the password path nor a password hash belongs in a shareable snapshot.
        if key == "password_file":
            result[key] = "required"
        elif path.is_file():
            result[key] = integrity.file_digest(path)
        elif key == "yara" and path.is_dir():
            result[key] = {p.relative_to(path).as_posix(): integrity.file_digest(p)
                           for p in sorted(path.rglob("*"))
                           if p.is_file() and p.suffix.lower() in (".yar", ".yara")}
        elif key == "vmpunpack_output" and path.is_dir():
            result[key] = {p.name: integrity.file_digest(p) for pattern in ("unpacked.bin", "unpacked.meta", "*.unpacked.exe", "iocs.txt")
                           for p in sorted(path.glob(pattern)) if p.is_file()}
        elif key == "sys32" and path.is_dir():  # Thousands of files, so their names and sizes have to do.
            names = sorted(f"{p.name.lower()} {p.stat().st_size}" for p in path.glob("*") if p.suffix.lower() == ".dll")
            result[key] = sha256("\n".join(names).encode("utf-8", "surrogatepass")).hexdigest()
        else:
            result[key] = "directory" if path.is_dir() else "missing"
    return result


def sources():
    # Only project sources, never a sample, local configuration or an arbitrary script found next to the user's input.
    names = (*sorted(path.name for path in ROOT.glob("unpack*.py")), "requirements.txt", "data/winapi-x86.json.gz",
             "rules/anti_debug_crypto.yar", "rules/byovd.yar", "rules/packers.yar")
    return {name: (ROOT / name).read_bytes() for name in names}


def fingerprints(files):
    return {name: sha256(data).hexdigest() for name, data in files.items()}


def load(path, parser, opts):
    if path.is_dir():
        path = path / "session.json"
    if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
        raise FormatError("Expected a session.json up to 4 MiB")
    try:
        session = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as exc:
        raise FormatError(f"Invalid session JSON: {exc}") from exc
    if not isinstance(session, dict) or session.get("schema") != SCHEMA:
        raise FormatError("Unknown Peelback session schema")
    defaults = options(parser.parse_args([]))
    if options(opts) != defaults:
        raise FormatError("Replay uses saved analysis settings. Supply only input, output and external paths.")
    if session.get("sources") != fingerprints(sources()):
        print("Warning: Peelback has changed since the saved session, so results can differ", file=sys.stderr)
    current = {"peelback": VERSION, **integrity.versions()}
    if session.get("versions") != current:
        print("Warning: runtime versions differ from the saved session", file=sys.stderr)
    expected, current = session.get("external"), external_inputs(opts)
    for key in ("vmpunpack_output", "sys32"):
        if isinstance(expected, dict) and expected.get(key) == "directory" and current.get(key) not in (None, "missing"):
            print(f"Warning: the saved session did not record the contents of --{key.replace('_', '-')}", file=sys.stderr)
            current[key] = "directory"
    if expected != current:
        raise FormatError("External inputs differ. Supply the same file and tool options as the saved run.")
    saved = parser.parse_args(arguments(session.get("options")))
    if options(saved) != {**defaults, **session["options"]}:
        raise FormatError("Invalid saved analysis settings")
    vars(opts).update(options(saved))
    return session


def check_inputs(session, mode, inputs):
    if session is not None and (session.get("mode") != mode or session.get("inputs") != inputs):
        raise FormatError("Input names or SHA-256 hashes differ from the saved session")


def command_template(mode, settings, external):
    args = ["python", "unpack.py"]
    if mode in ("diff", "diff-bytes"):
        args.extend(["--" + mode, "<old>", "<new>"])
    else:
        args.append("<input>")
    args.extend(arguments(settings))
    for key in external:
        args.extend(["--" + key.replace("_", "-"), f"<{key}>"])
    return args + ["-o", "<output>"]


def publish(stage, opts, settings, mode, inputs, replay):
    """Snapshot and verify the staged tree before exposing the destination."""
    check_inputs(replay, mode, inputs)
    hashes = fingerprints(sources())
    environment = {"peelback": VERSION, **integrity.versions()}
    if not opts.results_only:
        session = {"schema": SCHEMA, "mode": mode, "inputs": inputs, "options": options(opts),
                   "external": external_inputs(opts), "versions": environment, "sources": hashes}
        session["command_template"] = command_template(mode, session["options"], session["external"])
        (stage / "session.json").write_text(json.dumps(session, indent=2) + "\n", encoding="utf-8")
    integrity.write_index(stage, settings, hashes, environment)
    result = integrity.verify(stage)
    if result["errors"]:
        first = result["errors"][0]
        raise FormatError(f"Integrity check failed for {first['path']}: {first['error']}")
    if opts.output.exists() or opts.output.is_symlink():
        raise FormatError("Output directory already exists")
    stage.rename(opts.output)
    print(f"Verified {result['matched']} output files", file=sys.stderr)
