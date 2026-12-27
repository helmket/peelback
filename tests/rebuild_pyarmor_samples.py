"""Check Peelback against scripts that the official PyArmor protected just now.

Install the PyArmor trial in a virtualenv outside the repository and run this with that virtualenv's Python. Pass a scratch
directory outside the repository, too. It protects its own small scripts with each option, opens them with Peelback and
compares every function with what this Python compiles from the source. The protected files are temporary, and nothing of
them is run.
"""

import argparse
import dis
from importlib.metadata import version
import marshal
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
import tempfile
import types


ROOT = Path(__file__).resolve().parent.parent
SAMPLES = {
    "hello.py": "print('hello')\n",
    "request.py": "from urllib.request import urlopen\nprint(urlopen('https://example.org').status)\n",
    "loop.py": "class Counter:\n    def bump(self, n):\n        return n + 1\nfor i in range(3):\n    print(Counter().bump(i))\n",
    "calls.py": """def pick(name, *more):
    return {'print': print, 'len': len}[name]
def use(text):
    pick('print')(pick('len')(text) + 1, f'{text!r}', sep=str(len(text)))
    return [pick][0]('len')(text.upper().split(' ')[0])
print(use('a b'), pick('len')('abc'))
""",
    "flow.py": """import contextlib
def early(n):
    if n > 3:
        return 'big'
    for i in range(n):
        if i == 2:
            break
    else:
        return None
    return i
def guarded(path):
    try:
        with open(path) as handle:
            return handle.read()
    except FileNotFoundError as error:
        print(error)
        raise
    except (OSError, ValueError):
        return ''
    finally:
        print('done')
def nested(a, *rest, key=1, **more):
    total = a
    def inner(b):
        nonlocal total
        total += b
        return lambda c: c + total
    while total < 10:
        total += key
        if more:
            continue
    print(early(a), inner(a), early)
    return inner(1)(2), [x for x in rest if x], {k: v for k, v in more.items()}
""",
    "yields.py": """import asyncio
def count(n):
    while n:
        got = yield n
        n -= 1
    yield from range(3)
    return 'end'
async def fetch(delay):
    async with asyncio.Lock():
        await asyncio.sleep(delay)
    async for item in stream():
        print(f'{item!r:>10} {delay:.2f}')
    return [x async for x in stream()]
async def stream():
    try:
        yield 1
    finally:
        await asyncio.sleep(0)
""",
}
CASES = {
    "default": (), "obf-code 0": ("--obf-code", "0"), "obf-code 2": ("--obf-code", "2"), "obf-module 0": ("--obf-module", "0"),
    "no-wrap": ("--no-wrap",), "mix-str": ("--mix-str",), "assert-call": ("--assert-call",), "assert-import": ("--assert-import",),
    "private": ("--private",), "restrict": ("--restrict",), "enable-jit": ("--enable", "jit"), "expired": ("-e", "2099-01-01"),
    "outer key": ("--outer",), "bare asserts": ("--obf-code", "0", "--no-wrap", "--assert-call"),
}


def functions(code):
    yield code
    for value in code.co_consts:
        if isinstance(value, types.CodeType):
            yield from functions(value)


def meaning(code):
    """What a function does: each instruction with the value it uses, where it goes on and what catches its exceptions.

    The names of local variables are gone, so they count by place. The compiler sometimes copies the end of a function to where
    Peelback leaves a jump to it, so instructions are listed in the order that they are reached. A NOP does nothing.
    """
    rows = {item.offset: item for item in dis.get_instructions(code)}
    offsets = sorted(rows)
    after = dict(zip(offsets, offsets[1:]))
    caught = {}
    for entry in getattr(dis.Bytecode(code), "exception_entries", ()):
        for offset in offsets:
            if entry.start <= offset < entry.end:
                caught[offset] = entry.target, entry.depth, entry.lasti

    def real(offset):
        while offset in rows and rows[offset].opname in ("NOP", "JUMP_FORWARD"):
            offset = rows[offset].argval if rows[offset].opname == "JUMP_FORWARD" else after.get(offset)
        return offset

    jumps = {*dis.hasjrel, *dis.hasjabs}
    number, listed, waiting = {}, [], [real(offsets[0])]
    while waiting:
        offset = waiting.pop()
        while offset is not None and offset not in number:
            item = rows[offset]
            number[offset] = len(number)
            listed.append(offset)
            for target in (real(item.argval) if item.opcode in jumps else None, real(caught[offset][0]) if offset in caught else None):
                if target is not None:
                    waiting.insert(0, target)
            ends = item.opname.startswith(("RETURN_VALUE", "RETURN_CONST", "RAISE_", "RERAISE", "JUMP_"))
            offset = None if ends else real(after.get(offset))
    found = []
    for offset in listed:
        item, value = rows[offset], rows[offset].argval
        if isinstance(value, types.CodeType):
            value = "code " + value.co_name
        elif item.opcode in jumps:
            value = "to", number[real(value)]
        elif item.opcode in dis.haslocal or item.opcode in dis.hasfree:
            value = item.arg
        target = caught.get(offset)
        found.append((item.opname, repr(value), target and (number[real(target[0])], *target[1:])))
    return code.co_name, code.co_argcount, code.co_kwonlyargcount, code.co_flags, found


def compare(source, opened):
    """How many functions came back exactly, and how many there are."""
    wanted = [meaning(code) for code in functions(compile(source, "x.py", "exec"))]
    found = [meaning(code) for code in functions(marshal.loads(opened[16:]))]
    wrong = [f"{a[0]}: {next(((x, y) for x, y in zip(a[4], b[4]) if x != y), (len(a[4]), len(b[4], ), a[:4], b[:4]))}"
             for a, b in zip(wanted, found) if a != b]
    return len(wanted) - len(wrong) if len(found) == len(wanted) else 0, len(wanted), wrong


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("--case", action="append", choices=CASES, help="only this set of options, can be given again")
    args = parser.parse_args()
    scratch = args.scratch.resolve()
    if scratch == ROOT or ROOT in scratch.parents or sys.prefix == sys.base_prefix:
        parser.error("Use a scratch directory and virtualenv outside the repository.")
    pyarmor = Path(sysconfig.get_path("scripts"), "pyarmor.exe" if os.name == "nt" else "pyarmor")
    release = version("pyarmor")
    sys.path.insert(0, str(ROOT))
    from unpack_pyarmor import runtime_file, runtime_key, runtime_name
    from unpack_source import read

    print(f"PyArmor {release}, Python {sys.version.split()[0]}")
    failed = False
    for case in ["default"] if release.startswith("7.") else args.case or CASES:
        with tempfile.TemporaryDirectory(prefix="pyarmor-", dir=scratch) as work:
            folder = Path(work)
            for name, source in SAMPLES.items():
                (folder / name).write_text(source, encoding="utf-8")
            command = ["obfuscate", "--exact", "--output"] if release.startswith("7.") else ["gen", *CASES[case], "-O"]
            made = subprocess.run([str(pyarmor), *command, "protected", *SAMPLES], cwd=folder, timeout=90, capture_output=True, text=True,
                                  env={**os.environ, "PYARMOR_HOME": str(folder / "pyarmor-home"), "TMPDIR": work, "TMP": work, "TEMP": work})
            if made.returncode:
                print(f"  {case:14} PyArmor refused: {(made.stderr or made.stdout).strip().splitlines()[-1][:120]}")
                continue
            protected = folder / "protected"
            runtimes = {path.relative_to(protected).as_posix(): path.read_bytes() for path in protected.rglob("*")
                        if path.is_file() and runtime_name(path.name)}
            runtimes = {path: data for path, data in runtimes.items() if runtime_file(path, data)}
            context = {"pyarmor_runtimes": list(runtimes), "pyarmor_keys": [runtime_key(data) for data in runtimes.values()]}
            exact = total = seen = 0
            notes, wrong = [], []
            for name, source in SAMPLES.items():
                found = read((protected / name).read_bytes(), "python", name, context=context)
                seen += any(note.startswith("PyArmor wrapper found") for note in found.notes)
                notes += found.notes[1:]
                layer = next((item["data"] for item in found.layers if item["name"] == "unprotected.pyc"), None)
                good, count, bad = compare(source, layer) if layer else (0, len(list(functions(compile(source, name, "exec")))), [])
                exact, total, wrong = exact + good, total + count, wrong + bad
            print(f"  {case:14} recognized {seen}/{len(SAMPLES)}, functions exact {exact}/{total}")
            if exact != total:
                for line in dict.fromkeys(notes + wrong):
                    print("      " + line[:300])
            failed |= seen != len(SAMPLES) or exact != total and not release.startswith("7.")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
