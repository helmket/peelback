import base64
from contextlib import redirect_stderr
import gzip
from hashlib import sha256
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

from types import SimpleNamespace

from unpack import LayerWalker, Output, PE, automatic_mergen, automatic_vmp, worker_backend_choices
from unpack_backends import invoke
from unpack_formats import BUNDLE_SIGNATURE, FormatError
from unpack_integrity import assess_report
from unpack_triage import render_summary_markdown
from unpack_win32io import Win32IO
# These tests run the internal CLI on the host with synthetic fixtures only.
os.environ["PEELBACK_UNSAFE_HOST_CLI"] = "1"

ROOT = Path(__file__).resolve().parents[1]


def pe_fixture(section_name=b".text"):
    """Build a minimal x64 PE with one function that returns a constant."""
    file = bytearray(0x400)
    file[:2] = b"MZ"
    struct.pack_into("<I", file, 0x3C, 0x80)
    file[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", file, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", file, 0x98, 0x20B)
    struct.pack_into("<II", file, 0xA8, 0x1000, 0x1000)
    struct.pack_into("<QII", file, 0xB0, 0x140000000, 0x1000, 0x200)
    struct.pack_into("<II", file, 0xD0, 0x2000, 0x200)
    struct.pack_into("<H", file, 0xDC, 3)
    struct.pack_into("<I", file, 0x104, 16)
    struct.pack_into("<8sIIIIIIHHI", file, 0x188, section_name, 0x200, 0x1000, 0x200,
                     0x200, 0, 0, 0, 0, 0x60000020)
    file[0x200:0x206] = bytes.fromhex("b82a000000c3")
    return file


def asar(tree, contents=b""):
    header = tree if isinstance(tree, bytes) else json.dumps(tree).encode()
    header = struct.pack("<I", len(header)) + header + bytes(-len(header) % 4)
    return struct.pack("<III", 4, len(header) + 4, len(header)) + header + contents


def pyinstaller(files):
    contents, table = b"", b""
    for name, data in files:
        packed = zlib.compress(data)
        table += struct.pack(">iIIIbb", 19 + len(name), len(contents), len(packed), len(data), 1, ord("s")) + name + b"\0"
        contents += packed
    return (contents + table + b"MEI\x0c\x0b\x0a\x0b\x0e" +
            struct.pack(">iiii", len(contents + table) + 88, len(contents), len(table), 311) + b"python311.dll".ljust(64, b"\0"))


def vmp_fixture(directory, source):
    directory.mkdir()
    mapped = bytearray(0x2000)
    mapped[:0x200] = source[:0x200]
    mapped[0x1000:0x1200] = source[0x200:0x400]
    (directory / "unpacked.bin").write_bytes(mapped)
    struct.pack_into("<I", mapped, 0x19C, 0x1000)
    (directory / "fixture.unpacked.exe").write_bytes(mapped)
    (directory / "unpacked.meta").write_text(
        "base=0x140000000\nsize_of_image=0x2000\nentry_rva=0x1000\noep_rva=0x1000\n",
        encoding="ascii",
    )
    (directory / "iocs.txt").write_text(f"# sha256: {sha256(source).hexdigest()}\n", encoding="ascii")


def packed_renamed_vmp_fixture():
    """Build a minimal x64 PE with a zero-raw .text, renamed .text1 entry, and VMProtect marker."""
    file = bytearray(0x600)
    file[:2] = b"MZ"
    struct.pack_into("<I", file, 0x3C, 0x80)
    file[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", file, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", file, 0x98, 0x20B)
    struct.pack_into("<II", file, 0xA8, 0x2000, 0x1000)
    struct.pack_into("<QII", file, 0xB0, 0x140000000, 0x1000, 0x200)
    struct.pack_into("<II", file, 0xD0, 0x3000, 0x200)
    struct.pack_into("<H", file, 0xDC, 3)
    struct.pack_into("<I", file, 0x104, 16)
    struct.pack_into("<8sIIIIIIHHI", file, 0x188, b".text\0\0\0", 0x1000, 0x1000, 0,
                     0, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", file, 0x1B0, b".text1\0\0", 0x200, 0x2000, 0x400,
                     0x200, 0, 0, 0, 0, 0x60000020)
    file[0x200:0x206] = bytes.fromhex("b82a000000c3")
    file[0x220:0x22E] = b"VMProtectBegin"
    return file


class CliTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="unpacker test ")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "fixture with spaces.exe"
        self.source.write_bytes(pe_fixture())

    def run_unpack(self, source, name, *flags, code=0):
        output = self.root / name
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "unpack.py"), str(source), "-o", str(output), *map(str, flags)],
            text=True, capture_output=True, timeout=90,
        )
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return output, json.loads((output / "report.json").read_text(encoding="utf-8"))

    def test_omitted_files_do_not_pass_rebuild_checks(self):
        report = {"recovered_sections": [{"retained": False}], "rebuilt_pe": {"retained": False}}
        assess_report(self.root, report)
        self.assertEqual(report["reconstruction_quality"]["score"], 0)

    def test_restart_uses_winning_overlay_for_rebuild_and_report(self):
        from unpack import EmulationTime, recover_pe

        original = bytes(pe_fixture())
        data = original + b"OLD_CONFIG"
        mapped = original[:0x200].ljust(0x1000, b"\0") + original[0x200:].ljust(0x1000, b"\0")
        opts = SimpleNamespace(backend=["unicorn"], no_backends=False, unpack_only=True, vmpunpack_output=None,
                               dump=None, sys32=None, backend_timeout=5, xor_key=[], yara=None, results_only=False)
        with patch("unpack.unpack_child.run_unicorn", return_value=(mapped, original, 0x1000, [], {
                "source_overlay": b"NEW_CONFIG", "oep_reason": "fixture"})):
            report = recover_pe(data, self.source, opts, Output(self.root, 1 << 20, 100), EmulationTime(5, False))
        self.assertEqual((self.root / report["rebuilt_pe"]["path"]).read_bytes(), original + b"NEW_CONFIG")
        self.assertEqual((self.root / report["wrappers"]["overlay"]["path"]).read_bytes(), b"NEW_CONFIG")
        json.dumps(report)

    def test_duplicate_uses_selected_launch_and_original_analysis(self):
        reason = "The unpacked program did not fit in the output limit"
        walker = LayerWalker(self.root, SimpleNamespace(max_output=1, time_limit=10, recursive=True, max_depth=4), None)
        walker.layers.append(dict(id=0, parent=None, depth=0, format="pe", status="payload-extracted", executable=True,
                                  sha256="loader"))
        with patch.object(walker, "analyze_pe"):
            program = bytes(pe_fixture())
            first = walker.visit(program, "released.exe", 0, 1, run="released")
            first.update(status="extracted", reason=reason, depth_limit=True, still_packed=True)
            other = walker.visit(bytes(pe_fixture(b".other")), "other.exe", 0, 1, run="started")
            second = walker.visit(program, "started.exe", 0, 1, run="started", origin="written to started.exe")
            walker.visit(program, "started-again.exe", 0, 1, run="started")
        self.assertEqual(walker.final_result()["layer"], other["id"])
        other["run"] = "released"
        final = walker.final_result()
        self.assertEqual((final["layer"], final["analysis_layer"], final["path"], final["reason"]),
                         (second["id"], first["id"], first["path"], reason))
        self.assertTrue(final["depth_limit"])
        self.assertTrue(final["still_packed"])
        self.assertNotIn("uncertain", final)
        self.assertEqual((first["run"], second["run"], second["name"]), ("released", "started", "started.exe"))

    def test_nested_archive(self):
        archive = self.root / "nested.zip"
        with zipfile.ZipFile(archive, "w") as zip_file:
            zip_file.writestr("other/notes.txt.gz", gzip.compress(b"fixture text"))
        output, report = self.run_unpack(archive, "archive result")
        self.assertEqual([layer["format"] for layer in report["layers"]], ["zip", "gzip", "unknown"])
        self.assertEqual((output / report["layers"][-1]["path"]).read_bytes(), b"fixture text")
        archive.write_bytes(b"preamble\n" + archive.read_bytes())
        _, report = self.run_unpack(archive, "with prefix")
        self.assertEqual(report["format"], "zip")

    def test_shallower_archive_copy_reopens_a_depth_limited_descendant(self):
        def packed(name, data):
            target = BytesIO()
            with zipfile.ZipFile(target, "w") as archive:
                archive.writestr(name, data)
            return target.getvalue()

        repeated = packed("content.gz", gzip.compress(b"keep me"))
        with zipfile.ZipFile(self.source, "w") as archive:
            archive.writestr("deep.zip", packed("intermediate.zip", packed("archive.zip", repeated)))
            archive.writestr("shallow.zip", packed("archive.zip", repeated))
        output, report = self.run_unpack(self.source, "shallower", "--max-depth", 4)
        decoded, = [layer for layer in report["layers"] if layer["name"] == "decoded.bin"]
        self.assertEqual(decoded["depth"], 4)
        self.assertEqual((output / decoded["path"]).read_bytes(), b"keep me")

    def test_blocked_archive_and_self_extractor(self):
        damaged = b"7z\xbc\xaf\x27\x1c\0\4" + bytes(24)
        self.source.write_bytes(damaged)
        _, report = self.run_unpack(self.source, "blocked", code=1)
        self.assertEqual(report["status"], "blocked")
        self.source.write_bytes(pe_fixture() + damaged)
        _, report = self.run_unpack(self.source, "sfx", "--recursive", "--no-backends")
        self.assertEqual((report["status"], report["layers"][1]["status"]), ("partial", "blocked"))

    def test_archive_overlay_selects_the_only_program_among_data_files(self):
        archive = self.root / "contents.zip"
        program = bytes(pe_fixture(b".program"))
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zip_file:
            zip_file.writestr("readme.txt", "fixture text")
            zip_file.writestr("program.exe", program)
        self.source.write_bytes(bytes(pe_fixture()) + archive.read_bytes())
        output, report = self.run_unpack(self.source, "overlay program", "--recursive", "--no-backends")
        self.assertEqual((output / report["final_result"]["path"]).read_bytes(), program)

    def test_programs_in_containers_around_and_behind_programs_are_found(self):
        def archive_of(**files):
            stream = BytesIO()
            with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
                for name, data in files.items():
                    archive.writestr(name.replace("_", "."), data)
            return stream.getvalue()

        host, program, other = bytes(pe_fixture()), bytes(pe_fixture(b".program")), bytes(pe_fixture(b".other"))
        tape = BytesIO()
        with tarfile.open(fileobj=tape, mode="w") as archive:
            info = tarfile.TarInfo("MZtools.exe")
            info.size = len(program)
            archive.addfile(info, BytesIO(program))
        inner, big = archive_of(app_exe=program), program + bytes(1 << 20)
        flags = "--recursive", "--no-backends"
        for name, data, expected, note, options in (
                ("compressed archive behind a program", archive_of(host_exe=host + gzip.compress(tape.getvalue())), program, None, ()),
                ("program behind an archive", archive_of(readme_txt=b"text") + program, program, None, ()),
                ("archive between settings and a program", b"settings" + archive_of(readme_txt=b"text") + program, program, None, ()),
                ("archive in PyInstaller", host + pyinstaller([(b"base_library.zip", archive_of(os_pyc=b"1")), (b"pkg.zip", inner)]),
                 program, None, ()),
                ("TAR that begins like a program", gzip.compress(tarfile.TarInfo("MZtools.txt").tobuf() + bytes(1024)), None, None, ()),
                ("nested archives in PyInstaller", host + pyinstaller([(b"zones.gz", gzip.compress(b"text")), (b"pkg.gz", gzip.compress(
                    archive_of(tools_zip=archive_of(app_bin=program))))]), program, None, ()),
                ("two programs in PyInstaller", host + pyinstaller([(b"first.exe", other), (b"pkg.zip", inner)]),
                 None, "holds 2 programs", ()),
                ("loss beside the program", archive_of(small_exe=other, more_zip=archive_of(big_exe=big)),
                 other, "may not be the final", ("--max-output", "1")),
                ("stream that does not fit", archive_of(small_exe=other, big_gz=gzip.compress(big)),
                 other, "may not be the final", ("--max-output", "1")),
                ("one program in two archives", host + pyinstaller([(b"one.zip", inner), (b"two.zip", archive_of(copy_exe=program))]),
                 program, None, ()),
                ("TAR and ZIP that begin like something else", host + pyinstaller([
                    (b"first.exe", other), (b"a.bin", tape.getvalue()), (b"b.bin", b"settings" + inner)]), None, "holds 2 programs", ()),
                ("damaged stream in PyInstaller", host + pyinstaller([(b"first.zip", archive_of(small_exe=other)),
                                                                      (b"big.gz", gzip.compress(program)[:-9])]),
                 other, "may not be the final", ()),
                ("damaged stream beside the program", archive_of(small_exe=other, big_gz=gzip.compress(program)[:-9]),
                 other, "may not be the final", ()),
                ("loss in PyInstaller", host + pyinstaller([(b"one.zip", archive_of(small_exe=other)), (b"two.zip", archive_of(big_exe=big))]),
                 other, "may not be the final", ("--max-output", "1")),
                ("depth beside the program", archive_of(small_exe=other, more_zip=archive_of(big_exe=program)),
                 other, "may not be the final", ("--max-depth", "1"))):
            with self.subTest(name=name):
                self.source.write_bytes(data)
                output, report = self.run_unpack(self.source, name, *flags, *options)
                final = report.get("final_result")
                self.assertEqual(final and (output / final["path"]).read_bytes(), expected)
                self.assertRegex(report.get("final_result_note") or "", note or "^$")
        self.source.write_bytes(host + b"prefix" + b"".join(bytes(pe_fixture(b".s%d" % number)) for number in range(17)))
        _, report = self.run_unpack(self.source, "many", *flags)
        self.assertEqual(len(report["layers"]), 17)
        self.assertIn("reached a limit", " ".join(report["warnings"]))

    def test_nested_archive_program_sees_its_sibling_in_either_member_order(self):
        members = [("app/setup.exe", bytes(pe_fixture())), ("app/input.dat", b"payload")]
        for index, ordered in enumerate((members, members[::-1])):
            archive = self.root / f"input-{index}.zip"
            with zipfile.ZipFile(archive, "w") as stream:
                for name, data in ordered:
                    stream.writestr(name, data)
            walker = LayerWalker(self.root / f"out-{index}", SimpleNamespace(max_output=1, time_limit=10, recursive=True,
                                                                             max_depth=2, libarchive=None), None)
            with patch.object(walker, "analyze_pe") as analyze:
                walker.visit(archive.read_bytes(), archive.name)
            start = analyze.call_args.args[-1]
            guest = Win32IO(None, 8, start, 0, {})
            self.assertEqual(guest.created("input.dat")["data"], b"payload")
            self.assertTrue(guest.cwd.endswith(r"\app"))

    def test_no_container_is_opened_long_after_the_time_limit(self):
        walker = LayerWalker(self.root / "late", SimpleNamespace(max_output=1, time_limit=-60, recursive=True, max_depth=2, libarchive=None), None)
        walker.visit(gzip.compress(bytes(pe_fixture())), "late.gz")
        report = walker.report()
        self.assertEqual((len(report["layers"]), report["status"]), (1, "extracted"))
        self.assertIn("time or output limit", report["warnings"][0])
        self.assertIn("may be missing", report["final_result_note"])

    def test_summary_explains_which_layer_had_competing_launches(self):
        layers = [dict(id=i, parent=None if i == 0 else i - 1, format="pe", status="inspected", size=1,
                       path=f"layers/{name}", name=name) for i, name in enumerate(("root.exe", "loader.exe", "final.dll"))]
        layers[-1]["launch_uncertain"] = True
        final = dict(layer=2, path=layers[2]["path"], dll=True, uncertain=True, uncertain_layer=1, uncertain_run="started")
        report = {"format": "pe", "layers": layers, "final_result": final}
        summary = render_summary_markdown(report)
        self.assertIn("**DLL:** `layers/final.dll`", summary)
        self.assertIn("`loader.exe` started more than one program. Peelback followed the one it started first.", summary)
        self.assertIn("may be started by the loader", summary)
        self.assertIn("Peelback could not tell whether it does", summary)
        final["uncertain_run"] = "scheduled"
        self.assertIn("`loader.exe` set more than one program to run later", render_summary_markdown(report))
        del final["uncertain_run"]
        self.assertIn("`loader.exe` released more than one program", render_summary_markdown(report))
        self.assertIn("It was left out.", render_summary_markdown({**report, "final_result_note": "It was left out."}))

    def test_a_member_that_does_not_fit_costs_neither_the_later_ones_nor_the_note(self):
        program = bytes(pe_fixture())
        archive = self.root / "contents.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zip_file:
            zip_file.writestr("notes.txt", bytes(700 * 1024))
            zip_file.writestr("payload.exe", program.ljust(2 * 1024 * 1024, b"\0"))
            zip_file.writestr("helper.exe", program)
            zip_file.writestr("readme.txt", b"later and small")
        output, report = self.run_unpack(archive, "over", "--recursive", "--max-output", "1")
        saved = [layer["name"] for layer in report["layers"][1:]]
        self.assertEqual(saved, ["helper.exe", "notes.txt", "readme.txt"])
        self.assertEqual(report["final_result"]["layer"], 1)
        self.assertIn("left out", report["final_result_note"])
        # A program goes before other files when not both fit.
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zip_file:
            zip_file.writestr("notes.txt", bytes(700 * 1024))
            zip_file.writestr("payload.exe", program.ljust(500 * 1024, b"\0"))
        _, report = self.run_unpack(archive, "first", "--recursive", "--max-output", "1")
        self.assertEqual([layer["name"] for layer in report["layers"][1:]], ["payload.exe"])

    def test_names_from_the_file_never_cost_the_report(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Output(Path(folder), 1000, 4)
            saved = [output.save("qml/rva-00001000.qml", text) for text in (b"first", b"second")]
            self.assertEqual([item["path"] for item in saved], ["qml/rva-00001000.qml", "qml/rva-00001000-2.qml"])
        archive = self.root / "contents.zip"
        with zipfile.ZipFile(archive, "w") as zip_file:
            zip_file.writestr("bad.exe", bytes(pe_fixture()))
            zip_file.writestr("readme.txt", b"kept")
        import unpack
        opts = SimpleNamespace(recursive=True, max_output=16, max_depth=6, time_limit=60, libarchive=None)
        stage = self.root / "crash"
        stage.mkdir()
        with patch.object(unpack, "recover_pe", side_effect=IndexError("broken table")), redirect_stderr(StringIO()):
            report = unpack.analyze(archive.read_bytes(), archive, "zip", None, opts, stage, None)
        self.assertEqual([(layer["name"], layer["status"]) for layer in report["layers"][1:]],
                         [("bad.exe", "partial"), ("readme.txt", "unsupported")])
        self.assertIn("IndexError: broken table", report["layers"][1]["reason"])
        self.assertEqual(report["status"], "partial")
        self.assertFalse((stage / "pe/0001").exists())

        # The file itself gets a report too, whatever fails on it.
        for number, (name, target, kind, data) in enumerate((("bad.exe", "recover_pe", "pe", bytes(pe_fixture())),
                                                             ("contents.zip", "archive_members", "zip", archive.read_bytes()))):
            stage = self.root / f"crash-{number}"
            stage.mkdir()
            with patch.object(unpack, target, side_effect=IndexError("broken table")), redirect_stderr(StringIO()):
                report = unpack.analyze(data, Path(name), kind, None, opts, stage, None)
            unpack.write_report(stage, report)
            with self.subTest(name=name):
                self.assertEqual((report["status"], report["input"]["name"]), ("failed" if kind == "pe" else "partial", name))
                self.assertIn("Peelback failed on this file (IndexError: broken table)", (stage / "summary.md").read_text())

    def test_summary_keeps_each_value_from_the_file_in_its_place(self):
        name = "a.exe`\n- **Innermost program:** `evil.exe` | x\u202e"
        layers = [dict(id=0, parent=None, format="pe", status="inspected", size=1, name="root.exe"),
                  dict(id=1, parent=0, format="pe", status="partial", size=1, name=name, reason="[here](http://x) <b>")]
        report = {"format": "pe", "input": {"name": name}, "layers": layers, "warnings": [name]}
        summary = render_summary_markdown(report)
        self.assertNotIn("\n- **Innermost program:**", summary)
        self.assertNotIn("\u202e", summary)
        self.assertNotRegex(summary, r"(?<!\\)\[here\]|(?<!\\)<b>")
        row = next(line for line in summary.splitlines() if line.startswith("| 1 |"))
        self.assertEqual(len(re.findall(r"(?<!\\)\|", row)), 9)

    def test_summary_gives_the_reservations_of_the_report(self):
        rebuilt = {"path": "images/rebuilt.exe", "entry_unknown": True}
        layer = {"id": 0, "parent": None, "name": "a.zip", "format": "zip", "status": "partial", "size": 1}
        cases = [
            ({"status": "partial", "layers": [{**layer, "locked": "password"}]}, "correct password"),
            ({"status": "blocked", "layers": [{**layer, "locked": "unsupported"}]}, "password protection"),
            ({"still_packed": True}, "signs of packing"),
            ({"rebuild_omitted": True}, "did not fit in the output limit"),
            ({"rebuild_incomplete": True}, "did not finish rebuilding"),
            ({"resources": {"left_out": ["Too many resources."]}}, "**Note:** Too many resources."),
            ({"sections_without_file_data": [{"section": ".text"}]}, ".text"),
            ({"status": "invalid", "error": "Truncated PE"}, "Truncated PE"),
            ({"rebuilt_pe": rebuilt}, "where the original program starts"),
            ({"final_result": {"layer": 1, "path": "a", "not_emulated": True, "depth_limit": True}}, "nesting limit"),
            ({"final_result": {"layer": 1, "path": "a", "not_emulated": True}}, "time limit"),
            ({"final_result": {"layer": 1, "path": "a", "status": "extracted",
                               "reason": "The unpacked program did not fit in the output limit"}}, "rebuild did not fit"),
        ]
        for extra, words in cases:
            with self.subTest(extra=extra):
                self.assertIn(words, render_summary_markdown({"format": "pe", **extra}))
        self.assertNotIn("**Note:**", render_summary_markdown({"format": "pe", "status": "inspected", "backends": [
            {"backend": "unicorn", "status": "completed", "arch": "x64", "ended": "exit", "exit_code": 0}]}))

    def test_nested_emulation_time_limit_reports_static_analysis(self):
        archive = self.root / "contents.zip"
        program = bytes(pe_fixture())
        with zipfile.ZipFile(archive, "w") as zip_file:
            zip_file.writestr("program.exe", program)
        output, report = self.run_unpack(archive, "static only", "--unpack-only", "--recursive", "--time-limit", "3")
        final = report["final_result"]
        self.assertEqual(final["status"], "partial")
        self.assertTrue(final["not_emulated"])
        self.assertEqual((output / final["path"]).read_bytes(), program)

    def test_exhausted_probe_budget_reports_static_analysis(self):
        from unpack import MAX_PROBING

        program = bytes(pe_fixture())
        opts = SimpleNamespace(max_output=8, time_limit=60, recursive=True, max_depth=4, libarchive=None,
                               backend=[], no_backends=False, unpack_only=True, vmpunpack_output=None,
                               dump=None, sys32=None, backend_timeout=5, xor_key=[], yara=None, results_only=False)
        walker = LayerWalker(self.root, opts, None)
        walker.clock.probed(MAX_PROBING)
        archive = self.root / "probe.zip"
        with zipfile.ZipFile(archive, "w") as stream:
            stream.writestr("tool.exe", program)
        with patch("unpack.unpack_child.run_unicorn") as emulate:
            walker.visit(archive.read_bytes(), archive.name)
        emulate.assert_not_called()
        final = walker.final_result()
        self.assertEqual((final["status"], final.get("not_emulated")), ("partial", True))
        self.assertIn("emulation time limit", render_summary_markdown(walker.report()))

    def test_archive_stops_at_the_output_limit(self):
        archive = self.root / "large.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zip_file:
            for index in range(4):
                zip_file.writestr(f"{index}.bin", bytes([index]) * 700_000)
        output, report = self.run_unpack(archive, "limited", "--recursive", "--max-output", 1)
        self.assertEqual((report["status"], len(report["layers"]), "final_result" in report), ("partial", 2, False))
        self.assertLess(sum(path.stat().st_size for path in (output / "layers").iterdir()), 1 << 20)

    def test_a_program_behind_many_files_is_kept(self):
        archive = self.root / "many.zip"
        program = bytes(pe_fixture())
        with zipfile.ZipFile(archive, "w") as zip_file:
            for index in range(300):
                zip_file.writestr(f"{index}.txt", str(index))
            zip_file.writestr("program.exe", program)
        output, report = self.run_unpack(archive, "many", "--recursive")
        self.assertEqual((report["status"], len(report["layers"])), ("partial", 256))
        self.assertEqual((output / report["final_result"]["path"]).read_bytes(), program)

    def test_nested_archive_cannot_take_its_sibling_program_slot(self):
        docs = self.root / "docs.zip"
        with zipfile.ZipFile(docs, "w") as archive:
            for index in range(254):
                archive.writestr(f"{index}.txt", str(index))
        program = bytes(pe_fixture())
        source = self.root / "outer.zip"
        with zipfile.ZipFile(source, "w") as archive:
            archive.write(docs, "docs.zip")
            archive.writestr("tool.exe", program)
        output, report = self.run_unpack(source, "nested limit", "--recursive", "--no-backends")
        self.assertEqual(len(report["layers"]), 256)
        self.assertEqual((output / report["final_result"]["path"]).read_bytes(), program)

    def test_nested_archive_leaves_room_for_a_later_sibling(self):
        nested = BytesIO()
        with zipfile.ZipFile(nested, "w") as archive:
            archive.writestr("inner1.txt", "one")
            archive.writestr("inner2.txt", "two")
        with zipfile.ZipFile(self.source, "w") as archive:
            archive.writestr("inner.zip", nested.getvalue())
            archive.writestr("readme.txt", "sibling")
        opts = SimpleNamespace(max_output=1, time_limit=10, recursive=False, max_depth=3, libarchive=None)
        walker = LayerWalker(self.root / "out", opts, None)
        with patch("unpack.MAX_LAYER_FILES", 4):
            walker.visit(self.source.read_bytes(), self.source.name)
        self.assertIn("readme.txt", {layer["name"] for layer in walker.layers})

    def test_archive_can_save_an_empty_member_after_the_byte_limit(self):
        with zipfile.ZipFile(self.source, "w") as archive:
            archive.writestr("empty.txt", b"")
        opts = SimpleNamespace(max_output=1, time_limit=10, recursive=False, max_depth=3, libarchive=None)
        walker = LayerWalker(self.root / "out", opts, None)
        walker.output_left = 0
        walker.visit(self.source.read_bytes(), self.source.name)
        self.assertEqual(walker.layers[0]["status"], "decoded")
        self.assertEqual((walker.stage / walker.layers[1]["path"]).read_bytes(), b"")

    def test_xor_zero_still_analyzes_the_result_in_its_own_format(self):
        _, report = self.run_unpack(self.source, "xor zero", "--decode-xor", 0, "--no-backends")
        outer, inner = report["layers"]
        self.assertEqual((outer["format"], inner["format"]), ("xor", "pe"))
        self.assertEqual(outer["sha256"], inner["sha256"])
        self.assertIn("pe_report", inner)

    def test_saved_member_does_not_replace_analysis_of_the_same_bytes(self):
        nested = BytesIO()
        with zipfile.ZipFile(nested, "w") as archive:
            archive.writestr("readme.txt", "inner file")
        opts = SimpleNamespace(max_output=1, time_limit=10, recursive=False, max_depth=3, libarchive=None)
        walker = LayerWalker(self.root / "out", opts, None)
        walker.visit(b"root contents", "root.bin")
        member = walker.visit(nested.getvalue(), "data.zip", 0, 1, member_only=True)
        copy = walker.visit(nested.getvalue(), "open.zip", 0, 1)
        self.assertEqual((member["status"], copy["status"]), ("extracted", "decoded"))
        self.assertEqual(member["path"], copy["path"])
        self.assertEqual(walker.layers[-1]["name"], "readme.txt")

    def test_archive_program_name_keeps_its_extension(self):
        archive = self.root / "names.zip"
        with zipfile.ZipFile(archive, "w") as stream:
            stream.writestr("a" * 99 + ".exe", pe_fixture())
        _, report = self.run_unpack(archive, "long name", "--recursive", "--no-backends")
        self.assertEqual(Path(report["final_result"]["path"]).suffix, ".exe")

    def test_automatic_hex_decoding(self):
        payload = gzip.compress(b"hex wrapped payload").hex().encode("ascii")
        wrapped = self.root / "payload.txt"
        wrapped.write_bytes(payload)
        output, report = self.run_unpack(wrapped, "hex result")
        self.assertEqual([layer["format"] for layer in report["layers"]], ["hex", "gzip", "unknown"])
        self.assertEqual((output / report["layers"][-1]["path"]).read_bytes(), b"hex wrapped payload")

    def test_stale_certificate_directory_in_packed_pe(self):
        sample = pe_fixture()
        struct.pack_into("<II", sample, 0x128, 0x100000, 0x200)
        self.assertEqual(PE.parse(sample).certificate_size, 0)
        source = self.root / "stale_cert.exe"
        source.write_bytes(sample)
        _, report = self.run_unpack(source, "stale_cert", "--no-backends")
        self.assertEqual(report["status"], "inspected")

    def test_overlapping_sections_keep_distinct_embedded_files(self):
        from tests.test_recovery import CODE, DATA, build_pe

        first, second = bytes(pe_fixture(b".first")), bytes(pe_fixture(b".second"))
        self.source.write_bytes(build_pe([(b".text", 0x1000, b"\xc3", CODE), (b".one", 0x2000, first, DATA),
                                         (b".two", 0x2000, second, DATA)]))
        _, report = self.run_unpack(self.source, "overlapping sections", "--no-backends")
        self.assertEqual([(item["rva"], item["source_offset"]) for item in report["embedded_pe"]],
                         [(0x2000, 0x600), (0x2000, 0xA00)])

    def test_x86_import_names_in_dos_header(self):
        from unpack_unicorn_ext import _parse_import_dlls_32
        sample = bytearray(0x400)
        sample[:2] = b"MZ"
        sample[2:14] = b"KERNEL32.DLL"
        sample[0x10:0x1C] = b"LoadLibraryA"
        sample[0x20:0x2E] = b"GetProcAddress"
        struct.pack_into("<I", sample, 0x3C, 0x80)
        sample[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", sample, 0x84, 0x14C, 1, 0, 0, 0, 0xE0, 0x102)
        struct.pack_into("<H", sample, 0x98, 0x10B)
        struct.pack_into("<I", sample, 0xA8, 0x1000)
        struct.pack_into("<III", sample, 0xB4, 0x400000, 0x1000, 0x200)
        struct.pack_into("<II", sample, 0xD0, 0x2000, 0x200)
        struct.pack_into("<I", sample, 0xF4, 16)
        struct.pack_into("<II", sample, 0x100, 0x1100, 20)
        struct.pack_into("<8sIIIIIIHHI", sample, 0x178, b".text\0\0\0", 0x200,
                         0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<IIIII", sample, 0x300, 0, 0, 0, 2, 0x1140)
        struct.pack_into("<III", sample, 0x340, 0xE, 0x1E, 0)
        pe = PE.parse(sample)
        self.assertEqual(pe.file_offset(2, 12), 2)
        self.assertEqual(_parse_import_dlls_32(sample, pe)["kernel32.dll"]["funcs"],
                         ["LoadLibraryA", "GetProcAddress"])

    def test_automatic_renamed_packed_vmprotect(self):
        renamed = self.root / "renamed_vmp.exe"
        renamed.write_bytes(packed_renamed_vmp_fixture())
        _, report = self.run_unpack(renamed, "renamed_vmp")
        self.assertEqual(report["backend_mode"], "auto")
        self.assertEqual(report["status"], "partial")
        by_name = {item["backend"]: item for item in report["backends"]}
        self.assertIn("vmpunpack", by_name)
        self.assertIn("novmp", by_name)
        self.assertNotIn("mergen", by_name)

    def test_asar_standalone_and_overlay(self):
        payload = b"console.log('hello asar');\n"
        archive = asar({"files": {"app": {"files": {"main.js": {"size": len(payload), "offset": "0"}}}}}, payload)
        asar_file = self.root / "app.asar"
        asar_file.write_bytes(archive)
        out, report = self.run_unpack(asar_file, "asar_out")
        self.assertEqual(report["format"], "asar")
        self.assertTrue((out / "summary.md").is_file())
        self.assertTrue(any(l["name"] == "app/main.js" for l in report["layers"]))

        pe_with_asar = self.root / "with_asar.exe"
        pe_with_asar.write_bytes(pe_fixture() + archive)
        out2, rep2 = self.run_unpack(pe_with_asar, "pe_asar_out", "--no-backends")
        self.assertEqual(rep2["wrappers"]["asar"]["extracted_count"], 1)
        self.assertEqual((out2 / "wrappers" / "asar" / "app" / "main.js").read_bytes(), payload)

    def test_wrappers_skip_overflow_and_keep_programs_first(self):
        for size, program_size in ((920_000, 1024), (600_000, 400_000)):
            asset = bytes(size)
            program = bytes(pe_fixture(b".tool")).ljust(program_size, b"\0")
            names = {"asset.bin": {"size": len(asset), "offset": "0"},
                     "notes.txt": {"size": 1, "offset": str(size)},
                     "tool.exe": {"size": len(program), "offset": str(size + 1)},
                     "later.txt": {"size": 1, "offset": str(size + 1 + len(program))}}
            files = list(zip(map(str.encode, names), (asset, b"n", program, b"l")))
            for kind, blob in (("asar", asar({"files": names}, b"".join(data for _, data in files))),
                               ("pyinstaller", pyinstaller(files))):
                with self.subTest(kind=kind, size=size):
                    self.source.write_bytes(pe_fixture() + blob)
                    out, report = self.run_unpack(self.source, f"{kind}-{size}", "--no-backends", "--max-output", 1)
                    self.assertEqual(report["status"], "partial")
                    wrapper = report["wrappers"][kind]
                    self.assertTrue(wrapper["limit_reached"])
                    self.assertEqual({item["name"]: (out / "wrappers" / kind / item["path"]).read_bytes()
                                      for item in wrapper["items"]}, {"notes.txt": b"n", "tool.exe": program, "later.txt": b"l"})

    def test_pyinstaller_overlay_extraction(self):
        script = b"print('from pyinstaller')\n"
        archive = pyinstaller([(b"main.py", script)])
        pe_pyi = self.root / "pyi_sample.exe"
        pe_pyi.write_bytes(pe_fixture() + archive)
        out, report = self.run_unpack(pe_pyi, "pyi_out", "--no-backends")
        self.assertEqual(report["wrappers"]["pyinstaller"]["extracted_count"], 1)
        self.assertEqual((out / "wrappers" / "pyinstaller" / "main.py").read_bytes(), script)
        # Without room for both, the extracted files matter more than another copy of the appended data.
        pe_pyi.write_bytes(pe_fixture() + os.urandom(1 << 20) + archive)
        out, report = self.run_unpack(pe_pyi, "pyi_limited", "--no-backends", "--recursive", "--max-output", 1)
        self.assertEqual((out / "wrappers" / "pyinstaller" / "main.py").read_bytes(), script)
        self.assertFalse((out / "overlay").exists())
        self.assertIn("output limit", " ".join(report["warnings"]))

    def test_archive_members_never_cost_the_report(self):
        names = [b"a", b"a/b", b"a?b", b"a*b", b"A?B", b"con.txt", b"..", b"x/" * 200 + b"y", b"\xed\xa0\x80"]
        bundle = self.root / "names.exe"
        bundle.write_bytes(pe_fixture() + pyinstaller([(name, b"file %d" % i) for i, name in enumerate(names)]))
        out, report = self.run_unpack(bundle, "names", "--no-backends")
        saved = [out / "wrappers" / "pyinstaller" / item["path"] for item in report["wrappers"]["pyinstaller"]["items"]]
        self.assertEqual([path.read_bytes() for path in saved], [b"file %d" % i for i in range(len(names))])

        bundle.write_bytes(pe_fixture() + pyinstaller([(b"%d" % i, b"") for i in range(600)]))
        _, report = self.run_unpack(bundle, "many", "--no-backends", "--recursive")
        self.assertEqual(report["wrappers"]["pyinstaller"]["extracted_count"], 512)
        self.assertIn("PyInstaller file limit reached", " ".join(report["warnings"]))
        self.assertTrue(report["wrappers"]["pyinstaller"]["limit_reached"])

        text = self.root / "program.txt"
        text.write_bytes(base64.b64encode(pe_fixture() + os.urandom(2 << 20)))
        _, report = self.run_unpack(text, "text", "--recursive", "--max-output", 1)
        self.assertEqual((report["layers"][0]["status"] if "layers" in report else report["status"]), "partial")

        depth = 100000
        bundle.write_bytes(pe_fixture() + asar(b'{"files":{"a":' * depth + b"0" + b"}}" * depth))
        _, report = self.run_unpack(bundle, "deep", "--no-backends", "--recursive")
        self.assertIn("ASAR extraction failed", " ".join(report["warnings"]))

    def test_a_program_in_an_archive_becomes_a_layer(self):
        bundle = self.root / "bundle.exe"
        files = [(b"app/tool.exe", bytes(pe_fixture(b".tool"))), (b"notes.txt", b"nothing")]
        bundle.write_bytes(pe_fixture() + pyinstaller(files))
        _, report = self.run_unpack(bundle, "bundle", "--no-backends", "--recursive")
        self.assertEqual([(layer["name"], layer["origin"]) for layer in report["layers"][1:]],
                         [("tool.exe", "file in the PyInstaller archive")])
        self.assertEqual(report["final_result"]["layer"], 1)

        carrier = self.root / "carrier.zip"
        with zipfile.ZipFile(carrier, "w") as archive:
            archive.write(bundle, "bundle.exe")
        _, limited = self.run_unpack(carrier, "depth limited", "--no-backends", "--recursive", "--max-depth", "1")
        self.assertTrue(limited["layers"][1]["depth_limit"])
        self.assertTrue(limited["final_result"]["depth_limit"])

    def test_dotnet_bundle_analyzes_the_assembly_with_an_entry_point(self):
        main, library = pe_fixture(), pe_fixture()
        for image, token in ((main, 0x06000001), (library, 0)):
            struct.pack_into("<II", image, 0x178, 0x1080, 72)
            struct.pack_into("<IHHIIII", image, 0x280, 72, 2, 5, 0x1100, 32, 1, token)
            struct.pack_into("<4sIII", image, 0x300, b"BSJB", 1, 0, 4)
        host = bytes(pe_fixture())
        base = len(host) + 8 + len(BUNDLE_SIGNATURE)
        header = struct.pack("<III", 6, 0, 2) + b"\x02id" + bytes(40)
        for name, offset, image in ((b"App.dll", base, main), (b"Library.dll", base + len(main), library)):
            header += struct.pack("<QQQBB", offset, len(image), 0, 1, len(name)) + name
        self.source.write_bytes(host + struct.pack("<Q", base + len(main) + len(library)) + BUNDLE_SIGNATURE +
                                main + library + header)
        out, report = self.run_unpack(self.source, "managed entry", "--recursive", "--no-backends")
        inner = report["layers"][1]
        self.assertEqual(inner["pe_report_sha256"], sha256((out / inner["pe_report"]).read_bytes()).hexdigest())
        self.assertEqual(report["layers"][2]["status"], "extracted")
        self.assertEqual(report["final_result"]["layer"], 1)
        # The program is what stays when not everything fits.
        import unpack
        with patch.object(unpack, "archive_members", return_value=((name, bytes(image).ljust(500_000, b"\0")) for name, image in
                                                                   (("Library.dll", library), ("App.dll", main)))):
            opts = SimpleNamespace(recursive=True, max_output=1, max_depth=2, time_limit=10, libarchive=None)
            walker = LayerWalker(self.root / "small bundle", opts, None)
            with patch.object(walker, "analyze_pe"):
                walker.visit(self.source.read_bytes(), "bundle.exe")
        self.assertEqual([layer["name"] for layer in walker.layers[1:]], ["App.dll"])

    def test_dotnet_resource_limit_is_reported(self):
        from tests.test_recovery import DotNetTests
        self.source.write_bytes(DotNetTests.assembly(self, {str(i): b"x" for i in range(129)}))
        _, report = self.run_unpack(self.source, "resources", "--no-backends")
        self.assertEqual((report["status"], report["dotnet"]["resources_omitted"]), ("partial", 1))
        self.assertIn("128 of 129", " ".join(report["warnings"]))
        # What is saved once needs no second copy to be a layer.
        library = bytes(pe_fixture(b".lib")).ljust(540_000, b"\0")
        self.source.write_bytes(DotNetTests.assembly(self, {"costura.a.dll.compressed": zlib.compress(library)[2:-4]}))
        output, report = self.run_unpack(self.source, "costura", "--no-backends", "--recursive", "--max-output", "1")
        self.assertIn("pe_report", report["layers"][1])
        self.assertEqual((output / report["layers"][1]["path"]).read_bytes(), library)
        self.source.write_bytes(DotNetTests.assembly(self, {"costura.a.dll.compressed": b"broken"}))
        _, report = self.run_unpack(self.source, "bad costura", "--no-backends")
        self.assertEqual((report["status"], report["dotnet"]["resources_omitted"]), ("partial", 1))

    def test_triage_iocs_byovd_and_annotations(self):
        # Build a minimal embedded native kernel driver (subsystem=1) with gdrv markers
        drv = pe_fixture()
        struct.pack_into("<H", drv, 0xDC, 1)  # IMAGE_SUBSYSTEM_NATIVE
        drv[0x240:0x260] = b"\\Device\\GIO\x00gdrv.sys\x00".ljust(32, b"\x00")

        host = bytearray(0xA00)
        host[:0x400] = pe_fixture()
        # Expand .text raw_size & virtual_size to hold IOCs + embedded driver
        struct.pack_into("<II", host, 0xD0, 0x3000, 0x200)
        struct.pack_into("<II", host, 0x190, 0x800, 0x1000)
        struct.pack_into("<II", host, 0x198, 0x800, 0x200)
        host[0x260:0x2C0] = b"https://c2.example.invalid/api\x00\\\\.\\pipe\\test_pipe\x00".ljust(0x60, b"\x00")
        host[0x400:0x800] = drv

        sample = self.root / "triage_host.exe"
        sample.write_bytes(bytes(host))
        out, report = self.run_unpack(sample, "triage_out", "--no-backends")
        self.assertIn("https://c2.example.invalid/api", report["iocs"]["urls"])
        self.assertIn("\\\\.\\pipe\\test_pipe", report["iocs"]["devices"])
        self.assertEqual(len(report["drivers"]), 1)
        self.assertIsNotNone(report["drivers"][0]["known_byovd"])
        self.assertTrue((out / "drivers" / "rva-00001200.sys").is_file())
        self.assertTrue((out / "annotations" / "apply_ida.py").is_file())
        self.assertTrue((out / "annotations" / "apply_ghidra.py").is_file())
        self.assertTrue((out / "summary.md").is_file())

    def test_batch_directory_mode(self):
        batch_dir = self.root / "samples"
        batch_dir.mkdir()
        (batch_dir / "a.exe").write_bytes(pe_fixture())
        (batch_dir / "b.gz").write_bytes(gzip.compress(b"hello batch"))
        out, report = self.run_unpack(batch_dir, "batch_out", "--no-backends")
        self.assertEqual(report["format"], "batch")
        self.assertEqual(report["total_files"], 2)
        self.assertEqual(report["status"], "completed")
        self.assertTrue((out / "summary.md").is_file())

    def test_batch_shares_output_limit(self):
        batch = self.root / "batch"
        batch.mkdir()
        for name in ("one.gz", "two.gz"):
            (batch / name).write_bytes(gzip.compress(bytes(600000)))
        out, report = self.run_unpack(batch, "limited batch", "--max-output", 1)
        self.assertEqual(report["status"], "partial")
        self.assertLessEqual(sum(p.stat().st_size for p in out.rglob("*") if p.is_file()), 1 << 20)

    def test_batch_summary_mentions_files_left_out(self):
        report = {"format": "batch", "input": {"path": "samples"}, "total_files": 128,
                  "warnings": ["Batch input limit reached (128 files)"]}
        self.assertIn("Batch input limit reached", render_summary_markdown(report))

    def test_unicorn_self_unpacking_pe(self):
        import unpack_unicorn
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        # Build a 2-section x64 PE: .text (RawSize=0 at RVA 0x1000), .stub (EP at RVA 0x2000)
        # Stub writes `mov eax, 0x1337; ret` (b8 37 13 00 00 c3) to 0x140001000 and jumps to 0x140001000!
        pe = bytearray(0x600)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
        struct.pack_into("<H", pe, 0x98, 0x20B)
        struct.pack_into("<II", pe, 0xA8, 0x2000, 0x1000)  # EP = 0x2000 (.stub)
        struct.pack_into("<QII", pe, 0xB0, 0x140000000, 0x1000, 0x200)
        struct.pack_into("<II", pe, 0xD0, 0x3000, 0x200)
        struct.pack_into("<H", pe, 0xDC, 3)
        struct.pack_into("<I", pe, 0x104, 16)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x188, b".text\0\0\0", 0x1000, 0x1000, 0, 0, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x1B0, b".stub\0\0\0", 0x200, 0x2000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
        # Stub machine code at file offset 0x200 (VA 0x140002000):
        # 48 bf 00 10 00 40 01 00 00 00  mov rdi, 0x140001000
        # 48 b8 b8 37 13 00 00 c3 90 90  mov rax, 0x9090c300001337b8
        # 48 89 07                       mov [rdi], rax
        # ff e7                          jmp rdi
        stub = bytes.fromhex("48bf001000400100000048b8b837130000c39090488907ffe7")
        pe[0x200:0x200 + len(stub)] = stub

        packed = self.root / "self_unpack.exe"
        packed.write_bytes(bytes(pe))
        out, report = self.run_unpack(packed, "unicorn_out")
        self.assertEqual(report["status"], "sections-recovered")
        self.assertEqual(report["analysis_image"]["origin"], "unicorn")
        self.assertEqual(report["analysis_image"]["entry_rva"], 0x1000)
        self.assertEqual(report["reconstruction_quality"]["score"], 2)
        self.assertIn("Reconstruction evidence · 2 / 5", (out / "summary.md").read_text(encoding="utf-8"))
        self.assertTrue((out / "images" / "rebuilt.exe").is_file())
        self.assertEqual((out / "sections" / "rva-00001000.bin").read_bytes()[:6], bytes.fromhex("b837130000c3"))

    def test_named_packer_stubs_with_file_backed_code(self):
        import unpack_unicorn
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        families = {
            b".mpress1": "MPRESS", b".aspack": "ASPack",
            b".pec1": "PECompact", b".petite": "Petite",
            b".upack": "UPack", b".enigma1": "Enigma",
        }
        for section_name, family in families.items():
            with self.subTest(family=family):
                packed = bytearray(0x600)
                packed[:0x200] = pe_fixture()[:0x200]
                struct.pack_into("<H", packed, 0x86, 2)
                struct.pack_into("<I", packed, 0xA8, 0x2000)
                struct.pack_into("<I", packed, 0xD0, 0x3000)
                struct.pack_into("<8sIIIIIIHHI", packed, 0x1B0, section_name, 0x200, 0x2000,
                                 0x200, 0x400, 0, 0, 0, 0, 0x60000020)
                packed[0x200:0x400] = b"\xcc" * 0x200
                # Write fresh code into the file-backed .text and jump to it.
                stub = bytes.fromhex("48bf001000400100000048b8b837130000c39090488907ffe7")
                packed[0x400:0x400 + len(stub)] = stub
                source = self.root / (family.replace(" ", "_") + ".exe")
                source.write_bytes(packed)
                out, report = self.run_unpack(source, family.replace(" ", "_") + "_out")
                self.assertEqual(report["analysis_image"]["origin"], "unicorn")
                self.assertEqual(report["analysis_image"]["entry_rva"], 0x1000)
                self.assertIn(family, [item["family"] for item in report["packer_candidates"]])
                rebuilt = (out / "images" / "rebuilt.exe").read_bytes()
                code_offset = PE.parse(rebuilt).sections[0].raw_offset
                self.assertEqual(rebuilt[code_offset:code_offset + 6], bytes.fromhex("b837130000c3"))

    def test_unicorn_hardened_anti_env_checks(self):
        import unpack_unicorn
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        # Self-unpacking x64 stub that verifies PEB.BeingDebugged==0, PEB.NtGlobalFlag==0,
        # Heap.ForceFlags==0, KUSER_SHARED_DATA.KdDebuggerEnabled==0, CPUID(1) bit31==0,
        # and CPUID(0x40000000) naming no hypervisor leaf BEFORE unpacking .text and jumping to OEP.
        pe = bytearray(0x600)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
        struct.pack_into("<H", pe, 0x98, 0x20B)
        struct.pack_into("<II", pe, 0xA8, 0x2000, 0x1000)
        struct.pack_into("<QII", pe, 0xB0, 0x140000000, 0x1000, 0x200)
        struct.pack_into("<II", pe, 0xD0, 0x3000, 0x200)
        struct.pack_into("<H", pe, 0xDC, 3)
        struct.pack_into("<I", pe, 0x104, 16)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x188, b".text\0\0\0", 0x1000, 0x1000, 0, 0, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x1B0, b".stub\0\0\0", 0x200, 0x2000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)

        code = bytearray()
        # mov rax, gs:[0x60]  (PEB)
        code += bytes.fromhex("65488b042560000000")
        # cmp byte ptr [rax+2], 0; jne fail (+2 -> ret)
        # Check PEB.BeingDebugged, PEB.NtGlobalFlag, Heap.ForceFlags, KUSER.KdDebuggerEnabled, CPUID(1), CPUID(0x40000000)
        # We accumulate any violation into r12 (xor r12, r12)
        code += bytes.fromhex("4d31e4")                          # xor r12, r12
        code += bytes.fromhex("0fb648024909cc")                  # movzx ecx, byte [rax+2]; or r12, rcx
        code += bytes.fromhex("8b88bc0000004909cc")              # mov ecx, dword [rax+0xbc]; or r12, rcx
        code += bytes.fromhex("488b50308b4a744909cc")            # mov rdx, [rax+0x30]; mov ecx, [rdx+0x74]; or r12, rcx
        code += bytes.fromhex("48ba d402fe7f00000000")           # mov rdx, 0x7ffe02d4
        code += bytes.fromhex("0fb60a4909cc")                    # movzx ecx, byte [rdx]; or r12, rcx
        code += bytes.fromhex("b8010000000fa2")                  # mov eax, 1; cpuid
        code += bytes.fromhex("c1e91f4909cc")                    # shr ecx, 31; or r12, rcx
        code += bytes.fromhex("b8000000400fa2")                  # mov eax, 0x40000000; cpuid
        code += bytes.fromhex("c1e81e4909c4")                    # shr eax, 30; or r12, rax
        # test r12, r12; jz ok (+1); ret
        code += bytes.fromhex("4d85e47401c3")
        # ok: write payload to 0x140001000 and jmp
        code += bytes.fromhex("48bf001000400100000048b8b877770000c39090488907ffe7")
        pe[0x200:0x200 + len(code)] = code

        packed = self.root / "stealth_unpack.exe"
        packed.write_bytes(bytes(pe))
        out, report = self.run_unpack(packed, "stealth_out")
        self.assertEqual(report["status"], "sections-recovered")
        self.assertEqual(report["analysis_image"]["entry_rva"], 0x1000)
        self.assertEqual((out / "sections" / "rva-00001000.bin").read_bytes()[:6], bytes.fromhex("b877770000c3"))
        uni = next(b for b in report["backends"] if b["backend"] == "unicorn")
        self.assertIn("CPUID:0x40000000", uni.get("anti_checks", []))

    def test_unicorn_nt_syscall_anti_debug_checks(self):
        import unpack_unicorn
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        # Build a 2-section x64 PE importing ntdll!NtQueryInformationProcess,
        # ntdll!NtSetInformationThread, and kernel32!IsDebuggerPresent.
        # Stub calls all three via IAT (which executes real ntdll syscall stubs!) and
        # checks: IsDebuggerPresent()==0, NtQueryInformationProcess(0x1E)==STATUS_PORT_NOT_SET (0xC0000353),
        # NtSetInformationThread(-2, 0x11, 0, 0)==0 AND invalid-length (1) -> STATUS_INFO_LENGTH_MISMATCH (0xC0000004).
        pe = bytearray(0xA00)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
        struct.pack_into("<H", pe, 0x98, 0x20B)
        struct.pack_into("<II", pe, 0xA8, 0x2000, 0x1000)
        struct.pack_into("<QII", pe, 0xB0, 0x140000000, 0x1000, 0x200)
        struct.pack_into("<II", pe, 0xD0, 0x3000, 0x200)
        struct.pack_into("<H", pe, 0xDC, 3)
        struct.pack_into("<I", pe, 0x104, 16)
        # Import dir at RVA 0x2400 (file off 0x600)
        struct.pack_into("<II", pe, 0x110, 0x2400, 60)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x188, b".text\0\0\0", 0x1000, 0x1000, 0, 0, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x1B0, b".stub\0\0\0", 0x800, 0x2000, 0x800, 0x200, 0, 0, 0, 0, 0x60000020)

        # Descriptors at file 0x600 (RVA 0x2400): ntdll.dll, kernel32.dll, null
        struct.pack_into("<IIIII", pe, 0x600, 0x2460, 0, 0, 0x24A0, 0x2460)
        struct.pack_into("<IIIII", pe, 0x614, 0x2480, 0, 0, 0x24B0, 0x2480)
        for off, raw in (
            (0x6A0, b"ntdll.dll\x00"),
            (0x6B0, b"kernel32.dll\x00"),
            (0x6D0, b"\x00\x00NtQueryInformationProcess\x00"),
            (0x6F8, b"\x00\x00NtSetInformationThread\x00"),
            (0x720, b"\x00\x00IsDebuggerPresent\x00"),
        ):
            pe[off:off + len(raw)] = raw
        # ntdll IAT at RVA 0x2460 (file 0x660): [0]=NtQueryInformationProcess, [1]=NtSetInformationThread
        struct.pack_into("<QQQ", pe, 0x660, 0x24D0, 0x24F8, 0)
        # kernel32 IAT at RVA 0x2480 (file 0x680): [0]=IsDebuggerPresent
        struct.pack_into("<QQ", pe, 0x680, 0x2520, 0)

        # Code at RVA 0x2000 (VA 0x140002000, file 0x200):
        code = bytearray()
        code += bytes.fromhex("4883ec48")                         # sub rsp, 0x48
        # 1) call [0x140002480] (IsDebuggerPresent) -> must be 0
        code += bytes.fromhex("48b88024004001000000ff10")         # mov rax, 0x140002480; call [rax]
        code += bytes.fromhex("85c074054883c448c3")               # test eax, eax; jz +5; add rsp,0x48; ret
        # 2) NtQueryInformationProcess(-1, 0x1E, rsp+0x38, 8, rsp+0x30) -> must return 0xC0000353
        code += bytes.fromhex("48c7c1ffffffff")                   # mov rcx, -1
        code += bytes.fromhex("ba1e000000")                       # mov edx, 0x1e
        code += bytes.fromhex("4c8d442438")                       # lea r8, [rsp+0x38]
        code += bytes.fromhex("41b908000000")                     # mov r9d, 8
        code += bytes.fromhex("488d4424304889442420")             # lea rax, [rsp+0x30]; mov [rsp+0x20], rax
        code += bytes.fromhex("48b86024004001000000ff10")         # mov rax, 0x140002460; call [rax]
        code += bytes.fromhex("3d530300c074054883c448c3")         # cmp eax, 0xc0000353; je +5; add rsp,0x48; ret
        # 3) NtSetInformationThread(-2, 0x11, 0, 1) -> invalid length MUST return 0xC0000004!
        code += bytes.fromhex("48c7c1feffffff")                   # mov rcx, -2
        code += bytes.fromhex("ba11000000")                       # mov edx, 0x11
        code += bytes.fromhex("4d31c0")                           # xor r8, r8
        code += bytes.fromhex("41b901000000")                     # mov r9d, 1
        code += bytes.fromhex("48b86824004001000000ff10")         # mov rax, 0x140002468; call [rax]
        code += bytes.fromhex("3d040000c074054883c448c3")         # cmp eax, 0xc0000004; je +5; add rsp,0x48; ret
        # 4) NtSetInformationThread(-2, 0x11, 0, 0) -> valid call MUST return 0!
        code += bytes.fromhex("48c7c1feffffff")                   # mov rcx, -2
        code += bytes.fromhex("ba11000000")                       # mov edx, 0x11
        code += bytes.fromhex("4d31c0")                           # xor r8, r8
        code += bytes.fromhex("4d31c9")                           # xor r9, r9
        code += bytes.fromhex("48b86824004001000000ff10")         # mov rax, 0x140002468; call [rax]
        code += bytes.fromhex("85c074054883c448c3")               # test eax, eax; jz +5; add rsp,0x48; ret
        # All checks passed -> unpack .text and jump to 0x140001000
        code += bytes.fromhex("4883c448")                         # add rsp, 0x48
        code += bytes.fromhex("48bf001000400100000048b8b899990000c39090488907ffe7")
        pe[0x200:0x200 + len(code)] = code

        packed = self.root / "syscall_stealth.exe"
        packed.write_bytes(bytes(pe))
        out, report = self.run_unpack(packed, "syscall_stealth_out")
        self.assertEqual(report["status"], "sections-recovered")
        self.assertEqual(report["analysis_image"]["entry_rva"], 0x1000)
        self.assertEqual((out / "sections" / "rva-00001000.bin").read_bytes()[:6], bytes.fromhex("b899990000c3"))
        uni = next(b for b in report["backends"] if b["backend"] == "unicorn")
        checks = set(uni.get("anti_checks", []))
        self.assertIn("IsDebuggerPresent", checks)
        self.assertIn("ProcessDebugObjectHandle", checks)
        self.assertIn("ThreadHideFromDebugger", checks)

    def test_unicorn_veh_page_guard_int3_tf_and_cpuid(self):
        import unpack_unicorn
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        # Tests: extended CPUID (0x80000001 LM+RDTSCP, 0x16 3600MHz), AddVectoredExceptionHandler,
        # real VEH dispatch for INT3 (0x80000003), Trap Flag single-step (0x80000004),
        # and VirtualProtect(PAGE_GUARD) -> STATUS_GUARD_PAGE_VIOLATION (0x80000001) decrypting .text!
        pe = bytearray(0xA00)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
        struct.pack_into("<H", pe, 0x98, 0x20B)
        struct.pack_into("<II", pe, 0xA8, 0x2000, 0x1000)
        struct.pack_into("<QII", pe, 0xB0, 0x140000000, 0x1000, 0x200)
        struct.pack_into("<II", pe, 0xD0, 0x3000, 0x200)
        struct.pack_into("<H", pe, 0xDC, 3)
        struct.pack_into("<I", pe, 0x104, 16)
        struct.pack_into("<II", pe, 0x110, 0x2400, 40)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x188, b".text\0\0\0", 0x1000, 0x1000, 0, 0, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x1B0, b".stub\0\0\0", 0x800, 0x2000, 0x800, 0x200, 0, 0, 0, 0, 0xE0000020)

        struct.pack_into("<IIIII", pe, 0x600, 0x2460, 0, 0, 0x24A0, 0x2460)
        for off, raw in (
            (0x6A0, b"kernel32.dll\x00"),
            (0x6C0, b"\x00\x00AddVectoredExceptionHandler\x00"),
            (0x6E8, b"\x00\x00VirtualProtect\x00"),
        ):
            pe[off:off + len(raw)] = raw
        struct.pack_into("<QQQ", pe, 0x660, 0x24C0, 0x24E8, 0)

        # VEH handler placed at VA 0x140002200 (file off 0x400):
        # rcx = EXCEPTION_POINTERS*; [rcx]=ExceptionRecord*, [rcx+8]=ContextRecord*
        # Counter stored at VA 0x140002580 (file off 0x780).
        veh = bytearray()
        veh += bytes.fromhex("488b01")                                    # mov rax, [rcx] (ExceptionRecord)
        veh += bytes.fromhex("488b5108")                                  # mov rdx, [rcx+8] (ContextRecord)
        veh += bytes.fromhex("8b00")                                      # mov eax, [rax] (ExceptionCode)
        veh += bytes.fromhex("49b88025004001000000")                      # mov r8, 0x140002580 (counter addr)
        # Case 1: STATUS_BREAKPOINT (0x80000003) -> ctx->Rip += 1; counter += 1; return -1
        veh += bytes.fromhex("3d030000807510")                            # cmp eax, 0x80000003; jne +16
        veh += bytes.fromhex("48ff82f8000000")                            # inc qword [rdx+0xf8] (ctx->Rip)
        veh += bytes.fromhex("41ff00")                                    # inc dword [r8]
        veh += bytes.fromhex("b8ffffffffc3")                              # mov eax, -1; ret
        # Case 2: STATUS_SINGLE_STEP (0x80000004) -> counter += 1; return -1
        veh += bytes.fromhex("3d040000807509")                            # cmp eax, 0x80000004; jne +9
        veh += bytes.fromhex("41ff00")                                    # inc dword [r8]
        veh += bytes.fromhex("b8ffffffffc3")                              # mov eax, -1; ret
        # Case 3: STATUS_GUARD_PAGE_VIOLATION (0x80000001) -> decrypt .text & bump counter; return -1
        veh += bytes.fromhex("3d010000807520")                            # cmp eax, 0x80000001; jne +32
        veh += bytes.fromhex("49b90010004001000000")                      # mov r9, 0x140001000
        veh += bytes.fromhex("49bab8feca0000c39090")                      # mov r10, 0x9090c30000cafeb8
        veh += bytes.fromhex("4d8911")                                    # mov [r9], r10
        veh += bytes.fromhex("41ff00")                                    # inc dword [r8]
        veh += bytes.fromhex("b8ffffffffc3")                              # mov eax, -1; ret
        veh += bytes.fromhex("31c0c3")                                    # xor eax, eax; ret
        pe[0x400:0x400 + len(veh)] = veh

        # Entry stub at VA 0x140002000 (file off 0x200):
        code = bytearray()
        code += bytes.fromhex("4883ec48")                                 # sub rsp, 0x48
        # Check CPUID 0x80000001 EDX has LM (1<<29) & RDTSCP (1<<27) = 0x28000000
        code += bytes.fromhex("b8010000800fa2")                           # mov eax, 0x80000001; cpuid
        code += bytes.fromhex("81e20000002881fa0000002874054883c448c3")   # and edx,0x28000000; cmp; je +5; ret
        # Check CPUID 0x16 EAX == 3700 (0x0E74)
        code += bytes.fromhex("b8160000000fa2")                           # mov eax, 0x16; cpuid
        code += bytes.fromhex("3d740e000074054883c448c3")                 # cmp eax, 3700; je +5; ret
        # AddVectoredExceptionHandler(1, 0x140002200)
        code += bytes.fromhex("b90100000048ba0022004001000000")
        code += bytes.fromhex("48b86024004001000000ff10")                 # call [0x140002460]
        # Trigger INT3
        code += bytes.fromhex("cc")
        # Trigger Trap Flag single-step
        code += bytes.fromhex("9c48810c24000100009d90")                   # pushfq; or [rsp],0x100; popfq; nop
        # VirtualProtect(0x140001000, 0x1000, PAGE_EXECUTE_READWRITE|PAGE_GUARD=0x140, rsp+0x30)
        code += bytes.fromhex("48b90010004001000000ba0010000041b8400100004c8d4c2430")
        code += bytes.fromhex("48b86824004001000000ff10")                 # call [0x140002468]
        # Read 0x140001000 -> triggers PAGE_GUARD -> VEH decrypts .text!
        code += bytes.fromhex("48b800100040010000008a00")                 # mov rax, 0x140001000; mov al, [rax]
        # Verify counter at 0x140002580 == 3, then jmp 0x140001000
        code += bytes.fromhex("48b8802500400100000083380374054883c448c3")
        code += bytes.fromhex("4883c44848b80010004001000000ffe0")
        pe[0x200:0x200 + len(code)] = code

        packed = self.root / "veh_guard_unpack.exe"
        packed.write_bytes(bytes(pe))
        out, report = self.run_unpack(packed, "veh_guard_out")
        self.assertEqual(report["status"], "sections-recovered")
        self.assertEqual(report["analysis_image"]["entry_rva"], 0x1000)
        self.assertEqual((out / "sections" / "rva-00001000.bin").read_bytes()[:6], bytes.fromhex("b8feca0000c3"))
        uni = next(b for b in report["backends"] if b["backend"] == "unicorn")
        self.assertEqual(uni.get("veh_dispatches"), 3)
        checks = set(uni.get("anti_checks", []))
        self.assertIn("Exception:INT3", checks)
        self.assertIn("Exception:SingleStep", checks)
        self.assertIn("Exception:PAGE_GUARD", checks)

    def test_unicorn_vfs_registry_win10_ssn_and_worker_thread(self):
        import unpack_unicorn
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        # Tests: VFS CreateFileA+ReadFile on C:\Windows\System32\ntdll.dll ("MZ"),
        # Registry RegOpenKeyExA+RegQueryValueExA on HARDWARE\DESCRIPTION\System\BIOS ("American..."),
        # VirtualQuery returning MEM_IMAGE (0x1000000), raw Win10 19045 direct syscall SSN 0x19
        # (NtQueryInformationProcess), and cooperative worker thread unpacking .text!
        pe = bytearray(0xC00)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
        struct.pack_into("<H", pe, 0x98, 0x20B)
        struct.pack_into("<II", pe, 0xA8, 0x2000, 0x1000)
        struct.pack_into("<QII", pe, 0xB0, 0x140000000, 0x1000, 0x200)
        struct.pack_into("<II", pe, 0xD0, 0x3000, 0x200)
        struct.pack_into("<H", pe, 0xDC, 3)
        struct.pack_into("<I", pe, 0x104, 16)
        struct.pack_into("<II", pe, 0x110, 0x2500, 60)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x188, b".text\0\0\0", 0x1000, 0x1000, 0, 0, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x1B0, b".stub\0\0\0", 0xA00, 0x2000, 0xA00, 0x200, 0, 0, 0, 0, 0xE0000020)

        # Imports at RVA 0x2500 (file 0x700): kernel32.dll + advapi32.dll
        struct.pack_into("<IIIII", pe, 0x700, 0x2560, 0, 0, 0x25D0, 0x2560)
        struct.pack_into("<IIIII", pe, 0x714, 0x25A0, 0, 0, 0x25E0, 0x25A0)
        strs = (
            (0x7D0, b"kernel32.dll\x00"),
            (0x7E0, b"advapi32.dll\x00"),
            (0x800, b"\x00\x00CreateFileA\x00"),
            (0x818, b"\x00\x00ReadFile\x00"),
            (0x828, b"\x00\x00VirtualQuery\x00"),
            (0x840, b"\x00\x00CreateThread\x00"),
            (0x858, b"\x00\x00WaitForSingleObject\x00"),
            (0x878, b"\x00\x00RegOpenKeyExA\x00"),
            (0x890, b"\x00\x00RegQueryValueExA\x00"),
            # String constants at RVA 0x2700+ (file 0x900+)
            (0x900, b"C:\\Windows\\System32\\ntdll.dll\x00"),
            (0x930, b"HARDWARE\\DESCRIPTION\\System\\BIOS\x00"),
            (0x960, b"BIOSVendor\x00"),
        )
        for off, raw in strs:
            pe[off:off + len(raw)] = raw
        # kernel32 IAT at VA 0x140002560..0x140002580 (5 funcs)
        struct.pack_into("<QQQQQQ", pe, 0x760, 0x2600, 0x2618, 0x2628, 0x2640, 0x2658, 0)
        # advapi32 IAT at VA 0x1400025A0..0x1400025A8 (2 funcs)
        struct.pack_into("<QQQ", pe, 0x7A0, 0x2678, 0x2690, 0)

        # Worker thread routine at VA 0x140002300 (file 0x500): writes `mov eax, 0xBEEF; ret` to [rcx] and returns 0x77
        worker = bytes.fromhex("48b8b8efbe0000c39090488901b877000000c3")
        pe[0x500:0x500 + len(worker)] = worker

        # Helper direct-syscall stub at VA 0x140002340 (file 0x540): mov r10, rcx; mov eax, 0x19; syscall; ret
        pe[0x540:0x54B] = bytes.fromhex("4c8bd1b8190000000f05c3")

        # Main stub at VA 0x140002000 (file 0x200):
        code = bytearray()
        code += bytes.fromhex("4883ec78")                                 # sub rsp, 0x78
        # 1) CreateFileA("C:\\Windows\\System32\\ntdll.dll", ...) -> ReadFile 2 bytes -> verify 'MZ' (0x5A4D)
        code += bytes.fromhex("48b90027004001000000ba000000804531c04531c9")
        code += bytes.fromhex("c744242003000000")                         # dword [rsp+0x20] = OPEN_EXISTING
        code += bytes.fromhex("48b86025004001000000ff10")                 # call CreateFileA
        code += bytes.fromhex("4889c1488d54244041b8020000004c8d4c2448")   # rcx=h, rdx=rsp+0x40, r8=2, r9=rsp+0x48
        code += bytes.fromhex("c744242000000000")                         # dword [rsp+0x20] = 0, no OVERLAPPED
        code += bytes.fromhex("48b86825004001000000ff10")                 # call ReadFile
        code += bytes.fromhex("66817c24404d5a74054883c478c3")             # cmp word [rsp+0x40], 'MZ'; je +5; ret
        # 2) RegOpenKeyExA(HKLM, "HARDWARE\\DESCRIPTION\\System\\BIOS", 0, 1, rsp+0x50)
        code += bytes.fromhex("48c7c10200008048ba30270040010000004531c041b901000000")
        code += bytes.fromhex("488d4424504889442420")                     # [rsp+0x20] = &hKey
        code += bytes.fromhex("48b8a025004001000000ff10")                 # call RegOpenKeyExA
        code += bytes.fromhex("85c074054883c478c3")
        # RegQueryValueExA(hKey, "BIOSVendor", 0, 0, rsp+0x58, rsp+0x48) with cap=32
        code += bytes.fromhex("c744244820000000")                         # dword [rsp+0x48] = 32
        code += bytes.fromhex("488b4c245048ba60270040010000004531c04531c9")
        code += bytes.fromhex("488d4424584889442420488d4424484889442428")
        code += bytes.fromhex("48b8a825004001000000ff10")                 # call RegQueryValueExA
        code += bytes.fromhex("817c2458416d657274054883c478c3")           # cmp dword [rsp+0x58], 'Amer'; je +5; ret
        # 3) VirtualQuery(0x140001000, rsp+0x40, 48) -> check Type (+0x28) == MEM_IMAGE (0x1000000)
        code += bytes.fromhex("48b90010004001000000488d54244041b830000000")
        code += bytes.fromhex("48b87025004001000000ff10")                 # call VirtualQuery
        code += bytes.fromhex("817c24680000000174054883c478c3")           # cmp dword [rsp+0x40+0x28], 0x1000000
        # 4) Raw Win10 19045 direct syscall SSN 0x19 (NtQueryInformationProcess(0x1E)) -> 0xC0000353
        code += bytes.fromhex("48c7c1ffffffffba1e0000004c8d44245041b908000000")
        code += bytes.fromhex("488d4424484889442420")
        code += bytes.fromhex("48b84023004001000000ffd0")                 # call 0x140002340
        code += bytes.fromhex("3d530300c074054883c478c3")
        # 5) CreateThread(0, 0, 0x140002300, 0x140001000, 0, 0) + WaitForSingleObject(h, -1)
        code += bytes.fromhex("31c931d249b8002300400100000049b90010004001000000")
        code += bytes.fromhex("48c74424200000000048c744242800000000")
        code += bytes.fromhex("48b87825004001000000ff10")                 # call CreateThread
        code += bytes.fromhex("4889c1baffffffff")                         # rcx=hThread, edx=-1
        code += bytes.fromhex("48b88025004001000000ff10")                 # call WaitForSingleObject
        # Jump to OEP unpacked by worker thread!
        code += bytes.fromhex("4883c47848b80010004001000000ffe0")
        pe[0x200:0x200 + len(code)] = code

        packed = self.root / "vfs_thread_unpack.exe"
        packed.write_bytes(bytes(pe))
        out, report = self.run_unpack(packed, "vfs_thread_out")
        self.assertEqual(report["status"], "sections-recovered")
        self.assertEqual(report["analysis_image"]["entry_rva"], 0x1000)
        self.assertEqual((out / "sections" / "rva-00001000.bin").read_bytes()[:6], bytes.fromhex("b8efbe0000c3"))
        uni = next(b for b in report["backends"] if b["backend"] == "unicorn")
        self.assertEqual(uni.get("threads_executed"), 1)

    def test_unicorn_scylla_iat_rebuild_and_dynamic_stage2_dump(self):
        import unpack_triage
        import unpack_unicorn
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        # x64 stub resolves user32.dll!MessageBoxA & FindWindowA dynamically via LoadLibraryA+GetProcAddress,
        # writes them into .text+0x200 (RVA 0x1200), VirtualAllocs a buffer and writes a stage-2 PE there,
        # then writes OEP code to .text (0x140001000) and jumps to it!
        pe = bytearray(0xA00)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
        struct.pack_into("<H", pe, 0x98, 0x20B)
        struct.pack_into("<II", pe, 0xA8, 0x2000, 0x1000)
        struct.pack_into("<QII", pe, 0xB0, 0x140000000, 0x1000, 0x200)
        struct.pack_into("<II", pe, 0xD0, 0x3000, 0x200)
        struct.pack_into("<H", pe, 0xDC, 3)
        struct.pack_into("<I", pe, 0x104, 16)
        struct.pack_into("<II", pe, 0x110, 0x2400, 40)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x188, b".text\0\0\0", 0x1000, 0x1000, 0, 0, 0, 0, 0, 0, 0xE0000020)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x1B0, b".stub\0\0\0", 0x800, 0x2000, 0x800, 0x200, 0, 0, 0, 0, 0xE0000020)

        struct.pack_into("<IIIII", pe, 0x600, 0x2460, 0, 0, 0x24A0, 0x2460)
        for off, raw in (
            (0x6A0, b"kernel32.dll\x00"),
            (0x6C0, b"\x00\x00LoadLibraryA\x00"),
            (0x6D8, b"\x00\x00GetProcAddress\x00"),
            (0x6F0, b"\x00\x00VirtualAlloc\x00"),
            (0x740, b"user32.dll\x00"),
            (0x750, b"MessageBoxA\x00"),
            (0x760, b"FindWindowA\x00"),
        ):
            pe[off:off + len(raw)] = raw
        struct.pack_into("<QQQQ", pe, 0x660, 0x24C0, 0x24D8, 0x24F0, 0)

        # Stub at VA 0x140002000:
        code = bytearray()
        code += bytes.fromhex("4883ec38")
        # r12 = LoadLibraryA("user32.dll")
        code += bytes.fromhex("48b9402500400100000048b86024004001000000ff104989c4")
        # [0x140001200] = GetProcAddress(r12, "MessageBoxA")
        code += bytes.fromhex("4c89e148ba502500400100000048b86824004001000000ff10")
        code += bytes.fromhex("48bf0012004001000000488907")
        # [0x140001208] = GetProcAddress(r12, "FindWindowA")
        code += bytes.fromhex("4c89e148ba602500400100000048b86824004001000000ff10")
        code += bytes.fromhex("48bf0812004001000000488907")
        # rax = VirtualAlloc(0, 0x2000, 0x3000, 0x40) -> write valid stage-2 MZ/PE header there
        code += bytes.fromhex("31c9ba0020000041b80030000041b94000000048b87024004001000000ff10")
        code += bytes.fromhex("66c7004d5ac7403c80000000c7808000000050450000")
        # Write OEP payload at 0x140001000 & jmp
        code += bytes.fromhex("4883c43848bf001000400100000048b8b842420000c39090488907ffe7")
        pe[0x200:0x200 + len(code)] = code

        packed = self.root / "iat_stage2.exe"
        packed.write_bytes(bytes(pe))
        out, report = self.run_unpack(packed, "iat_stage2_out")
        self.assertEqual(report["status"], "sections-recovered")
        uni = next(b for b in report["backends"] if b["backend"] == "unicorn")
        self.assertGreaterEqual(uni.get("rebuilt_iat_entries", 0), 2)
        self.assertIn("user32.dll", uni.get("rebuilt_iat_dlls", []))
        self.assertEqual(len(uni.get("dumped_payloads", [])), 1)
        self.assertEqual(uni["dumped_payloads"][0]["kind"], "pe")
        self.assertTrue((out / "backends" / "unicorn" / uni["dumped_payloads"][0]["path"]).is_file())
        # Verify images/rebuilt.exe actually parses the newly reconstructed .iatfix imports!
        rebuilt_raw = (out / "images" / "rebuilt.exe").read_bytes()
        rebuilt_pe = PE.parse(rebuilt_raw)
        rebuilt_imps = unpack_triage.parse_pe_imports(rebuilt_raw, rebuilt_pe)
        self.assertIn("user32.dll", rebuilt_imps)
        self.assertEqual(rebuilt_imps["user32.dll"], ["MessageBoxA", "FindWindowA"])

    def test_unicorn_x86_pe32_self_unpacking(self):
        import unpack_unicorn
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        # Minimal 32-bit x86 (PE32) packed PE: checks FS:[0x30] PEB.BeingDebugged==0,
        # PEB.NtGlobalFlag==0, and CPUID(1) hypervisor bit==0 before unpacking .text!
        pe = bytearray(0x600)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
        struct.pack_into("<H", pe, 0x98, 0x10B)              # PE32 magic
        struct.pack_into("<II", pe, 0xA8, 0x2000, 0x1000)    # EP=0x2000
        struct.pack_into("<III", pe, 0xB4, 0x00400000, 0x1000, 0x200)
        struct.pack_into("<II", pe, 0xD0, 0x3000, 0x200)
        struct.pack_into("<H", pe, 0xDC, 3)
        struct.pack_into("<I", pe, 0xF4, 16)
        # Section table starts at 0x98 + 0xE0 = 0x178
        struct.pack_into("<8sIIIIIIHHI", pe, 0x178, b".text\0\0\0", 0x1000, 0x1000, 0, 0, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x1A0, b".stub\0\0\0", 0x200, 0x2000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)

        # 32-bit stub at VA 0x00402000:
        code = bytearray()
        code += bytes.fromhex("64a130000000")                # mov eax, fs:[0x30] (PEB)
        code += bytes.fromhex("0fb648028b506809d1")          # movzx ecx, [eax+2]; mov edx, [eax+0x68]; or ecx, edx
        code += bytes.fromhex("85c97401c3")                  # test ecx, ecx; jz +1; ret
        code += bytes.fromhex("b8010000000fa2c1e91f85c97401c3")  # cpuid(1); shr ecx,31; jz +1; ret
        code += bytes.fromhex("bf00104000")                  # mov edi, 0x00401000
        code += bytes.fromhex("c707b8323200")                # mov dword [edi], 0x003232b8
        code += bytes.fromhex("66c7470400c3")                # mov word [edi+4], 0xc300
        code += bytes.fromhex("ffe7")                        # jmp edi
        pe[0x200:0x200 + len(code)] = code

        packed = self.root / "packed_x86.exe"
        packed.write_bytes(bytes(pe))
        out, report = self.run_unpack(packed, "x86_out")
        self.assertEqual(report["status"], "sections-recovered")
        self.assertEqual(report["analysis_image"]["entry_rva"], 0x1000)
        self.assertEqual((out / "sections" / "rva-00001000.bin").read_bytes()[:6], bytes.fromhex("b832320000c3"))
        uni = next(b for b in report["backends"] if b["backend"] == "unicorn")
        self.assertEqual(uni.get("arch"), "x86")

    def test_unicorn_toolhelp_enumwindows_apiset_and_sysmodules(self):
        import unpack_unicorn
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        pe = bytearray(0xA00)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
        struct.pack_into("<H", pe, 0x98, 0x20B)
        struct.pack_into("<II", pe, 0xA8, 0x2000, 0x1000)
        struct.pack_into("<QII", pe, 0xB0, 0x140000000, 0x1000, 0x200)
        struct.pack_into("<II", pe, 0xD0, 0x3000, 0x200)
        struct.pack_into("<H", pe, 0xDC, 3)
        struct.pack_into("<I", pe, 0x104, 16)
        struct.pack_into("<II", pe, 0x110, 0x2400, 60)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x188, b".text\0\0\0", 0x1000, 0x1000, 0, 0, 0, 0, 0, 0, 0xE0000020)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x1B0, b".stub\0\0\0", 0x800, 0x2000, 0x800, 0x200, 0, 0, 0, 0, 0xE0000020)

        struct.pack_into("<IIIII", pe, 0x600, 0x2460, 0, 0, 0x24A0, 0x2460)
        struct.pack_into("<IIIII", pe, 0x614, 0x2480, 0, 0, 0x24B0, 0x2480)
        for off, raw in (
            (0x6A0, b"kernel32.dll\x00"),
            (0x6B0, b"user32.dll\x00"),
            (0x6C0, b"\x00\x00CreateToolhelp32Snapshot\x00"),
            (0x6E0, b"\x00\x00Process32FirstW\x00"),
            (0x6F8, b"\x00\x00EnumWindows\x00"),
        ):
            pe[off:off + len(raw)] = raw
        struct.pack_into("<QQQ", pe, 0x660, 0x24C0, 0x24E0, 0)
        struct.pack_into("<QQ", pe, 0x680, 0x24F8, 0)

        # EnumWindows callback at VA 0x140002200 (file 0x400): inc dword [rdx]; mov eax, 1; ret
        pe[0x400:0x408] = bytes.fromhex("ff02b801000000c3")
        # Direct syscall helper for NtQuerySystemInformation (Win10 19045 SSN 0x36) at VA 0x140002240 (file 0x440)
        pe[0x440:0x44B] = bytes.fromhex("4c8bd1b8360000000f05c3")

        code = bytearray()
        code += bytes.fromhex("4881ec00120000")                           # sub rsp, 0x1200
        # 1) Check PEB->ApiSetMap (+0x68) version == 6
        code += bytes.fromhex("65488b042560000000488b406883380674084881c400120000c3")
        # 2) CreateToolhelp32Snapshot(2, 0) + Process32FirstW with dwSize 568 -> check the name starts with "[S"
        code += bytes.fromhex("b90200000031d248b86024004001000000ff10")
        code += bytes.fromhex("c7442440380200004889c1488d54244048b86824004001000000ff10")
        code += bytes.fromhex("817c246c5b00530074084881c400120000c3")     # cmp dword [rsp+0x40+44], "[S"
        # 3) EnumWindows(0x140002200, 0x140002580) -> check count == 3
        code += bytes.fromhex("48b9002200400100000048ba8025004001000000")
        code += bytes.fromhex("48b88024004001000000ff10")
        code += bytes.fromhex("48b8802500400100000083380374084881c400120000c3")
        # 4) NtQuerySystemInformation(0x0B, rsp+0x40, 0x1000, rsp+0x30) -> check NumberOfModules >= 5
        code += bytes.fromhex("b90b000000488d54244041b8001000004c8d4c2430")
        code += bytes.fromhex("48b84022004001000000ffd0")
        code += bytes.fromhex("837c2440057d084881c400120000c3")
        # Pass -> unpack .text & jmp OEP
        code += bytes.fromhex("4881c40012000048bf001000400100000048b8b855550000c39090488907ffe7")
        pe[0x200:0x200 + len(code)] = code

        packed = self.root / "win32_apis_unpack.exe"
        packed.write_bytes(bytes(pe))
        out, report = self.run_unpack(packed, "win32_apis_out")
        self.assertEqual(report["status"], "sections-recovered")
        self.assertEqual((out / "sections" / "rva-00001000.bin").read_bytes()[:6], bytes.fromhex("b855550000c3"))
        uni = next(b for b in report["backends"] if b["backend"] == "unicorn")
        checks = set(uni.get("anti_checks", []))
        self.assertIn("CreateToolhelp32Snapshot", checks)
        self.assertIn("EnumWindows", checks)
        self.assertIn("SystemModuleInformation", checks)

    def test_exports_rich_imphash_tls_findcrypt_and_recursive(self):
        # Build an embedded child PE with 1 export ("ChildRun") and 1 import ("WriteProcessMemory")
        child = bytearray(0x600)
        child[:2] = b"MZ"
        struct.pack_into("<I", child, 0x3C, 0x80)
        child[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", child, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x2022)
        struct.pack_into("<H", child, 0x98, 0x20B)
        struct.pack_into("<II", child, 0xA8, 0x1000, 0x1000)
        struct.pack_into("<QII", child, 0xB0, 0x180000000, 0x1000, 0x200)
        struct.pack_into("<II", child, 0xD0, 0x2000, 0x200)
        struct.pack_into("<H", child, 0xDC, 3)
        struct.pack_into("<I", child, 0x104, 16)
        struct.pack_into("<II", child, 0x108, 0x1100, 0x80)  # Export dir
        struct.pack_into("<II", child, 0x110, 0x1200, 40)    # Import dir
        struct.pack_into("<8sIIIIIIHHI", child, 0x188, b".text\0\0\0", 0x400, 0x1000, 0x400, 0x200, 0, 0, 0, 0, 0x60000020)
        child[0x200:0x206] = bytes.fromhex("b801000000c3")
        # Child export dir at file 0x300 (RVA 0x1100)
        struct.pack_into("<IIHHIIIIIII", child, 0x300, 0, 0, 0, 0, 0x1140, 1, 1, 1, 0x1130, 0x1134, 0x1138)
        struct.pack_into("<IIH", child, 0x330, 0x1000, 0x1150, 0)
        child[0x340:0x34A] = b"child.dll\x00"
        child[0x350:0x359] = b"ChildRun\x00"
        # Child import dir at file 0x400 (RVA 0x1200)
        struct.pack_into("<IIIII", child, 0x400, 0x1240, 0, 0, 0x1260, 0x1240)
        struct.pack_into("<QQ", child, 0x440, 0x1270, 0)
        child[0x460:0x46D] = b"kernel32.dll\x00"
        child[0x470:0x485] = b"\x00\x00WriteProcessMemory\x00"

        # Build parent PE with Rich header, Exports, TLS callback, FindCrypt tables, and embedded child PE
        pe = bytearray(0xE00)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0xC0)
        # Rich header at 0x80..0xA8 (XOR key 0x12345678, VS2022-C++ build 32000 count 5)
        rkey = 0x12345678
        clear_rich = b"DanS" + b"\x00" * 12 + struct.pack("<II", (0x0105 << 16) | 32000, 5)
        kb = struct.pack("<I", rkey)
        enc_rich = bytes(b ^ kb[i & 3] for i, b in enumerate(clear_rich))
        pe[0x80:0x80 + len(enc_rich)] = enc_rich
        pe[0x80 + len(enc_rich):0x80 + len(enc_rich) + 8] = b"Rich" + kb

        pe[0xC0:0xC4] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", pe, 0xC4, 0x8664, 1, 0, 0, 0, 0xF0, 0x2022)
        opt = 0xD8
        struct.pack_into("<H", pe, opt, 0x20B)
        struct.pack_into("<II", pe, opt + 16, 0x1000, 0x1000)
        struct.pack_into("<QII", pe, opt + 24, 0x140000000, 0x1000, 0x200)
        struct.pack_into("<II", pe, opt + 56, 0x2000, 0x200)
        struct.pack_into("<H", pe, opt + 68, 3)
        struct.pack_into("<I", pe, opt + 108, 16)
        struct.pack_into("<II", pe, opt + 112 + 0 * 8, 0x1100, 0x80)  # Exports
        struct.pack_into("<II", pe, opt + 112 + 9 * 8, 0x1200, 40)    # TLS dir
        struct.pack_into("<8sIIIIIIHHI", pe, opt + 0xF0, b".text\0\0\0", 0xC00, 0x1000, 0xC00, 0x200, 0, 0, 0, 0, 0x60000020)
        pe[0x200:0x206] = bytes.fromhex("b82a000000c3")
        # Exports at file 0x300 (RVA 0x1100)
        struct.pack_into("<IIHHIIIIIII", pe, 0x300, 0, 0, 0, 0, 0x1150, 1, 2, 2, 0x1130, 0x1138, 0x1140)
        struct.pack_into("<II", pe, 0x330, 0x1000, 0x1004)
        struct.pack_into("<II", pe, 0x338, 0x1160, 0x1170)
        struct.pack_into("<HH", pe, 0x340, 0, 1)
        for off, raw in ((0x350, b"my_dll.dll\x00"), (0x360, b"InitHook\x00"), (0x370, b"UnloadHook\x00")):
            pe[off:off + len(raw)] = raw
        # TLS dir at file 0x400 (RVA 0x1200) -> callback array at RVA 0x1240 -> callback VA 0x140001000
        struct.pack_into("<Q", pe, 0x418, 0x140001240)
        struct.pack_into("<QQ", pe, 0x440, 0x140001000, 0)
        # FindCrypt constants at file 0x480..0x4E0
        pe[0x480:0x490] = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")  # AES-Sbox
        pe[0x4A0:0x4B0] = b"expand 32-byte k"                                # ChaCha20
        pe[0x4C0:0x4D0] = bytes.fromhex("00000000963007772c610eeeba510999")  # CRC32-IEEE
        # Embedded child PE at file 0x600 (RVA 0x1400)
        pe[0x600:0x600 + len(child)] = child

        sample = self.root / "deep_parent.dll"
        sample.write_bytes(bytes(pe))
        out, report = self.run_unpack(sample, "deep_out", "--recursive", "--no-backends")
        self.assertEqual(report["rich_header"]["xor_key"], 0x12345678)
        self.assertEqual(report["rich_header"]["entries"][0]["tool"], "VS2022-C++")
        self.assertEqual(report["exports"]["dll_name"], "my_dll.dll")
        self.assertEqual([e["name"] for e in report["exports"]["exports"]], ["InitHook", "UnloadHook"])
        self.assertEqual(report["tls_callbacks"], [0x1000])
        algos = {c["algorithm"] for c in report["crypto_constants"]}
        self.assertTrue({"AES-Sbox", "ChaCha20/Salsa20", "CRC32-IEEE"}.issubset(algos))
        root, child_layer = report["layers"]
        self.assertEqual((root["id"], child_layer["parent"], child_layer["origin"]), (0, 0, "section .text"))
        self.assertEqual((out / child_layer["path"]).read_bytes(), bytes(child))
        ch = json.loads((out / child_layer["pe_report"]).read_text(encoding="utf-8"))
        self.assertEqual([e["name"] for e in ch["exports"]["exports"]], ["ChildRun"])
        self.assertIn("write into other programs or run code inside them",
                      [ability["can"] for area in ch["capabilities"] for ability in area["abilities"]])
        ida_txt = (out / "annotations" / "apply_ida.py").read_text(encoding="utf-8")
        self.assertIn("[FindCrypt] AES-Sbox", ida_txt)
        self.assertIn("Export #1: InitHook", ida_txt)
        self.assertIn("TLS Callback #0", ida_txt)

    def test_imports_capabilities_and_rsrc_manifest_rcdata(self):
        # Build a 2-section x64 PE: .text (RVA 0x1000, with import table) and .rsrc (RVA 0x2000)
        pe = bytearray(0xA00)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
        struct.pack_into("<H", pe, 0x98, 0x20B)
        struct.pack_into("<II", pe, 0xA8, 0x1000, 0x1000)
        struct.pack_into("<QII", pe, 0xB0, 0x140000000, 0x1000, 0x200)
        struct.pack_into("<II", pe, 0xD0, 0x3000, 0x200)
        struct.pack_into("<H", pe, 0xDC, 3)
        struct.pack_into("<I", pe, 0x104, 16)
        # Import dir (index 1 at opt+112+8 = 0x110) -> RVA 0x1100, size 40
        struct.pack_into("<II", pe, 0x110, 0x1100, 40)
        # Resource dir (index 2 at opt+112+16 = 0x118) -> RVA 0x2000, size 0x400
        struct.pack_into("<II", pe, 0x118, 0x2000, 0x400)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x188, b".text\0\0\0", 0x400, 0x1000, 0x400, 0x200, 0, 0, 0, 0, 0x60000020)
        struct.pack_into("<8sIIIIIIHHI", pe, 0x1B0, b".rsrc\0\0\0", 0x400, 0x2000, 0x400, 0x600, 0, 0, 0, 0, 0x40000040)
        pe[0x200:0x206] = bytes.fromhex("b82a000000c3")

        # Import descriptor at RVA 0x1100 (file off 0x300)
        struct.pack_into("<IIIII", pe, 0x300, 0x1140, 0, 0, 0x1180, 0x1140)
        pe[0x380:0x38D] = b"kernel32.dll\x00"
        # Hint/Name entries at RVA 0x11A0, 0x11C0, 0x11E0, 0x1200.
        struct.pack_into("<QQQQQ", pe, 0x340, 0x11A0, 0x11C0, 0x11E0, 0x1200, 0)
        pe[0x3A0:0x3B4] = b"\x00\x00IsDebuggerPresent\x00"
        pe[0x3C0:0x3D5] = b"\x00\x00WriteProcessMemory\x00"
        pe[0x3E0:0x3F2] = b"\x00\x00DeviceIoControl\x00"
        pe[0x400:0x415] = b"\x00\x00CreateRemoteThread\x00"

        # Resource tree at .rsrc (RVA 0x2000, file off 0x600) with RT_RCDATA (10) & RT_MANIFEST (24)
        rb = 0x600
        # Root dir (2 ID entries: 10 -> 0x20, 24 -> 0x38)
        struct.pack_into("<IIHHHH", pe, rb + 0x00, 0, 0, 0, 0, 0, 2)
        struct.pack_into("<II", pe, rb + 0x10, 10, 0x80000020)
        struct.pack_into("<II", pe, rb + 0x18, 24, 0x80000038)
        # Type 10 name dir at +0x20 (ID 101 -> lang dir +0x50)
        struct.pack_into("<IIHHHH", pe, rb + 0x20, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", pe, rb + 0x30, 101, 0x80000050)
        # Type 24 name dir at +0x38 (ID 1 -> lang dir +0x68)
        struct.pack_into("<IIHHHH", pe, rb + 0x38, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", pe, rb + 0x48, 1, 0x80000068)
        # Lang dirs at +0x50 -> data entry +0x80, and +0x68 -> data entry +0x90
        struct.pack_into("<IIHHHH", pe, rb + 0x50, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", pe, rb + 0x60, 0x409, 0x80)
        struct.pack_into("<IIHHHH", pe, rb + 0x68, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", pe, rb + 0x78, 0x409, 0x90)

        # Build a small valid ZIP blob for RT_RCDATA
        zip_buf = self.root / "_rc.zip"
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("cfg.txt", "hello rcdata")
        zip_bytes = zip_buf.read_bytes()
        manifest_bytes = b'<assembly><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></assembly>'

        # Place data blobs inside .rsrc at +0xC0 and +0x200
        struct.pack_into("<IIII", pe, rb + 0x80, 0x2000 + 0xC0, len(zip_bytes), 0, 0)
        struct.pack_into("<IIII", pe, rb + 0x90, 0x2000 + 0x200, len(manifest_bytes), 0, 0)
        pe[rb + 0xC0:rb + 0xC0 + len(zip_bytes)] = zip_bytes
        pe[rb + 0x200:rb + 0x200 + len(manifest_bytes)] = manifest_bytes

        sample = self.root / "imp_res.exe"
        sample.write_bytes(bytes(pe))
        out, report = self.run_unpack(sample, "imp_res_out", "--no-backends")
        self.assertIn("kernel32.dll", report["imports"])
        self.assertIn("Imports the calls that start code in another process", report["loader_signs"])
        self.assertNotIn("still_packed", report)
        self.assertLessEqual({"write into other programs or run code inside them", "talk to device drivers"},
                             {ability["can"] for area in report["capabilities"] for ability in area["abilities"]})
        self.assertIn("It asks for administrator rights when it starts.", report["about"]["text"])
        summary = (out / "summary.md").read_text(encoding="utf-8")
        self.assertIn("- **Other programs and services**", summary)
        self.assertIn("## What the file is made of", summary)
        self.assertEqual(report["resources"]["manifest"]["uac_level"], "requireAdministrator")
        self.assertEqual(report["resources"]["rcdata"][0]["format"], "zip")
        self.assertTrue((out / report["resources"]["rcdata"][0]["path"]).is_file())

    def test_stack_and_xorstr_string_recovery(self):
        pe = pe_fixture()
        # Inline movabs xorstr pair: "api.test.local\x00\x00" split into 2x 8-byte blocks
        k1 = 0xA1B2C3D4E5F60718
        k2 = 0x1122334455667788
        c1 = int.from_bytes(b"api.test", "little") ^ k1
        c2 = int.from_bytes(b".local\x00\x00", "little") ^ k2
        code = (
            b"\x48\xb8" + struct.pack("<Q", c1)
            + b"\x48\xb9" + struct.pack("<Q", k1)
            + b"\x48\xba" + struct.pack("<Q", c2)
            + b"\x48\xbb" + struct.pack("<Q", k2)
            + b"\x90" * 64
            # Stack string: mov dword [rsp+0x20], "stac"; mov dword [rsp+0x24], "kstr"
            + b"\xc7\x44\x24\x20stac"
            + b"\xc7\x44\x24\x24kstr"
            + b"\xc3"
        )
        pe[0x200:0x200 + len(code)] = code
        sample = self.root / "xorstr_sample.exe"
        sample.write_bytes(bytes(pe))
        out, report = self.run_unpack(sample, "xorstr_out", "--no-backends")
        vals = {item["value"] for item in report.get("recovered_strings", ())}
        self.assertIn("api.test.local", vals)
        self.assertIn("stackstr", vals)
        ida_script = (out / "annotations" / "apply_ida.py").read_text(encoding="utf-8")
        self.assertIn("api.test.local", ida_script)

    def test_diff_mode_and_yara_option(self):
        old_pe = self.root / "v1.exe"
        old_pe.write_bytes(pe_fixture())
        old_out, _ = self.run_unpack(old_pe, "diff_v1", "--no-backends")

        new_bytes = bytearray(pe_fixture())
        new_bytes[0x240:0x260] = b"https://new.example.invalid/v2\x00".ljust(32, b"\x00")
        new_pe = self.root / "v2.exe"
        new_pe.write_bytes(bytes(new_bytes))

        yar_file = self.root / "test.yar"
        yar_file.write_text('rule TestEndpoint { strings: $a = "new.example.invalid" condition: $a }\n', encoding="utf-8")
        new_out, new_rep = self.run_unpack(new_pe, "diff_v2", "--no-backends", "--yara", yar_file)
        self.assertIn(new_rep["yara"]["status"], ("completed", "skipped"))
        if new_rep["yara"]["status"] == "completed":
            self.assertEqual(new_rep["yara_matches"][0]["rule"], "TestEndpoint")

        diff_out = self.root / "diff_res"
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "unpack.py"), "--diff", str(old_out), str(new_out), "-o", str(diff_out)],
            text=True, capture_output=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        diff_data = json.loads((diff_out / "diff.json").read_text(encoding="utf-8"))
        self.assertFalse(diff_data["identical_sha256"])
        self.assertIn("https://new.example.invalid/v2", diff_data["iocs"]["urls"]["added"])
        self.assertTrue((diff_out / "diff.md").is_file())

    def test_automatic_vmprotect_sidecar(self):
        self.source.write_bytes(pe_fixture(b".vmp0"))
        producer = self.source.with_name(f"{self.source.stem}_unpacked")
        vmp_fixture(producer, self.source.read_bytes())
        _, report = self.run_unpack(self.source, "auto")
        self.assertEqual(report["backend_mode"], "auto")
        self.assertEqual([(item["backend"], item["status"]) for item in report["backends"]],
                         [("vmpunpack", "completed"), ("novmp", "skipped")])

        _, report = self.run_unpack(self.source, "built-ins", "--no-backends")
        self.assertEqual(report["backend_mode"], "off")
        self.assertFalse(report.get("backends"))

    def test_automatic_mergen_checks_entry_and_budget(self):
        with patch("unpack_backends.executable", return_value="lifter"):
            self.assertEqual(automatic_mergen(PE.parse(pe_fixture()), True)["status"], "pending")
            self.assertIsNone(automatic_mergen(PE.parse(pe_fixture(b".vmp0")), True))
            self.assertEqual(automatic_mergen(PE.parse(pe_fixture()), False)["status"], "skipped")

    def test_worker_backend_selection_and_unavailable_engine(self):
        def choices(data):
            return dict(worker_backend_choices(data, PE.parse(data)))

        self.assertEqual(choices(pe_fixture()), {})
        self.assertEqual(set(choices(pe_fixture(b".vmp0"))), {"mergen", "vmpunpack"})
        self.assertEqual(set(choices(packed_renamed_vmp_fixture())), {"vmpunpack"})

    def test_backend_failure_and_timeout_preserve_other_outputs(self):
        for script, message in (("raise SystemExit(7)", "status 7"), ("import time; time.sleep(30)", "timed out")):
            with self.subTest(message=message), self.assertRaisesRegex(FormatError, message):
                invoke([sys.executable, "-c", script], self.root, self.root / "backend.log", 0.5, 0)
        self.assertEqual(self.source.read_bytes(), pe_fixture())

    def test_automatic_vmp_checks_setup(self):
        digest = sha256(self.source.read_bytes()).hexdigest()
        opts = SimpleNamespace(dump=None)
        with patch("unpack_backends.vmp_setup_problem", return_value=None):
            _, result = automatic_vmp(self.source, digest, opts, True, False, [])
            self.assertEqual(result["status"], "pending")
            _, result = automatic_vmp(self.source, digest, opts, True, True, [])
            self.assertEqual(result["status"], "skipped")
        with patch("unpack_backends.vmp_setup_problem", return_value="Engine unavailable"):
            _, result = automatic_vmp(self.source, digest, opts, True, False, [])
            self.assertEqual(result, {"status": "skipped", "reason": "Engine unavailable"})

    def test_vmp_import_and_mismatch(self):
        producer = self.root / "Windows output"
        vmp_fixture(producer, self.source.read_bytes())
        _, report = self.run_unpack(self.source, "matched", "--vmpunpack-output", producer)
        self.assertEqual(report["backends"][0]["status"], "completed")
        self.assertEqual(report["analysis_image"]["entry_rva"], 0x1000)

        changed = self.source.read_bytes() + b"different overlay"
        self.source.write_bytes(changed)
        _, report = self.run_unpack(self.source, "mismatched", "--backend", "vmpunpack",
                                    "--vmpunpack-output", producer, code=1)
        self.assertIn("different input", report["backends"][0]["error"])

    @unittest.skipUnless(os.name == "nt", "vmpunpack process dispatch is Windows-only")
    def test_windows_python_runner(self):
        producer = self.root / "producer"
        vmp_fixture(producer, self.source.read_bytes())
        adapter = self.root / "controlled runner.py"
        adapter.write_text(
            "import pathlib, shutil, sys\n"
            "assert sys.argv[2] == '-o' and sys.argv[4:] == ['--timeout', '300']\n"
            "assert pathlib.Path(sys.argv[1]).read_bytes()[:2] == b'MZ'\n"
            "shutil.copytree(pathlib.Path(__file__).parent / 'producer', sys.argv[3])\n",
            encoding="utf-8",
        )
        _, report = self.run_unpack(self.source, "ran", "--backend", "vmpunpack", "--vmpunpack", adapter)
        self.assertEqual(report["backends"][0]["status"], "completed")


if __name__ == "__main__":
    unittest.main()
