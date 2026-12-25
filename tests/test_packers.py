"""Build custom packers and loaders with MinGW, unpack them, and compare the result with the original program."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import unpack_unicorn
from unpack import PE
from unpack_triage import parse_pe_exports

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tests" / "packers")]
from benchmark_packers import import_set, matching, read_rva  # noqa: E402
import packers  # noqa: E402
from packers import CHECK_DEBUGGER, COMPRESS, HIDE_IMPORTS, MOVE_DATA, REDIRECT, WIPE_CONFIG  # noqa: E402

EVERYTHING = COMPRESS | HIDE_IMPORTS | REDIRECT | MOVE_DATA | CHECK_DEBUGGER | WIPE_CONFIG


@unittest.skipIf(packers.compiler_missing() or unpack_unicorn.unicorn_problem(),
                 packers.compiler_missing() or "unicorn package not installed")
class CustomPackerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory(prefix="peelback-packers-")
        cls.addClassCleanup(directory.cleanup)
        cls.folder = Path(directory.name)
        cls.payload = {bits: packers.build_payload(bits, cls.folder) for bits in (32, 64)}
        for bits in (32, 64):  # Compile each stub once, before the threads need it.
            packers.pack(cls.payload[bits], 0, cls.folder)

    def unpack(self, name, data):
        """Unpack data like the worker does. Returns the report and the bytes of the innermost program."""
        source, output = self.folder / f"{name}.exe", self.folder / f"{name}.out"
        source.write_bytes(data)
        subprocess.run([sys.executable, "-B", str(ROOT / "unpack.py"), str(source), "--unpack-only", "--recursive",
                        "--backend-timeout", "20", "-o", str(output)], check=False, capture_output=True, timeout=120,
                       env={**os.environ, "PEELBACK_UNSAFE_HOST_CLI": "1"})
        report = json.loads((output / "report.json").read_text(encoding="utf-8"))
        final = report.get("final_result") or report.get("rebuilt_pe")
        return report, (output / final["path"]).read_bytes() if final else b""

    def same_program(self, found, bits, minimum=0.97, original=None):
        original = original or self.payload[bits]
        self.assertTrue(found, "nothing was unpacked")
        got, want = PE.parse(found), PE.parse(original)
        self.assertEqual(got.entry_rva, want.entry_rva)
        self.assertLessEqual(import_set(original, want), import_set(found, got))
        text = want.sections[0]
        size = min(text.raw_size, text.virtual_size)
        code = original[text.raw_offset:text.raw_offset + size]
        self.assertGreater(matching(code, read_rva(found, got, text.rva, size)) / size, minimum)

    def check(self, cases):
        """Run (name, build, assertion) cases in parallel, since each one is its own process."""
        with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
            jobs = [(name, pool.submit(lambda name=name, build=build: self.unpack(name, build())), verify)
                    for name, build, verify in cases]
            for name, job, verify in jobs:
                with self.subTest(name):
                    verify(*job.result())

    def test_packed_in_place(self):
        options = {"encrypted": 0, "compressed": COMPRESS, "hidden-imports": HIDE_IMPORTS,
                   "redirected-imports": COMPRESS | HIDE_IMPORTS | REDIRECT, "everything": EVERYTHING}
        self.check([(f"{name}{bits}", lambda bits=bits, flags=flags: packers.pack(self.payload[bits], flags, self.folder),
                     lambda report, found, bits=bits: self.same_program(found, bits))
                    for name, flags in options.items() for bits in (32, 64)])

    def test_a_packed_library_stays_a_library(self):
        def verify(report, found, bits, library):
            self.same_program(found, bits, original=library)
            self.assertTrue(report["rebuilt_pe"]["path"].endswith("rebuilt.dll"))
            self.assertEqual([item["name"] for item in parse_pe_exports(found, PE.parse(found))["exports"]], ["greet"])
        cases = []
        for bits in (32, 64):
            library = packers.build_payload(bits, self.folder, library=True)
            cases.append((f"packed-library{bits}", lambda library=library: packers.pack(library, EVERYTHING, self.folder),
                          lambda report, found, bits=bits, library=library: verify(report, found, bits, library)))
        self.check(cases)

    def test_two_packers_around_one_program(self):
        def twice(bits):
            inner = packers.pack(self.payload[bits], EVERYTHING, self.folder)
            return packers.pack(inner, EVERYTHING, self.folder, key=99, name=b".two")
        self.check([(f"twice{bits}", lambda bits=bits: twice(bits),
                     lambda report, found, bits=bits: self.same_program(found, bits)) for bits in (32, 64)])

    def test_loaders_give_back_the_exact_file(self):
        def verify(report, found, bits, started):
            self.assertEqual(found, self.payload[bits])
            self.assertEqual(report["layers"][report["final_result"]["layer"]].get("run"), "started")
            behavior = report["backends"][0].get("behavior") or {}
            if started == "DROPPED":
                self.assertTrue(behavior["files_written"][0]["path"].endswith("svc32.exe"))
                self.assertIn("svc32.exe", behavior["commands"][0])
            if started in ("HOLLOWED", "INJECTED"):
                self.assertTrue(behavior["processes"][0]["memory_written"])
        kinds = [("FROM_DATA", "XORSHIFT", "IN_PROCESS"), ("FROM_RESOURCE", "CRYPTOAPI_RC4", "HOLLOWED"),
                 ("FROM_OVERLAY", "LZNT1", "IN_THREAD"), ("FROM_DATA", "BCRYPT_AES", "DROPPED"),
                 ("FROM_RESOURCE", "XORSHIFT", "INJECTED")]
        self.check([(f"{start.lower()}{bits}", lambda bits=bits, start=start, kind=(source, coding, start):
                     packers.wrap(self.payload[bits], bits, self.folder / f"{start}{bits}", *kind),
                     lambda report, found, bits=bits, start=start: verify(report, found, bits, start))
                    for source, coding, start in kinds for bits in (32, 64)])

    def test_unusual_ways_to_start_a_payload(self):
        def verify(report, found, bits, name):
            self.assertEqual(found, self.payload[bits])
            self.assertEqual(report["layers"][report["final_result"]["layer"]].get("run"), "started")
            restarts = report["backends"][0].get("restarts", [])
            self.assertEqual(len(restarts), name in ("restarted", "copied"), restarts)
        with ThreadPoolExecutor(2) as pool:
            loaders = dict(zip((32, 64), pool.map(
                lambda bits: packers.tricks(self.payload[bits], bits, self.folder / f"tricks{bits}"), (32, 64))))
        self.check([(f"{name.replace(' ', '-')}{bits}", lambda loader=loader: loader,
                     lambda report, found, bits=bits, name=name: verify(report, found, bits, name))
                    for bits in (32, 64) for name, loader in loaders[bits].items()])

    def test_a_cautious_loader_without_signs_of_packing(self):
        def verify(report, found, bits):
            self.assertEqual(found, self.payload[bits])
            self.assertFalse({"packing_signs", "loader_signs", "still_packed"} & set(report))
        self.check([(f"uuids{bits}", lambda bits=bits:
                     packers.wrap(self.payload[bits], bits, self.folder / f"uuids{bits}", coding="UUIDS"),
                     lambda report, found, bits=bits: verify(report, found, bits)) for bits in (32, 64)])

    def test_loaders_that_start_outside_main(self):
        def verify(report, found, bits):
            self.assertEqual(found, self.payload[bits])
            self.assertEqual(report["layers"][report["final_result"]["layer"]].get("run"), "started")
        self.check([(f"{host.lower()}{bits}", lambda bits=bits, host=host:
                     packers.wrap(self.payload[bits], bits, self.folder / f"{host}{bits}", host=host),
                     lambda report, found, bits=bits: verify(report, found, bits))
                    for host in packers.HOSTS[1:] for bits in (32, 64)])

    def test_a_loader_whose_threads_share_the_work(self):
        self.check([(f"threads{bits}", lambda bits=bits:
                     packers.wrap(self.payload[bits], bits, self.folder / f"threads{bits}", coding="THREADS"),
                     lambda report, found, bits=bits: self.assertEqual(found, self.payload[bits])) for bits in (32, 64)])

    def test_loaders_that_wipe_every_copy_of_the_headers(self):
        def verify(found, bits, start):
            # Without headers, nothing tells where the 32-bit code was before it was relocated.
            self.same_program(found, bits, 0.97 if start == "NO_SIGNATURES" else 0.9)
            got, want = PE.parse(found), PE.parse(self.payload[bits])
            names = [section.name for section in want.sections]
            self.assertEqual((got.image_base, [section.name for section in got.sections][:len(names)]) ==
                             (want.image_base, names), start == "NO_SIGNATURES")
        self.check([(f"{start.lower()}{bits}", lambda bits=bits, start=start:
                     packers.wrap(self.payload[bits], bits, self.folder / f"{start}{bits}", start=start),
                     lambda report, found, bits=bits, start=start: verify(found, bits, start))
                    for start in ("NO_SIGNATURES", "NO_HEADERS") for bits in (32, 64)])

    def test_packers_and_loaders_inside_each_other(self):
        def loader_in_packer(bits):
            inner = packers.wrap(self.payload[bits], bits, self.folder / f"inner{bits}", "FROM_RESOURCE", start="HOLLOWED")
            return packers.pack(inner, EVERYTHING, self.folder)

        def cautious_loader_in_packer(bits):
            return packers.pack(packers.wrap(self.payload[bits], bits, self.folder / f"cautious{bits}", coding="UUIDS"),
                                EVERYTHING, self.folder)

        def packer_in_loader(bits):
            return packers.wrap(packers.pack(self.payload[bits], EVERYTHING, self.folder), bits, self.folder / f"outer{bits}")

        def verify(report, found, bits):
            self.assertGreaterEqual(len(report["layers"]), 2)
            self.same_program(found, bits)
        self.check([(f"{build.__name__}{bits}", lambda bits=bits, build=build: build(bits),
                     lambda report, found, bits=bits: verify(report, found, bits))
                    for build in (loader_in_packer, cautious_loader_in_packer, packer_in_loader) for bits in (32, 64)])


if __name__ == "__main__":
    unittest.main()
