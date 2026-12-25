"""The Windows functions that both emulators share, asked by a real program."""

from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

import unpack_child
import unpack_unicorn
from unpack import PE
from unpack_start import Launch, Start
from unpack_system import WindowsBasics
from unpack_x86 import SCOPES

HERE = Path(__file__).resolve().parent / "packers"
sys.path.insert(0, str(HERE))
import packers  # noqa: E402

LIBRARIES = ("ole32", "oleaut32", "shlwapi", "shell32", "psapi", "version", "ntdll", "uuid", "bcrypt", "gdi32")


class MessageTests(unittest.TestCase):
    def test_a_message_box_gets_the_default_button_of_the_program(self):
        """A person would have to answer these, so system.c cannot ask them."""
        yes_no, second, third = 4, 0x100, 0x200
        for style, answer in ((0, 1), (yes_no, 6), (yes_no | second, 7), (3 | third, 2), (2, 5), (0x2134, 7), (second, 1)):
            self.assertEqual(WindowsBasics.api_MessageBox(SimpleNamespace(log=[]), [0, 0, 0, style], False), answer, hex(style))


@unittest.skipIf(packers.compiler_missing() or unpack_unicorn.unicorn_problem(),
                 packers.compiler_missing() or "unicorn package not installed")
class SystemTests(unittest.TestCase):
    def test_the_exception_handlers_match_their_source(self):
        with tempfile.TemporaryDirectory() as folder:
            built, code = Path(folder) / "scopes.o", Path(folder) / "scopes.bin"
            subprocess.run(["i686-w64-mingw32-as", str(HERE / "scopes.s"), "-o", str(built)], check=True)
            subprocess.run(["i686-w64-mingw32-objcopy", "-O", "binary", "-j", ".text", str(built), str(code)], check=True)
            self.assertEqual(code.read_bytes()[:len(SCOPES)], SCOPES)

    def test_answers_match_windows(self):
        """system.c names each wrong answer. Run it on Windows or with Wine to check the questions themselves."""
        for bits, machine in packers.MACHINES.items():
            with self.subTest(bits), tempfile.TemporaryDirectory() as folder:
                program, resources = Path(folder) / "system.exe", Path(folder) / "resources.o"
                subprocess.run([f"{machine}-windres", str(HERE / "system.rc"), str(resources)], check=True)
                subprocess.run([f"{machine}-gcc", "-w", "-O1", "-fno-builtin", "-s", str(HERE / "system.c"), str(HERE / "guarded.S"),
                                str(resources), "-o", str(program),
                                *(f"-l{name}" for name in LIBRARIES)], check=True)
                data = program.read_bytes()
                details = unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "system.exe"),
                                                            Path(folder) / "out", 30, None)[4]
                self.assertEqual(details["ended"], "exit")
                self.assertEqual(details["behavior"]["printed"], ["297 checks, 0 wrong"])
                self.assertFalse(details["behavior"]["processes"][0]["code_started"])
                # The questions open system DLLs. A copy of one is no program that the asker carried.
                self.assertEqual([item["origin"] for item in details["dumped_payloads"] if item["kind"] == "pe"], [])

    def test_a_relaunch_only_inherits_a_mutex_if_the_parent_overlaps(self):
        source = r'''
#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv) {
    HANDLE mutex = CreateMutexW(NULL, TRUE, L"Local\\PeelbackRelaunchMutex");
    BOOL existed = GetLastError() == ERROR_ALREADY_EXISTS;
    if (argc > 1 && argv[1][0] == 'c') {
        puts(existed ? "child opened mutex" : "child created mutex");
        return 0;
    }
    char path[MAX_PATH], command[MAX_PATH + 32];
    STARTUPINFOA info = {sizeof info};
    PROCESS_INFORMATION child;
    GetModuleFileNameA(NULL, path, sizeof path);
    snprintf(command, sizeof command, "\"%s\" child", path);
    if (!mutex || !CreateProcessA(path, command, NULL, NULL, FALSE, 0, NULL, NULL, &info, &child))
        return 1;
    if (argc > 1)
        WaitForSingleObject(child.hProcess, INFINITE);
    return 0;
}
'''
        for bits, machine in packers.MACHINES.items():
            with self.subTest(bits=bits), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                (root / "mutex.c").write_text(source)
                program = root / "mutex.exe"
                subprocess.run([f"{machine}-gcc", "-Os", "-s", str(root / "mutex.c"), "-o", str(program)], check=True)
                data = program.read_bytes()
                for overlap in (False, True):
                    start = Start.first(data, program.name)
                    if overlap:
                        start = Start(data, Launch(start.program, start.command + " wait"))
                    with self.assertRaises(unpack_child.NothingUnpacked) as result:
                        unpack_child.follow_starts(PE.parse(data), start, root / str(overlap), 15, None)
                    expected = "child opened mutex" if overlap else "child created mutex"
                    self.assertEqual(result.exception.details["behavior"]["printed"], [expected])


if __name__ == "__main__":
    unittest.main()
