from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import unpack_unicorn
from unpack import PE
from unpack_oep import NothingUnpacked
from unpack_start import Start

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "packers"))
import packers  # noqa: E402

PRINTED = [
    "nccreate", "create 300 300 700 500", "showwindow", "timer", "command 100", "command 100", "command 100",
    "loop 7 pressed 3",
    "init 9", "dialog command 201 ready checked 1", "dialog command 1 ready checked 1", "dialog result 42 read 1",
    "deaf 1",
    "init 4", "dialog command 201 ready checked 1", "dialog command 1 ready checked 1", "resource 42",
    "box 6 1",
    "init 3", "dialog command 201 ready checked 1", "dialog command 1 ready checked 1", "modeless gone 1",
    "hooks clicks 1 keys 1", "button 1", "moved 1", "set 5 6", "idle 1", "foreground changes 1",
    "posted 0 5", "msgwait 258", "chars GinA|x",
    "fmt    ab|7   |-005|+3|0xff|123456789012|abcdef012345|9|9029|xy|5   |wide|ws|narrow",
    "console 1 probe 1 11 120", "keys 10 13 13 1", "line 1",
    "scan 3 12 31 ab", "octal 2 15 0", "typed -1", "raw 1 1", "done",
]

CLOCK = r"""
#include <windows.h>
#include <stdio.h>
static int seconds, clicks;
static LRESULT CALLBACK window(HWND hwnd, UINT message, WPARAM w, LPARAM l)
{
    PAINTSTRUCT paint;
    char text[16];
    if (message == WM_TIMER && w == 1 && ++seconds == 900) {
        KillTimer(hwnd, 1);
        printf("waited %d seconds\n", seconds);
        SetTimer(hwnd, 2, 50, 0);
    } else if (message == WM_TIMER && w == 2) {
        InvalidateRect(hwnd, 0, TRUE);
    } else if (message == WM_PAINT) {
        BeginPaint(hwnd, &paint);
        for (int i = 0; i < 60; i++) TextOutA(paint.hdc, i, 10, text, wsprintfA(text, "%u", GetTickCount()));
        EndPaint(hwnd, &paint);
    } else if (message == WM_LBUTTONDOWN) {
        clicks++;
    } else if (message == WM_DESTROY) {
        printf("closed after %d clicks\n", clicks);
        PostQuitMessage(0);
    }
    return DefWindowProcA(hwnd, message, w, l);
}
int main(void)
{
    WNDCLASSA cls = {.lpfnWndProc = window, .lpszClassName = "clock"};
    MSG message;
    RegisterClassA(&cls);
    HWND hwnd = CreateWindowA("clock", "Clock", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 200, 0, 0, 0, 0);
    SetTimer(hwnd, 1, 1000, 0);
    while (GetMessageA(&message, 0, 0, 0)) DispatchMessageA(&message);
    return 0;
}
"""


@unittest.skipIf(packers.compiler_missing() or unpack_unicorn.unicorn_problem(),
                 packers.compiler_missing() or "unicorn package not installed")
class UiTests(unittest.TestCase):
    def test_windows_dialogs_input_and_console_answer_a_program(self):
        """ui.c prints what it gets. A person presses buttons, moves the mouse, types and reads for a while."""
        for bits, machine in packers.MACHINES.items():
            with self.subTest(bits), tempfile.TemporaryDirectory() as folder:
                program, resources = Path(folder) / "ui.exe", Path(folder) / "resources.o"
                subprocess.run([f"{machine}-windres", str(HERE / "ui.rc"), str(resources)], check=True)
                subprocess.run([f"{machine}-gcc", "-w", "-O1", "-fno-builtin", "-s", str(HERE / "ui.c"), str(resources),
                                "-o", str(program)], check=True)
                data = program.read_bytes()
                try:
                    details = unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "ui.exe"),
                                                                Path(folder) / "out", 60, None)[4]
                except NothingUnpacked as exc:
                    details = exc.details
                self.assertEqual(details["behavior"]["printed"], PRINTED)

    def test_a_window_that_only_redraws_is_closed_and_one_that_counts_is_not(self):
        for bits, machine in packers.MACHINES.items():
            with self.subTest(bits), tempfile.TemporaryDirectory() as folder:
                source, program = Path(folder) / "clock.c", Path(folder) / "clock.exe"
                source.write_text(CLOCK)
                subprocess.run([f"{machine}-gcc", "-w", "-O1", "-s", str(source), "-lgdi32", "-o", str(program)], check=True)
                data = program.read_bytes()
                with self.assertRaises(NothingUnpacked) as caught:
                    unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "clock.exe"),
                                                      Path(folder) / "out", 60, None)
                self.assertEqual(caught.exception.details["behavior"]["printed"], ["waited 900 seconds", "closed after 8 clicks"])


if __name__ == "__main__":
    unittest.main()
