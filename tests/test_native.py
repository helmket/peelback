import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

import unpack_cpu
import unpack_unicorn
import unpack_unicorn_ext
import unpack_win32io
from unpack_start import Start
from unpack_waits import CLOCK_PAGE, CYCLES_PER_MS, QPC_FREQUENCY
from tests.test_recovery import PE, CODE, build_pe


def sandbox(wide):
    from unicorn import UC_MODE_64
    from unpack_x86 import Sandbox32

    data = build_pe([(b".text", 0x1000, b"\xc3", CODE)], wide)
    pe, start = PE.parse(data), Start.first(data, "probe.exe")
    if wide:
        return unpack_unicorn._Sandbox(unpack_unicorn_ext.new_guest(UC_MODE_64), data, pe, start)
    return Sandbox32(data, pe, start, unpack_unicorn.BASE_DLL_EXPORTS)


@unittest.skipIf(unpack_unicorn.unicorn_problem(), "requires Unicorn")
class NativeProfileTests(unittest.TestCase):
    def test_native_export_bytes_and_wow64_service_number(self):
        from unicorn.x86_const import UC_X86_REG_EAX

        box = sandbox(True)
        nt = box._module_address("ntdll.dll", "NtSystemDebugControl")
        self.assertEqual(box.mu.mem_read(nt, 20), bytes.fromhex("4c8bd1b8bf010000f604250803fe7f0175030f05"))

        box = sandbox(False)
        nt = box._module_address("ntdll.dll", "NtYieldExecution")
        self.assertEqual(box.mu.mem_read(nt, 6), bytes.fromhex("b846000100ba"))
        address = box.base + 0x1000
        # Call the WoW64 transition slot with the service number from the export.
        code = bytes.fromhex("b84600010064ff15c0000000")
        box.mu.mem_write(address, code)
        box._start(address, box.stack_top - 0x400)
        box.mu.emu_start(address, address + len(code))
        self.assertEqual(box.mu.reg_read(UC_X86_REG_EAX), 0x40000024)

    def test_cpu_leaves_and_xcr0_in_both_widths(self):
        from unicorn import x86_const as x86
        for wide in (False, True):
            with self.subTest(wide=wide):
                box = sandbox(wide)
                if wide:
                    unpack_cpu.hook_cpu(box)
                addr = box.base + 0x1000
                box.mu.mem_write(addr, b"\x0f\xa2")
                regs = x86.UC_X86_REG_EAX, x86.UC_X86_REG_EBX, x86.UC_X86_REG_ECX, x86.UC_X86_REG_EDX

                def cpuid(leaf, subleaf=0):
                    box.mu.reg_write(regs[0], leaf)
                    box.mu.reg_write(regs[2], subleaf)
                    box.mu.emu_start(addr, addr + 2)
                    return tuple(box.mu.reg_read(reg) for reg in regs)

                self.assertEqual(cpuid(0, 9), (0x16, 0x756E6547, 0x6C65746E, 0x49656E69))
                self.assertEqual(cpuid(4, 3), (0x1C03C163, 0x01C0003F, 0x1FFF, 6))
                self.assertEqual(cpuid(4, 4), (0, 0, 0, 0))
                self.assertEqual(cpuid(7, 1), (0, 0, 0, 0))
                self.assertEqual(cpuid(0xB, 1)[1], 4)
                self.assertFalse(cpuid(1)[2] & 1 << 28, "Unicorn cannot run AVX")
                self.assertEqual(cpuid(0xD, 0)[:2], (0x1B, 576))
                self.assertEqual(cpuid(0x80000000)[0], 0x80000008)
                brand = b"".join(struct.pack("<4I", *cpuid(leaf, 9)) for leaf in range(0x80000002, 0x80000005))
                self.assertIn(b"G5400", brand)
                self.assertEqual(cpuid(0x40000000), cpuid(0x16))

                box.mu.mem_write(addr, b"\x31\xc9\x0f\x01\xd0")
                box.mu.ctl_remove_cache(addr, addr + 5)
                box.mu.emu_start(addr, addr + 5)
                self.assertEqual(box.mu.reg_read(regs[0]), 3)

    def test_debugger_queries_and_thread_flags(self):
        for wide in (False, True):
            with self.subTest(wide=wide):
                box = sandbox(wide)
                out = box._heap(4096)
                handle = box.CURRENT_THREAD
                self.assertEqual(box.nt_SetInformationThread((0xFFFF, 0x11, 0, 0)), 0xC0000008)
                self.assertEqual(box.nt_SetInformationThread((handle, 0x11, 0, 0)), 0)
                self.assertEqual(box.nt_QueryInformationThread((handle, 0x11, out, 4, 0)), 0xC0000004)
                self.assertEqual(box.nt_QueryInformationThread((handle, 0x11, out + 1, 1, 0)), 0x80000002)
                self.assertEqual(box.nt_QueryInformationThread((handle, 0x11, out, 1, 0)), 0)
                self.assertEqual(box.mu.mem_read(out, 1), b"\x01")
                self.assertEqual(box.nt_QueryObject((0, 3, 0, 0, out)), 0xC0000004)
                size = box._u32(out)
                self.assertEqual(box.nt_QueryObject((0, 3, out, size, 0)), 0)
                entry = out + box.PTR
                name = box._rp(entry + box.PTR)
                self.assertEqual(box._text(name, True), "DebugObject")
                self.assertEqual(box._u32(entry + 2 * box.PTR), 0)
                lock = box.api_CreateMutex((0, 0, 0), False)
                self.assertEqual(box.api_SetHandleInformation((lock, 2, 2)), 1)
                self.assertEqual(box.nt_Close((lock,)), 0xC0000235)
                self.assertEqual(box.api_SetHandleInformation((lock, 2, 0)), 1)
                self.assertEqual(box.nt_Close((lock,)), 0)
                self.assertEqual(box.nt_Close((lock,)), 0xC0000008)

    def test_shared_time_and_write_watch(self):
        for wide in (False, True):
            with self.subTest(wide=wide):
                box = sandbox(wide)
                out = box._heap(64)
                initial_tsc = box.tsc
                box._advance(box.tick + 30)
                self.assertEqual(box.tsc - initial_tsc, 30 * CYCLES_PER_MS)
                box.nt_QueryPerformanceCounter((out, out + 8))
                counter, frequency = struct.unpack("<QQ", box.mu.mem_read(out, 16))
                self.assertEqual((counter, frequency), (box.tick * 10000, QPC_FREQUENCY))
                ticks = struct.unpack("<Q", box.mu.mem_read(CLOCK_PAGE + 0x320, 8))[0]
                self.assertEqual(ticks * box._u32(CLOCK_PAGE + 4) >> 24, box.api_GetTickCount(()))
                base = box.api_VirtualAlloc((0, 8192, 0x203000, 4))
                box.mu.mem_write(base + 4096, b"\0")  # Even a write of the existing value sets the watch.
                pages, count, granularity = out, out + 16, out + 24
                box._wp(count, 2)
                self.assertEqual(box.api_GetWriteWatch((1, base, 8192, pages, count, granularity)), 0)
                self.assertEqual((box._rp(pages), box._rp(count), box._u32(granularity)), (base + 4096, 1, 4096))
                box._wp(count, 2)
                self.assertEqual(box.api_GetWriteWatch((0, base, 8192, pages, count, granularity)), 0)
                self.assertEqual(box._rp(count), 0)
                self.assertTrue(box.api_VirtualFree((base, 0, 0x8000)))


QUESTIONS = {"debug": ("-lpsapi", "-luser32"), "timing": ("-lwinmm", "-liphlpapi"), "machine": ("-lpsapi", "-lpowrprof"),
             "menus": ("-luser32",)}


@unittest.skipIf(unpack_unicorn.unicorn_problem(), "requires Unicorn")
class QuestionProgramTests(unittest.TestCase):
    def test_sandbox_questions_get_the_answers_of_a_normal_pc(self):
        for name, libraries in QUESTIONS.items():
            for arch in ("x86_64", "i686"):
                compiler = shutil.which(f"{arch}-w64-mingw32-gcc")
                if not compiler:
                    continue
                with self.subTest(name=name, arch=arch), tempfile.TemporaryDirectory() as folder:
                    program = Path(folder, f"{name}.exe")
                    source = Path(__file__).with_name(f"questions_{name}.c")
                    subprocess.run([compiler, "-O1", "-s", str(source), "-o", str(program), *libraries], check=True)
                    lines = answers(program, Path(folder, "out"))
                    self.assertGreater(len(lines), 10)
                    wrong = [line for line in lines if line.endswith("DETECTED")]
                    self.assertEqual(wrong, [])


def answers(program, destination):
    """Emulate a question program and return the lines that it printed."""
    seen, create = [], unpack_win32io.Win32IO.__init__

    def keep(self, *a, **k):
        create(self, *a, **k)
        seen.append(self)

    data = program.read_bytes()
    unpack_win32io.Win32IO.__init__, limit = keep, unpack_win32io.MAX_PRINTED
    unpack_win32io.MAX_PRINTED = 1 << 20
    try:
        unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, program.name), destination, timeout=60)
    except Exception as exc:  # A program that only asks has nothing to unpack.
        if type(exc).__name__ != "NothingUnpacked":
            raise
    finally:
        unpack_win32io.Win32IO.__init__, unpack_win32io.MAX_PRINTED = create, limit
    printed = max((box.printed for box in seen), key=len, default="")
    return [line for line in printed.splitlines() if line.endswith((" OK", " DETECTED"))]


if __name__ == "__main__":
    unittest.main()
