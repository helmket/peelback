"""The Windows functions that both emulators share, asked by a real program."""

from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import unpack_child
import unpack_unicorn
from unpack import PE
from unpack_carve import find_pes, load_image
from unpack_loader import Child
from unpack_start import Launch, Start
from unpack_system import WindowsBasics
from unpack_x86 import SCOPES, Sandbox32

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


@unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")
class EvidenceTests(unittest.TestCase):
    def setUp(self):
        from tests.test_recovery import PROGRAM
        self.data, self.pe = PROGRAM, PE.parse(PROGRAM)
        self.box = Sandbox32(PROGRAM, self.pe, Start.first(PROGRAM, "parent.exe"), unpack_unicorn.BASE_DLL_EXPORTS)

    def test_only_a_complete_copy_can_inherit_a_start_at_its_destination(self):
        box, child = self.box, Child("child.exe", 50000)
        process, _ = box._add_child(child)
        source = box._heap(len(self.data))
        box.mu.mem_write(source, self.data)
        base = child.allocate(0, 0x8000)
        other = child.allocate(0, 0x1000)
        for size in (2, self.pe.headers_size):
            self.assertTrue(box._write_child(process, base + 0x1000, source, size, 0))
            self.assertFalse(any(blob == self.data for _, _, blob, _ in box.collect_children()))
        self.assertTrue(box._write_child(process, base + 0x1000, source, len(self.data), 0))
        for address, expected in ((other, None), (base, "uncertain"), (base + 0x1000 + self.pe.entry_rva, True)):
            box._child_start(child, address)
            copies = [run for _, _, blob, run in box.collect_children() if blob == self.data]
            self.assertTrue(copies)
            self.assertEqual(set(copies), {expected})
        self.assertTrue(box.api_VirtualFreeEx((process, base, 0, 0x8000)))
        child.allocate(base, 0x8000)
        child.write(base + 0x1000, self.data)
        self.assertIsNone(box.collect_children()[-1][3])

    def test_a_start_past_the_image_does_not_replace_its_entry_point(self):
        child, base = Child("child.exe", 50000), 0x100000
        image = load_image(self.data) + bytes(0x1000)
        child.allocate(base, len(image))
        child.starts.append(base + self.pe.image_size)
        for expected in ("uncertain", True):
            _, _, blob, run = next(self.box._child_payloads(child, base, image))
            self.assertEqual((run, PE.parse(blob).entry_rva), (expected, self.pe.entry_rva))
            child.starts.append(base + self.pe.entry_rva)

    def test_a_prefixed_file_survives_reuse_with_its_zero_padding(self):
        box, data = self.box, b"size" + self.data
        for kind in ("heap", "virtual", "overwrite"):
            with self.subTest(kind):
                address = box._heap(len(data)) if kind == "heap" else box._allocate(len(data))
                box.mu.mem_write(address, data)
                if kind == "heap":
                    self.assertTrue(box._free_heap(address))
                    self.assertEqual(box._heap(len(data)), address)
                elif kind == "virtual":
                    self.assertTrue(box.api_VirtualFree((address, 0, 0x8000)))
                else:
                    box.crt_memset((address, 0, len(data)))
                found = [b.base + off for b in box._payload_blocks() if b.contents
                         for off, blob, _ in find_pes(b.contents) if blob == self.data]
                self.assertIn(address + 4, found)


@unittest.skipIf(packers.compiler_missing() or unpack_unicorn.unicorn_problem(),
                 packers.compiler_missing() or "unicorn package not installed")
class SystemTests(unittest.TestCase):
    def test_guest_memory_budget_covers_views_children_and_private_allocations(self):
        from unicorn import UC_ARCH_X86, UC_MODE_64, Uc

        with tempfile.TemporaryDirectory() as folder:
            for bits in packers.MACHINES:
                with self.subTest(bits):
                    data = packers.build_payload(bits, Path(folder))
                    pe, start = PE.parse(data), Start.first(data, "budget.exe")
                    box = (Sandbox32(data, pe, start, unpack_unicorn.BASE_DLL_EXPORTS) if bits == 32 else
                           unpack_unicorn._Sandbox(Uc(UC_ARCH_X86, UC_MODE_64), data, pe, start))
                    pid, page = 50000, 0x1000
                    child = Child("child.exe", pid)
                    process, _ = box._add_child(child)
                    initial = box._memory_usage()
                    with patch("unpack_memory.MAX_GUEST_MEMORY", initial + 0x20000):
                        mapping = box.api_CreateFileMapping((box.INVALID_HANDLE, 0, 4, 0, page, 0), False)
                        view = box.api_MapViewOfFile((mapping, 2, 0, 0, page))
                        self.assertTrue(view)
                        remote = box.api_VirtualAllocEx((process, 0, 0x8000, 0x3000, 4))
                        self.assertTrue(remote)
                        request = (0, 0x8000, 0x3000, 4)
                        self.assertEqual(box.api_VirtualAlloc(request), 0)
                        self.assertEqual(box.win32.last_error, 8)
                        self.assertTrue(box.api_VirtualFreeEx((process, remote, 0, 0x8000)))
                        local = box.api_VirtualAlloc(request)
                        self.assertTrue(local)
                        self.assertTrue(box.api_VirtualFree((local, 0, 0x8000)))
                        self.assertTrue(box.api_UnmapViewOfFile((view,)))
                        self.assertTrue(box.api_CloseHandle((mapping,)))
                        self.assertEqual(box._memory_usage(), initial)

    def test_large_reservations_only_charge_committed_pages(self):
        from unicorn import UC_ARCH_X86, UC_MODE_64, Uc

        with tempfile.TemporaryDirectory() as folder:
            for bits in packers.MACHINES:
                with self.subTest(bits):
                    data = packers.build_payload(bits, Path(folder))
                    pe, start = PE.parse(data), Start.first(data, "reserve.exe")
                    box = (Sandbox32(data, pe, start, unpack_unicorn.BASE_DLL_EXPORTS) if bits == 32 else
                           unpack_unicorn._Sandbox(Uc(UC_ARCH_X86, UC_MODE_64), data, pe, start))
                    size, page = (512 if bits == 32 else 1024) << 20, 0x1000
                    initial = box._memory_usage()
                    with patch("unpack_memory.MAX_GUEST_MEMORY", initial + 16 * page):
                        base = box.api_VirtualAlloc((0, size, 0x2000, 4))
                        self.assertTrue(base)
                        self.assertEqual(box._memory_usage(), initial)
                        self.assertEqual(box._region(base + size // 2)[3], 0x2000)
                        tail = base + size - page
                        for address in (base, tail):
                            self.assertEqual(box.api_VirtualAlloc((address, page, 0x1000, 4)), address)
                            box.mu.mem_write(address, b"x")
                        for address in range(base + page, base + 15 * page, page):
                            self.assertEqual(box.api_VirtualAlloc((address, page, 0x1000, 4)), address)
                            box.mu.mem_write(address, b"x")
                        self.assertEqual(box.api_VirtualAlloc((base + 15 * page, page, 0x1000, 4)), 0)
                        self.assertEqual(box.win32.last_error, 8)
                        self.assertEqual(box._region(base + 15 * page)[3], 0x2000)
                        self.assertTrue(box.api_VirtualFree((tail, page, 0x4000)))
                        self.assertEqual(box._memory_usage(), initial + 15 * page)
                        self.assertEqual(box.api_VirtualAlloc((tail, page, 0x1000, 4)), tail)
                        self.assertEqual(box.mu.mem_read(tail, 1), b"\0")
                        self.assertTrue(box.api_VirtualFree((base, 0, 0x8000)))
                        self.assertEqual(box._memory_usage(), initial)

    def test_child_and_launch_records_use_the_resolved_unquoted_path(self):
        from unicorn import UC_ARCH_X86, UC_MODE_64, Uc

        with tempfile.TemporaryDirectory() as folder:
            data = packers.build_payload(64, Path(folder))
            box = unpack_unicorn._Sandbox(Uc(UC_ARCH_X86, UC_MODE_64), data, PE.parse(data), Start.first(data, "parent.exe"))
            path = r"C:\Work\install dir\receipt.exe"
            command = path + " test"
            self.assertIsNone(box._start_child(command, "", False)[2])
            self.assertEqual(box.win32.last_error, 2)
            box.win32.write(box.win32.open_created(path, 0x40000000, 2), data)
            handle, _, child = box._start_child(command, "", False)
            self.assertEqual(child.name, "receipt.exe")
            self.assertEqual(box._process_path(handle), path)
            launch, = box.started_files()
            self.assertEqual((launch["path"], launch["command"]), (path, f'"{path}" test'))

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
                self.assertEqual(details["behavior"]["printed"], ["320 checks, 0 wrong"])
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
