"""The Windows functions that both emulators share, asked by a real program."""

import json
from pathlib import Path
import struct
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
from unpack_loader import Child, HOSTS
from unpack_memory import Block
from unpack_start import Launch, Start
from unpack_system import WindowsBasics
from unpack_unicorn_ext import carve_dynamic_payloads
from unpack_win32io import FILETIME_BASE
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
        child.write(base, image)
        self.box._add_child(child)
        for rva, expected in ((self.pe.image_size, "uncertain"), (self.pe.entry_rva, True)):
            self.box._child_start(child, base + rva)
            _, _, blob, run = next(iter(self.box.collect_children()))
            self.assertEqual((run, PE.parse(blob).entry_rva), (expected, self.pe.entry_rva))

    def test_execution_evidence_belongs_to_the_bytes_that_were_runnable(self):
        from unicorn import UC_ARCH_X86, UC_MODE_64, Uc
        from tests.test_recovery import build_pe, CODE, DATA

        for wide in (False, True):
            for mode in ("thread", "context", "apc"):
                with self.subTest(wide=wide, mode=mode):
                    def program(byte):
                        return build_pe([(b".text", 0x1000, byte * 0x600, CODE), (b".data", 0x2000, b"x" * 0x200, DATA)], wide)

                    first, second = program(b"A"), program(b"B")
                    pe, start = PE.parse(first), Start.first(first, "parent.exe")
                    box = (unpack_unicorn._Sandbox(Uc(UC_ARCH_X86, UC_MODE_64), first, pe, start) if wide else
                           Sandbox32(first, pe, start, unpack_unicorn.BASE_DLL_EXPORTS))
                    child = Child("child.exe", 50000, pointer_size=box.PTR)
                    process, _ = box._add_child(child)
                    base = child.allocate(0, pe.image_size)
                    entry = base + pe.entry_rva
                    source = box._heap(len(first))
                    box.mu.mem_write(source, first)
                    self.assertTrue(box._write_child(process, base, source, len(first), 0))
                    thread = box.api_CreateRemoteThread((process, 0, 0, entry if mode == "thread" else 0, 0, 4))
                    if mode == "context":
                        size, flags, _, _, ip, _, _ = box.CONTEXTS[box.PTR]
                        context = bytearray(size)
                        struct.pack_into("<I", context, flags, 1)
                        context[ip:ip + box.PTR] = entry.to_bytes(box.PTR, "little")
                        box.mu.mem_write(source, bytes(context))
                        self.assertTrue(box.api_SetThreadContext((thread, source)))
                    elif mode == "apc":
                        self.assertTrue(box.api_QueueUserAPC((entry, thread, 0)))

                    box.mu.mem_write(source, second)
                    self.assertTrue(box._write_child(process, base, source, len(second), 0))
                    if mode == "context":
                        # Loading and a small change to writable data preserve the original file's evidence.
                        self.assertTrue(child.write(base, load_image(second, base)))
                        self.assertTrue(child.write(base + 0x2000, b"y"))
                    self.assertFalse(any(run for _, _, _, run in box.collect_children()))
                    self.assertEqual(box.api_ResumeThread((thread,)), 1)
                    self.assertTrue(child.write(base, bytes(pe.headers_size)))
                    self.assertEqual(box.api_VirtualFreeEx((process, base, 0, 0x8000)), 1)
                    self.assertEqual(child.allocate(base, pe.image_size), base)
                    self.assertTrue(child.write(base, first))
                    self.assertEqual([(blob, run) for _, _, blob, run in box.collect_children() if run], [(second, True)])

                    section = box._new_section(None, pe.image_size, False)
                    local = box._section_view(section, 0, 0, pe.image_size, 0x40)
                    remote = box._section_view(section, 0, 0, pe.image_size, 4, child)
                    self.assertTrue(local and remote)
                    self.assertEqual(box._section_view(section, remote, 0, pe.image_size, 4, child), 0)
                    box.mu.mem_write(local, load_image(second, local))
                    box._child_start(child, remote + pe.entry_rva)
                    self.assertTrue(box.api_UnmapViewOfFile2((process, remote)))
                    self.assertEqual(box._section_view(section, remote, 0, pe.image_size, 4, child), remote)
                    self.assertEqual([run for _, address, _, run in box.collect_children() if address == remote], [True, None])
                    box._execution_span(local, local + pe.entry_rva)
                    self.assertTrue(box.api_UnmapViewOfFile((local,)))
                    self.assertEqual(box._allocate(pe.image_size, local), local)
                    box.mu.mem_write(local, load_image(first, local))
                    snapshots = [block for block in box._payload_blocks() if getattr(block, "start", None) is not None]
                    self.assertEqual([(block.start, block.contents[pe.entry_rva]) for block in snapshots],
                                     [(local + pe.entry_rva, ord("B"))])

    def test_carver_keeps_started_image_snapshot_and_decoded_shellcode(self):
        from tests.test_recovery import PROGRAM, load

        image = load(PROGRAM)
        changed = image[:0x2000] + b"changed!" + image[0x2008:]
        base, entry = 0x100000, PE.parse(PROGRAM).entry_rva
        with tempfile.TemporaryDirectory() as folder:
            found, missed = carve_dynamic_payloads(
                None, [Block(base, len(image), contents=changed), Block(base, len(image), contents=image, start=base + entry)],
                (base + entry,), Path(folder))
            self.assertEqual(missed, 0)
            item, = found
            self.assertTrue(item["started"])

            first, second = b"encoded shellcode", b"decoded shellcode"
            found, missed = carve_dynamic_payloads(
                None, [Block(base, len(first), contents=first, start=base), Block(base, len(second), contents=second)],
                [base], Path(folder))
            self.assertEqual(missed, 0)
            self.assertEqual({(Path(folder) / item["path"]).read_bytes() for item in found}, {first, second})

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
                self.assertEqual(details["behavior"]["printed"], ["325 checks, 0 wrong"])
                self.assertFalse(details["behavior"]["processes"][0]["code_started"])
                # The questions open system DLLs. A copy of one is no program that the asker carried.
                self.assertEqual([item["origin"] for item in details["dumped_payloads"] if item["kind"] == "pe"], [])

    def test_the_last_filter_and_thread_endings_match_windows(self):
        source = r"""
#include <windows.h>
#include <stdio.h>
static HANDLE primary;
static LONG WINAPI handled(EXCEPTION_POINTERS *info) { return EXCEPTION_EXECUTE_HANDLER; }
static DWORD WINAPI forever(void *p) { Sleep(INFINITE); return 0; }
static DWORD WINAPI leave(void *p) {
    typedef LONG (WINAPI *END)(HANDLE, LONG);
    ((END)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateThread"))(GetCurrentThread(), 9);
    return 0;
}
static DWORD WINAPI after(void *p) {
    DWORD waited = WaitForSingleObject(primary, 2000), code = 0;
    GetExitCodeThread(primary, &code);
    printf("main %lu %lu\n", waited, code);
    fflush(stdout);
    SetUnhandledExceptionFilter(handled);
    *(volatile int *)16 = 1;
    return 0;
}
static LONG WINAPI resume(EXCEPTION_POINTERS *info) {
    DWORD first = 0, second = 0;
    HANDLE a = CreateThread(0, 0, forever, 0, CREATE_SUSPENDED, 0), b = CreateThread(0, 0, leave, 0, 0, 0);
    printf("filter %lx\n", info->ExceptionRecord->ExceptionCode);
    TerminateThread(a, 7);
    GetExitCodeThread(a, &first);
    WaitForSingleObject(b, INFINITE);
    GetExitCodeThread(b, &second);
    printf("codes %lu %lu\n", first, second);
    fflush(stdout);
    CreateThread(0, 0, after, 0, 0, 0);
    ExitThread(11);
}
int main(void) {
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &primary, 0, FALSE, DUPLICATE_SAME_ACCESS);
    SetUnhandledExceptionFilter(resume);
    *(volatile int *)16 = 1;
    return 0;
}
"""
        for bits, machine in packers.MACHINES.items():
            with self.subTest(bits=bits), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                (root / "ends.c").write_text(source)
                subprocess.run([f"{machine}-gcc", "-Os", "-s", str(root / "ends.c"), "-o", str(root / "ends.exe")], check=True)
                data = (root / "ends.exe").read_bytes()
                with self.assertRaises(unpack_child.NothingUnpacked) as result:
                    unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "ends.exe"), root / "out", 15)
                details = result.exception.details
                self.assertEqual(details["behavior"]["printed"], ["filter c0000005", "codes 7 9", "main 0 11"])
                self.assertEqual((details["ended"], details["exit_code"]), ("exit", 0xC0000005))

    def test_printed_text_that_is_cut_says_so(self):
        source = '#include <stdio.h>\nint main(void) { for (int line = 0; line < %d; line++) printf("%%d\\n", line); return 0; }'
        for lines, expected in ((40, None), (41, ["the first 40 lines of printed text"])):
            with self.subTest(lines=lines), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                (root / "a.c").write_text(source % lines)
                subprocess.run([f"{packers.MACHINES[32]}-gcc", "-Os", "-s", str(root / "a.c"), "-o", str(root / "a.exe")], check=True)
                data = (root / "a.exe").read_bytes()
                with self.assertRaises(unpack_child.NothingUnpacked) as result:
                    unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "a.exe"), root / "out", 15)
                seen = result.exception.details["behavior"]
                self.assertEqual((len(seen["printed"]), seen.get("left_out")), (40, expected))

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


def _boxes():
    """Both emulators with a small program, to ask the models directly."""
    from unicorn import UC_ARCH_X86, UC_MODE_64, Uc
    from tests.test_recovery import build_pe, CODE, DATA

    for wide in (False, True):
        program = build_pe([(b".text", 0x1000, b"\xc3" * 0x600, CODE), (b".data", 0x2000, b"x" * 0x200, DATA)], wide)
        pe, start = PE.parse(program), Start.first(program, "model.exe")
        yield wide, (unpack_unicorn._Sandbox(Uc(UC_ARCH_X86, UC_MODE_64), program, pe, start) if wide else
                     Sandbox32(program, pe, start, unpack_unicorn.BASE_DLL_EXPORTS))


@unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")
class ModelTests(unittest.TestCase):
    def date(self, box):
        now = FILETIME_BASE + box.tick * 10000
        return now & 0xFFFFFFFF, now >> 32

    def text(self, box, value):
        address = box._heap(2 * len(value) + 2)
        box._store_text(address, value, True)
        return address

    def narrow(self, box, value):
        address = box._heap(len(value) + 1)
        box._store_text(address, value, False)
        return address

    def test_a_connection_is_recorded_under_the_name_that_was_looked_up(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                text = lambda value: self.narrow(box, value)
                for given, expected in (("10.1", 0x0100000A), ("0x7f.0.0.010", 0x0800007F), ("nonsense", 0xFFFFFFFF)):
                    self.assertEqual(box.api_inet_addr((text(given),)), expected, given)
                entry = box.api_gethostbyname((text("one.test"),))
                first = box._rp(box._rp(entry + (24 if wide else 12)))
                result = box._heap(16)
                self.assertEqual(box.api_getaddrinfo((text("two.test"), text("443"), 0, result)), 0)
                second = box._rp(box._rp(result) + 16 + 2 * box.PTR)
                sockaddr = box._heap(16)
                box.mu.mem_write(sockaddr, b"\x02\x00\x00\x50" + bytes(box.mu.mem_read(first, 4)))
                for pointer in (sockaddr, second):
                    box.network.handle("ws2_32.dll", "connect", [1, pointer, 16], 0)
                self.assertEqual([(item["api"].split("!")[1], item["host"], item.get("port")) for item in box.network.events],
                                 [("gethostbyname", "one.test", None), ("getaddrinfo", "two.test", None),
                                  ("connect", "one.test", 80), ("connect", "two.test", 443)])
                url, parts, host = text("https://u:p@three.test:8443/a/b?c"), box._heap(0x80), box._heap(64)
                length = 32 if wide else 20
                box._wp(parts + (24 if wide else 16), host)
                box._w32(parts + length, 64)
                box._w32(parts + (80 if wide else 48), 1)
                self.assertEqual(box.api_InternetCrackUrl((url, 0, 0, parts), False), 1)
                path = box._rp(parts + (72 if wide else 44))
                port = box._u32(parts + (36 if wide else 24)) & 0xFFFF
                self.assertEqual((box._text(host, False), box._u32(parts + length), port, box._text(path, False)),
                                 ("three.test", 10, 8443, "/a/b?c"))

    def test_code_written_over_the_program_of_a_child_is_kept(self):
        for wide, box in _boxes():
            for offset, size, expected in ((0x1000, 300, [True]), (0x2000, 300, [None]), (0x1000, 12, [])):
                with self.subTest(wide=wide, offset=offset, size=size):
                    process, thread, child = box._start_child(r"C:\Windows\System32\svchost.exe", "", True)
                    source = box._heap(size)
                    box.mu.mem_write(source, b"\x90" * size)
                    self.assertTrue(box._write_child(process, child.base + offset, source, size, 0))
                    box.api_ResumeThread((thread,))
                    found = [(address, blob, run) for _, address, blob, run in box.collect_children()]
                    self.assertEqual(found, [(child.base + offset, b"\x90" * size, run) for run in expected])
                    box.captured.clear()
                    box.children.clear()

    def test_new_code_that_begins_like_the_old_one_is_kept_from_its_start(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                process, thread, child = box._start_child(r"C:\Windows\System32\svchost.exe", "", True)
                code = child.read(child.entry, 4) + b"\x90" * 200
                source = box._heap(len(code))
                box.mu.mem_write(source, code)
                self.assertTrue(box._write_child(process, child.entry, source, len(code), 0))
                box.api_ResumeThread((thread,))
                self.assertEqual([item[1:] for item in box.collect_children()], [(child.entry, code, True)])

    def test_what_is_piped_into_a_started_program_is_kept(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                handles, startup = box._heap(16), box._heap(0x80)
                box.api_CreatePipe((handles, handles + box.PTR, 0, 0))
                reading, writing = box._rp(handles), box._rp(handles + box.PTR)
                box._w32(startup + (0x3C if wide else 0x2C), 0x100)
                box._wp(startup + (0x50 if wide else 0x38), reading)
                command = self.narrow(box, "powershell -nop -")
                self.assertTrue(box.api_CreateProcess((0, command, 0, 0, 1, 0, 0, 0, startup, 0), False))
                box._close_pipe(reading)
                script = b"Write-Output 'from the pipe'\r\n"
                self.assertTrue(box.api_WriteFile((writing, self.narrow(box, script.decode()), len(script), 0, 0)))
                self.assertEqual([(blob, run) for origin, _, blob, run in box.collect_children()], [(script, None)])

    def test_a_wait_for_itself_never_ends_as_signaled(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                own = box.api_DuplicateHandle
                out = box._heap(8)
                self.assertTrue(own((box.CURRENT_PROCESS, box.CURRENT_THREAD, box.CURRENT_PROCESS, out, 0, 0, 2)))
                handles = box.INVALID_HANDLE, box.CURRENT_THREAD, 0xFFFFFFFF, 0xFFFFFFFE, box._rp(out)
                self.assertEqual([box._signaled(handle) for handle in handles], [False] * 5)
                self.assertEqual([box._wait([handle], False, 0) for handle in handles], [0x102] * 5)

    def test_names_and_owners_are_the_same_for_every_kind_of_object(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                name = self.text(box, "once")
                for make, arguments in ((box.api_CreateSemaphore, (0, 1, 1, name)), (box.api_CreateWaitableTimer, (0, 0, name)),
                                        (box.api_CreateEvent, (0, 0, 0, name)), (box.api_CreateMutex, (0, 0, name))):
                    first = make(arguments, True)
                    self.assertEqual(box.win32.last_error, 0)
                    self.assertTrue(make(arguments, True))
                    self.assertEqual(box.win32.last_error, 183)
                    box.api_CloseHandle((first,))
                    box.named_objects.clear()
                counted = box._heap(64)
                box._wp(counted + 8 * box.PTR, 0)
                raw = "\\BaseNamedObjects\\lock".encode("utf-16le")
                text = box._heap(len(raw) + 2 * box.PTR)
                box.mu.mem_write(text + 2 * box.PTR, raw)
                box.mu.mem_write(text, struct.pack("<HH", len(raw), len(raw)))
                box._wp(text + box.PTR, text + 2 * box.PTR)
                box._wp(counted + 2 * box.PTR, text)
                out = box._heap(8)
                self.assertEqual(box.nt_CreateMutant((out, 0, counted, 1)), 0)
                held = box.objects[box._rp(out)]
                self.assertIs(held["owner"], box._this_thread())
                self.assertIs(box.objects[box.api_OpenMutex((0, 0, self.text(box, "lock")), True)], held)
                self.assertEqual(box.nt_CreateMutant((out, 0, counted, 1)), 0x40000000)
                self.assertEqual(box.nt_ReleaseMutant((box._rp(out), 0)), 0)
                self.assertIsNone(held["owner"])
                self.assertEqual(box.nt_OpenSection((out, 0, counted)), 0xC0000024)
                self.assertEqual(box.nt_ResetEvent((box._rp(out), 0)), 0xC0000024)

    def test_a_native_semaphore_keeps_its_maximum(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                out = box._heap(8)
                self.assertEqual([box.nt_CreateSemaphore((out, 0, 0, *counts)) for counts in ((2, 1), (0, 0), (1, 2))],
                                 [0xC000000D, 0xC000000D, 0])
                handle = box._rp(out)
                self.assertEqual([box.nt_ReleaseSemaphore((handle, count, 0)) for count in (0, 1, 1)], [0xC000000D, 0, 0xC0000047])
                self.assertEqual(box.objects[handle]["count"], 2)
                self.assertEqual(box.nt_ReleaseSemaphore((0x7777, 1, 0)), 0xC0000008)

    def test_a_wait_goes_on_only_when_an_unknown_signal_could_end_it(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                event = box._new_wait([box.api_CreateEvent((0, 0, 0, 0), True)])
                mutex = box._new_wait([box.api_CreateMutex((0, 1, 0), True)])
                self.assertIs(box._unblock([mutex, box._new_wait(), event]), event)
                self.assertIsNone(box._unblock([mutex, box._new_wait()]))
                self.assertEqual(box.ended, "waiting")

    def test_a_timer_routine_is_queued_when_the_timer_is_due(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                timer = box.api_CreateWaitableTimer((0, 0, 0), True)
                due = box._heap(8)
                box.mu.mem_write(due, struct.pack("<q", -50 * 10000))
                self.assertTrue(box.api_SetWaitableTimer((timer, due, 0, 0x1234, 7)))
                wait = box._new_wait(milliseconds=0xFFFFFFFF, alertable=True)
                thread = box._this_thread()
                self.assertEqual((thread["apcs"], box._wakes(wait)), ([], [box.tick + 50]))
                box._advance(box.tick + 50)
                calls = [(0x1234, (7, *self.date(box)))]  # The routine learns when the timer was due.
                self.assertEqual(thread["apcs"], calls)
                name = self.text(box, "timer")
                first, second = (box.api_CreateWaitableTimer((0, 0, name), True) for _ in range(2))
                box.api_SetWaitableTimer((first, due, 0, 0x1234, 8))
                box.api_CancelWaitableTimer((second,))
                box.api_SetWaitableTimer((second, due, 0, 0x1234, 9))
                box._close_named_object(second)
                box._advance(box.tick + 50)
                self.assertEqual(thread["apcs"], [*calls, (0x1234, (9, *self.date(box)))])

    def test_cancelled_callbacks_do_not_run(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                out = box._heap(8)

                def runs(handle):
                    thread = box.objects[handle]["thread"]
                    return not (thread["done"] if wide else thread["state"] == "done")

                for cancel in (lambda h: box.api_DeleteTimerQueueTimer((0, h, 0)), lambda h: box.api_DeleteTimerQueueEx((5, 0)),
                               lambda h: box.api_UnregisterWait((h,))):
                    self.assertTrue(box.api_CreateTimerQueueTimer((out, 5, box.base + 0x1000, 0, 1000, 0, 0)))
                    handle = box._rp(out)
                    cancel(handle)
                    self.assertFalse(runs(handle))
                timer = box.api_CreateThreadpoolTimer((box.base + 0x1000, 0, 0))
                box.mu.mem_write(out, struct.pack("<q", -1000 * 10000))
                box.api_SetThreadpoolTimer((timer, out, 0, 0))
                box.api_SetThreadpoolTimer((timer, out, 0, 0))
                self.assertEqual([runs(handle) for handle in box.objects[timer]["threads"]], [False, True])
                box.api_CloseThreadpoolTimer((timer,))
                self.assertFalse(any(map(runs, box.objects[timer]["threads"])))
                # One that is due already still runs.
                box.api_CreateTimerQueueTimer((out, 5, box.base + 0x1000, 0, 0, 0, 0))
                box.api_DeleteTimerQueueTimer((0, box._rp(out), 0))
                self.assertTrue(runs(box._rp(out)))
                event = box.api_CreateEvent((0, 1, 1, 0), False)
                wait = box.api_CreateThreadpoolWait((box.base + 0x1000, 0, 0))
                box.api_SetThreadpoolWait((wait, event, 0))
                box.api_CloseThreadpoolWait((wait,))
                self.assertTrue(all(map(runs, box.objects[wait]["threads"])))

    def test_later_callers_of_a_one_time_initialization_get_its_context(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                once, first, second = box._heap(8), box._heap(8), box._heap(8)
                routine = box.base + 0x1000

                def initialize(out, succeeds):
                    """Run a routine that stores 0x4440 as the context and returns its parameter."""
                    if wide:
                        call = box.api_InitOnceExecuteOnce((once, routine, succeeds, out))
                        self.assertEqual((address := next(call))[0], routine)
                        box._wp(address[1][2], 0x4440)
                        with self.assertRaises(StopIteration) as end:
                            call.send(succeeds)
                        return end.exception.value
                    caller, stack = box.exit_stub, box.stack_top - 0x400
                    box.after = caller, stack
                    # mov eax, [esp+12]; mov dword ptr [eax], 0x4440; mov eax, [esp+8]; ret 12
                    box.mu.mem_write(routine, bytes.fromhex("8b44240cc700404400008b442408c20c00"))
                    self.assertIsNone(box.api_InitOnceExecuteOnce((once, routine, succeeds, out)))
                    box.mu.emu_start(box.mu.reg_read(box.x86.UC_X86_REG_EIP), caller)
                    self.assertEqual(box.mu.reg_read(box.x86.UC_X86_REG_ESP), stack)
                    return box.mu.reg_read(box.x86.UC_X86_REG_EAX)

                self.assertEqual((initialize(first, 0), box._rp(once), box._rp(first)), (0, 0, 0))
                self.assertEqual((initialize(0, 1), box._rp(once)), (1, 2))
                box._wp(once, 0)
                self.assertEqual((initialize(first, 1), box._rp(first)), (1, 0x4440))
                self.assertEqual(box.api_InitOnceExecuteOnce((once, 0x1000, 0, second)), 1)
                self.assertEqual(box._rp(second), 0x4440)

    def test_a_one_time_initialization_holds_up_other_callers_until_it_ends(self):
        for wide, box in _boxes():
            once, pending, value, waits = box._heap(8), box._heap(8), box._heap(8), []
            box._pause = waits.append
            with self.subTest(wide=wide):
                self.assertEqual((box.api_InitOnceBeginInitialize((once, 0, pending, value)), box._u32(pending)), (1, 1))
                box._w32(pending, 7)
                box.api_InitOnceBeginInitialize((once, 0, pending, value))
                box.api_InitOnceExecuteOnce((once, 0x1000, 0, value))
                self.assertEqual([box._wait_result(wait) for wait in waits], [None, None])
                self.assertEqual(box._u32(pending), 7)
                box.api_InitOnceComplete((once, 0, 0x4440))
                self.assertEqual([box._wait_result(wait) for wait in waits], [1, 1])
                self.assertEqual((box._u32(pending), box._rp(value)), (0, 0x4440))

    def test_crypto_honors_the_wide_provider_name_and_the_key_flags(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                out = box._heap(8)
                crypto = box.crypto
                name = self.text(box, "Microsoft Base Cryptographic Provider v1.0")
                crypto.handle("CryptAcquireContextW", (out, 0, name, 1, 0))
                provider = box._rp(out)
                self.assertTrue(crypto.objects[provider]["base"])
                crypto.handle("CryptCreateHash", (provider, 0x8003, 0, 0, out))
                digest = box._rp(out)
                for flags, size in ((0, 16), (0x10, 5)):
                    self.assertEqual(crypto.handle("CryptDeriveKey", (provider, 0x6801, digest, flags, out)), 1)
                    self.assertEqual(len(crypto.objects[box._rp(out)].key), size)
                self.assertEqual(crypto.handle("CryptDeriveKey", (provider, 0x660E, digest, 0, out)), 1)
                box._w32(out + 4, 4)  # CFB
                self.assertEqual(crypto.handle("CryptSetKeyParam", (box._rp(out), 4, out + 4, 0)), 0)

    def test_what_the_models_keep_counts_against_the_memory_budget(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                box._open_key(0x80000001, "Software\\Held", out := box._heap(8), True)
                key, data = box._rp(out), box._allocate(1 << 20)
                ends = box._heap(16)
                box.api_CreatePipe((ends, ends + 8, 0, 0))
                box._measure_stores()
                with patch("unpack_memory.MAX_GUEST_MEMORY", box._memory_usage() + (3 << 20)):
                    stored = [box._set_value(key, f"v{index}", 3, data, 1 << 20, True) for index in range(4)]
                    self.assertEqual(stored, [0, 0, 0, 8])
                    self.assertEqual(box.api_WriteFile((box._rp(ends + 8), data, 1 << 20, 0, 0)), 0)

    def test_questions_about_a_child_are_not_answered_with_the_sample(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                child = Child("child.exe", 50000, pointer_size=box.PTR)
                process, _ = box._add_child(child)
                base = child.allocate(0x500000, 0x3000)
                buffer = box._heap(64)
                for address, expected in ((base + 0x1000, (base, 0x2000, 0x1000)), (box.base, (0, None, 0x10000))):
                    self.assertTrue(box.api_VirtualQueryEx((process, address, buffer, 48)))
                    fields = struct.unpack("<QQIIQIIII" if wide else "<7I", box.mu.mem_read(buffer, 48 if wide else 28))
                    found = fields[1], fields[4 if wide else 3], fields[5 if wide else 4]
                    self.assertEqual(found[0], expected[0])
                    self.assertEqual(found[2], expected[2])
                    if expected[1]:
                        self.assertEqual(found[1], expected[1])
                self.assertEqual(box.api_GetMappedFileName((process, box.base, buffer, 32), True), 0)

    def test_code_queued_to_a_running_child_thread_is_kept_as_uncertain(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                child = Child("child.exe", 50000, pointer_size=box.PTR)
                _, thread = box._add_child(child)
                base = child.allocate(0, 0x1000)
                child.write(base, b"\x90\x90\xc3")
                self.assertTrue(box.api_QueueUserAPC((base, thread, 0)))
                self.assertEqual([(blob, run) for _, _, blob, run in box.collect_children()], [(b"\x90\x90\xc3", "uncertain")])

    def test_file_information_classes_act_or_fail(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                buffer, status = box._heap(256), box._heap(16)
                handle = box._open_path("C:\\Work\\drop.bin", 0xC0010000, 2)
                self.assertTrue(box.win32.write(box.win32.files[handle], b"payload!"))
                raw = "C:\\Work\\moved.exe".encode("utf-16le")
                box._wp(buffer, 0, 0)
                box._w32(buffer + 2 * box.PTR, len(raw))
                box.mu.mem_write(buffer + 2 * box.PTR + 4, raw)
                self.assertEqual(box.api_SetFileInformationByHandle((handle, 3, buffer, 256)), 1)
                self.assertEqual([item["path"] for item in box.win32.disk.values()], ["C:\\Work\\moved.exe"])
                box._w32(buffer, 3)
                self.assertEqual(box.nt_SetInformationFile((handle, status, buffer, 8, 19)), 0)
                self.assertEqual(bytes(box.win32.files[handle]["data"]), b"pay")
                self.assertEqual(box.nt_SetInformationFile((handle, status, buffer, 8, 11)), 0xC0000003)
                self.assertEqual(box.api_SetFileInformationByHandle((handle, 9, buffer, 8)), 0)
                box.mu.mem_write(buffer, struct.pack("<q", -1))
                box._wp(status + 8, 0)
                box.mu.mem_write(status + 8, b"!")
                self.assertEqual(box.nt_WriteFile((handle, 0, 0, 0, status, status + 8, 1, buffer, 0)), 0)
                self.assertEqual(bytes(box.win32.files[handle]["data"]), b"pay!")
                box.mu.mem_write(buffer, b"\1")
                self.assertEqual(box.api_SetFileInformationByHandle((handle, 4, buffer, 1)), 1)
                box.api_CloseHandle((handle,))
                self.assertEqual(box.win32.disk, {})

    def test_a_program_can_rename_its_own_file_and_delete_it_through_a_stream(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                def rename(name):
                    raw = name.encode("utf-16le")
                    box._wp(buffer, 0, 0)
                    box._w32(buffer + 2 * box.PTR, len(raw))
                    box.mu.mem_write(buffer + 2 * box.PTR + 4, raw)
                    return box.api_SetFileInformationByHandle((handle, 3, buffer, 256))

                buffer, delete = box._heap(256), box._heap(16)
                box.mu.mem_write(delete, b"\1")
                handle = box._open_path(box.win32.program, 0x00010000, 3)
                self.assertEqual(box.api_SetFileInformationByHandle((handle, 4, delete, 1)), 0)
                self.assertEqual(rename("C:\\Work\\moved.exe"), 1)
                old, new = box.win32.program, "C:\\Work\\moved.exe"
                self.assertEqual((box._open_path(old, 0x80000000, 3), box.win32.process_file(old)), (0, None))
                self.assertTrue(box._open_path(new, 0x80000000, 3))
                self.assertEqual(box.win32.process_file(new)["data"], box.data)
                other = box.win32.open_created(old, 0x40000000, 2)  # An update puts the new version in its place.
                self.assertTrue(box.win32.write(other, b"new"))
                self.assertEqual((bytes(box.win32.process_file(old)["data"]), box.win32.write(other, b"")), (b"new", True))
                self.assertEqual(rename(":stream"), 1)
                self.assertEqual(box.api_SetFileInformationByHandle((handle, 4, delete, 1)), 1)
                self.assertEqual(box.behavior()["changes"][0], {"what": "Moved its own file", "detail": f"{old} to {new}"})

    def test_files_that_were_there_before_are_reported_when_they_go(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                names = [f"C:\\Work\\{name}.txt" for name in ("notes", "old", "new", "own")]
                for name in names[:2]:
                    box.win32.disk[name.casefold()] = {"path": name, "data": bytearray(b"text"), "known": b"text"}
                self.assertEqual(box._move_file(names[0], names[2]), 1)
                self.assertEqual(box.behavior().get("files_written"), None)
                self.assertTrue(box.api_DeleteFile((self.text(box, names[2]),), True))
                self.assertTrue(box.win32.write(box.win32.open_created(names[3], 0x40000000, 2), b"x"))
                box.win32.note_started(f"cmd /c del {names[1]} & del {names[3]}")
                self.assertEqual([tuple(change.values()) for change in box.behavior()["changes"]], [
                    ("Moved a file", f"{names[0]} to {names[2]}"), ("Deleted a file", names[2]), ("Deleted a file", names[1])])

    def test_a_launch_lives_as_long_as_the_run_value_or_service_that_causes_it(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                def text(value):
                    return self.text(box, value)

                def launches():
                    return [item["run"] for item in box.started_files()]

                def service(name, start):
                    return box.api_CreateService((1, text(name), 0, 0, 0x10, start, 0, text(path)), True)

                path, data = "C:\\Work\\a.exe", box.data
                self.assertTrue(box.win32.write(box.win32.open_created(path, 0x40000000, 2), data))
                result, name, value = box._heap(8), text("app"), text(path)
                key = text("Software\\Microsoft\\Windows\\CurrentVersion\\Run")
                box.api_RegCreateKeyEx((0x80000001, key, 0, 0, 0, 0, 0, result, 0), True)
                run = box._rp(result)
                self.assertEqual(box.api_RegSetValueEx((run, name, 0, 1, value, 2 * len(path) + 2), True), 0)
                self.assertEqual(launches(), ["scheduled"])
                self.assertEqual(box.api_RegDeleteValue((run, name), True), 0)
                self.assertEqual(launches(), [])
                box.api_RegSetValueEx((run, name, 0, 1, value, 2 * len(path) + 2), True)
                self.assertEqual(box.api_RegDeleteKey((0x80000001, key), True), 0)
                self.assertEqual(launches(), [])

                automatic = service("auto", 2)
                self.assertEqual(launches(), ["scheduled"])
                self.assertEqual(service("AUTO", 2), 0)
                self.assertTrue(box.api_ChangeServiceConfig((automatic, 0xFFFFFFFF, 4, 0xFFFFFFFF, 0), True))
                self.assertEqual(launches(), [])
                box.api_ChangeServiceConfig((automatic, 0xFFFFFFFF, 2, 0xFFFFFFFF, 0), True)
                self.assertEqual(launches(), ["scheduled"])
                self.assertTrue(box.api_DeleteService((automatic,)))
                self.assertEqual((launches(), box.api_OpenService((1, text("auto"), 0), True)), ([], 0))
                manual = service("manual", 3)
                self.assertEqual(launches(), [])
                box.api_ChangeServiceConfig((manual, 0xFFFFFFFF, 4, 0xFFFFFFFF, 0), True)
                self.assertEqual((box.api_StartService((manual, 0, 0), True), box.win32.last_error, launches()), (0, 1058, []))
                box.api_ChangeServiceConfig((manual, 0xFFFFFFFF, 3, 0xFFFFFFFF, 0), True)
                self.assertTrue(box.api_StartService((manual, 0, 0), True))
                self.assertEqual(launches(), ["started"])
                self.assertTrue(box.api_ControlService((manual, 1, box._heap(64))))
                self.assertEqual(box.behavior()["changes"], [{"what": what, "detail": detail} for what, detail in (
                    ("Deleted a registry value", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\app"),
                    ("Deleted a registry key", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
                    ("Disabled a Windows service", "auto"), ("Changed a Windows service", "auto"), ("Deleted a Windows service", "auto"),
                    ("Disabled a Windows service", "manual"), ("Changed a Windows service", "manual"),
                    ("Started a Windows service", "manual"), ("Stopped a Windows service", "manual"))])
                services = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\late"
                box.win32.registry_actions(services, "create", "Start", "4", True)
                self.assertEqual(box.win32.registry_actions(services, "create", "ImagePath", path, True), ())
                self.assertEqual(len(box.win32.registry_actions(services, "create", "Start", "2", True)), 1)

    def test_changes_to_files_that_were_there_are_named_once(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                def known(path):
                    box.win32.disk[path.casefold()] = {"path": path, "data": bytearray(b"text"), "known": b"text"}

                def write(path, data=b"new", access=0x40000000, disposition=2):
                    handle = box._open_path(path, access, disposition)
                    self.assertTrue(box.win32.write(box.win32.files[handle], data))
                    box._close_file(handle)

                names = [f"C:\\Work\\{name}" for name in ("gone.doc", "cfg.ini", "live.txt", "wiped.log", "temp.bat")]
                for name in names[:4]:
                    known(name)
                block, listed = box._heap(64), "\0".join(names[:1]) + "\0\0"
                box._w32(block + box.PTR, 3)
                box._wp(block + 2 * box.PTR, self.text(box, listed))
                self.assertEqual(box.api_SHFileOperation((block,), True), 0)
                write(names[1] + ".tmp")
                self.assertTrue(box.api_MoveFileEx((self.text(box, names[1] + ".tmp"), self.text(box, names[1]), 1), True))
                write(names[2] + ".tmp")
                self.assertTrue(box.api_ReplaceFile((self.text(box, names[2]), self.text(box, names[2] + ".tmp"),
                                                     self.text(box, names[2] + ".bak"), 0, 0, 0), True))
                self.assertIsNone(box.win32.created(names[2] + ".tmp"))
                write(names[3], b"")
                write(names[4])
                self.assertTrue(box.api_DeleteFile((self.text(box, names[4]),), True))
                program = box.win32.program
                self.assertTrue(box.api_DeleteFile((self.text(box, program + ":Zone.Identifier"),), True))
                write("C:\\Windows\\System32\\drivers\\etc\\hosts", b"0.0.0.0 av.test\r\n", 4, 3)
                found = box.behavior()
                self.assertEqual([tuple(change.values()) for change in found["changes"]], [
                    ("Deleted a file", names[0]), ("Moved a file", f"{names[2]} to {names[2]}.bak"),
                    ("Removed the mark of a downloaded file", program)])
                written = {item["path"]: (item["size"], item.get("deleted", False)) for item in found["files_written"]}
                hosts = written.pop("C:\\Windows\\System32\\drivers\\etc\\hosts")
                self.assertEqual(hosts[0], len(HOSTS) + 17)  # Added at the end, after what Windows ships.
                self.assertEqual(written, {names[1]: (3, False), names[2]: (3, False), names[3]: (0, False), names[4]: (3, True)})

    def test_the_c_library_and_shutdown_calls_are_reported(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                for name in ("C:\\Work\\a.txt", "C:\\Work\\b.txt"):
                    box.win32.disk[name.casefold()] = {"path": name, "data": bytearray(b"text"), "known": b"text"}
                a, b, c = (self.narrow(box, f"C:\\Work\\{name}.txt") for name in "abc")
                self.assertEqual((box.crt_rename((a, c)), box.crt_unlink((b,)), box.crt_remove((b,))), (0, 0, 0xFFFFFFFF))
                box.api_ExitWindowsEx((6, 0))
                box.api_InitiateSystemShutdownEx((0, 0, 0, 1, 0, 0), True)
                self.assertEqual([tuple(item.values()) for item in box.behavior()["changes"]], [
                    ("Moved a file", "C:\\Work\\a.txt to C:\\Work\\c.txt"), ("Deleted a file", "C:\\Work\\b.txt"),
                    ("Told Windows to restart", "ExitWindowsEx"), ("Told Windows to shut down", "InitiateSystemShutdown")])

    def test_hidden_files_are_reported_and_keep_their_attributes(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                path, own = "C:\\Work\\a.bin", box.win32.program
                self.assertTrue(box.win32.write(box.win32.open_created(path, 0x40000000, 2), b"x"))
                self.assertEqual((box.api_SetFileAttributes((self.text(box, path), 7), True),
                                  box.api_SetFileAttributes((self.text(box, own), 4), True),
                                  box.api_GetFileAttributes((self.text(box, path),), True)), (1, 1, 7))
                self.assertEqual((box.api_DeleteFile((self.text(box, path),), True), box.win32.last_error), (0, 5))
                self.assertTrue(box.api_MoveFile((self.text(box, path), self.text(box, path + "2")), True))
                self.assertEqual([item[1] for item in box._listing("C:\\Work\\a.*")], [7])
                self.assertEqual((box.api_CopyFile((self.text(box, own), self.text(box, path + "2"), 0), True),
                                  box.win32.last_error), (0, 5))
                hosts = self.text(box, "C:\\Windows\\System32\\drivers\\etc\\hosts")
                self.assertEqual((box.api_CopyFile((self.text(box, own), hosts, 1), True), box.win32.last_error), (0, 80))
                self.assertEqual(box.api_CopyFile2((self.text(box, own), hosts, 0)), 0)
                self.assertEqual([tuple(item.values()) for item in box.behavior()["changes"]],
                                 [("Hid a file", path), ("Hid a file", own)])

    def test_new_accounts_are_reported_without_their_password(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                user, group, password = (self.text(box, value) for value in ("support", "Administrators", "S3cret!pw"))
                info, members = box._heap(64), box._heap(16)
                box._wp(info, user)
                box._wp(info + box.PTR, password)
                box._wp(members, user)
                self.assertEqual((box.api_NetUserAdd((0, 1, info, 0)), box.api_NetLocalGroupAddMembers((0, group, 3, members, 1)),
                                  box.api_NetUserSetInfo((0, user, 1, info, 0))), (0, 0, 0))
                found = box.behavior()
                self.assertNotIn("S3cret", repr(found) + repr(box.log))
                self.assertEqual([tuple(item.values()) for item in found["changes"]], [
                    ("Added a Windows user", "support"), ("Added a user to a group", "support to Administrators"),
                    ("Changed the password of a Windows user", "support")])

    def test_folders_and_listed_names_are_moved_copied_and_removed(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                def put(path):
                    box._make_folders(path.rpartition("\\")[0])
                    box.win32.disk[path.casefold()] = {"path": path, "data": bytearray(b"t"), "known": b"t"}

                def shell(operation, source, target):
                    block = box._heap(64)
                    box._w32(block + box.PTR, operation)
                    box._wp(block + 2 * box.PTR, self.text(box, source + "\0"))
                    box._wp(block + 3 * box.PTR, self.text(box, target + "\0"))
                    return box.api_SHFileOperation((block,), True)

                put("C:\\Work\\a\\one.doc")
                put("C:\\Work\\a\\sub\\two.txt")
                self.assertEqual((box.api_RemoveDirectory((self.text(box, "C:\\Work\\a"),), True), box.win32.last_error), (0, 145))
                self.assertTrue(box.api_MoveFile((self.text(box, "C:\\Work\\a"), self.text(box, "C:\\Work\\b")), True))
                self.assertEqual(box.behavior()["changes"], [{"what": "Moved a folder", "detail": "C:\\Work\\a to C:\\Work\\b"}])
                self.assertEqual(shell(2, "C:\\Work\\b\\*.doc", "C:\\Out"), 0)
                self.assertEqual(shell(2, "C:\\Work\\b", "C:\\Copy"), 0)
                self.assertEqual(shell(1, "C:\\Work\\b\\*", "C:\\Out"), 0)
                self.assertEqual(sorted(box.win32.disk), [name.casefold() for name in (
                    "C:\\Copy\\one.doc", "C:\\Copy\\sub\\two.txt", "C:\\Out\\one.doc", "C:\\Out\\sub\\two.txt")])
                self.assertTrue(box.api_RemoveDirectory((self.text(box, "C:\\Work\\b"),), True))

    def test_the_named_locks_of_a_program_are_listed(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                for name in ("Global\\Fam1ly", "Local\\SM0:4:120:wil:_03", "Global\\Fam1ly"):
                    self.assertTrue(box.api_CreateMutex((0, 0, self.text(box, name)), True))
                self.assertEqual(box.behavior()["mutexes"], ["Global\\Fam1ly"])

    def test_the_tools_of_windows_can_be_started(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                path, script = "C:\\Work\\a.exe", "C:\\Work\\go.vbs"
                for name, data in ((path, box.data), (script, f'CreateObject("WScript.Shell").Run "{path}"'.encode())):
                    self.assertTrue(box.win32.write(box.win32.open_created(name, 0x40000000, 2), data))
                self.assertEqual(box.api_WinExec((self.narrow(box, f"wscript.exe {script}"), 0)), 33)
                self.assertEqual([item["run"] for item in box.started_files() if item["path"] == path], ["started"])
                self.assertEqual(box.api_WinExec((self.narrow(box, f"schtasks /create /tn u /sc onlogon /tr {path}"), 0)), 33)
                self.assertIn(("task", "u"), box.win32.registrations)
                url = "https://example.test/page"
                self.assertEqual(box.api_ShellExecute((0, 0, self.text(box, url), 0, 0, 1), True), 42)
                found = box.behavior()
                self.assertNotIn("starts_not_followed", found)
                self.assertNotIn(url, str(found["commands"]))
                self.assertEqual(found["changes"], [{"what": "Opened a web address", "detail": url}])

    def test_registry_functions_that_name_their_key_are_reported(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                key, value = self.text(box, "Software\\App"), self.text(box, "x")
                for name in ("RegSetKeyValue", "SHSetValue"):
                    function = getattr(box, "api_" + name)
                    self.assertEqual(function((0x80000001, key, self.text(box, name), 1, value, 4), True), 0)
                self.assertEqual(box.api_RegSetValue((0x80000001, key, 1, value, 2), True), 0)
                self.assertEqual(box.api_RegDeleteKeyValue((0x80000001, key, self.text(box, "RegSetKeyValue")), True), 0)
                self.assertEqual(box.api_SHDeleteValue((0x80000001, key, self.text(box, "SHSetValue")), True), 0)
                self.assertEqual(box.api_SHDeleteValue((0x80000001, key, self.text(box, "absent")), True), 2)
                service = box.api_CreateService((1, self.text(box, "u"), 0, 0, 0x10, 3, 0, self.text(box, "C:\\a.exe")), True)
                box.api_ChangeServiceConfig((service, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, self.text(box, "C:\\b.exe")), True)
                found = box.behavior()
                self.assertEqual([(item["name"], item["value"]) for item in found["registry_written"]],
                                 [("RegSetKeyValue", "x"), ("SHSetValue", "x"), ("", "x"), ("ImagePath", "C:\\a.exe"),
                                  ("ImagePath", "C:\\b.exe")])
                self.assertEqual([item["detail"] for item in found["changes"] if item["what"] == "Deleted a registry value"],
                                 ["HKCU\\Software\\App\\RegSetKeyValue", "HKCU\\Software\\App\\SHSetValue"])
                for number in range(70):
                    box.api_RegSetKeyValue((0x80000001, key, self.text(box, str(number)), 1, value, 4), True)
                self.assertEqual(box.behavior()["left_out"], ["the first 64 registry values written"])

    def test_a_program_gets_the_variables_of_the_script_that_starts_it(self):
        for wide, box in _boxes():
            with self.subTest(wide=wide):
                path, script = "C:\\Work\\a.exe", "C:\\Work\\go.bat"
                for name, data in ((path, box.data), (script, b"set KEY=secret\r\nset path=C:\\Work\r\na.exe\r\n")):
                    self.assertTrue(box.win32.write(box.win32.open_created(name, 0x40000000, 2), data))
                box.win32.note_started(script)
                launch, = box.win32.disk[path.casefold()]["launches"]
                given = json.loads(launch.context)["environment"]
                self.assertEqual({name.casefold(): value for name, value in given.items()}, {"key": "secret", "path": "C:\\Work"})
                self.assertNotIn("KEY", box.environment)

    def test_a_service_inside_svchost_starts_its_dll(self):
        path = "C:\\Work\\service.dll"
        for wide, box in _boxes():
            for start, run in ((2, "scheduled"), (3, "started")):
                with self.subTest(wide=wide, start=start):
                    name, command = f"app{start}", "%SystemRoot%\\system32\\svchost.exe -k netsvcs"
                    data = bytearray(box.data)
                    data[struct.unpack_from("<I", data, 0x3C)[0] + 23] |= 0x20
                    box.win32.write(box.win32.open_created(path, 0x40000000, 2), bytes(data))
                    service = box.api_CreateService((1, self.text(box, name), 0, 0, 0x20, start, 0, self.text(box, command)), True)
                    key = f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}\\Parameters"
                    box.win32.registry_actions(key, "create", "ServiceDll", path, True)
                    box.win32.registry_actions(key, "create", "ServiceMain", "Begin", True)
                    if start == 3:
                        self.assertTrue(box.api_StartService((service, 0, 0), True))
                    box.win32.resolve_scheduled_launches()
                    launches = [(launch["run"], launch["path"], launch["dll_calls"]) for launch in box.started_files()]
                    self.assertIn((run, path, (("rundll32", "Begin", ""),)), launches)


if __name__ == "__main__":
    unittest.main()
