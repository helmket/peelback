import base64
import datetime
import ntpath
import struct
import unittest
from unittest.mock import patch

import unpack_unicorn
import unpack_win32io
from tests.test_cli import pe_fixture
from unpack import dump_regions, PE, Section
from unpack_desktop import REGISTRY, Desktop
from unpack_loader import ChildProcesses, DroppedFiles
from unpack_pipes import BROKEN_PIPE, IO_INCOMPLETE, IO_PENDING, Pipes
from unpack_script import World, script_commands, script_contexts
from unpack_start import Launch, Start
from unpack_waits import Waits


BUFFER = 0x10000
EXE = bytes(pe_fixture())


class SystemModelTests(unittest.TestCase):
    """Version, clock, locale and lock models shared by the x86 and x64 emulators."""

    def setUp(self):
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
        self.mu = Uc(UC_ARCH_X86, UC_MODE_64)
        self.mu.mem_map(BUFFER, 0x10000)
        self.io = unpack_win32io.Win32IO(self.mu, 8, Start.first(b"", "sample.exe"), 0x140000000, {})

    def read(self, size, address=BUFFER):
        return bytes(self.mu.mem_read(address, size))

    def write_text(self, text, address, wide=True):
        self.mu.mem_write(address, text.encode("utf-16le" if wide else "cp1252") + bytes(2 if wide else 1))

    def file_host(self):
        host = ChildProcesses()
        host.win32 = self.io
        host._sync_file = lambda _: None
        return host

    def test_local_time_follows_the_emulated_clock(self):
        self.io.clock = lambda: 0
        self.io.handle("GetLocalTime", [BUFFER])
        first = struct.unpack("<8H", self.read(16))
        self.io.clock = lambda: 61000
        self.io.handle("GetLocalTime", [BUFFER])
        later = struct.unpack("<8H", self.read(16))
        start = datetime.datetime(1601, 1, 1) + datetime.timedelta(
            microseconds=unpack_win32io.FILETIME_BASE // 10)
        self.assertEqual(first[:2] + first[3:7], (start.year, start.month, start.day, start.hour,
                                                  start.minute, start.second))
        self.assertEqual(first[2], (start.weekday() + 1) % 7)
        self.assertEqual(later[6], (first[6] + 1) % 60)
        self.io.handle("GetSystemTimeAsFileTime", [BUFFER])
        self.assertEqual(struct.unpack("<Q", self.read(8))[0], unpack_win32io.FILETIME_BASE + 610000000)

    def test_version_matches_the_peb_profile(self):
        self.assertEqual(self.io.handle("GetVersion", []), 19045 << 16 | 10)
        self.mu.mem_write(BUFFER, struct.pack("<I", 284) + b"\xcc" * 280)
        self.assertEqual(self.io.handle("GetVersionExW", [BUFFER]), 1)
        self.assertEqual(struct.unpack("<5I", self.read(20)), (284, 10, 0, 19045, 2))
        self.assertEqual(self.read(2, BUFFER + 20), b"\0\0")
        self.assertEqual(struct.unpack("<HHHB", self.read(7, BUFFER + 276)), (0, 0, 0x100, 1))
        self.mu.mem_write(BUFFER, struct.pack("<I", 100))
        self.assertEqual(self.io.handle("GetVersionExA", [BUFFER]), 0)
        self.assertEqual(self.io.last_error, 122)

    def test_locale_queries(self):
        self.assertEqual(self.io.handle("GetLocaleInfoW", [0x409, 0x0E, 0, 0]), 2)
        self.assertEqual(self.io.handle("GetLocaleInfoW", [0x400, 0x1F, BUFFER, 64]), 9)
        self.assertEqual(self.read(18).decode("utf-16le"), "M/d/yyyy\0")
        self.assertEqual(self.io.handle("GetLocaleInfoA", [0x409, 0x44, BUFFER, 64]), 4)
        self.assertEqual(self.read(4), b"Jan\0")
        self.assertEqual(self.io.handle("GetLocaleInfoW", [0x409, 0x20000000 | 0x100C, BUFFER, 2]), 2)
        self.assertEqual(struct.unpack("<I", self.read(4))[0], 6)
        self.assertEqual(self.io.handle("GetLocaleInfoW", [0x409, 0x1F, BUFFER, 3]), 0)
        self.assertEqual(self.io.last_error, 122)
        self.assertEqual(self.io.handle("GetLocaleInfoW", [0x409, 0x7777, BUFFER, 64]), 0)
        self.assertEqual(self.io.last_error, 1004)
        self.assertEqual(self.io.handle("GetACP", []), 1252)
        self.assertEqual(self.io.handle("GetCPInfo", [0, BUFFER]), 1)
        self.assertEqual(self.read(6), struct.pack("<I", 1) + b"?\0")

    def test_compare_string(self):
        self.write_text("Alpha", BUFFER)
        self.write_text("alpha", BUFFER + 0x100)
        args = [0x409, 0, BUFFER, 0xFFFFFFFF, BUFFER + 0x100, 0xFFFFFFFF]
        self.assertEqual(self.io.handle("CompareStringW", args), 1)
        args[1] = 1  # NORM_IGNORECASE
        self.assertEqual(self.io.handle("CompareStringW", args), 2)
        self.assertEqual(self.io.handle("CompareStringW", [0x409, 1, BUFFER, 3, BUFFER + 0x100, 5]), 1)

    def test_console_state_follows_the_subsystem(self):
        self.assertEqual(self.io.handle("GetStdHandle", [0xFFFFFFF5]), 0)
        self.assertEqual(self.io.handle("GetConsoleCP", []), 0)
        self.io.console = True
        self.assertNotEqual(self.io.handle("GetStdHandle", [0xFFFFFFF5]), 0)
        self.assertEqual(self.io.handle("GetConsoleOutputCP", []), 437)
        self.assertEqual(self.io.handle("GetStdHandle", [5]), 0xFFFFFFFFFFFFFFFF)

    def test_console_output_is_kept_and_devices_are_not_files(self):
        self.io.console = True
        console = self.io.handle("GetStdHandle", [0xFFFFFFF5])
        self.write_text("one ", BUFFER)
        self.assertEqual(self.io.handle("WriteConsoleW", [console, BUFFER, 4, BUFFER + 64, 0]), 1)
        self.assertEqual(struct.unpack("<I", self.read(4, BUFFER + 64))[0], 4)
        self.write_text("two", BUFFER, wide=False)
        self.assertEqual(self.io.handle("WriteFile", [console, BUFFER, 3, BUFFER + 64, 0]), 1)
        self.assertEqual(self.io.printed, "one two")

        files = DroppedFiles()
        files.win32, files._handle = self.io, lambda: 0x700
        self.assertEqual(files._open_path("conout$", 0x40000000, 3), console)
        nothing = files._open_path("\\\\.\\NUL", 0x40000000, 3)
        self.assertEqual(self.io.handle("WriteFile", [nothing, BUFFER, 3, BUFFER + 64, 0]), 1)
        self.assertEqual(self.io.files[nothing]["data"], b"")

    def test_a_program_named_apart_from_the_command_line_is_the_one_that_runs(self):
        for folder in ("one", "two"):
            self.io.disk[f"c:\\{folder}\\a.exe"] = {"path": f"C:\\{folder}\\a.exe", "data": EXE + folder.encode()}
        one, two = self.io.disk.values()
        self.io.note_started('"C:\\two\\a.exe" x', application="C:\\one\\a.exe")
        self.assertEqual([(item.path, item.command) for item in one["launches"]], [(one["path"], '"C:\\two\\a.exe" x')])
        self.assertNotIn("launches", two)
        self.io.note_started("cmd /c C:\\two\\a.exe y", application="C:\\Windows\\System32\\cmd.exe")
        self.assertEqual([(item.path, item.command) for item in two["launches"]], [(two["path"], '"C:\\two\\a.exe" y')])

    def test_launch_order_and_working_directories(self):
        host = self.file_host()
        self.io.cwd = r"C:\Work"
        for name in ("a.exe", "child\\a.exe", "child\\b.exe"):
            path = self.io.full_path(name)
            self.io.disk[path.casefold()] = {"path": path, "data": EXE + name.encode()}
        self.io.note_started("cmd /c b.exe one & a.exe & b.exe two", cwd="child")
        self.io.note_started("a.exe")
        launches = [Launch(**item) for item in host.started_files()]
        self.assertEqual([item.order for item in launches], [0, 1, 2, 3])
        self.assertEqual([item.command for item in launches],
                         [r'"C:\Work\child\b.exe" one', r'"C:\Work\child\a.exe"', r'"C:\Work\child\b.exe" two', r'"C:\Work\a.exe"'])
        self.assertEqual([item.cwd for item in launches], [r"C:\Work\child"] * 3 + [r"C:\Work"])

    def test_create_process_resolves_quoted_paths_and_tries_unquoted_prefixes_in_order(self):
        self.io.cwd = r"C:\Work"
        target = r"C:\Work\install dir\child.exe"
        decoy = r"C:\Work\new dir\install dir\child.exe"
        shortcut = r"C:\Work\install.exe"
        for path in (target, decoy):
            self.io.write(self.io.open_created(path, 0x40000000, 2), EXE + path.encode())
        for command in (r'"install dir\child.exe" quoted', r'"install dir/child" implicit', r'"install dir\child.exe. " trimmed',
                        r'install dir\child.exe unquoted'):
            self.io.note_started(command, cwd=r"new dir")
        self.io.note_started(r'"install dir\child." invalid', cwd=r"new dir")
        launches = self.io.created(target)["launches"]
        self.assertEqual([way.command for way in launches], [f'"{target}" {arg}'
                         for arg in ("quoted", "implicit", "trimmed", "unquoted")])
        self.assertTrue(all(way.cwd == r"C:\Work\new dir" for way in launches))
        self.assertNotIn("launches", self.io.created(decoy))
        self.io.write(self.io.open_created(shortcut, 0x40000000, 2), EXE + b"prefix")
        self.io.note_started(r"install dir\child.exe prefix", cwd=r"new dir")
        launch, = self.io.created(shortcut)["launches"]
        self.assertEqual(launch.command, f'"{shortcut}" dir\\child.exe prefix')
        self.assertEqual(len(launches), 4)

    def test_batch_commands_are_seen_before_the_next_cmd_command(self):
        host = self.file_host()
        for name, contents in (("a.exe", EXE), ("b.exe", EXE), ("first.bat", b"@echo off\na.exe")):
            path = self.io.full_path(name)
            self.io.disk[path.casefold()] = {"path": path, "data": contents}
        self.io.note_started("cmd /c first.bat & b.exe")
        self.assertEqual([entry["path"].rsplit("\\", 1)[-1] for entry in host.started_files()],
                         ["first.bat", "a.exe", "b.exe"])

    def test_script_control_flow_distinguishes_taken_skipped_and_unknown_commands(self):
        host = self.file_host()
        batch = (b'@if not exist marker.txt bad.exe\r\n'
                 b'if exist marker.txt (a.exe %1) else (bad.exe)\r\n'
                 b'goto next\r\nbad.exe\r\n:next\r\n'
                 b'other-command && maybe.exe\r\nexit /b\r\nbad.exe\r\n')
        powershell = b"if (Test-Path 'marker.txt') { Start-Process './a.exe' -ArgumentList ps } else { Start-Process './bad.exe' }"
        vbscript = b'If fs.FileExists("marker.txt") Then\r\ns.Run "a.exe vbs"\r\nElse\r\ns.Run "bad.exe"\r\nEnd If'
        for name, data in (("a.exe", EXE), ("bad.exe", EXE), ("maybe.exe", EXE), ("marker.txt", b"x"),
                           ("go.cmd", batch), ("go.ps1", powershell), ("go.vbs", vbscript)):
            self.io.write(self.io.open_created(name, 0x40000000, 2), data)
        for cmd in ('cmd /c go.cmd "two words"', "powershell -File go.ps1", "wscript go.vbs"):
            self.io.note_started(cmd)
        launches = [Launch(**item) for item in host.started_files()]
        self.assertEqual([way.command.rsplit('.exe"', 1)[1] for way in launches if way.path.endswith("a.exe")],
                         [' "two words"', " ps", " vbs"])
        self.assertFalse(any(way.path.endswith("bad.exe") for way in launches))
        maybe, = (way for way in launches if way.path.endswith("maybe.exe"))
        self.assertEqual((maybe.run, maybe.uncertain), (None, True))

    def test_task_actions_keep_the_command_and_run_kind(self):
        target = r"C:\Test Files\a.exe"
        xml = r"C:\definition.xml"
        self.io.disk[target.casefold()] = {"path": target, "data": EXE}
        definition = '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec>' \
                     f'<Command>{target}</Command><Arguments>one</Arguments></Exec></Actions></Task>'
        self.io.disk[xml.casefold()] = {"path": xml, "data": definition.encode("utf-16")}
        self.io.note_started(r'schtasks /create /tn test /xml C:\definition.xml')
        self.io.note_started(r'schtasks /create /tn other /tr "\"C:\Test Files\a.exe\" two"')
        self.io.note_started(r'schtasks /run /tn \Other')
        self.assertNotIn("launches", self.io.disk[xml.casefold()])
        self.assertEqual([(launch.command, launch.run) for launch in self.io.disk[target.casefold()]["launches"]],
                         [(f'"{target}" one', "scheduled"), (f'"{target}" two', "scheduled"),
                          (f'"{target}" two', "started")])

    def test_registry_and_service_launches_are_scheduled(self):
        host = Desktop()
        host.win32, host.registry_written = self.io, []
        path = self.io.full_path("a.exe")
        self.io.disk.update({name.casefold(): {"path": name, "data": EXE} for name in (path, r"C:\Windows\a.sys")})
        host._note_registry(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "app", "a.exe Later")
        host._note_registry(r"HKLM\System\CurrentControlSet\Services\app", "ImagePath", "a.exe")
        host._note_registry(r"HKLM\System\CurrentControlSet\Services\driver", "ImagePath", r"\??\C:\Windows\a.sys")
        self.assertNotIn("launches", self.io.disk[r"c:\windows\a.sys"])
        self.io.note_started("a.exe", service=True)
        self.assertEqual([(item.run, item.service) for item in self.io.created(path)["launches"]],
                         [("scheduled", False), ("scheduled", True), ("started", True)])

    def test_command_line_run_key_and_service_actions(self):
        path = self.io.full_path("a.exe")
        self.io.disk[path.casefold()] = {"path": path, "data": EXE}
        self.io.note_started(r'reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Test /d "a.exe later"')
        self.io.note_started('sc create Example binPath= "a.exe service"')
        self.io.note_started("sc start Example")
        actual = [(item.command, item.run, item.service) for item in self.io.created(path)["launches"]]
        self.assertEqual(actual, [(f'"{path}" later', "scheduled", False),
                                  (f'"{path}" service', "scheduled", True), (f'"{path}" service', "started", True)])

    def test_an_inherited_parent_file_does_not_use_the_write_budget(self):
        parent = Start.first(b"parent with overlay", "parent.exe")
        child = Start.first(b"child", "child.exe", parent.disk_for_children())
        io = unpack_win32io.Win32IO(self.mu, 8, child, 0x140000000, {})
        with patch("unpack_win32io.MAX_DISK", 4):
            self.assertIs(io.open_created(parent.program, 0x80000000, 3)["data"], parent.data)
            self.assertIsNone(io.open_created(parent.program, 0x40000000, 2))
            self.assertTrue(io.write(io.open_created("output", 0x40000000, 2), b"data"))

    def test_a_child_inherits_a_zero_byte_marker_present_at_launch(self):
        host = self.file_host()
        path, marker = (self.io.full_path(name) for name in ("child.exe", "ready"))
        self.io.disk[path.casefold()] = {"path": path, "data": EXE}
        handle = self.io.open_created(marker, 0x40000000, 2)
        self.io.note_started("child.exe")
        self.io.write(handle, b"written after launch")
        late = self.io.full_path("late.dat")
        self.io.write(self.io.open_created(late, 0x40000000, 2), b"late")
        child, = Start.of_payloads([(f"written to {path}", "child.exe", EXE),
                                   (f"written to {marker}", "ready", b"written after launch"),
                                   (f"written to {late}", "late.dat", b"late")], host.started_files())[:1]
        self.assertEqual(child.disk[marker.casefold()]["data"], b"")
        self.assertNotIn(late.casefold(), child.disk)

    def test_a_launch_keeps_the_program_and_companion_versions(self):
        host = self.file_host()
        exe, marker = (self.io.full_path(name) for name in ("child.exe", "key.dat"))
        for path, data in ((exe, EXE + b"first"), (marker, b"one")):
            self.io.write(self.io.open_created(path, 0x40000000, 2), data)
        self.io.note_started("child.exe")
        for path, data in ((exe, EXE + b"second"), (marker, b"two")):
            self.io.write(self.io.open_created(path, 0x40000000, 2), data)
        payloads = [(f'written to {item["path"]}', "", bytes(item["data"])) for item in host._changed_files()]
        first, = [start for start in Start.of_payloads(payloads, host.started_files()) if start.launch.run == "started"]
        self.assertEqual(first.data, EXE + b"first")
        self.assertEqual(first.disk[marker.casefold()]["data"], b"one")

    def test_removed_paths_stay_only_in_earlier_launches_and_evidence(self):
        host = self.file_host()
        files = DroppedFiles()
        now = ("child.exe", "key.dat", "marker.txt", "next.exe")
        files.win32, files.log, files.delete_on_close = self.io, [], {}
        files._text = lambda index, _: now[index]
        files._handle = iter(range(0x700, 0x710)).__next__
        originals = (EXE + b"first", b"original key", b"marker", EXE + b"next")
        for path, data in zip(now, originals):
            self.io.write(self.io.open_created(path, 0x40000000, 2), data)
        self.io.note_started("child.exe")
        self.io.write(self.io.open_created("child.exe", 0x40000000, 2), EXE + b"overwritten")
        self.assertEqual(files.api_DeleteFile((0,), False), 1)
        marker = files._open_path("marker.txt", 0x10000, 3, delete=True)
        self.assertTrue(marker and files._close_file(marker))
        self.assertTrue(files._move_file("key.dat", "renamed.dat"))
        self.assertFalse(files._open_path("marker.txt", 0x80000000, 3))
        self.io.note_started("child.exe")
        self.io.note_started("next.exe")
        payloads = [(f'written to {item["path"]}', "", bytes(item["data"])) for item in host._changed_files()]
        self.assertIn(originals[2], [data for _, _, data in payloads])
        starts = Start.of_payloads(payloads, host.started_files())
        prior, later = sorted((start for start in starts if start.launch.run == "started"), key=lambda start: start.launch.order)
        self.assertEqual((prior.data, later.data), (originals[0], originals[3]))
        self.assertEqual(prior.disk[self.io.full_path("key.dat").casefold()]["data"], originals[1])
        self.assertEqual(prior.disk[self.io.full_path("marker.txt").casefold()]["data"], originals[2])
        for path in now[:3]:
            self.assertNotIn(self.io.full_path(path).casefold(), later.disk)
        self.assertEqual(later.disk[self.io.full_path("renamed.dat").casefold()]["data"], originals[1])

    def test_a_launch_captures_environment_and_registry_before_parent_changes(self):
        host = DroppedFiles()
        host.win32, host.start = self.io, Start.first(b"", "parent.exe")
        host.ENVIRONMENT, host.environment = {"TEMP": "original"}, {"TEMP": "original"}
        host.registry = {key: dict(values) for key, values in REGISTRY.items()}
        host.named_objects = {}
        host._init_files()
        path = self.io.full_path("child.exe")
        self.io.disk[path.casefold()] = {"path": path, "data": EXE}
        host.environment["TOKEN"] = "first"
        host.registry["software\\fixture"] = {"token": (3, b"first")}
        self.io.note_started("child.exe")
        host.environment["TOKEN"] = "second"
        host.registry["software\\fixture"]["token"] = (3, b"second")
        launch, = self.io.disk[path.casefold()]["launches"]
        values, keys = Start(EXE, launch).windows_state(host.ENVIRONMENT, REGISTRY)
        self.assertEqual(values["TOKEN"], "first")
        self.assertEqual(keys["software\\fixture"]["token"], (3, b"first"))

    def test_overlapped_pipe_read_completes_after_write_or_close(self):
        class PipeHost(Pipes, Waits):
            PTR = 8

            def _handle(self):
                return len(self.objects) + 1

            def _wp(self, address, *values):
                self.mu.mem_write(address, struct.pack(f"<{len(values)}Q", *values))

            def _rp(self, address):
                return int.from_bytes(self.mu.mem_read(address, 8), "little")

            def _w32(self, address, value):
                self.mu.mem_write(address, struct.pack("<I", value))

        host = PipeHost()
        host.mu, host.win32, host.objects, host._bytes = self.mu, self.io, {}, lambda addr, size: self.read(size, addr)
        host._init_pipes()
        pipe = host._new_pipe(True)
        reader, writer = (host._pipe_end(pipe, side) for side in range(2))
        event = host._object("event", signaled=False)
        overlapped, data, written = BUFFER, BUFFER + 0x40, BUFFER + 0x50
        host._wp(overlapped, 0, 0, 0, event)
        read, result = (reader, data, 4, 0, overlapped), (reader, overlapped, written, 0)
        self.assertEqual((host.api_ReadFile(read), self.io.last_error), (0, IO_PENDING))
        self.assertEqual((host.api_GetOverlappedResult(result), self.io.last_error), (0, IO_INCOMPLETE))
        self.mu.mem_write(BUFFER + 0x60, b"data")
        self.assertTrue(host.api_WriteFile((writer, BUFFER + 0x60, 4, 0, 0)))
        self.assertTrue(host.objects[event]["signaled"])
        self.assertTrue(host.api_GetOverlappedResult(result))
        self.assertEqual(self.read(4, data), b"data")
        self.assertFalse(host.api_ReadFile(read))
        host._close_pipe(writer)
        self.assertEqual((host.api_GetOverlappedResult(result), self.io.last_error), (0, BROKEN_PIPE))

    def followed(self, name, script, *paths, created=()):
        """How a script in C:\\Work starts each of the files at these paths."""
        io = unpack_win32io.Win32IO(self.mu, 8, Start.first(b"", "sample.exe"), 0x140000000, {})
        go = f"C:\\Work\\{name}"
        for path, data in ((go, script.encode()), *((path, EXE) for path in paths)):
            io.disk[path.casefold()] = {"path": path, "data": data}
        for folder in (r"C:\Work", r"C:\Work\Bin"):
            io.directories[folder.casefold()] = folder
        runner = {"bat": "cmd /c ", "ps1": "powershell -File ", "vbs": "wscript ", "js": "wscript "}[name.rpartition(".")[2]]
        originals = [io.disk[path.casefold()] for path in paths]
        io.note_started(runner + go, cwd=r"C:\Work")
        for path, data in created:
            item = io.disk[path.casefold()]
            self.assertEqual(item["data"], data)
            self.assertTrue(any(launch.run == "started" for launch in item["launches"]))
        unresolved = {line.strip('"').casefold() for line, _ in io.unresolved_launches}
        return ["".join(sorted({"?" if way.uncertain else way.run for way in item.get("launches", ())}))
                or ("?" if path.casefold() in unresolved else "") for path, item in zip(paths, originals)]

    def test_a_script_starts_what_its_folder_and_variables_name(self):
        here, below = r"C:\Work\a.exe", r"C:\Work\Bin\a.exe"
        made = r"C:\Work\b.exe"
        for name, script, expected, *created in (
                ("go.bat", "cd /d C:\\Work\\Bin\na.exe", ["", "started"]),
                ("go.bat", "pushd Bin\npopd\na.exe", ["started", ""]),
                ("go.bat", "cd %random%\na.exe", ["?", "?"]),
                ("go.bat", "st%unset%art a.%junk%exe", ["started", ""]),
                ("go.bat", "echo 1 > C:\\Work\\lock\nif exist lock a.exe", ["started", ""]),
                ("go.bat", "set p=b.exe\nsetlocal\nset p=a.exe\nendlocal\n%p%", ["", ""]),
                ("go.bat", "tasklist >nul 2>&1 & if not exist C:\\no a.exe", ["started", ""]),
                ("go.bat", "del C:\\Work\\old >nul 2>&1 && a.exe", ["started", ""]),
                ("go.bat", "mkdir %random% && a.exe", ["started", ""]),
                ("go.bat", "md Bin && a.exe", ["", ""]),
                ("go.bat", "copy a.exe b.exe && C:\\Work\\b.exe", ["", ""], (made, EXE)),
                ("go.bat", "del C:\\Work\\a.exe && a.exe", ["", ""]),
                ("go.bat", "del *.exe && a.exe & Bin\\a.exe", ["", "started"]),
                ("go.bat", "move a.exe b.exe & a.exe & b.exe", ["", ""], (made, EXE)),
                ("go.bat", "ren a.exe b.exe & b.exe", ["", ""], (made, EXE)),
                ("go.bat", "ren a.* b.* & b.exe", ["", ""], (made, EXE)),
                ("go.bat", 'copy /b /y "a.exe"+"Bin\\a.exe"+a.exe b.exe & b.exe', ["", ""], (made, EXE * 3)),
                ("go.bat", 'copy a.exe+a.exe b.exe & b.exe', ["", ""], (made, EXE.split(b"\x1a", 1)[0] * 2 + b"\x1a")),
                ("go.bat", "xcopy /y Bin\\a.exe . & a.exe", ["started", ""]),
                ("go.bat", 'copy /y a.exe "Bin\\" & Bin\\a.exe', ["", "started"]),
                ("go.bat", 'if %random% equ 0 del a.exe & a.exe', ["?", ""]),
                ("go.bat", 'whoami >a.exe & a.exe', ["?", ""]),
                ("go.bat", '>go.vbs echo s.Run "a.exe"\nwscript go.vbs', ["started", ""]),
                ("go.bat", '(echo.&echo:&echo(s.Run "a.exe")>go.vbs\nwscript go.vbs', ["started", ""]),
                ("go.bat", '(echo s.Run "a.exe"&wscript go.vbs)>go.vbs', ["started", ""]),
                ("go.bat", 'echo ignore>one.vbs\n>>one.vbs echo s.Run "a.exe"\ntype one.vbs | findstr /v ignore >two.vbs'
                           '\nfindstr Run two.vbs >go.vbs\nwscript go.vbs', ["started", ""]),
                ("go.bat", '>prompt.js set /p "=s.Run(\'a.exe\')"<nul\nwscript prompt.js', ["started", ""],
                 (r"C:\Work\prompt.js", b"s.Run('a.exe')")),
                ("go.bat", f'echo {base64.b64encode(EXE).decode()}>b64.txt\ncertutil -decode b64.txt b.exe && b.exe', ["", ""], (made, EXE)),
                ("go.bat", f'echo {EXE.hex(" ")}>hex.txt\ncertutil -decodehex hex.txt b.exe && b.exe', ["", ""], (made, EXE)),
                ("go.bat", 'cmd /c del a.exe & a.exe', ["", ""]),
                ("go.bat", 'start "" cmd /c del a.exe & a.exe', ["", ""]),
                ("go.bat", 'if %random% equ 0 cmd /c del a.exe & a.exe', ["?", ""]),
                ("go.bat", 'schtasks /create /tn demo /tr "cmd /c del a.exe" & a.exe', ["started", ""]),
                ("go.bat", "copy C:\\Windows\\unknown.exe C:\\Work\\b.exe && a.exe", ["started", ""]),
                ("go.bat", "if exist C:\\Windows\\unknown.exe a.exe", ["?", ""]),
                ("go.ps1", "$p = Start-Process a.exe -PassThru", ["started", ""]),
                ("go.ps1", "Start-Process a.exe -WhatIf", ["", ""]),
                ("go.ps1", "switch ($x) { 1 { exit } }\na.exe", ["?", ""]),
                ("go.ps1", "Start-Process ($PSScriptRoot + '\\Bin\\a.exe')", ["", "started"]),
                ("go.ps1", "Start-Process $unknown", ["", ""]),
                ("go.ps1", "Copy-Item -Destination b.exe -LiteralPath a.exe; & '.\\b.exe'", ["", ""], (made, EXE)),
                ("go.ps1", "mi -Path a.exe -Dest b.exe; a.exe; b.exe", ["", ""], (made, EXE)),
                ("go.ps1", "rni a.exe -NewName b.exe; b.exe", ["", ""], (made, EXE)),
                ("go.ps1", "rm -Path *.exe; a.exe; Bin\\a.exe", ["", "started"]),
                ("go.ps1", "rm -WhatIf a.exe; a.exe", ["started", ""]),
                ("go.ps1", "Start-Process cmd -ArgumentList '/c del a.exe'; a.exe", ["", ""]),
                ("go.ps1", "[IO.File]::Copy('a.exe','b.exe'); b.exe", ["", ""], (made, EXE)),
                ("go.ps1", "[IO.File]::Move('a.exe','b.exe'); [IO.File]::Delete('b.exe'); a.exe; b.exe", ["", ""]),
                ("go.ps1", "[IO.File]::WriteAllText('go.vbs', 's.Run \"a.exe\"'); wscript go.vbs", ["started", ""]),
                ("go.ps1", "$b = [Convert]::FromBase64String('" + base64.b64encode(EXE + b"x" * 9000).decode() +
                           "'); [IO.File]::WriteAllBytes('b.exe', $b); b.exe", ["", ""], (made, EXE + b"x" * 9000)),
                ("go.vbs", 's.CurrentDirectory = "C:\\Work\\Bin"\ns.Run "a.exe"', ["", "started"]),
                ("go.vbs", 'For i = 1 To n\n WScript.Quit\nNext\ns.Run "a.exe"', ["?", ""]),
                ("go.vbs", 's.Run unknown & "\\a.exe"', ["?", "?"]),
                ("go.vbs", 'Set f = CreateObject("Scripting.FileSystemObject")\nf.CopyFile "a.exe", "b.exe"\ns.Run "b.exe"',
                 ["", ""], (made, EXE)),
                ("go.vbs", 'Set f = CreateObject("Scripting.FileSystemObject")\nf.DeleteFile "a.exe"\ns.Run "a.exe"', ["", ""]),
                ("go.bat", "echo 1 > log.txt\nfor %%f in (*.exe) do start %%f", ["started", ""]),
                ("go.bat", "for %%f in (*.exe) do del %%f\nfor %%f in (*.exe) do start %%f", ["", ""]),
                ("go.bat", "powershell -win hidden -exe bypass -Version 2 -c a.exe", ["started", ""]),
                ("go.bat", "powershell -of text /nop a.exe -x", ["started", ""]),
                ("go.ps1", "$x.Create('a.exe')", ["?", ""]),
                ("go.ps1", "([wmiclass]'Win32_Process').Create('a.exe')", ["started", ""]),
                ("go.js", "var f = new ActiveXObject('Scripting.FileSystemObject'); f.MoveFile('a.exe','b.exe');"
                          "s.Run('a.exe');s.Run('b.exe');", ["", ""], (made, EXE)),
                ("go.js", 'while (n) WScript.Quit();\ns.Run("a.exe");', ["?", ""])):
            with self.subTest(script=script[:100]):
                self.assertEqual(self.followed(name, script, here, below, created=created), expected)

    def test_script_file_changes_and_launches(self):
        powershell = "powershell -File "
        cmd = "cmd /c "
        files = {"a.exe": EXE + b"a", "b.exe": EXE + b"b", "Bin\\child.exe": EXE + b"child"}
        for ext, operations, target, content, removed in (
                ("ps1", r"New-Item -ItemType Directory -Force New | Out-Null", "a.exe", "a.exe", ()),
                ("ps1", r"Set-Content log.txt hi; Add-Content other.log more; 'x' | Out-File *.txt", "a.exe", "a.exe", ()),
                ("ps1", r"md $env:APPDATA\u | Out-Null; Copy-Item a.exe $env:APPDATA\u\e.exe", "$env:APPDATA\\u\\e.exe", "a.exe", ()),
                ("ps1", r"$d='New'; if (!(Test-Path $d)) { New-Item -ItemType Directory -Path $d }; Copy-Item a.exe New\e.exe",
                 r"New\e.exe", "a.exe", ()),
                ("ps1", r"Move-Item a.exe b.exe", "b.exe", "b.exe", ()),
                ("ps1", r"Move-Item a.exe b.exe -Force", "b.exe", "a.exe", ("a.exe",)),
                ("ps1", r"Rename-Item a.exe b.exe -Force", "b.exe", "b.exe", ()),
                ("ps1", r"New-Item b.exe -ItemType File", "b.exe", "b.exe", ()),
                ("ps1", r"Copy-Item a.exe b.exe", "b.exe", "a.exe", ()),
                ("ps1", r"[IO.File]::Copy('a.exe','b.exe')", "b.exe", "b.exe", ()),
                ("ps1", r"[IO.File]::Copy('a.exe','b.exe',$true)", "b.exe", "a.exe", ()),
                ("ps1", r"[IO.File]::Move('a.exe','b.exe')", "b.exe", "b.exe", ()),
                ("ps1", r"Remove-Item Bin -Recurse -Force", "a.exe", "a.exe", (r"Bin\child.exe",)),
                ("ps1", r"Copy-Item Bin Other -Recurse", r"Other\child.exe", r"Bin\child.exe", ()),
                ("bat", "xcopy /y /q a.exe New\\", r"New\a.exe", "a.exe", ()),
                ("bat", r"if not exist New md New & if exist New copy /y a.exe New\a.exe", r"New\a.exe", "a.exe", ()),
                ("bat", r"xcopy /s /e /i /y Bin\*.exe Other", r"Other\child.exe", r"Bin\child.exe", ()),
                ("bat", r"rd /s /q Bin", "b.exe", "b.exe", (r"Bin\child.exe",)),
                ("bat", r"move Bin Other", r"Other\child.exe", r"Bin\child.exe", (r"Bin\child.exe",)),
                ("bat", r"ren Bin Other", r"Other\child.exe", r"Bin\child.exe", (r"Bin\child.exe",)),
                ("bat", r"move /y a.exe b.exe", "b.exe", "a.exe", ("a.exe",)),
                ("bat", r"ren a.exe b.exe", "b.exe", "b.exe", ()),
                ("vbs", 'On Error Resume Next\nSet f = CreateObject("Scripting.FileSystemObject")\nf.MoveFile "a.exe", "b.exe"',
                 "b.exe", "b.exe", ()),
                ("js", 'var f = new ActiveXObject("Scripting.FileSystemObject"); f.CopyFile("a.exe", "b.exe");',
                 "b.exe", "a.exe", ())):
            with self.subTest(ext=ext, operations=operations):
                suffix = {"ps1": f"; Start-Process {target}", "bat": f'\nstart "" {target}',
                          "vbs": f'\ns.Run "{target}"', "js": f'\ns.Run("{target}");'}[ext]
                prefix = {"ps1": powershell, "bat": cmd, "vbs": "wscript ", "js": "wscript "}[ext]
                folder = r"C:\Work"
                script = f"{folder}\\go.{ext}"
                entries = {ntpath.join(folder, path): data for path, data in files.items()}
                entries[script] = (operations + suffix).encode()
                disk = {path.casefold(): Start.archive_file(path, data) for path, data in entries.items()}
                io = unpack_win32io.Win32IO(self.mu, 8, Start.first(EXE, "parent.exe", disk), 0x140000000, {})
                io.note_started(prefix + script, cwd=folder)
                path = ntpath.join(folder, target.replace("$env:APPDATA", io.expand("%APPDATA%")))
                item = io.created(path)
                self.assertIsNotNone(item)
                self.assertEqual(item["data"], files[content])
                launch, = item["launches"]
                self.assertEqual((launch.run, launch.cwd, launch.uncertain), ("started", folder, False))
                self.assertIn(ntpath.join(folder, "b.exe").casefold(), {name.casefold() for name, _ in launch.files}
                              | {launch.path.casefold()})
                for path in removed:
                    self.assertIsNone(io.created(ntpath.join(folder, path)))

    def test_invalid_unknown_and_scheduled_launches_keep_version_boundaries(self):
        host = self.file_host()
        host.children, host.commands, host.registry_written = {}, [], []
        for target, data in (("b.exe", EXE + b"b"), ("odd.data", EXE + b"odd"), ("go.com", EXE + b"com")):
            self.io.write(self.io.open_created(target, 0x40000000, 2), data)
        self.io.note_started('cmd /c type nul > a.exe & a.exe & copy /y b.exe a.exe')
        self.io.note_started('cmd /c echo hi > text.exe & text.exe & xcopy /y /i b.exe New & start "" New\\b.exe')
        self.io.note_started("odd.data", application="odd.data")
        self.io.note_started("go.com")
        self.io.note_started('schtasks /create /tn demo /tr "a.exe later"')
        self.io.note_started('cmd /c copy /y odd.data a.exe & schtasks /run /tn demo')
        versions = {(ntpath.basename(item["path"]), bytes(item["data"])): [way.run for way in item["launches"]]
                    for item in host._changed_files()}
        self.assertEqual(versions["a.exe", b""], [None])
        self.assertEqual(versions["text.exe", b"hi \r\n"], [None])
        self.assertEqual(versions["a.exe", EXE + b"b"], [])
        self.assertEqual(versions["a.exe", EXE + b"odd"], ["started"])
        self.assertEqual(versions["odd.data", EXE + b"odd"], ["started"])
        self.assertEqual(versions["go.com", EXE + b"com"], ["started"])
        unresolved = host.behavior()["starts_not_followed"]
        self.assertTrue(any("New\\b.exe" in line for line in unresolved), unresolved)
        self.assertTrue(any("a.exe\" later" in line for line in unresolved), unresolved)
        self.io.note_started('schtasks /create /tn forecast /tr "cmd /c copy /y b.exe a.exe & a.exe forecast"')
        self.assertEqual(self.io.created("a.exe")["data"], EXE + b"odd")
        forecast, = (launch for launch in self.io.created("a.exe")["launches"] if launch.command.endswith(" forecast"))
        self.assertTrue(forecast.uncertain)

    def test_direct_certutil_and_script_deletion_of_the_sample(self):
        io = unpack_win32io.Win32IO(self.mu, 8, Start.first(b"MZ", "sample.exe"), 0x140000000, {})
        source = ntpath.join(io.cwd, "source.txt")
        io.disk[source.casefold()] = {"path": source, "data": b"TVo="}
        io.note_started("certutil -decode source.txt next.exe", cwd=io.cwd)
        self.assertEqual(io.created("next.exe")["data"], b"MZ")
        io.note_started(f'cmd /c del "{io.program}" && "{io.program}"')
        self.assertFalse(io.restarts)
        self.assertIs(io.process_file(io.program), io.own_file)
        io.note_started("cmd /c " + "echo x&" * 2000 + "next.exe")
        self.assertIn(("cmd was not read to its end", io.cwd), io.unresolved_launches)

    def test_scripts_cannot_make_the_analysis_endless(self):
        """Text that doubles with every line, and hundreds of scripts that start each other."""
        doubling = "set a=xxxxxxxx\n" + "set a=%a%%a%\n" * 60 + "%a%\n"
        self.assertLessEqual(max(map(len, script_commands("C:\\d.bat", doubling.encode(), str))), 9000)
        for number in range(600):
            path = f"C:\\t\\{number}.bat"
            self.io.disk[path] = {"path": path, "data": f"C:\\t\\{number + 1}.bat".encode()}
        self.io.note_started("C:\\t\\0.bat")
        self.assertEqual(sum("launches" in item for item in self.io.disk.values()), unpack_win32io.MAX_SCRIPT_STEPS + 1)
        self.assertIn("was not read to its end", self.io.unresolved_launches[0][0])

    def test_oversized_scripts_stay_within_one_budget(self):
        """What asks for too much is unknown, and what follows it is still read, or the script is marked as cut."""
        start = "\nStart-Process a.exe"
        for kind, text, cut, starts in (
                ("ps1", "$a = 'xxxxxxxx'\n" + "$a = [IO.Path]::Combine($a, $a)\n" * 60 + start, False, True),
                ("ps1", "$a = [Text.Encoding]::ASCII.GetString(2000000000)" + start, False, True),
                ("ps1", "$a = " + "@{x=" * 3000 + "1" + "}" * 3000 + start, True, True),
                ("ps1", "echo x;" * 5000 + start, True, False),
                ("js", "\\'" * 60000 + "\ns.Run('a.exe');", False, True),
                ("vbs", "".join(f"Sub P{i}\n" + f"P{i + 1}\n" * 900 + "End Sub\n" for i in range(3)) + "Sub P3\nEnd Sub\nP0",
                 True, False),
                ("bat", "echo x&" * 5000 + "a.exe", True, False),
                ("bat", "set x=" + "y" * 8000 + "\n" + "".join(f"set a{i}=%x%\n" for i in range(4000)), True, False)):
            with self.subTest(text=text[:40]):
                world = World()
                steps = [part for part, doubtful, _ in script_contexts(f"C:\\go.{kind}", text.encode(), world) if not doubtful]
                self.assertEqual((world.cut, "a.exe" in "".join(steps)), (cut, starts))

    def test_critical_section_tracks_recursion(self):
        self.mu.mem_write(BUFFER, b"\xcc" * 40)
        self.io.handle("InitializeCriticalSection", [BUFFER])
        self.assertEqual(struct.unpack("<QiIQQQ", self.read(40)), (0, -1, 0, 0, 0, 0))
        self.io.handle("EnterCriticalSection", [BUFFER])
        self.assertEqual(self.io.handle("TryEnterCriticalSection", [BUFFER]), 1)
        self.assertEqual(struct.unpack("<QiIQ", self.read(24)), (0, 1, 2, unpack_win32io.THREAD_ID))
        self.io.handle("LeaveCriticalSection", [BUFFER])
        self.io.handle("LeaveCriticalSection", [BUFFER])
        self.assertEqual(struct.unpack("<QiIQ", self.read(24)), (0, -1, 0, 0))
        self.mu.mem_write(BUFFER + 12, struct.pack("<IQ", 1, 9999))
        self.assertEqual(self.io.handle("TryEnterCriticalSection", [BUFFER]), 0)

    def test_startup_info_sets_only_its_size(self):
        self.mu.mem_write(BUFFER, b"\xcc" * 104)
        self.io.handle("GetStartupInfoW", [BUFFER])
        self.assertEqual(self.read(104), struct.pack("<I", 104) + bytes(100))


class ZeroFilledSectionTests(unittest.TestCase):
    def test_virtual_only_section_left_zero_is_not_recovered(self):
        sections = (Section(".text", 0x1000, 0x100, 0x200, 0x200, 0x60000020),
                    Section(".adata", 0x2000, 0x100, 0, 0, 0xE0000040))
        pe = PE(0x14C, 0x400000, 0x3000, 0x200, 0x1000, 0x200, 2, 0, 0, 0, 0x400, sections)
        packed = bytes(0x200) + b"\x90" * 0x200
        image = bytearray(0x3000)
        image[0x1000:0x1100] = b"\xc3" * 0x100
        _, recovered, zero_filled = dump_regions(bytes(image), pe, pe, packed, True)
        self.assertEqual([region.section for region, _, _ in recovered], [".text"])
        self.assertEqual([region.section for region in zero_filled], [".adata"])


if __name__ == "__main__":
    unittest.main()
