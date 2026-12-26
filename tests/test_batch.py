"""Harmless fixtures for batch interpretation and the files a command sees when it starts."""

import base64
from fnmatch import fnmatchcase
from io import BytesIO
import ntpath
import struct
import tarfile
import time
import unittest
import zipfile

from tests.test_cli import pe_fixture
from unpack_formats import find_libarchive
from unpack_script import World, command_contexts, script_contexts
from unpack_start import Start, dll_invocation, start_target, started_as
from unpack_win32io import Win32IO


ROOT = r"C:\Work"
PC = {"%temp%": r"C:\Users\Alex\AppData\Local\Temp", "%appdata%": r"C:\Users\Alex\AppData\Roaming",
      "%path%": r"C:\Windows\System32;C:\Tools"}
SCRIPT = ntpath.join(ROOT, "probe.cmd")


def followed(command, files):
    """What the files and launches are after a command line, the way the report reads them: every launch of a file other
    than the script, as (run, command, doubtful), the bytes held in memory, and the contents of every file."""
    io = Win32IO(None, 8, Start.first(b"parent", "parent.exe"), 0x140000000, {})
    io.cwd = ROOT
    io.expand = lambda text: PC.get(text.casefold(), text)
    for name, data in files.items():
        path = ntpath.join(ROOT, name)
        io.disk[path.casefold()] = {"path": path, "data": bytearray(data.encode() if isinstance(data, str) else data)}
    for folder in {ROOT, *(ntpath.dirname(item["path"]) for item in io.disk.values())}:
        while folder.casefold() not in io.directories:
            io.directories[folder.casefold()] = folder
            folder = ntpath.dirname(folder)
    io.note_started(command)
    io.resolve_scheduled_launches()
    scripts = {f'"{ntpath.join(ROOT, name)}"'.casefold() for name in files if name.startswith("go.")}
    launches = {(way.run, way.command, way.uncertain) for item in (*io.disk.values(), *io.deleted_files)
                for launch in item.get("launches", ()) if (way := io.reported_launch(launch))
                if way.command.casefold() not in scripts}
    return launches, set(value for _, value in io.script_bytes), {key: bytes(item["data"]) for key, item in io.disk.items()}


def started(*commands):
    return {("started", command, False) for command in commands}


class FollowedBatchTests(unittest.TestCase):
    def test_a_batch_file_that_another_one_runs_goes_on_in_the_same_shell(self):
        program = bytes(pe_fixture())
        for first, second, expected in (
                ("call two.bat a\n%X%.exe", "set X=%1", "a"), ("call two\n%X%.exe", "set X=a", "a"), ("two.bat\na.exe", "b.exe", "b"),
                ("call :part\na.exe\ngoto :eof\n:part\ntwo.bat\nc.exe", "b.exe", "ab"), ("call two.bat\na.exe", "exit", ""),
                ("cmd /c two.bat\nif defined X (a.exe) else b.exe", "set X=a", "b"), ("start two.bat\na.exe", "exit", "a"),
                ("call two.bat\nif errorlevel 3 (a.exe) else b.exe", "exit /b 3", "a"), ("call two.bat || a.exe", "exit /b 1", "a"),
                ("cmd /c exit 3\nif errorlevel 3 (a.exe) else b.exe", "", "a"), ("call two.bat\nd.exe", "cd sub", "d"),
                ("setlocal\ncd sub\nendlocal\na.exe\nd.exe", "", "a"), ("call two.bat\na.exe", "setlocal\ncd sub\nset X=1", "a"),
                ("missing.bat\na.exe", "", "a"), ("echo x | two.bat\na.exe", "exit 1", "a"), ("two.bat | more\na.exe", "", "a"),
                ("(call two.bat) | more\nif defined X (a.exe) else b.exe", "set X=a", "b"), ("two.bat & a.exe\nb.exe", "", "a"),
                ("if 1==1 (\ntwo.bat\na.exe\n)\nb.exe", "", "a"), ("for %%i in (a b) do two.bat %%i\nc.exe", "%1.exe", "ab"),
                ("two.bat & exit /b & a.exe", "", ""), ("two.bat & a.exe", "exit", ""), ("two.bat & goto x\n:x\na.exe", "", ""),
                ("if %RANDOM%==3 (two.bat & a.exe)\nb.exe", "", "a?b?"), ("pause | more\na.exe", "", "a?"),
                ("call :part & a.exe\nb.exe\nexit /b\n:part\ntwo.bat\nc.exe", "", "ab"), ('if "%1"=="x" (a.exe & exit /b)\ncall "%~f0" x\nb.exe', "", "ab"),
                ("call two.bat\ncall two.bat\nif errorlevel 3 (a.exe) else b.exe", "exit /b 3", "a"),
                ("for %%i in (1 2 3 4 5 6) do call two.bat %%i\nb.exe", "if %1==6 a.exe", "ab"),
                ("call two.bat x\nb.exe", "if %1==xxxxxxxxx (a.exe) else call %0 %1x", "ab"),
                ("if %RANDOM%==3 call two.bat\nif defined X (a.exe) else b.exe", "set X=a", "a?b?")):
            with self.subTest(first=first, second=second):
                files = {**{f"{name}.exe": program for name in "abc"}, "sub\\d.exe": program, "go.bat": first, "two.bat": second}
                launches, _, _ = followed("go.bat", files)
                self.assertEqual("".join(sorted(ntpath.basename(command.strip('"'))[0] + "?" * doubtful for _, command, doubtful in launches
                                                if command.endswith('.exe"'))), expected)

    def test_cmd_path_and_start_directory(self):
        program = bytes(pe_fixture())
        files = {"a.exe": program, r"Other\a.exe": program, "b.exe": program}
        for code, expected in (
                ('set "PATHEXT=.CMD"\na\nb.exe', started(r'"C:\Work\b.exe"')),
                ('start "" /d missing a.exe || b.exe', started(r'"C:\Work\b.exe"'))):
            with self.subTest(code=code):
                self.assertEqual(followed("go.bat", {"go.bat": code, **files})[0], expected)
        for command in ('start "" /d missing a.exe', 'start "" /d missing cmd /c a.exe'):
            with self.subTest(command=command):
                self.assertEqual(followed(command, files)[0], set())

    def test_fsutil_dirty_query_keeps_current_directory_known(self):
        files = {"go.bat": "fsutil dirty query C: >nul 2>&1\nif not errorlevel 1 a.exe\necho ready>log.txt",
                 "a.exe": bytes(pe_fixture())}
        launches, _, disk = followed("go.bat", files)
        self.assertEqual(launches, {(None, r'"C:\Work\a.exe"', True)})
        self.assertEqual(disk[r"c:\work\log.txt"], b"ready\r\n")

    def test_call_moving_files_keeps_the_changes(self):
        files = {"go.bat": 'call swap.cmd new.txt live.txt',
                 "swap.cmd": 'move /y "%~1" "%~2" >nul', "new.txt": b"new", "live.txt": b"old"}
        _, _, disk = followed("go.bat", files)
        self.assertEqual(disk[r"c:\work\live.txt"], b"new")
        self.assertNotIn(r"c:\work\new.txt", disk)

    def test_forfiles_inventory_uses_the_size_of_the_matching_file(self):
        code = (r'forfiles /p C:\Work\reports /m *.txt /c "cmd /c echo @file @fsize >>C:\Work\inventory.txt"' '\n'
                r'forfiles /p C:\Work\reports /m *.csv /c "cmd /c echo @file >>C:\Work\csv.txt"')
        _, _, disk = followed("go.bat", {"go.bat": code, r"reports\spring.txt": b"Report"})
        self.assertEqual(disk[r"c:\work\inventory.txt"], b'"spring.txt" 6 \r\n')
        self.assertNotIn(r"c:\work\csv.txt", disk)

    def test_bare_goto_finishes_the_line_before_leaving_the_script(self):
        code = 'echo ready>log.txt\n(goto) 2>nul & del "%~f0"\necho late>>log.txt'
        _, _, disk = followed("go.bat", {"go.bat": code})
        self.assertEqual(disk[r"c:\work\log.txt"], b"ready\r\n")
        self.assertNotIn(r"c:\work\go.bat", disk)

    def test_common_dropper_batch_files(self):
        program = bytes(pe_fixture())
        text = base64.b64encode(program).decode()
        lines = "".join(f"echo {text[at:at + 64]}>>b64.txt\n" for at in range(0, len(text), 64))
        digits = program.hex()
        rows = "\n".join(digits[at:at + 100] for at in range(0, len(digits), 100))
        cases = (
            (lines + "certutil -decode b64.txt u.exe\nstart u.exe\n", {}, started(r'"C:\Work\u.exe"')),
            # A loop over more lines of the script itself than a command line mentions files.
            ('for /f "usebackq skip=4 delims=" %%a in ("%~f0") do echo %%a>>h.hex\ncertutil -decodehex h.hex h.exe\n'
             "h.exe\nexit /b\n" + rows + "\n", {}, started(r'"C:\Work\h.exe"')),
            ('mshta vbscript:Execute("CreateObject(""WScript.Shell"").Run ""a.exe 2"", 0:close")\n', {"a.exe": program},
             started(r'"C:\Work\a.exe" 2')),
        )
        for code, files, expected in cases:
            with self.subTest(code=code[:60]):
                files = {**files, "go.bat": code.replace("\n", "\r\n")}
                self.assertEqual(followed(r"cmd /c C:\Work\go.bat", files)[0], expected)


class BatchTests(unittest.TestCase):
    def run_batch(self, code, files=(), command="", direct=False):
        disk = {ntpath.join(ROOT, name).casefold(): data for name, data in files}
        if isinstance(code, str):
            code = code.encode("ascii")
        disk[SCRIPT.casefold()] = code
        folders = {ROOT.casefold(), "c:\\"}
        for path in disk:
            folder = ntpath.dirname(path)
            while folder not in folders:
                folders.add(folder)
                folder = ntpath.dirname(folder)

        def write(path, data):
            disk[path.casefold()] = data
            return True

        world = World(exists=lambda path: path.casefold() in disk or path.casefold() in folders,
                      directory=lambda path: path.casefold() in folders, read=lambda path: disk.get(path.casefold()),
                      glob=lambda path: tuple(name for name in disk if ntpath.dirname(name) == ntpath.dirname(path.casefold())
                                              and fnmatchcase(name, path.casefold())),
                      write=write, tree=lambda path: ((name, directory) for names, directory in ((disk, False), (folders, True))
                                                     for name in names if name.startswith(path.casefold() + "\\")))
        steps = (command_contexts(code.decode(), world, ROOT) if direct else
                 ((part, guard or maybe, folder)
                  for line, maybe, cwd in script_contexts(SCRIPT, code, world, command, ROOT)
                  for part, guard, folder in command_contexts(line, world, cwd, doubtful=maybe)))
        seen = []
        for line, doubtful, cwd in steps:
            target, folder = start_target(line)
            if not target:
                continue
            if folder:
                cwd = ntpath.normpath(ntpath.join(cwd, folder))
            for name in disk:
                if not name.endswith(".exe") or world.state(name) is False:
                    continue
                if match := started_as(target, name, cwd):
                    seen.append((ntpath.relpath(name, ROOT), match[0].partition('" ')[2], doubtful or world.state(name) is not True,
                                 cwd, disk[name]))
        self.assertEqual(world.faults, [])
        return seen, disk, world

    def test_for_range_nested_and_argument_suffix(self):
        code = ("for /l %%i in (2,-1,1) do for %%J in (a b) do start %%J%%i.exe %%i\n"
                "for /l %%i in (2,1,1) do ignored.exe\n"
                "for /l %%i in (1,0,3) do (a1.exe zero&goto :eof)\n")
        names = ("a2.exe", "b2.exe", "a1.exe", "b1.exe", "ignored.exe")
        launches, _, _ = self.run_batch(code, [(name, b"probe") for name in names])
        self.assertEqual(launches, [(name, name[1], False, ROOT, b"probe") for name in names[:4]] +
                         [("a1.exe", "zero", False, ROOT, b"probe")])

    def test_for_f_literals_files_and_command_output(self):
        code = (
            'for /f "tokens=2,* delims=," %%A in ("tag,a.exe,extra words") do start %%A "%%B"\n'
            'for /f "usebackq skip=1 delims=" %%i in ("list file.txt") do start "" "%%i" from-file\n'
            "for /f %%i in ('echo a.exe ^| findstr /l .exe') do start %%i from-command\n"
            'for /f "delims=" %%i in ("one") do (\n'
            ' for /f "delims=" %%J in ("two") do a.exe %%i %%J\n)\n')
        launches, _, _ = self.run_batch(code, [("a.exe", b"a"), ("list file.txt", b"header\r\na.exe\r\n")])
        self.assertEqual(launches, [("a.exe", args, False, ROOT, b"a")
                                    for args in ('"extra words"', "from-file", "from-command", "one two")])

    def test_for_command_output_and_token_selection(self):
        code = (
            "for /f %%A in ('cmd /c echo a.exe') do %%A command\n"
            "for /f \"delims=\" %%A in ('cd') do echo %%A>cwd.txt\n"
            'for /f "tokens=2,1 delims=," %%A in ("a.exe,sorted") do %%A %%B\n'
            'for /f "tokens=1,2 delims=," %%A in ("a.exe") do %%A "%%B"\n'
            'setlocal enabledelayedexpansion\nset "name=a.exe"\nfor %%A in (!name!) do %%A delayed\n')
        launches, disk, _ = self.run_batch(code, [("a.exe", b"a")])
        self.assertEqual(launches, [("a.exe", args, False, ROOT, b"a")
                                    for args in ("command", "sorted", '""', "delayed")])
        self.assertEqual(disk[(ROOT + r"\cwd.txt").casefold()], ROOT.encode() + b"\r\n")

    def test_directory_loops_and_if_exist(self):
        code = ('for /d %%A in (*) do echo %%A>dir.txt\n'
                'for /r Bin %%A in (*.exe) do "%%A" recursive\n'
                'if exist Bin\\* a.exe wildcard\n'
                "for /f %%A in ('dir /b /ad') do echo %%A>bare.txt\n")
        launches, disk, _ = self.run_batch(code, [("a.exe", b"a"), (r"Bin\Sub\b.exe", b"b")])
        self.assertEqual(launches, [(r"bin\sub\b.exe", "recursive", False, ROOT, b"b"), ("a.exe", "wildcard", False, ROOT, b"a")])
        for name in ("dir.txt", "bare.txt"):
            self.assertEqual(disk[ntpath.join(ROOT, name).casefold()].lower(), b"bin\r\n")

    def test_if_comparison_and_command_extensions(self):
        code = (
            'if -2 LSS -1 a.exe signed\n'
            'if a^b==ab a.exe escaped\n'
            'if "100%%"=="100%%" a.exe literal-percent\n'
            'if cmdextversion 2 a.exe extensions\n'
            'setlocal\nif errorlevel 1 a.exe setlocal-status\n'
            'setlocal disableextensions\nif not cmdextversion 1 a.exe extensions-disabled\n'
            'endlocal\nif %cmdextversion%==2 a.exe extensions-restored')
        launches, _, _ = self.run_batch(code, [("a.exe", b"a")])
        self.assertEqual(launches, [("a.exe", args, False, ROOT, b"a") for args in (
            "signed", "escaped", "literal-percent", "extensions", "setlocal-status", "extensions-disabled", "extensions-restored")])
        self.assertEqual(self.run_batch("cmd /e:off /c if cmdextversion 1 a.exe", [("a.exe", b"a")], direct=True)[0], [])
        world = World(expand=lambda value: {"%ERRORLEVEL%": "17", "%CD%": r"C:\Named"}.get(value, value))
        self.assertEqual(list(command_contexts('cmd /c a.exe "%CD%" %ERRORLEVEL%', world, ROOT)),
                         [(r'a.exe "C:\Named" 17', False, ROOT)])

    def test_call_label_arguments_and_missing_label_status(self):
        code = ('call :part a.exe,  marker\n'
                'call :missing || a.exe missing\n'
                'goto done\n'
                ':part description\n'
                'echo %0 "%~nx0" %*>args.txt\n'
                'exit /b\n'
                ':done description & a.exe skipped\n'
                'a.exe done')
        launches, disk, _ = self.run_batch(code, [("a.exe", b"a")])
        self.assertEqual(launches, [("a.exe", args, False, ROOT, b"a") for args in ("missing", "done")])
        self.assertEqual(disk[(ROOT + r"\args.txt").casefold()], b':part "probe.cmd" a.exe,  marker\r\n')
        launches, _, _ = self.run_batch('shift /1\na.exe %1 %*', [("a.exe", b"a")], 'probe.cmd first,  second')
        self.assertEqual(launches, [("a.exe", "second first,  second", False, ROOT, b"a")])

    def test_goto_eof_label_and_path_modifier(self):
        code = ('goto eof\nb.exe skipped\n:eof\na.exe reached\n'
                'set "PATH=Bin"\necho %~$PATH:1>path.txt')
        launches, disk, _ = self.run_batch(code, [("a.exe", b"a"), ("b.exe", b"b"), (r"Bin\file.txt", b"")], "probe.cmd file.txt")
        self.assertEqual(launches, [("a.exe", "reached", False, ROOT, b"a")])
        self.assertEqual(disk[(ROOT + r"\path.txt").casefold()], (ROOT + "\\Bin\\file.txt\r\n").encode())

    def test_delayed_exclamation_mark_escaping(self):
        code = 'setlocal enabledelayedexpansion\nset n=value\na.exe bang!\na.exe ^^! !!n!'
        launches, _, _ = self.run_batch(code, [("a.exe", b"a")])
        self.assertEqual(launches, [("a.exe", args, False, ROOT, b"a") for args in ("bang", "! value")])
        self.assertEqual(self.run_batch("cmd /v:on /c a.exe !UNDECLARED!marker", [("a.exe", b"a")], direct=True)[0],
                         [("a.exe", "marker", False, ROOT, b"a")])

    def test_argument_shift_exit_and_setlocal(self):
        code = (
            "@echo off\n"
            "set n=a.exe\ncall :sub unused b\n"
            'start "" "%~dp0%n%" root\nexit /b\n'
            ":sub\nsetlocal enabledelayedexpansion\nshift /1\n"
            'set "n=%~nx1.exe"\nstart "" "%~dp0!n!" %*\n'
            'shift\nstart "" "%~f0.exe" shifted\nexit /b\nignored.exe\n')
        launches, _, _ = self.run_batch(code, [("a.exe", b"a"), ("b.exe", b"b"), ("ignored.exe", b"x")])
        self.assertEqual(launches, [("b.exe", "unused b", False, ROOT, b"b"),
                                    ("b.exe", "shifted", False, ROOT, b"b"), ("a.exe", "root", False, ROOT, b"a")])

    def test_set_arithmetic_prompt_and_choice(self):
        code = (
            "set /p name=<label.txt\n"
            'set /a "count=(0x21 & 15) << 2, count+=2"\n'
            "if %count% EQU 6 start %name% known\n"
            "choice /c yn /t 1 /d y\n"
            "if errorlevel 2 a.exe maybe\n"
            "a.exe after\n")
        launches, _, _ = self.run_batch(code, [("a.exe", b"a"), ("label.txt", b"a.exe\r\nignored.exe\r\n")])
        self.assertEqual(launches, [("a.exe", "known", False, ROOT, b"a"), ("a.exe", "maybe", True, ROOT, b"a"),
                                    ("a.exe", "after", False, ROOT, b"a")])

    def test_embedded_text_and_launch_snapshot(self):
        code = (
            '@cls\nchcp 437 >nul\n'
            'findstr /b /c:"::marker" "%~f0" > tagged.txt\n'
            'more +11 "%~f0" > data.hex\n'
            'certutil -decodehex data.hex a.exe 12 && start "" a.exe first\n'
            'copy /b a.exe+extra.dat b.exe >nul\n'
            'type extra.dat >a.exe\n'
            'start "" b.exe second\n'
            'start "" a.exe third\n'
            'exit /b\n::marker\n4d5a\n')
        launches, disk, _ = self.run_batch(code.replace("\n", "\r\n"), [("extra.dat", b"+")])
        self.assertEqual(disk.get(ntpath.join(ROOT, "tagged.txt").casefold()), b"::marker\r\n")
        self.assertEqual(launches, [(name, args, False, ROOT, data) for name, args, data in
                                    (("a.exe", "first", b"MZ"), ("b.exe", "second", b"MZ+"), ("a.exe", "third", b"+"))])

    def test_oem_and_utf8_batch(self):
        for code in ('chcp 437 >nul\r\nstart "" "é.exe"'.encode("cp437"),
                     ('chcp 65001 >nul\r\nstart "" "é.exe"').encode("utf-8-sig")):
            with self.subTest(code=code):
                launches, _, _ = self.run_batch(code, [("é.exe", b"a")])
                self.assertEqual(launches, [("é.exe", "", False, ROOT, b"a")])

    def test_unknown_control_flow_and_overlong_line(self):
        code = ('echo ' + 'x' * 8200 + ' & a.exe beyond-limit\n'
                'if %random% EQU 0 a.exe possible\n'
                'if %random% EQU 0 exit /b\n'
                'a.exe possible-after\n')
        launches, _, world = self.run_batch(code, [("a.exe", b"a")])
        self.assertEqual(launches, [("a.exe", args, True, ROOT, b"a") for args in ("possible", "possible-after")])
        self.assertTrue(world.cut)

    def test_call_set_carets_and_redirected_echo(self):
        code = (
            'set "name=zztest,exezz"\nset /a start=2\n'
            'call set "target=%%name:~%start%,8%%"\nset "target=%target:,=.%"\n'
            'if defined target (echo(first>data.txt&echo(sec^\nond>>data.txt)\n'
            'if not exist data.txt ignored.exe\n'
            'if defined target start %target% okay\n'
            'if exist data.txt (exit /b 3) else (ignored.exe)\n')
        launches, disk, _ = self.run_batch(code, [("test.exe", b"a"), ("ignored.exe", b"x")])
        self.assertEqual(launches, [("test.exe", "okay", False, ROOT, b"a")])
        self.assertEqual(disk[(ROOT + r"\data.txt").casefold()], b"first\r\nsecond\r\n")

    def test_echo_parenthesis_and_caret_path_redirection(self):
        code = 'echo Installed (pending>out^ file.txt\nmore <"out file.txt" >status.txt\na.exe'
        launches, disk, _ = self.run_batch(code, [("a.exe", b"a")])
        self.assertEqual(launches, [("a.exe", "", False, ROOT, b"a")])
        for name in ("out file.txt", "status.txt"):
            self.assertEqual(disk[ntpath.join(ROOT, name).casefold()], b"Installed (pending\r\n")

    def test_download_observation_and_destination(self):
        url = "https://example.invalid/file"
        for code, effects in (
                (f"curl -fLo a.exe {url}", {("download-url", url, False)}),
                (f'curl --output-dir=Bin -O --url={url}', {("download-url", url, False)}),
                (f"certutil -urlcache -split -f {url} a.exe", {("download-url", url, False)}),
                (f"bitsadmin /transfer Job /upload {url} a.exe", set())):
            with self.subTest(code=code):
                launches, _, world = self.run_batch(code + '\na.exe', [("a.exe", b"a"), (r"Bin\placeholder", b"")])
                self.assertEqual({effect for effect in world.observations if effect[0] == "download-url"}, effects)
                self.assertEqual(launches, [("a.exe", "", " a.exe" in code and bool(effects), ROOT, b"a")])
                if "--output-dir" in code:
                    self.assertIsNone(world.state(ROOT + r"\Bin\file"))

    def test_copy_and_xcopy_defaults(self):
        program = bytes(pe_fixture())
        launches, _, disk = followed("go.bat", {
            "go.bat": ('copy Bin\\a.exe\na.exe\nxcopy.exe Bin Out\\ /y\nOut\\a.exe\n'
                       'xcopy /l /y Bin\\a.exe List\\\nxcopy /s /y Bin\\*.* Tree\\\n'),
            r"Bin\a.exe": program, r"Bin\Sub\b.exe": program, r"Bin\Sub\README": b"data"})
        self.assertEqual(launches, started(r'"C:\Work\a.exe"', r'"C:\Work\Out\a.exe"'))
        self.assertNotIn(r"c:\work\out\sub\b.exe", disk)
        self.assertNotIn(r"c:\work\list\a.exe", disk)
        self.assertEqual(disk[r"c:\work\tree\sub\readme"], b"data")

    def test_prompted_delete_and_copy_are_uncertain(self):
        launches, _, world = self.run_batch('xcopy /p a.exe Backup\\\ndel /p a.exe\na.exe', [("a.exe", b"a")])
        self.assertEqual(launches, [("a.exe", "", True, ROOT, b"a")])
        self.assertIsNone(world.state(ROOT + r"\Backup\a.exe"))

    def test_stdout_and_stderr_aliases_are_bound_in_order(self):
        code = '(echo one&echo two 1>&2) >both.txt 2>&1\n(echo one&echo two 1>&2) 2>&1 >stdout.txt'
        _, disk, _ = self.run_batch(code)
        self.assertEqual(disk[ntpath.join(ROOT, "both.txt").casefold()], b"one\r\ntwo \r\n")
        self.assertEqual(disk[ntpath.join(ROOT, "stdout.txt").casefold()], b"one\r\n")

    def test_menu_exit_leaves_known_arguments_on_the_remaining_path(self):
        code = ('choice /c yn /t 1 /d n\nif errorlevel 2 exit /b\n'
                'set /p "profile="<profile.txt\na.exe "%profile%"')
        launches, _, _ = self.run_batch(code, [("a.exe", b"a"), ("profile.txt", b"sample\r\n")])
        self.assertEqual(launches, [("a.exe", '"sample"', True, ROOT, b"a")])

    def test_cmd_odd_quoting_and_start_directory(self):
        code = r'cmd /c "start /wait /b "fixture" /d Bin a.exe "two words""'
        self.assertEqual(self.run_batch(code, [(r"Bin\a.exe", b"a")], direct=True)[0],
                         [(r"bin\a.exe", '"two words"', False, ROOT + r"\Bin", b"a")])
        self.assertEqual(self.run_batch('cmd /c "a.exe marker"', [("a.exe", b"a")], direct=True)[0],
                         [("a.exe", "marker", False, ROOT, b"a")])
        self.assertEqual(self.run_batch('"tool-cmd.exe" /c a.exe', [("tool-cmd.exe", b"t"), ("a.exe", b"a")], direct=True)[0],
                         [("tool-cmd.exe", "/c a.exe", False, ROOT, b"t")])

    def test_archive_tools_and_scoped_unknown_destination(self):
        zipped, tarred = BytesIO(), BytesIO()
        with zipfile.ZipFile(zipped, "w") as archive:
            archive.writestr("a.exe", b"zip")
        with tarfile.open(fileobj=tarred, mode="w") as archive:
            member = tarfile.TarInfo("a.exe")
            member.size = 3
            archive.addfile(member, BytesIO(b"tar"))
        code = ("7z x fixture.zip -o. -y\na.exe first\n"
                "tar -xf fixture.tar\na.exe second\n"
                "curl -o a.exe https://example.invalid/file\na.exe third\nb.exe unrelated\n")
        launches, _, world = self.run_batch(code, [("fixture.zip", zipped.getvalue()), ("fixture.tar", tarred.getvalue()), ("b.exe", b"b")])
        self.assertEqual(launches, [("a.exe", "first", False, ROOT, b"zip"), ("a.exe", "second", False, ROOT, b"tar"),
                                    ("a.exe", "third", True, ROOT, b"tar"), ("b.exe", "unrelated", False, ROOT, b"b")])
        self.assertIn(("download-url", "https://example.invalid/file", False), world.observations)

    def test_long_runs_of_one_character_are_read_once(self):
        """Each of these took minutes when a pattern began anew at every character of the run."""
        started_at = time.monotonic()
        for line in (b" " * 200_000 + b"x", b"rem \xe9\n" + b"\t" * 200_000 + b"x",
                     b"setlocal enabledelayedexpansion" + (b"\nif " + b"!" * 8000 + b"x==1 b.exe") * 5):
            with self.subTest(line=line[:20]):
                self.assertIn("a.exe", [launch[0] for launch in self.run_batch(line + b"\na.exe\n", [("a.exe", b"a")])[0]])
        self.assertLess(time.monotonic() - started_at, 20)

    def test_attrib_that_hides_a_file_is_noted(self):
        _, _, world = self.run_batch("attrib +h +s a.exe\nattrib -h b.exe\n", [("a.exe", b"a"), ("b.exe", b"b")])
        self.assertEqual([item[:2] for item in world.observations], [("hide-file", ROOT + "\\a.exe")])
        world.note_tool("attrib.exe +s +h C:\\x.dll", False)
        self.assertIn(("hide-file", "C:\\x.dll", False), world.observations)

    @unittest.skipUnless(find_libarchive(None), "libarchive unavailable")
    def test_cabinet_extraction(self):
        member = struct.pack("<IIHHHH", 2, 0, 0, 0, 0, 0) + b"a.exe\0"
        block_at = 44 + len(member)
        block = struct.pack("<IHH", 0, 2, 2) + b"MZ"
        header = struct.pack("<4s5IBB5H", b"MSCF", 0, block_at + len(block), 0, 44, 0, 3, 1, 1, 1, 0, 0, 0)
        cabinet = header + struct.pack("<IHH", block_at, 1, 0) + member + block
        for tool in ("expand -f:* files.cab .", "extrac32 /y /e files.cab /l ."):
            with self.subTest(tool=tool):
                self.assertEqual(self.run_batch(tool + "\na.exe", [("files.cab", cabinet)])[0],
                                 [("a.exe", "", False, ROOT, b"MZ")])

    def test_robocopy_and_replace_keep_the_source_known(self):
        code = "robocopy Source Copy a.exe\nCopy\\a.exe first\nreplace Source\\a.exe Dest\nDest\\a.exe second\nSource\\a.exe source\n"
        launches, _, _ = self.run_batch(code, [(r"Source\a.exe", b"new"), (r"Dest\a.exe", b"old")])
        self.assertEqual(launches, [(name, arg, False, ROOT, b"new")
                                    for name, arg in ((r"copy\a.exe", "first"), (r"dest\a.exe", "second"),
                                                      (r"source\a.exe", "source"))])

    def test_robocopy_retry_flags_and_nonzero_copy_status(self):
        code = ('robocopy Bin Copy *.* /S /R:1 /W:0 && a.exe unexpected\n'
                'if errorlevel 8 exit /b\nCopy\\a.exe copied\n')
        launches, disk, _ = self.run_batch(code, [("a.exe", b"a"), (r"Bin\a.exe", b"bin"), (r"Bin\README", b"text")])
        self.assertEqual(launches, [(r"copy\a.exe", "copied", False, ROOT, b"bin")])
        self.assertEqual(disk[(ROOT + r"\copy\readme").casefold()], b"text")

    def test_launch_bytes_on_both_widths(self):
        data = bytes(pe_fixture())
        target = ntpath.join(ROOT, "payload.exe").casefold()
        files = {"original.bin": data + b"1", "replacement.bin": data + b"2", "names.txt": b"original.bin\n",
                 "probe.cmd": b'for /f %%p in (names.txt) do copy /b %%p payload.exe\r\nstart "" payload.exe alpha\r\n'
                              b'copy /b replacement.bin payload.exe\r\nstart "" payload.exe beta\r\n'}
        for width in (4, 8):
            with self.subTest(width=width):
                io = Win32IO(None, width, Start.first(b"", "sample.exe"), 0x400000, {})
                io.directories[ROOT.casefold()] = ROOT
                for name, contents in files.items():
                    path = ntpath.join(ROOT, name)
                    io.disk[path.casefold()] = {"path": path, "data": contents}
                io.note_started("cmd /c " + SCRIPT, cwd=ROOT)
                launches = io.disk[target]["launches"]
                self.assertEqual([(way.command.rsplit(" ", 1)[-1], way.cwd, way.uncertain) for way in launches],
                                 [("alpha", ROOT, False), ("beta", ROOT, False)])
                self.assertEqual([io.file_versions[target, way.program_digest][-1:] for way in launches], [b"1", b"2"])

    def test_rundll_shell_and_pcalua(self):
        line = 'rundll32 shell32.dll,ShellExec_RunDLL a.exe "two words"'
        self.assertEqual(self.run_batch(line, [("a.exe", b"a")], direct=True)[0],
                         [("a.exe", '"two words"', False, ROOT, b"a")])
        line = 'pcalua -a a.exe -d Bin -c "two words"'
        self.assertEqual(self.run_batch(line, [(r"Bin\a.exe", b"a")], direct=True)[0],
                         [(r"bin\a.exe", "two words", False, ROOT + r"\Bin", b"a")])
        self.assertEqual(dll_invocation('rundll32 a.dll,#23 "two words"'),
                         ("a.dll", (("rundll32", "#23", '"two words"'),)))


if __name__ == "__main__":
    unittest.main()
