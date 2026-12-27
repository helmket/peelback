"""Win32 file, text and path operations on guest memory. Files live in memory; the host filesystem is never used."""

from contextlib import closing
from dataclasses import replace
import datetime
from fnmatch import fnmatchcase
from hashlib import sha256
from itertools import count as counter, islice
import ntpath
import re
import struct
from xml.etree import ElementTree

from unpack_carve import _headers, image_identity
from unpack_script import SCRIPT_STARTS, command_contexts, script_contexts
from unpack_shell import MAX_FILE, MAX_SCRIPT, MAX_SCRIPT_STARTS, MAX_WORK, UTF16_BOM, WINDOWS_TOOLS, World, _script_string
from unpack_start import (ASSOCIATED, SHELLS, SHORTCUTS, Launch, MAX_WAYS, RUNNERS, RUN_RANK, _stem, USER_HOME, dll_invocation,
                          process_candidates, registry_file, registry_start, shell_path, shortcut_target, split_command_line)
from unpack_start import PS_REGISTRY, _ps_parameters, ps_task_invocation, start_target, started_as, with_program
from unpack_wsh import SCRIPT_KINDS

SCRIPTS = (".bat", ".cmd", ".ps1", *SCRIPT_KINDS)
PROGRAMS = (".exe", ".com", ".scr", ".pif", ".dll", *SCRIPTS)
PATH_EXTENSIONS = (".com", ".exe", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf")  # In the order of PATHEXT.
STARTUP = USER_HOME + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
COMMON_STARTUP = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
STARTUP_DIRS = {STARTUP.casefold(), COMMON_STARTUP.casefold()}
TASK_DIR = "c:\\windows\\system32\\tasks\\"
PENDING_MOVES = r"hklm\system\currentcontrolset\control\session manager"
UNREAD_TASK = "$task-xml "
SPECIAL_FOLDERS = {
    0x00: USER_HOME + "\\Desktop", 0x02: USER_HOME + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs",
    0x05: USER_HOME + "\\Documents", 0x07: STARTUP,
    0x0D: USER_HOME + "\\Music", 0x0E: USER_HOME + "\\Videos", 0x10: USER_HOME + "\\Desktop",
    0x14: "C:\\Windows\\Fonts", 0x16: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu",
    0x17: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs", 0x18: COMMON_STARTUP, 0x19: "C:\\Users\\Public\\Desktop",
    0x1A: USER_HOME + "\\AppData\\Roaming", 0x1C: USER_HOME + "\\AppData\\Local",
    0x20: USER_HOME + "\\AppData\\Local\\Microsoft\\Windows\\INetCache",
    0x21: USER_HOME + "\\AppData\\Local\\Microsoft\\Windows\\INetCookies",
    0x22: USER_HOME + "\\AppData\\Local\\Microsoft\\Windows\\History",
    0x23: "C:\\ProgramData", 0x24: "C:\\Windows", 0x25: "C:\\Windows\\System32",
    0x26: "C:\\Program Files", 0x27: USER_HOME + "\\Pictures", 0x28: USER_HOME,
    0x29: "C:\\Windows\\SysWOW64", 0x2A: "C:\\Program Files (x86)",
    0x2B: "C:\\Program Files\\Common Files", 0x2C: "C:\\Program Files (x86)\\Common Files",
    0x2E: "C:\\Users\\Public\\Documents", 0x2F: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools",
    0x35: "C:\\Users\\Public\\Music", 0x36: "C:\\Users\\Public\\Pictures", 0x37: "C:\\Users\\Public\\Videos",
}
SYSTEM_DIR = "C:\\Windows\\System32"
WINDOWS_DIR = "C:\\Windows"
SYSTEM_TREES = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\")
TEMP_DIR = USER_HOME + "\\AppData\\Local\\Temp"

FILE_ARGS = {"ReadFile": 5, "WriteFile": 5, "GetFileSize": 2, "GetFileSizeEx": 2,
             "SetFilePointer": 4, "SetFilePointerEx": 4, "SetEndOfFile": 1}
STANDARD_HANDLES = (0x50, 0x54, 0x58)
MAX_PRINTED = 4096
MAX_DISK = 64 * 1024 * 1024
MAX_RESTARTS = 8
MAX_LAUNCH_STATE = 4 << 20
MAX_SCRIPT_STEPS = 500  # Lines of all scripts that one run follows.
MAX_NOTES = 64
MAX_EMPTY_FILES = 128
MAX_SNAPSHOT_FILES, MAX_SNAPSHOT_BYTES = 128, 64 << 20
MAX_REMOVED_PATHS = 4096
NARGS = {
    **FILE_ARGS,
    "MultiByteToWideChar": 6, "WideCharToMultiByte": 8,
    "GetLastError": 0, "SetLastError": 1,
}
for name, count in (
    ("GetCurrentDirectory", 2), ("SetCurrentDirectory", 1), ("GetFullPathName", 4),
    ("GetModuleFileName", 3), ("GetWindowsDirectory", 2), ("GetSystemDirectory", 2),
    ("GetSystemWindowsDirectory", 2), ("GetTempPath", 2), ("GetTempPath2", 2),
):
    for suffix in ("A", "W"):
        NARGS[name + suffix] = count

# Process, clock, version and locale state shared by both emulators. The values match the
# Windows 10 22H2 (build 19045, en-US) profile the x64 PEB and KUSER_SHARED_DATA describe.
PROCESS_ID = 4660
THREAD_ID = 4664
OS_VERSION = (10, 0, 19045)
LCID_EN_US = 0x409
# FILETIME at tick zero. The x64 KUSER_SHARED_DATA SystemTime uses the same base.
FILETIME_BASE = 133780000000000000
SYSTEM_ARGS = {
    "GetCurrentProcessId": 0, "GetCurrentThreadId": 0,
    "GetLocalTime": 1, "GetSystemTime": 1, "GetSystemTimeAsFileTime": 1,
    "GetACP": 0, "GetOEMCP": 0, "GetConsoleCP": 0, "GetConsoleOutputCP": 0, "GetCPInfo": 2,
    "GetUserDefaultLCID": 0, "GetSystemDefaultLCID": 0, "GetThreadLocale": 0, "SetThreadLocale": 1,
    "GetUserDefaultLangID": 0, "GetSystemDefaultLangID": 0,
    "GetUserDefaultUILanguage": 0, "GetSystemDefaultUILanguage": 0,
    "GetLocaleInfoA": 4, "GetLocaleInfoW": 4, "CompareStringA": 6, "CompareStringW": 6,
    "GetVersion": 0, "GetVersionExA": 1, "GetVersionExW": 1,
    "GetStartupInfoA": 1, "GetStartupInfoW": 1, "GetStdHandle": 1, "GetFileType": 1,
    "GetConsoleMode": 2, "SetConsoleMode": 2, "WriteConsoleA": 5, "WriteConsoleW": 5,
    "InitializeCriticalSection": 1, "InitializeCriticalSectionAndSpinCount": 2,
    "InitializeCriticalSectionEx": 3, "DeleteCriticalSection": 1,
    "EnterCriticalSection": 1, "LeaveCriticalSection": 1, "TryEnterCriticalSection": 1,
}
NARGS.update(SYSTEM_ARGS)

_MONTHS = ("January February March April May June July August September October November December").split()
_DAYS = "Monday Tuesday Wednesday Thursday Friday Saturday Sunday".split()
# GetLocaleInfo values for en-US, keyed by LCTYPE. Names starting with I are numeric.
LOCALE_EN_US = {
    0x01: "0409", 0x02: "English (United States)", 0x03: "ENU", 0x04: "English", 0x05: "1",
    0x06: "United States", 0x07: "USA", 0x08: "United States", 0x09: "0409", 0x0A: "1",
    0x0B: "437", 0x0C: ",", 0x0D: "1", 0x0E: ".", 0x0F: ",", 0x10: "3;0", 0x11: "2", 0x12: "1",
    0x13: "0123456789", 0x14: "$", 0x15: "USD", 0x16: ".", 0x17: ",", 0x18: "3;0", 0x19: "2",
    0x1A: "2", 0x1B: "0", 0x1C: "0", 0x1D: "/", 0x1E: ":", 0x1F: "M/d/yyyy",
    0x20: "dddd, MMMM d, yyyy", 0x21: "0", 0x22: "0", 0x23: "0", 0x24: "1", 0x25: "0",
    0x26: "0", 0x27: "0", 0x28: "AM", 0x29: "PM", 0x50: "", 0x51: "-", 0x59: "en", 0x5A: "US",
    0x5C: "en-US", 0x79: "h:mm tt", 0x1001: "English", 0x1002: "United States",
    0x1003: "h:mm:ss tt", 0x1004: "1252", 0x1006: "MMMM yyyy", 0x1009: "1", 0x100B: "0",
    0x100C: "6", 0x100D: "0", 0x1010: "1", 0x1011: "10000",
    **{0x2A + i: day for i, day in enumerate(_DAYS)},
    **{0x31 + i: day[:3] for i, day in enumerate(_DAYS)},
    **{0x38 + i: month for i, month in enumerate(_MONTHS)},
    **{0x44 + i: month[:3] for i, month in enumerate(_MONTHS)},
}
NUMERIC_LOCALE = {k for k, v in LOCALE_EN_US.items() if v.isdigit() and k not in (0x01, 0x09, 0x13)}

DWORD = 0xFFFFFFFF
MAX_UNITS = 1024 * 1024
CODECS = {0: "cp1252", 1: "cp437", 3: "cp1252", 437: "cp437", 65001: "utf-8"}
CODECS.update({n: f"cp{n}" for n in range(1250, 1259)})


def _terminated(mu, address, unit, limit):
    # Read up to a page boundary at a time. A valid terminator can be the
    # last byte in a mapping, with the next page entirely inaccessible.
    out = bytearray()
    while len(out) < limit * unit:
        n = min(4096 - (address & 4095), limit * unit - len(out))
        start = len(out) - len(out) % unit
        out.extend(mu.mem_read(address, n))
        end = out.find(bytes(unit), start)
        while end >= 0 and end % unit:
            end = out.find(bytes(unit), end + 1)
        if end >= 0:
            return bytes(out[:end + unit])
        address += n
    return None


def _encoded(text, wide):
    return text.encode("utf-16le" if wide else "cp1252", "replace")


def _task_xml(data):
    if not data or len(data) > MAX_SCRIPT:
        return (), None
    text = data if isinstance(data, str) else _script_string(data)
    if "<!DOCTYPE" in text or "\0" in text:
        return (), None
    try:
        task = ElementTree.fromstring(text)
    except (ElementTree.ParseError, ValueError):
        return (), None
    commands = []
    for action in islice(task.iterfind("./{*}Actions/{*}Exec"), MAX_SCRIPT_STARTS):
        path = action.findtext("{*}Command", "").strip().strip('"')
        args = action.findtext("{*}Arguments", "").strip()
        if path:
            commands.append((f'"{path}" {args}'.rstrip(), action.findtext("{*}WorkingDirectory", "").strip()))
    enabled = task.findtext("./{*}Settings/{*}Enabled", "true").strip().casefold() not in ("false", "0")
    return tuple(commands), enabled


class Win32IO:
    def __init__(self, mu, pointer_size, start, image_base, modules):
        self.mu = mu
        self.pointer_size = pointer_size
        self.image_base = image_base
        self.modules = modules
        self.local_dlls = {}
        self.cwd = start.launch.cwd
        self.program = start.program
        self.system_programs = frozenset()  # The programs that the emulated PC came with, by their full path.
        self.own_file = {"path": start.program, "data": start.data}  # The path changes when the program renames its file.
        self.script_steps = MAX_SCRIPT_STEPS
        self.unresolved_launches = []
        self.unresolved_registrations = {}
        self.restarts = {}  # Launches of the sample's own file and their contents.
        self.registrations = {}
        self.registration_count = 0
        self.script_source = counter(1)  # For what the scripts of all processes leave to chance.
        self.uncertain_registrations = set()
        self.conditional_registrations = {}
        self.scheduled_actions_at_end = {}
        self.scheduled_sources = {}
        self.reboot_moves = []
        self.potential_starts = {}
        self.service_mains = {}  # The function that starts a service inside svchost, by the key that names it.
        self.registry_imports = []
        self.script_actions = {}  # What scripts ask for besides starts, as (kind, text), with whether that is doubtful.
        self.changes = {}  # What the sample ended, stopped or deleted, as (words, what it was).
        self.script_bytes = {}  # Programs and code that scripts only hold in memory, by where they go.
        self.script_ends = {}  # How a batch file came to its end, by its launch, with what its caller held before.
        self.launch_count = 0
        self.sleeps = 0
        self.last_error = 0
        self.clock = lambda: 0  # Emulator tick count in milliseconds.
        self.expand = lambda text: {"%appdata%": SPECIAL_FOLDERS[0x1A], "%temp%": TEMP_DIR, "%tmp%": TEMP_DIR,
                                    "%path%": SYSTEM_DIR + ";" + WINDOWS_DIR + ";" + WINDOWS_DIR + "\\System32\\Wbem"}.get(
                                        text.casefold(), text)
        self.launch_state = lambda environment, registry_only=False, passed=(): ("", "", "")
        self.launch_state_bytes = 0
        self.file_versions, self.version_paths, self.snapshot_bytes = {}, {}, 0
        self.console = False
        self.printed = ""  # What the sample wrote to its console.
        self.thread_id = THREAD_ID
        self.thread_locale = LCID_EN_US
        self.files = {}
        self.deleted_files = []
        self.removed_paths = {}
        self.script_unknown = {}
        self.file_attributes = {}  # Set by the sample, by case-folded path.
        self.mutexes = {}  # The names of the locks that the sample made, in order.
        # Files the sample created, by case-folded path.
        self.disk = {path: dict(item) if item.get("readonly") else {**item, "data": bytearray(item["data"])}
                     for path, item in start.disk.items()}
        self.directories = {}
        from unpack_desktop import PC_FOLDERS  # It imports the folder names above.
        for folder in set(SPECIAL_FOLDERS.values()) | {TEMP_DIR, SYSTEM_DIR, WINDOWS_DIR, WINDOWS_DIR + "\\Temp", self.cwd} | {
                ntpath.dirname(item["path"]) for item in self.disk.values()} | set(PC_FOLDERS):
            while folder.casefold() not in self.directories:
                self.directories[folder.casefold()] = folder
                folder = ntpath.dirname(folder)
        self.folders_at_start = frozenset(self.directories)

    def fail(self, code):
        self.last_error = code
        return 0

    def full_path(self, path, cwd=None):
        path = path.replace("/", "\\")
        cwd = cwd or self.cwd
        drive, tail = ntpath.splitdrive(path)
        if drive and drive.casefold() != cwd[:2].casefold():
            base = drive + "\\"
        else:
            base = cwd
        full = ntpath.normpath(ntpath.join(base, tail))
        return full + "\\" if path.endswith("\\") and not full.endswith("\\") else full

    def is_program(self, path):
        return self.full_path(path).casefold() == self.own_file["path"].casefold()

    def move_program(self, target):
        """Give the file of the running program another name. The program itself keeps the name that it started with."""
        for file in self.files.values():
            if self.is_program(file.get("name", "")):
                file["name"] = target
        self.note_change("Moved its own file", f"{self.own_file['path']} to {target}")
        attributes = self.file_attributes.get(self.own_file["path"].casefold())
        self.remove_path(self.own_file["path"].casefold())
        self.removed_paths.pop(target.casefold(), None)
        self.carry_attributes(attributes, target)
        self.own_file["path"] = target

    def carry_attributes(self, attributes, path):
        """A file keeps its attributes when it is moved or copied."""
        if attributes is not None:
            self.file_attributes[path.casefold()] = attributes

    def set_attributes(self, path, attributes, folder=False):
        key = path.casefold()
        if attributes & 6 and not self.file_attributes.get(key, 0) & 6:
            self.note_change("Hid a folder" if folder else "Hid a file", path)
        if len(self.file_attributes) < MAX_REMOVED_PATHS or key in self.file_attributes:
            self.file_attributes[key] = attributes & 0x3127  # The bits that a program can set.

    def created(self, path):
        """The contents record of a file the sample created, or None."""
        return self.disk.get(self.full_path(path).casefold())

    def process_file(self, path, cwd=None, default_extension=False):
        """Look up a Win32 process name relative to the caller."""
        if default_extension and not ntpath.splitext(path)[1]:
            path += ".exe"
        key = self.full_path(path.rstrip(" ."), cwd).casefold()
        return self.own_file if key == self.own_file["path"].casefold() else self.disk.get(key)

    def resolve_process(self, command, application="", cwd=None, fallback=None):
        """Find the file named by the application or the first existing command prefix."""
        folder = cwd or self.cwd

        def lookup(path, default_extension=False):
            name = path if not default_extension or ntpath.splitext(path)[1] else path + ".exe"
            full = self.full_path(name.rstrip(" ."), folder)
            if self.path_removed(full):
                return None
            return self.process_file(full) or (fallback and fallback(full, folder, False))

        if application:
            return lookup(application), command
        for path, rest in process_candidates(command):
            if any(char in ntpath.splitdrive(path)[1] for char in '<>|?*'):
                break
            if ntpath.dirname(path):
                item = lookup(path, default_extension=True)
            else:
                env_path = self.expand("%PATH%")[:8191]
                search = (folder,) if cwd is not None else (ntpath.dirname(self.program), folder)
                search += (SYSTEM_DIR, WINDOWS_DIR + "\\System", WINDOWS_DIR)
                search += tuple(entry.strip(' "') for entry in env_path.split(";", 32) if entry and entry != "%PATH%")
                item = next((record for root in dict.fromkeys(search)
                             if (record := lookup(ntpath.join(self.full_path(root, folder), path), True)) is not None), None)
                if item is None and fallback and not self.removed_program(path, folder):
                    item = fallback(path, folder, True)
            if item is not None:
                return item, f'"{item["path"]}"{rest}'
        return None, command

    def bad_executable(self, item):
        """Reject known non-images named as executables. Other formats may use a shell association."""
        if not item or item["data"] is None:
            return False
        path = item["path"].casefold()
        return (path.endswith((".exe", ".scr")) and (path, False) not in self.script_unknown
                and item["data"][:2] not in (b"MZ", b"ZM"))

    @staticmethod
    def needs_association(item):
        """Whether only another program can open this file. CreateProcess and cmd.exe run an image under any name."""
        return (item["path"].casefold().endswith(ASSOCIATED) and item["data"] is not None
                and item["data"][:2] not in (b"MZ", b"ZM"))

    def remove_path(self, key):
        """Keep recent removals from resolving through the emulator's fallback file models."""
        self.removed_paths[key] = None
        self.script_unknown.pop((key, False), None)
        self.file_attributes.pop(key, None)
        if len(self.removed_paths) > MAX_REMOVED_PATHS:
            del self.removed_paths[next(iter(self.removed_paths))]
        return self.disk.pop(key, None)

    def path_removed(self, path, cwd=None):
        key = self.full_path(path, cwd).casefold()
        return key in self.removed_paths and key not in self.disk

    def removed_program(self, path, cwd=None):
        return self.path_removed(path, cwd) or (not ntpath.splitext(path)[1] and self.path_removed(path + ".exe", cwd))

    def _remember_file(self, item):
        data, path = item["data"], item["path"]
        name = path.casefold()
        cached = item.get("version")
        if cached and len(cached) > 2 and cached[1] == data:
            if cached[2] == name:
                return cached[0]
            digest = cached[0]
        else:
            digest = sha256(data).hexdigest()
        key = name, digest
        if key not in self.file_versions:
            if len(self.file_versions) >= MAX_SNAPSHOT_FILES or self.snapshot_bytes + len(data) > MAX_SNAPSHOT_BYTES:
                return ""
            self.file_versions[key] = bytes(data)
            self.version_paths[key] = path
            self.snapshot_bytes += len(data)
        item["version"] = digest, self.file_versions[key], name
        return digest

    @staticmethod
    def _runnable(item, dll=False):
        data = item["data"]
        if not dll and item["path"].casefold().endswith(SCRIPTS):
            return True
        info = _headers(data, 0)
        if info is None:
            return False
        machine = struct.unpack_from("<H", data, info["nt"] + 4)[0]
        flags = struct.unpack_from("<H", data, info["nt"] + 22)[0]
        return (machine in (0x14c, 0x8664) and bool(flags & 2) and bool(flags & 0x2000) == dll
                and 0 < info["headers_size"] <= len(data)
                and all(not size or raw and raw + size <= len(data) for _, _, size, raw in info["sections"]))

    def _files_at_launch(self, target, world):
        own = self.own_file
        moved = own["path"] != self.program
        saved = [(own["path"], self._remember_file(own) if moved else "")] if world.state(own["path"]) is True else []
        for item in reversed(self.disk.values()):
            if item is target or not item["data"] or world.state(item["path"]) is not True:
                continue
            path = item["path"]
            digest = "" if item.get("readonly") else self._remember_file(item)
            if digest or item.get("readonly"):
                saved.append((path, digest))
            if len(saved) >= MAX_SNAPSHOT_FILES:
                break
        return tuple(saved)

    def registration_live(self, registration):
        if not registration:
            return True
        if registration[0] in ("startup", "task-file"):
            item = self.disk.get(registration[1])
            return item is not None and item.get("version", (None,))[0] == registration[-1] and item["version"][1] == item["data"]
        saved = self.registrations.get(registration[:-1])
        return (self.conditional_registrations.get(registration[:-1]) == registration[-1]
                or bool(saved and saved[0] == registration[-1] and saved[2] is True))

    def _clear_registration(self, key):
        saved = self.registrations.get(key)
        if saved:
            self.scheduled_actions_at_end.pop((*key, saved[0]), None)
        conditional = self.conditional_registrations.pop(key, None)
        if conditional:
            self.scheduled_actions_at_end.pop((*key, conditional), None)
        self.uncertain_registrations.discard(key)

    def reported_launch(self, launch):
        if not self.registration_live(launch.registration) or launch.run == "scheduled" and not self.scheduled_version(launch):
            return None
        if launch.registration[:-1] in self.uncertain_registrations:
            return replace(launch, run=None, uncertain=True)
        return launch

    def resolve_scheduled_launches(self):
        """Recheck live registrations after the sample has finished changing files."""
        if not getattr(self, "scanned_startup", False):
            self.scanned_startup = True
            for key, item in self.disk.items():
                path = item["path"]
                if item.get("readonly") or not item["data"]:
                    continue
                if (ntpath.dirname(key) in STARTUP_DIRS and key.endswith(PROGRAMS + ASSOCIATED)
                        and (version := self._remember_file(item))):
                    registration = "startup", key, version
                    self._remember_action(registration, f'"{path}"', ntpath.dirname(path), False, None, False)
                elif key.startswith(TASK_DIR):
                    commands, enabled = _task_xml(item["data"])
                    if enabled and commands and (version := self._remember_file(item)):
                        registration = "task-file", key, version
                        for command, folder in commands:
                            self._remember_action(registration, command, folder or SYSTEM_DIR, False, None, True)
                    elif enabled is None:
                        self.note_unfollowed(f'Task file "{path}"', SYSTEM_DIR)
        if not self.scheduled_actions_at_end:
            return
        pending, self.scheduled_actions_at_end = self.scheduled_actions_at_end, {}
        for item in (*self.disk.values(), *self.deleted_files):
            if launches := item.get("launches"):
                for launch in launches[:]:
                    if launch.registration:
                        launches.remove(launch)
                        self.scheduled_sources.pop(launch.order, None)
                        self.launch_state_bytes -= len(launch.context)
        for entry, sources in list(self.unresolved_registrations.items()):
            sources.intersection_update({()})
            if not sources:
                self.unresolved_launches.remove(entry)
                del self.unresolved_registrations[entry]
        previous, self.script_steps, self.final_work = self.script_steps, MAX_SCRIPT_STEPS, MAX_WORK
        try:
            for registration, actions in pending.items():
                if self.registration_live(registration):
                    for (command, folder), (service, environment, doubtful) in actions.items():
                        if registration[0] == "service":
                            command = self.hosted_service(registration[1], command)
                        self.note_started(command, service=service, cwd=folder, run="scheduled", registration=registration,
                                          environment=environment, conditional=doubtful, final=True)
        finally:
            self.script_steps = previous

    def _remember_action(self, registration, action, folder, service, environment, doubtful):
        actions = self.scheduled_actions_at_end.setdefault(registration, {})
        if len(actions) < MAX_SCRIPT_STARTS:
            actions.setdefault((action, folder), (service, environment, doubtful))

    def starts_not_followed(self):
        return dict.fromkeys(entry[0] for entry in self.unresolved_launches
                             if any(self.registration_live(key) for key in self.unresolved_registrations.get(entry, ((),))))

    def note_unfollowed(self, line, folder, source=()):
        entry = line[:1024], folder or ""
        if len(self.unresolved_launches) < MAX_SCRIPT_STEPS and entry not in self.unresolved_launches:
            self.unresolved_launches.append(entry)
        if entry in self.unresolved_launches:
            origins = self.unresolved_registrations.setdefault(entry, set())
            if len(origins) < MAX_SCRIPT_STEPS:
                origins.add(source)

    def note_script(self, kind, value, doubtful):
        """Keep what a script does that starts and writes no file."""
        kept = self.script_bytes if isinstance(value, bytes) else self.script_actions
        key = kind, value if isinstance(value, bytes) else value[:1024]
        if key in kept or len(kept) < MAX_NOTES:
            kept[key] = kept.get(key, True) and doubtful

    def note_change(self, words, what):
        if len(self.changes) < MAX_NOTES:
            self.changes[words, what[:1024]] = None

    def note_reboot_move(self, source, target):
        if len(self.reboot_moves) < MAX_SCRIPT_STARTS and (source, target) not in self.reboot_moves:
            self.reboot_moves.append((source, target))

    def scheduled_version(self, launch):
        """A registration projects the current version forward only while that path still holds it."""
        for path, digest in ((launch.path, launch.program_digest), *self.scheduled_sources.get(launch.order, ())):
            item = self.process_file(path)
            if item is None or self.path_removed(path) or (path.casefold(), False) in self.script_unknown:
                return False
            cached = item.get("version")
            current = cached[0] if cached and cached[1] == item["data"] else sha256(item["data"]).hexdigest()
            if current != digest:
                return False
        return True

    def registration_actions(self, key, verb, commands, certain, *, enabled=None, force=False):
        saved = self.registrations.get(key)
        service = key[0] == "service"
        if verb == "start":
            run = "uncertain" if key in self.uncertain_registrations else "started"
            return tuple((self.hosted_service(key[1], line) if service else line, run, service, (), folder)
                         for line, folder in saved[1]) if saved and saved[2] else ()
        if verb == "delete":
            if certain:
                self._clear_registration(key)
                self.registrations.pop(key, None)
            elif saved and certain is False:
                self.uncertain_registrations.add(key)
            return ()
        if verb == "create" and saved and saved[1] and not force or verb == "update" and not saved:
            return ()
        if verb == "update" and commands is None and enabled is None:
            return ()
        commands = commands if commands is not None else saved[1] if saved else ()
        enabled = enabled if enabled is not None else saved[2] if saved else True
        registration = ()
        if certain:
            if not saved and len(self.registrations) >= MAX_SCRIPT_STEPS:
                return ()
            self._clear_registration(key)
            self.registration_count += 1
            self.registrations[key] = self.registration_count, commands, enabled
            registration = (*key, self.registration_count)
        elif certain is False:
            if key not in self.conditional_registrations:
                if len(self.conditional_registrations) >= MAX_SCRIPT_STEPS:
                    return ()
                self.registration_count += 1
                self.conditional_registrations[key] = self.registration_count
            registration = (*key, self.conditional_registrations[key])
            if saved:
                self.uncertain_registrations.add(key)
        return tuple((line, "scheduled", service, registration, folder) for line, folder in commands) if enabled is True else ()

    def hosted_service(self, name, command):
        """A service that runs inside svchost is a DLL, so give the command that calls the same function of it."""
        if _stem((split_command_line(command) or ("",))[0]) != "svchost":
            return command
        parameters = rf"hklm\system\currentcontrolset\services\{name}\parameters"
        path = self.potential_starts.get((parameters, "servicedll"))
        return f'rundll32.exe "{path}",{self.service_mains.get(parameters, "ServiceMain")}' if path else command

    @staticmethod
    def service_startup(value):
        return {"manual": "manual", "demand": "manual", "3": "manual", "disabled": False, "4": False}.get(value.casefold(), True)

    @staticmethod
    def registry_path(path):
        key = path.strip("\\").casefold().removeprefix("registry::")
        key = re.sub(r"^registry\\(?:(machine)|user\\[^\\]+)", lambda m: "hklm" if m[1] else "hkcu", key)  # As the kernel names them.
        key = re.sub(r"^((?:hklm|hkey_local_machine)\\system)\\controlset\d+", r"\1\\currentcontrolset", key)
        root, _, rest = key.replace(":\\", "\\", 1).partition("\\")
        root = {"hkey_current_user": "hkcu", "hkey_local_machine": "hklm"}.get(root, root)
        return "\\".join(filter(None, (root, rest))) if root in ("hkcu", "hklm") else ""

    def registry_actions(self, key, verb, name, value, certain, all_values=False, recursive=True):
        if not (key := self.registry_path(key)):
            return ()
        name = name.casefold()
        if verb == "delete" and all_values:
            if certain:
                for identity in tuple(self.potential_starts):
                    path = identity[0]
                    if path == key or recursive and path.startswith(key + "\\"):
                        del self.potential_starts[identity]
                if PENDING_MOVES == key or recursive and PENDING_MOVES.startswith(key + "\\"):
                    self.reboot_moves.clear()
            for identity in self.registrations.keys() | self.conditional_registrations.keys():
                path = identity[1] if identity[0] == "run" else (
                    rf"hklm\system\currentcontrolset\services\{identity[1]}" if identity[0] == "service" else "")
                if path == key or recursive and path.startswith(key + "\\"):
                    self.registration_actions(identity, "delete", None, certain)
            return ()
        if service := re.fullmatch(r"hklm\\system\\currentcontrolset\\services\\([^\\]+)", key):
            identity = "service", service[1]
            if all_values or name.casefold() == "imagepath":
                commands = ((value, ""),) if value else ()
                return self.registration_actions(identity, verb, commands, certain, force=True)
            if name.casefold() == "start" and value in ("0", "1", "2", "3", "4"):
                known = identity in self.registrations  # A program can say how a service starts before it says what.
                return self.registration_actions(identity, "update" if known else "create", None if known else (), certain,
                                                 enabled=self.service_startup(value))
            return ()
        if key == PENDING_MOVES and name == "pendingfilerenameoperations":
            if certain:
                self.reboot_moves.clear()
                if verb != "delete":
                    paths = value[:8191].split(" | ", 2 * MAX_SCRIPT_STARTS)
                    for source, target in zip(paths[::2], (*paths[1::2], "")):
                        if source:
                            self.note_reboot_move(source.removeprefix("\\??\\"), target.removeprefix("!").removeprefix("\\??\\"))
            return ()
        if name == "servicemain" and certain and verb != "delete" and len(self.service_mains) < MAX_SCRIPT_STARTS:
            self.service_mains[key] = value[:256]
        kind, listed = registry_start(key, name)
        if kind == "potential":
            if certain:
                identity = key, name
                if verb == "delete" or not value:
                    self.potential_starts.pop(identity, None)
                elif identity in self.potential_starts or len(self.potential_starts) < MAX_SCRIPT_STARTS:
                    self.potential_starts[identity] = value[:1024]
            return ()
        if kind != "command":
            return ()
        lines = re.split(r',(?=(?:[^"]*"[^"]*")*[^"]*$)', value[:1024]) if listed else (value,)
        commands = tuple((line.strip(), "") for line in lines[:16] if line.strip())
        identity = "run", key, name
        actions = self.registration_actions(identity, verb, commands, certain, force=True)
        if actions and any(part in key for part in ("\\runservices", "\\active setup\\", "\\control panel\\desktop")):
            self.uncertain_registrations.add(identity)
        return actions

    def scheduled_actions(self, part, certain=True, read=None):
        """Resolve local task, service and Run-key operations."""
        program, *args = split_command_line(part.lstrip())
        program = _stem(program)
        if program in ("powershell", "pwsh"):
            return self._powershell_registration(part.split(None, 1)[1], certain) if args else None
        if program not in ("schtasks", "sc", "reg", "regedit", "net", "net1"):
            return None
        if not args:
            return ()
        verb = args[0].casefold()
        if program.startswith("net"):
            return self.registration_actions(("service", args[1].casefold()), verb, None, certain) if verb == "start" and args[1:] else ()
        options = {flag.casefold(): value for flag, value in zip(args[1:], [*args[2:], ""]) if flag.startswith("/")}
        if program == "regedit" or program == "reg" and verb == "import":
            path = args[1] if len(args) == 2 and (program == "reg" or verb == "/s") else ""
            if path:
                data = read(path) if read else (self.created(path) or {}).get("data")
                if data is not None and len(data) <= MAX_SCRIPT:
                    actions = []
                    for key, op, name, value, all_values in islice(registry_file(_script_string(data)), MAX_SCRIPT_STEPS):
                        if certain and len(self.registry_imports) < MAX_SCRIPT_STARTS:
                            record = {"key": key, "source": path, "operation": "delete key" if all_values else op}
                            if not all_values:
                                record["name"] = name
                                if op == "create":
                                    record["value"] = value[:1024]
                            self.registry_imports.append(record)
                        actions.extend(self.registry_actions(key, op, name, value, certain, all_values=all_values))
                    return tuple(actions)
                self.note_unfollowed(part, "")
            return ()
        if program == "reg":
            if len(args) < 2 or verb not in ("add", "delete"):
                return ()
            name = options.get("/v", "")
            service_start = name.casefold() == "start" and "\\services\\" in args[1].casefold()
            kinds = ("REG_DWORD",) if service_start else ("REG_SZ", "REG_EXPAND_SZ")
            return self.registry_actions(args[1], "create" if verb == "add" else verb, name,
                                         options.get("/d", "") if options.get("/t", "REG_SZ").upper() in kinds else "",
                                         certain, all_values=verb == "delete" and not options.keys() & {"/v", "/ve"},
                                         recursive="/va" not in options)
        if program == "sc":
            if len(args) < 2:
                return ()
            if verb not in ("delete", "start", "create", "config"):
                return ()
            settings = {key.casefold(): value or following for token, following in zip(args[2:], [*args[3:], ""])
                        for key, sep, value in (token.partition("="),) if sep}
            command = settings.get("binpath")
            startup = settings.get("start", "demand" if verb == "create" else "")
            return self.registration_actions(("service", args[1].casefold()), "update" if verb == "config" else verb,
                                             ((command, ""),) if command else None, certain,
                                             enabled=self.service_startup(startup) if startup else None)
        task = options.get("/tn", "").lstrip("\\").casefold()
        if not task or "/s" in options:
            return ()
        verb = {"/run": "start", "/delete": "delete", "/create": "create", "/change": "update"}.get(verb)
        if not verb:
            return ()
        if verb == "delete" and task == "*":
            for key in self.registrations.keys() | self.conditional_registrations.keys():
                if key[0] == "task":
                    self.registration_actions(key, "delete", None, certain)
            return ()
        enabled = True if "/enable" in options else False if "/disable" in options else None
        if "/xml" in options:
            path = self.expand(options["/xml"])
            definition = read(path) if read else (self.created(path) or {}).get("data")
            commands, enabled = _task_xml(definition)
            if not commands and enabled is not False:
                commands = ((UNREAD_TASK + f"schtasks /create /tn {task} /xml", ""),)
                certain = False if certain is not None else None
        else:
            commands = ((options["/tr"], ""),) if options.get("/tr") else None
        if verb == "create" and not commands:
            return ()
        return self.registration_actions(("task", task), verb, commands, certain, enabled=enabled, force="/f" in options)

    def _powershell_registration(self, part, certain):
        verb, *tail = part.split(None, 1)
        verb, rest = PS_REGISTRY.get(verb.casefold(), verb.casefold()), tail[0] if tail else ""
        switches = ("force", "passthru")
        if verb == "register-wmiconsumer":
            _, options, _, _ = _ps_parameters(rest, ("name", "command"), ())
            return self.registration_actions(("wmi", options.get("name", "").casefold()), "create",
                                             ((options.get("command", ""), ""),), certain, force=True)
        if verb.endswith("-scheduledtask"):
            action = {"register": "create", "set": "update", "unregister": "delete", "disable": "update",
                      "enable": "update", "start": "start"}.get(verb.split("-")[0])
            parameters = ("taskname", "taskpath", "action", "inputobject", "xml", "trigger", "settings", "principal",
                          "user", "password", "description", "runlevel", "cimsession", "throttlelimit")
            positional, options, enabled, _ = _ps_parameters(rest, parameters, switches + ("asjob",))
            task = options.get("taskname", positional[0] if positional else "")
            if not action or not task or "whatif" in enabled:
                return ()
            name = ntpath.join(options.get("taskpath", "\\"), task).lstrip("\\").casefold()
            command = ps_task_invocation(rest)
            commands = (command,) if command else None
            active = {"enable-scheduledtask": True, "disable-scheduledtask": False}.get(verb)
            if action == "create" and "xml" in options:
                commands, active = _task_xml(options["xml"])
                if not commands and active is not False:
                    commands = ((UNREAD_TASK + f"Register-ScheduledTask -TaskName {task} -Xml", ""),)
                    certain = False if certain is not None else None
            if action == "create" and not commands:
                return ()
            return self.registration_actions(("task", name), action, commands, certain, enabled=active, force="force" in enabled)
        if verb in ("new-service", "set-service", "remove-service", "start-service"):
            parameters = ("name", "binarypathname", "startuptype", "displayname", "description", "credential", "dependson",
                          "inputobject", "status", "securitydescriptorsddl", "include", "exclude", "computername")
            positional, options, enabled, unknown = _ps_parameters(rest, parameters, switches, (("sd", "securitydescriptorsddl"),))
            name = options.get("name", positional[0] if positional else "")
            command = options.get("binarypathname", positional[1] if verb == "new-service" and len(positional) > 1 else "")
            if not name or "whatif" in enabled or unknown:
                return ()
            action = {"new-service": "create", "set-service": "update", "remove-service": "delete", "start-service": "start"}[verb]
            enabled = self.service_startup(options["startuptype"]) if "startuptype" in options else None
            return self.registration_actions(("service", name.casefold()), action, ((command, ""),) if command else None,
                                             certain, enabled=enabled)
        if verb in ("new-item", "ni", "set-item", "si"):  # -Value is the default value of the key.
            positional, options, enabled, unknown = _ps_parameters(
                rest, ("path", "literalpath", "name", "value", "itemtype", "type"), switches)
            path = options.get("literalpath", options.get("path", positional.pop(0) if positional else ""))
            value = options.get("value", positional[0] if positional else None)
            if "whatif" in enabled or unknown or value is None or not path:
                return ()
            return self.registry_actions(ntpath.join(path, options.get("name", "")), "create", "", value, certain)
        if verb in ("new-itemproperty", "set-itemproperty", "remove-itemproperty", "clear-itemproperty"):
            parameters = ("path", "literalpath", "name", "value", "type", "propertytype", "credential", "filter", "include", "exclude")
            aliases = (("lp", "literalpath"), ("pspath", "literalpath"))
            positional, options, enabled, unknown = _ps_parameters(rest, parameters, switches, aliases)
            if "literalpath" in options:
                options["path"] = options["literalpath"]
            delete = verb in ("remove-itemproperty", "clear-itemproperty")
            for key in ("path", "name") if delete else ("path", "name", "value"):
                if key not in options and positional:
                    options[key] = positional.pop(0)
            if "whatif" in enabled or unknown or not options.keys() >= ({"path", "name"} if delete else {"path", "name", "value"}):
                return ()
            name = options["name"]
            return self.registry_actions(options["path"], "delete" if delete else "create",
                                         "" if name.casefold() == "(default)" else name, options.get("value", ""), certain)
        return None

    def note_started(self, command, service=False, application="", cwd="", run="started", mapped_dll=False, environment=None,
                     context=None, child_pid=0, registration=(), conditional=False, final=False, how="", shell=False, image=None):
        """Resolve each command from the parent folder and record the folder its child will inherit."""
        initial_registration = registration
        def matches(part, folder):
            """The files that a command runs, and whether only their names tell so."""
            invocation = dll_invocation(part)
            calls = ()
            if invocation:
                target, calls = invocation
                target = re.sub(r"%[\w()]+%", lambda match: expand(match[0]), target)
                if ntpath.basename(target) and not ntpath.splitext(target)[1]:
                    target += ".dll"
                resolved = shell_path(target, folder)
                if resolved:
                    roots = (folder,)
                    if not ntpath.dirname(target):
                        roots = (SYSTEM_DIR, WINDOWS_DIR, folder, *expand("%PATH%")[:8191].split(";", 32))
                    item = next((item for root in roots if root and not self.path_removed(target, root)
                                 and (item := self.process_file(target, root))), None)
                    found = (item,) if item else ()
                else:  # A file on another computer is none of these.
                    found = () if target.startswith("\\\\") else [
                        item for item in self.disk.values()
                        if ntpath.basename(item["path"]).casefold() == ntpath.basename(target).casefold()]
                return [(item, f'"{item["path"]}"', "started", calls, not resolved or world.state(item["path"]) is not True)
                        for item in found if world.state(item["path"]) is not False]
            program = split_command_line(part)[0]
            if ntpath.basename(program).casefold().removesuffix(".exe") in ("regsvr32", "rundll32"):
                return ()
            # A shell tries every extension of PATHEXT in one folder before it goes on to the next.
            if folder is not None and not ntpath.splitext(program)[1]:
                extensions = path_extensions()
                if found := on_path(part, folder, extensions):
                    return found
                if ".exe" not in extensions and _stem(program) not in SHELLS | RUNNERS | WINDOWS_TOOLS:
                    return []
            return [(item, *match, calls, world.state(item["path"]) is not True) for item in (self.own_file, *self.disk.values())
                    if world.state(item["path"]) is not False and not self.path_removed(item["path"])
                    and (match := started_as(part, item["path"], folder, allow_relative=folder is None))] or on_path(part, folder)

        def path_extensions():
            listed = world.expand("%PATHEXT%").casefold().split(";", 32)[:32]
            return tuple(ending for ending in listed if re.fullmatch(r"\.\w+", ending)) or PATH_EXTENSIONS

        def on_path(part, folder, extensions=None):
            """The program of a command that names no folder, or no extension, where Windows finds it by itself."""
            first = re.match(r'(powershell )?(?:& ?)?("[^"]+"|[^\s"]+)', part)
            name = first[2].strip('"') if first else ""
            place, name = ntpath.split(name.replace("/", "\\"))
            if not name or re.search(r"[:*?]", name) or not place and _stem(name) in SHELLS | RUNNERS | WINDOWS_TOOLS:
                return []
            names = [name]
            if not ntpath.splitext(name)[1]:
                names = [name + ending for ending in ((".ps1",) if first[1] else ()) + (extensions or path_extensions())]
            for entry in (place,) if place else (folder or "", *world.expand("%PATH%")[:8191].split(";", 32)[:32]):
                root = shell_path(entry.strip(' "'), folder)
                for path in (ntpath.join(root, name) for name in names) if root else ():
                    if path.casefold() in self.system_programs:
                        return []
                    item = self.own_file if self.is_program(path) else self.disk.get(path.casefold())
                    if item and world.state(path) is not False and not self.path_removed(path):
                        return [(item, f'"{item["path"]}"{part[first.end():]}', "started", (), world.state(path) is not True)]
            return []

        def expand(text):
            if environment is None:
                return self.expand(text)
            if text.startswith("%") and text.endswith("%"):
                return next((value for key, value in environment.items() if key.casefold() == text[1:-1].casefold()), text)
            return text

        def glob(path, directories=False):
            key = path.rstrip("\\").casefold()
            if key.startswith(SYSTEM_TREES):
                return None
            if key.endswith("\\*.*"):
                key = key[:-2]
            candidates = (self.own_file["path"], *(item["path"] for item in self.disk.values()),
                          *(self.directories.values() if directories else ()))
            if not world.spend(len(candidates)):
                return None
            matches = (item for item in candidates
                       if ntpath.dirname(item.casefold()) == ntpath.dirname(key) and fnmatchcase(item.casefold(), key))
            return tuple(f'"{item}"' if " " in item else item for item in matches)

        def known(path, found):
            """Windows and installed programs have more files than the model, so one that is missing there says nothing."""
            return found or (None if path.casefold().startswith(SYSTEM_TREES) else False)

        def directory(path):
            key = ntpath.normpath(path).casefold()
            return key in self.directories or (False if key in self.removed_paths or key in self.disk else known(path, False))

        def exists(path):
            key = path.rstrip("\\").casefold()
            if "*" in key or "?" in key:
                return known(path, bool(glob(path, directories=True)))
            return False if self.path_removed(path) else known(path, key in self.disk or key in self.directories or self.is_program(path))

        def tree(path):
            prefix = path.casefold().rstrip("\\") + "\\"
            if not world.spend(len(self.disk) + len(self.directories)):
                return
            yield from ((item["path"], False) for key, item in self.disk.items() if key.startswith(prefix))
            yield from ((folder, True) for key, folder in self.directories.items() if key.startswith(prefix))

        def read(path):
            item = self.process_file(path)
            return bytes(item["data"]) if item and len(item["data"]) <= MAX_FILE else None

        def may_write(path):
            item = self.disk.get(path.casefold())
            return (not self.is_program(path) and not (item and item.get("readonly"))
                    and not any(char in ntpath.splitdrive(path)[1] for char in ':<>|?*"'))

        used = None
        def write(path, data):
            nonlocal used
            key = path.casefold()
            item = self.disk.get(key)
            if not may_write(path):
                return False
            if used is None:
                used = self._disk_bytes()
            if item is None:
                item = {"path": path, "data": bytearray()}
            contents = item["data"]
            size = used + len(data) - (len(contents) if isinstance(contents, bytearray) else 0)
            if size > MAX_DISK:
                return False
            if not isinstance(contents, bytearray):
                item["data"] = bytearray(data)
            else:
                contents[:] = data
            self.disk[key] = item
            used = size
            return True

        def named_in(text):
            """Dropped files that a script names: what a start may mean whose target the model cannot tell."""
            folded = text.casefold()
            programs = ((ntpath.basename(item["path"]).casefold(), item) for item in self.disk.values()
                        if world.state(item["path"]) is not False
                        and (item["path"].casefold().endswith(PROGRAMS) or item["data"][:2] == b"MZ"))
            return [item for name, item in programs if name in folded and re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", folded)]

        not_followed = self.note_unfollowed

        def unfollowed(part, text, folder, registration=()):
            """The files that a script's start may run although it names none that the model has."""
            program = split_command_line(part)[0]
            if re.search(r"\$\w|^@\w|%~?\w|!\w+!", program) or SCRIPT_STARTS.search(part):
                not_followed(part, folder, registration)
                return named_in(text)
            invocation = dll_invocation(part)
            target = invocation[0] if invocation else program
            path = shell_path(target, folder)
            implicit = path and not ntpath.splitext(path)[1]
            if path and (self.removed_program(path) or world.state(path + ".exe" if implicit else path) is False):
                if registration and not world.active:
                    not_followed(part, folder, registration)
                return ()
            if (invocation or target.casefold().endswith(PROGRAMS + ASSOCIATED) or ntpath.dirname(target)
                    or any(not directory and state in (None, "changed") and started_as(part, path, folder)
                           for (path, directory), state in world.files.items())):
                not_followed(part, folder, registration)
            return ()

        def actions_for(part, folder, doubtful, target_dir, script="", parent_registration=()):
            inner, start_dir = start_target(part)
            explicit = inner != part
            part = inner
            if start_dir:
                folder = target_dir = shell_path(start_dir, folder)
                state = world.state(folder, directory(folder), directory=True) if folder is not None else None
                if state is False:
                    return
                if state is None:
                    folder = target_dir = None
            if not part:
                return
            doubtful = doubtful or folder is None or target_dir is None
            if part.startswith(UNREAD_TASK):
                not_followed(part[len(UNREAD_TASK):], folder, parent_registration)
                return

            def read_action(path):
                target = shell_path(path, folder)
                return read(target) if target and world.state(target) is True else None

            actions = self.scheduled_actions(part, not doubtful if world.active else None, read_action)
            if actions is None:
                found = matches(part, folder)
                if not found:
                    program = re.sub(r"^powershell (?=\S)", "", part)
                    found = [(item, f'"{item["path"]}"', "started", (), True)
                             for item in unfollowed(program, script, folder, parent_registration)]
                    if not found and explicit and not ntpath.splitext(split_command_line(program)[0])[1]:
                        not_followed(program, folder, parent_registration)
                for item, args, kind, calls, unsure in found:
                    yield item, args, kind, False, calls, doubtful or unsure, target_dir, ()
                return
            for action, kind, as_service, registration, working_dir in actions:
                uncertain_start = kind == "uncertain"
                kind = "started" if uncertain_start else kind
                action_dir = shell_path(re.sub(r"%[\w()]+%", lambda m: expand(m[0]), working_dir), target_dir) if working_dir else target_dir
                action = re.sub(r"%[\w()]+%", lambda m: expand(m[0]), action)
                if registration and kind == "scheduled":
                    self._remember_action(registration, action, action_dir, as_service, environment, doubtful)
                if action.startswith(UNREAD_TASK):
                    not_followed(action[len(UNREAD_TASK):], action_dir, registration or parent_registration)
                    continue
                with world.forecasting(kind == "scheduled"):
                    for line, uncertain, child_dir in command_contexts(action, world, action_dir, doubtful=doubtful or uncertain_start):
                        line, working = start_target(line)
                        if working:
                            child_dir = shell_path(working, child_dir)
                        found = matches(line, child_dir)
                        if not found:
                            unfollowed(line, "", child_dir, registration or parent_registration)
                        for item, args, _, calls, unsure in found:
                            yield item, args, kind, as_service, calls, uncertain or unsure or child_dir is None, child_dir, registration

        def script_runs(item, line, uncertain, folder, run, registration, begin):
            cuts = world.cuts
            caller = world.waiting_for(ntpath.basename(item["path"]))
            state = caller and (caller.names.copy(), caller.delayed)
            powershell = item["path"].casefold().endswith(".ps1")
            text = bytes(item["data"][:MAX_SCRIPT]).replace(b"\0", b"").decode("latin-1")
            steps = script_contexts(item["path"], item["data"], world, line, folder, uncertain)
            with world.forecasting(run == "scheduled"), closing(steps):
                for command, doubtful, current in steps:
                    if not world.within(self.script_steps > 0):
                        break
                    self.script_steps -= 1
                    if powershell and not command.startswith("powershell sc "):  # There, sc writes a file.
                        world.note_tool(command.removeprefix("powershell "), doubtful)
                    actions = (((command, doubtful, current),) if powershell
                               else command_contexts(command, world, current, doubtful=doubtful))
                    for part, conditional, child_dir in actions:
                        yield from actions_for(part, child_dir, conditional, child_dir, script=text, parent_registration=registration)
                if world.cuts != cuts:
                    not_followed(f"{ntpath.basename(item['path'])} was not read to its end", folder, registration)
            if caller and caller.returned and len(self.script_ends) < MAX_SCRIPT_STEPS:
                self.script_ends[begin] = state, caller.returned

        def shortcut_runs(command, folder, doubtful, registration):
            for part, uncertain, current in command_contexts(command, world, folder, doubtful=doubtful):
                yield from actions_for(part, current, uncertain, current, parent_registration=registration)

        world = World(expand, exists, glob, directory, read, write, tree, may_write, self.note_script)
        world.source = self.script_source
        world.files.update(self.script_unknown)
        world.active = run != "scheduled"
        if final:
            world.work = self.final_work  # No time limit applies any more, so all of them share the work of one launch.
        scheduled_registration = not world.active and bool(registration)
        cwd = self.full_path(cwd) if cwd else None if scheduled_registration and cwd is None else self.cwd
        if scheduled_registration and not final:
            self._remember_action(registration, command, cwd, service, environment, conditional)
        lookup_cwd = cwd if scheduled_registration or shell else self.cwd
        search_cwd = lookup_cwd if scheduled_registration or shell else None
        if image is not None:
            exact, line = image, command
        else:
            exact, line = self.resolve_process(command, application, search_cwd) if lookup_cwd is not None else (None, command)
        if exact and (image is not None or not self.path_removed(exact["path"])):
            found = [(exact, line or f'"{exact["path"]}"', run, False, (), conditional, cwd, ())]
        else:
            shown = with_program(application, command)
            # Windows looks for the program from the folder of the parent, and a tool for its file from its own folder.
            tool = _stem(split_command_line(shown)[0]) in RUNNERS

            def command_runs():
                plain = command_contexts(shown, world, cwd, doubtful=conditional)
                cut = False
                while True:
                    before = world.cuts
                    step = next(plain, None)
                    cut |= before != world.cuts
                    if step is None:
                        break
                    part, doubtful, folder = step
                    yield from actions_for(part, lookup_cwd if part == shown and not tool else folder, doubtful, folder,
                                           script=shown if part != shown else "", parent_registration=initial_registration)
                if cut:
                    name = ntpath.basename(split_command_line(shown)[0])
                    not_followed(f"{name} was not read to its end", cwd, initial_registration)

            found = command_runs()
        steps = [(iter(found), run, service, (), registration)]
        snapshots, begun = {}, set()
        while steps:
            found, run, service, sources, parent_registration = steps[-1]
            match = next(found, None)
            if match is None:
                steps.pop()
                continue
            item, line, kind, as_service, calls, doubtful, target_dir, registration = match
            registration = parent_registration or registration
            kind = "scheduled" if run == "scheduled" else kind
            scheduled = kind == "scheduled"
            if kind == "scheduled" and item["path"].lower().endswith(".sys"):
                continue  # Ordinary programs install drivers too, and those are no programs of their own.
            extension = ntpath.splitext(item["path"])[1].casefold()
            if extension in ASSOCIATED and not (calls or mapped_dll) and (shell or self.needs_association(item)):
                link = shortcut_target(item["path"], item["data"]) if extension in SHORTCUTS else None
                if (not link or len(steps) >= MAX_WAYS or not world.within(self.script_steps > 0)
                        or world.state(item["path"]) is not True):
                    not_followed(line, target_dir, registration)
                    continue
                self.script_steps -= 1
                target, arguments, working = (re.sub(r"%[\w()]+%", lambda m: expand(m[0]), value) for value in link)
                folder = shell_path(working, target_dir) if working else target_dir
                path = shell_path(target, ntpath.dirname(item["path"]))
                if path is None or folder is None or world.state(folder, directory(folder), directory=True) is not True:
                    not_followed(line, target_dir, registration)
                    continue
                command = (f'"{path}" ' + arguments).rstrip()
                version = self._remember_file(item)
                if not version:
                    not_followed(line, target_dir, registration)
                    continue
                steps.append((shortcut_runs(command, folder, doubtful, registration), kind, service or as_service,
                              (*sources, (item["path"], version)), registration))
                continue
            runnable = self._runnable(item, bool(calls or mapped_dll))
            state = True if item is image else world.state(item["path"])
            if not runnable or state == "changed":
                not_followed(line, target_dir, registration)
            if state == "changed":
                continue
            wide_batch = (item["path"].casefold().endswith((".bat", ".cmd")) and item["data"][:2] in UTF16_BOM
                          and b"\0" in item["data"][2:200])  # Without NULs it is only the mark, and cmd.exe runs the rest.
            doubtful = doubtful or not runnable or state is not True or wide_batch
            kind = None if doubtful else kind
            passed = {} if scheduled else dict(islice(world.environment().items(), 64))
            version = scheduled, *passed.items()
            if version not in snapshots:
                snapshots[version] = context if context and not passed else (("", "", "") if mapped_dll else
                                                                             self.launch_state(environment, scheduled, passed=passed))
            snapshot, changes, named_changes = snapshots[version]
            if self.launch_state_bytes + len(snapshot) > MAX_LAUNCH_STATE:
                snapshot, changes, named_changes = "", "", ""
            program_digest = ""
            owner = item.get("launch_owner", item)
            if owner is not self.own_file:
                program_digest = self._remember_file(item) or sha256(item["data"]).hexdigest()
            files = self._files_at_launch(item, world)
            empty = tuple(islice((file["path"] for file in reversed(self.disk.values())
                                  if not file["data"] and world.state(file["path"]) is True), MAX_EMPTY_FILES))
            mechanism = {"task": "Scheduled task", "service": "Service", "startup": "Startup folder",
                         "task-file": "Task file", "wmi": "WMI subscription"}
            source = ((f"Registry {registration[1]} ({registration[2] or 'Default'})" if registration[0] == "run"
                       else mechanism.get(registration[0], registration[0])) if registration else how or ("Service" if service else ""))
            if sources:
                source = " via ".join(filter(None, (source, *(path for path, _ in sources))))
            if calls:
                runner = "rundll32" if calls[0][0] == "rundll32" else "regsvr32"
                source = " via ".join(filter(None, (source, runner)))
            launch = Launch(item["path"], line, target_dir or "", kind, service or as_service,
                            order=self.launch_count, empty_files=empty, dll_calls=calls, mapped_dll=mapped_dll, context=snapshot, changes=changes,
                            program_digest=program_digest, files=files, named_changes=named_changes,
                            tick=self.clock(), sleeps=self.sleeps, child_pid=child_pid, disk_captured=True, uncertain=doubtful, later=scheduled,
                            registration=registration, how=source)
            if not doubtful and kind == "started" and len(self.restarts) < MAX_RESTARTS and self.is_sample(item["data"]):
                self.restarts[launch] = bytes(item["data"])
            if owner is self.own_file:
                continue
            launches = owner.setdefault("launches", [])
            for prior in launches[:]:
                if not self.registration_live(prior.registration):
                    launches.remove(prior)
                    self.scheduled_sources.pop(prior.order, None)
                    self.launch_state_bytes -= len(prior.context)
            repeated = launch in launches
            same = [way for way in launches if way.registration == registration]
            if not repeated and len(same) >= MAX_WAYS and (
                    later := next((way for way in reversed(same) if RUN_RANK[way.run] < RUN_RANK[kind]), None)):
                launches.remove(later)
                same.remove(later)
                self.scheduled_sources.pop(later.order, None)
                self.launch_state_bytes -= len(later.context)
            if not repeated and len(same) < MAX_WAYS:
                launches.append(launch)
                if scheduled and sources:
                    self.scheduled_sources[launch.order] = sources
                self.launch_state_bytes += len(snapshot)
                self.launch_count += 1
            script = runnable and not (calls or mapped_dll) and item["path"].casefold().endswith(SCRIPTS)
            begin = replace(launch, how="")
            if script and (repeated or begin in begun):
                # The same script in the same state does the same again, and its caller goes on as it did then.
                caller = world.waiting_for(ntpath.basename(item["path"]))
                state, reader = self.script_ends.get(begin, (None, None))
                if caller and reader and state == (caller.names, caller.delayed):
                    caller.returned = reader
            elif script:
                begun.add(begin)
                if self.script_steps:
                    following = "scheduled" if scheduled else launch.run
                    sources = (*sources, (launch.path, program_digest))
                    steps.append((script_runs(item, line, doubtful, target_dir, following, registration, begin), following, False, sources, registration))
                else:
                    world.within(False)
                    not_followed(f"{ntpath.basename(item['path'])} was not read to its end", target_dir, registration)

        if final:
            self.final_work = world.work
        if world.active and (world.files or world.subtrees or world.patterns or not world.files_known):
            unknown = {key: state for key, state in world.files.items() if state in (None, "changed")}
            deleted_bytes = sum(len(item["data"]) for item in self.deleted_files)
            for key, item in list(self.disk.items()):
                state = world.state(key)
                if state is False:
                    self._remember_file(item)
                    self.remove_path(key)
                    if "known" in item:
                        self.note_change("Deleted a file", item["path"])
                    if len(self.deleted_files) < MAX_SNAPSHOT_FILES and deleted_bytes + len(item["data"]) <= MAX_DISK:
                        self.deleted_files.append(item)
                        deleted_bytes += len(item["data"])
                elif state in (None, "changed"):
                    unknown[key, False] = state
            for key in list(self.directories):
                state = world.state(key, directory=True)
                if state is False:
                    self.directories.pop(key)
                    if key not in self.disk:
                        self.remove_path(key)
                elif state is None:
                    unknown[key, True] = state
            for (key, directory), state in world.files.items():
                if directory and state is True:
                    self.directories[key] = key
                    self.removed_paths.pop(key, None)
            self.script_unknown = dict(islice(unknown.items(), MAX_REMOVED_PATHS))

    def is_sample(self, data):
        own = self.own_file["data"]
        return data == own or data[:2] == b"MZ" and image_identity(own) is not None and image_identity(data) == image_identity(own)

    def open_created(self, path, access, disposition):
        """CreateFile for files that exist only because the sample made them. Returns a file record or None."""
        path = self.full_path(path)
        item = self.disk.get(path.casefold())
        writes = bool(access & 0x50000006)  # GENERIC_WRITE, GENERIC_ALL, FILE_WRITE_DATA or FILE_APPEND_DATA.
        if item is None:
            if disposition not in (1, 2, 4) or self.is_program(path) or path.endswith("\\"):
                self.last_error = 32 if disposition in (1, 2, 4) else 2
                return None
            item = self.disk[path.casefold()] = {"path": path, "data": bytearray()}
            self.last_error = 0
        elif disposition == 1:
            self.last_error = 80
            return None
        elif (item.get("readonly") or self.file_attributes.get(path.casefold(), 0) & 1) and (writes or disposition in (2, 5)):
            self.last_error = 5
            return None
        else:
            self.last_error = 183 if disposition in (2, 4) else 0
            if disposition in (2, 5):
                del item["data"][:]
        if disposition in (1, 2, 5):
            self.script_unknown.pop((path.casefold(), False), None)
        return {"data": item["data"], "pos": 0, "name": path, "writes": writes or disposition in (1, 2)}

    def write(self, file, data):
        """Write at the file position. False when the file is read-only or the disk is full."""
        if not file.get("writes"):
            self.last_error = 5
            return False
        if file.get("discards"):
            return True
        contents, start = file["data"], file["pos"]
        if self._disk_bytes() + max(start + len(data) - len(contents), 0) > MAX_DISK:
            self.last_error = 112
            return False
        if start > len(contents):
            contents += bytes(start - len(contents))
        contents[start:start + len(data)] = data
        file["pos"] = start + len(data)
        return True

    def _disk_bytes(self):
        return sum({id(item["data"]): len(item["data"]) for items in (self.disk.values(), self.files.values())
                    for item in items if isinstance(item.get("data"), bytearray) and not item.get("mapping")}.values())

    def print(self, text):
        self.printed = (self.printed + text)[:MAX_PRINTED]

    def write_path(self, pointer, capacity, path, wide):
        data = _encoded(path, wide)
        width = 2 if wide else 1
        units = len(data) // width
        if (capacity & DWORD) <= units:
            return units + 1
        if not pointer:
            return self.fail(87)
        self.mu.mem_write(pointer, data + bytes(width))
        return units

    def _convert(self, to_wide, args):
        page, flags, src, count, dest, capacity = args[:6]
        page, flags, count, capacity = (x & DWORD for x in (page, flags, count, capacity))
        default, used = (0, 0) if to_wide else args[6:8]
        if (not src or not count or (count != DWORD and count > MAX_UNITS)
                or capacity > 0x7FFFFFFF or (capacity and not dest) or src == dest or page not in CODECS):
            return self.fail(87)
        if page == 65001 and (default or used):
            return self.fail(87)
        strict = 8 if to_wide else 0x80
        if flags & ~(strict if page == 65001 or to_wide else 0x400):
            return self.fail(1004)
        width = 1 if to_wide else 2
        if count == DWORD:
            raw = _terminated(self.mu, src, width, MAX_UNITS)
            if raw is None:
                return self.fail(87)
        else:
            raw = bytes(self.mu.mem_read(src, count * width))
        errors = "strict" if flags & strict else "replace"
        substituted = False
        codec = CODECS[page]
        if to_wide:
            result = raw.decode(codec, errors).encode("utf-16le")
            units = len(result) // 2
        else:
            text = raw.decode("utf-16le", errors)
            try:
                result = text.encode(codec)
            except UnicodeEncodeError:
                substituted = True
                replacement = bytes(self.mu.mem_read(default, 1)) if default else b"?"
                # All supported legacy output pages use one byte per character.
                result = bytearray(text.encode(codec, "replace"))
                if replacement != b"?":
                    for index, char in enumerate(text):
                        if result[index] == 63 and char != "?":
                            result[index] = replacement[0]
                result = bytes(result)
            units = len(result)
        if capacity and capacity < units:
            return self.fail(122)
        if capacity:
            self.mu.mem_write(dest, result)
        if used:
            self.mu.mem_write(used, struct.pack("<I", substituted))
        return units

    def handle(self, fn, args):
        from unicorn import UcError
        try:
            if fn == "GetLastError":
                return self.last_error
            if fn == "SetLastError":
                self.last_error = args[0] & DWORD
                return 0
            if fn in FILE_ARGS:
                return self._file_call(fn, args)
            if fn in ("MultiByteToWideChar", "WideCharToMultiByte"):
                return self._convert(fn == "MultiByteToWideChar", args)
            if fn in SYSTEM_ARGS:
                return self._system_call(fn, args)
            return self._path_call(fn[:-1], fn.endswith("W"), args)
        except UnicodeError:
            return self.fail(1113)
        except UcError:
            self.last_error = 998
            return DWORD if fn in ("SetFilePointer", "GetFileSize") else 0

    def _path_call(self, name, wide, args):
        width = 2 if wide else 1
        if name == "GetCurrentDirectory":
            return self.write_path(args[1], args[0], self.cwd, wide)
        if name in ("GetTempPath", "GetTempPath2"):
            return self.write_path(args[1], args[0], TEMP_DIR + "\\", wide)
        if name in ("GetSystemDirectory", "GetWindowsDirectory", "GetSystemWindowsDirectory"):
            path = SYSTEM_DIR if name == "GetSystemDirectory" else WINDOWS_DIR
            return self.write_path(args[0], args[1], path, wide)
        if name == "GetModuleFileName":
            handle, dest, capacity = args
            capacity &= DWORD
            path = self.program
            if handle and handle != self.image_base:
                module = next((m for m in (*self.local_dlls.values(), *self.modules.values()) if m["base"] == handle), None)
                if not module:
                    return self.fail(126)
                path = module["path"] if "path" in module else SYSTEM_DIR + "\\" + module["name"]
            data = _encoded(path, wide)
            if not capacity:
                return self.fail(122)
            if len(data) >= capacity * width:
                self.mu.mem_write(dest, data[:(capacity - 1) * width] + bytes(width))
                self.last_error = 122
                return capacity
            return self.write_path(dest, capacity, path, wide)

        raw = _terminated(self.mu, args[0], width, 32768) if args[0] else None
        if not raw or len(raw) == width:
            return self.fail(3 if name == "SetCurrentDirectory" else 87)
        path = self.full_path(raw[:-width].decode("utf-16le" if wide else "cp1252", "replace"))
        if name == "SetCurrentDirectory":
            key = path.rstrip("\\") if len(path) > 3 else path
            folder = self.directories.get(key.casefold())
            if not folder:
                return self.fail(267 if self.is_program(key) else 3)
            self.cwd = folder
            return 1
        if name == "GetFullPathName":
            _, capacity, dest, file_part = args
            length = self.write_path(dest, capacity, path, wide)
            if file_part and 0 < length < (capacity & DWORD):
                prefix = path[:path.rfind("\\") + 1]
                ptr = dest + len(_encoded(prefix, wide)) if prefix != path else 0
                self.mu.mem_write(file_part, ptr.to_bytes(self.pointer_size, "little"))
            return length
        raise ValueError(name)

    def _file_call(self, fn, args):
        file = self.files.get(args[0])
        if fn in ("ReadFile", "WriteFile") and args[3]:
            self.mu.mem_write(args[3], bytes(4))
        if fn == "WriteFile":
            count = args[2] & DWORD
            if file is None and args[0] & DWORD not in STANDARD_HANDLES:
                return self.fail(6)
            if file is None:
                self.print(bytes(self.mu.mem_read(args[1], min(count, MAX_PRINTED))).decode("utf-8", "replace"))
            elif not self.write(file, bytes(self.mu.mem_read(args[1], count)) if count else b""):
                return 0
            if args[3]:
                self.mu.mem_write(args[3], struct.pack("<I", count))
            return 1
        if file is None:
            self.last_error = 6  # ERROR_INVALID_HANDLE
            return DWORD if fn in ("SetFilePointer", "GetFileSize") else 0
        size = len(file["data"])
        if fn == "SetEndOfFile":
            if not file.get("writes"):
                return self.fail(5)
            del file["data"][file["pos"]:]
            position = file["pos"]
            return 1 if self.write(file, b"") and file["pos"] == position else 0
        if fn == "GetFileSize":
            if args[1]:
                self.mu.mem_write(args[1], struct.pack("<I", size >> 32))
            return size & DWORD
        if fn == "GetFileSizeEx":
            if not args[1]:
                return self.fail(87)
            self.mu.mem_write(args[1], struct.pack("<Q", size))
            return 1
        if fn == "ReadFile":
            _, buffer, count, read, _overlapped = args
            count &= DWORD
            if count and not buffer:
                return self.fail(87)
            start = file["pos"]
            chunk = bytes(file["data"][start:start + count])
            if chunk:
                self.mu.mem_write(buffer, chunk)
            if read:
                self.mu.mem_write(read, struct.pack("<I", len(chunk)))
            file["pos"] += len(chunk)
            return 1

        extended = fn == "SetFilePointerEx"
        if extended and self.pointer_size == 4:
            _, low, high, out, method = args
            displacement = low | (high << 32)
        else:
            _, displacement, out, method = args
        if not extended:
            displacement &= DWORD
            if out:
                displacement |= int.from_bytes(self.mu.mem_read(out, 4), "little") << 32
        bits = 64 if extended or out else 32
        if displacement & (1 << (bits - 1)):
            displacement -= 1 << bits
        method &= DWORD
        error = 0 if extended else DWORD
        if method > 2:
            self.last_error = 87
            return error
        position = (0, file["pos"], size)[method] + displacement
        if position < 0 or position >= 1 << 63 or (bits == 32 and position > DWORD):
            self.last_error = 131 if position < 0 else 87
            return error
        if out:
            value = struct.pack("<Q", position) if extended else struct.pack("<I", position >> 32)
            self.mu.mem_write(out, value)
        file["pos"] = position
        if not extended and position & DWORD == DWORD:
            self.last_error = 0
        return 1 if extended else position & DWORD

    def _system_call(self, fn, args):
        mu, ptr = self.mu, self.pointer_size
        if fn == "GetCurrentProcessId":
            return PROCESS_ID
        if fn == "GetCurrentThreadId":
            return self.thread_id
        if fn in ("GetLocalTime", "GetSystemTime", "GetSystemTimeAsFileTime"):
            # The emulated machine runs on UTC, so local and system time agree.
            filetime = FILETIME_BASE + self.clock() * 10000
            if fn == "GetSystemTimeAsFileTime":
                mu.mem_write(args[0], struct.pack("<Q", filetime))
                return 0
            moment = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=filetime // 10)
            mu.mem_write(args[0], struct.pack("<8H", moment.year, moment.month, (moment.weekday() + 1) % 7,
                                              moment.day, moment.hour, moment.minute, moment.second,
                                              moment.microsecond // 1000))
            return 0
        if fn == "GetACP":
            return 1252
        if fn == "GetOEMCP":
            return 437
        if fn in ("GetConsoleCP", "GetConsoleOutputCP"):
            return 437 if self.console else self.fail(6)
        if fn in ("GetUserDefaultLCID", "GetSystemDefaultLCID", "GetUserDefaultLangID",
                  "GetSystemDefaultLangID", "GetUserDefaultUILanguage", "GetSystemDefaultUILanguage"):
            return LCID_EN_US
        if fn == "GetThreadLocale":
            return self.thread_locale
        if fn == "SetThreadLocale":
            self.thread_locale = args[0] & DWORD
            return 1
        if fn == "GetCPInfo":
            page = {0: 1252, 1: 437, 3: 1252}.get(args[0] & DWORD, args[0] & DWORD)
            if page not in CODECS or not args[1]:
                return self.fail(87)
            mu.mem_write(args[1], struct.pack("<I2s12s", 4 if page == 65001 else 1, b"?", bytes(12)))
            return 1
        if fn in ("GetLocaleInfoA", "GetLocaleInfoW"):
            return self._locale_info(fn.endswith("W"), args)
        if fn in ("CompareStringA", "CompareStringW"):
            return self._compare(fn.endswith("W"), args)
        major, minor, build = OS_VERSION
        if fn == "GetVersion":
            return build << 16 | minor << 8 | major
        if fn in ("GetVersionExA", "GetVersionExW"):
            wide = fn.endswith("W")
            size = int.from_bytes(mu.mem_read(args[0], 4), "little")
            basic, extended = (276, 284) if wide else (148, 156)
            if size not in (basic, extended):
                return self.fail(122)
            mu.mem_write(args[0] + 4, struct.pack("<4I", major, minor, build, 2) + bytes(size - 20))
            if size == extended:
                # Service pack 0, VER_SUITE_SINGLEUSERTS, VER_NT_WORKSTATION.
                mu.mem_write(args[0] + basic, struct.pack("<HHHBB", 0, 0, 0x100, 1, 0))
            return 1
        if fn in ("GetStartupInfoA", "GetStartupInfoW"):
            size = 104 if ptr == 8 else 68
            mu.mem_write(args[0], struct.pack("<I", size) + bytes(size - 4))
            return 0
        if fn == "GetStdHandle":
            which = args[0] & DWORD
            if which not in (0xFFFFFFF6, 0xFFFFFFF5, 0xFFFFFFF4):
                self.last_error = 6
                return (1 << ptr * 8) - 1
            # A GUI process starts without standard handles.
            return (0x50 + (0xFFFFFFF6 - which) * 4) if self.console else 0
        if fn == "GetFileType":
            if args[0] in self.files:
                return 1  # FILE_TYPE_DISK
            return 2 if args[0] & DWORD in STANDARD_HANDLES else self.fail(6)
        if fn in ("GetConsoleMode", "SetConsoleMode"):
            if args[0] & DWORD not in STANDARD_HANDLES:
                return self.fail(6)
            if fn == "GetConsoleMode":
                mu.mem_write(args[1], struct.pack("<I", 3))
            return 1
        if fn in ("WriteConsoleA", "WriteConsoleW"):
            if args[0] & DWORD not in STANDARD_HANDLES:
                return self.fail(6)
            count, wide = args[2] & DWORD, fn.endswith("W")
            text = bytes(mu.mem_read(args[1], min(count, MAX_PRINTED) << wide))
            self.print(text.decode("utf-16le" if wide else "utf-8", "replace"))
            if args[3]:
                mu.mem_write(args[3], struct.pack("<I", count))
            return 1
        return self._critical_section(fn, args)

    def _critical_section(self, fn, args):
        # RTL_CRITICAL_SECTION: DebugInfo, LockCount, RecursionCount, OwningThread, LockSemaphore, SpinCount.
        mu, ptr = self.mu, self.pointer_size
        address = args[0]
        if fn.startswith("Initialize"):
            spin = args[1] & 0xFFFFFF if len(args) > 1 else 0
            mu.mem_write(address, bytes(ptr) + struct.pack("<iI", -1, 0) + bytes(ptr * 2) + spin.to_bytes(ptr, "little"))
            return 1 if fn != "InitializeCriticalSection" else 0
        if fn == "DeleteCriticalSection":
            mu.mem_write(address, bytes(ptr * 4 + 8))
            return 0
        lock, depth = struct.unpack("<iI", mu.mem_read(address + ptr, 8))
        owner = int.from_bytes(mu.mem_read(address + ptr + 8, ptr), "little")
        if fn in ("EnterCriticalSection", "TryEnterCriticalSection"):
            if depth and owner != self.thread_id:
                # Emulated threads run to completion one at a time, so another owner never releases it here.
                return 0
            mu.mem_write(address + ptr, struct.pack("<iI", lock + 1, depth + 1) + self.thread_id.to_bytes(ptr, "little"))
            return 1 if fn == "TryEnterCriticalSection" else 0
        if depth:
            depth -= 1
            mu.mem_write(address + ptr, struct.pack("<iI", lock - 1, depth) +
                         (self.thread_id if depth else 0).to_bytes(ptr, "little"))
        return 0

    def _locale_info(self, wide, args):
        _, kind, dest, capacity = args
        kind &= DWORD
        capacity &= DWORD
        value = LOCALE_EN_US.get(kind & 0x0FFFFFFF)
        if value is None:
            return self.fail(1004)
        width = 2 if wide else 1
        if kind & 0x20000000:  # LOCALE_RETURN_NUMBER
            if kind & 0x0FFFFFFF not in NUMERIC_LOCALE:
                return self.fail(1004)
            units = 4 // width
            if capacity < units:
                return self.fail(122)
            self.mu.mem_write(dest, struct.pack("<I", int(value)))
            return units
        data = _encoded(value, wide) + bytes(width)
        units = len(data) // width
        if not capacity:
            return units
        if capacity < units:
            return self.fail(122)
        self.mu.mem_write(dest, data)
        return units

    def _compare(self, wide, args):
        _, flags, first, first_count, second, second_count = args
        width = 2 if wide else 1
        texts = []
        for pointer, count in ((first, first_count), (second, second_count)):
            count &= DWORD
            if not pointer or (count != DWORD and count > 0x7FFFFFFF):
                return self.fail(87)
            if count == DWORD:
                raw = _terminated(self.mu, pointer, width, MAX_UNITS)
                if raw is None:
                    return self.fail(87)
                raw = raw[:-width]
            else:
                raw = bytes(self.mu.mem_read(pointer, min(count, MAX_UNITS) * width))
            text = raw.decode("utf-16le" if wide else "cp1252", "replace")
            # Ordinal order after case folding approximates the en-US collation.
            texts.append(text.casefold() if flags & 0x10000001 else text)
        return 1 if texts[0] < texts[1] else 3 if texts[0] > texts[1] else 2
