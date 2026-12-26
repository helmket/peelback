"""The ordinary Windows PC that a sample finds around itself, shared by both emulators.

Loaders look for a sandbox before they decode anything: little memory, a small disk, few processes, a mouse
that never moves, a clock that disagrees with itself. The mixin below answers like a PC that somebody uses.
A host class provides guest memory (mu, _rp, _wp, _u32, _w32), _heap, _text, _store_text, _handle, _check,
_loaded_modules, _system_files, win32, objects and tsc.
"""

import fnmatch
import ntpath
import re
import struct

from unpack_callbacks import Callbacks
from unpack_start import split_command_line, Start
import unpack_win32io
from unpack_waits import CYCLES_PER_MS
from unpack_win32io import PROCESS_ID, SYSTEM_DIR, TEMP_DIR, THREAD_ID, USER_HOME, WINDOWS_DIR

DWORD = 0xFFFFFFFF
GB = 1 << 30
MEMORY, DISK_SIZE, DISK_FREE = 16 * GB, 1000 * GB, 620 * GB
HOST, USER, VOLUME = "DESKTOP-7K4M9Q2", "Alex", 0x8E4A21C9
FILE_TIME = 0x01D9A1B2C3D4E5F6
VM_NAMES = ("titanhide", "sice", "ntice", "syser", "sharpod", "vbox", "vmware", "hgfs", "vmci", "qemu", "xen", "prl_",
            "parallels", "sandboxie", "sbiedll", "hyper-v", "virtualbox", "virtio", "bochs")
RDTSC = re.compile(rb"\x0f\x31|\x0f\x01\xf9")
MAX_CLOCK_HOOKS = 64  # Each one slows down the translation of all code.
MAX_CODE_VARIETY = 140  # Different values in 256 bytes. Machine code stays near 100, encrypted data has about 160.
MAX_CLOCK_SCAN = 4 * 1024 * 1024
READING_CLOCK = 5000  # Reads of the cycle counter after which a program is taken to be waiting for time to pass.

DESKTOP_WINDOWS = {"shell_traywnd": 0x10010, "progman": 0x10020}
FIRST_THREAD = 0x10000  # Added to the number of a process for the number of its first thread.
SERVICES = 752
EXPLORER = 3120
PROCESSES = (
    (0, 0, "[System Process]"), (4, 0, "System"), (124, 4, "Registry"), (388, 4, "smss.exe"), (536, 520, "csrss.exe"),
    (612, 520, "wininit.exe"), (620, 604, "csrss.exe"), (700, 604, "winlogon.exe"), (SERVICES, 612, "services.exe"),
    (772, 612, "lsass.exe"), (884, 612, "fontdrvhost.exe"), (892, 700, "fontdrvhost.exe"), (1088, 700, "dwm.exe"),
    *((900 + 112 * index, SERVICES, "svchost.exe") for index in range(24)),
    (3180, SERVICES, "spoolsv.exe"), (3412, SERVICES, "SearchIndexer.exe"), (3000, 1012, "sihost.exe"),
    (3064, 1124, "taskhostw.exe"), (EXPLORER, 3096, "explorer.exe"), (4012, 900, "StartMenuExperienceHost.exe"),
    (4140, 900, "RuntimeBroker.exe"), (4268, 900, "SearchApp.exe"), (4396, 900, "RuntimeBroker.exe"),
    (4524, 900, "TextInputHost.exe"), (4780, 900, "ApplicationFrameHost.exe"), (4908, 1236, "ctfmon.exe"),
    (5036, EXPLORER, "SecurityHealthSystray.exe"), (5164, EXPLORER, "OneDrive.exe"), (5292, EXPLORER, "chrome.exe"),
    *((5420 + 128 * index, 5292, "chrome.exe") for index in range(6)), (6444, EXPLORER, "Spotify.exe"),
    (6572, EXPLORER, "notepad.exe"))
# Opening these takes more than an administrator's rights.
PROTECTED = frozenset(("System", "Registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe"))
WINDOWS_FILES = ("explorer.exe", "notepad.exe", "regedit.exe", "win.ini", "system.ini", "bfsvc.exe", "HelpPane.exe",
                 "hh.exe", "splwow64.exe", "write.exe", "WindowsUpdate.log")
SYSTEM_PROGRAMS = ("cmd.exe", "svchost.exe", "rundll32.exe", "regsvr32.exe", "notepad.exe", "calc.exe", "conhost.exe",
                   "taskhostw.exe", "dllhost.exe", "drivers\\etc\\hosts", "WindowsPowerShell\\v1.0\\powershell.exe")
USER_FILES = (
    "Desktop\\Budget 2024.xlsx", "Desktop\\notes.txt", "Desktop\\Google Chrome.lnk", "Documents\\CV Alex.docx",
    "Documents\\Insurance.pdf", "Documents\\Recipes.docx", "Pictures\\IMG_2041.jpg", "Pictures\\IMG_2042.jpg",
    "Downloads\\ChromeSetup.exe", "Downloads\\invoice_1183.pdf",
    *("AppData\\Roaming\\Microsoft\\Windows\\Recent\\" + name + ".lnk" for name in (
        "Budget 2024.xlsx", "notes.txt", "CV Alex.docx", "Insurance.pdf", "Recipes.docx", "IMG_2041.jpg", "IMG_2042.jpg",
        "invoice_1183.pdf", "Downloads", "Documents", "Pictures", "This PC")))

ENVIRONMENT = {
    "ALLUSERSPROFILE": "C:\\ProgramData", "APPDATA": USER_HOME + "\\AppData\\Roaming", "COMPUTERNAME": HOST,
    "ComSpec": SYSTEM_DIR + "\\cmd.exe", "HOMEDRIVE": "C:", "HOMEPATH": USER_HOME[2:],
    "LOCALAPPDATA": USER_HOME + "\\AppData\\Local", "NUMBER_OF_PROCESSORS": "8", "OS": "Windows_NT",
    "PATH": "C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem", "PROCESSOR_ARCHITECTURE": "AMD64",
    "PROCESSOR_IDENTIFIER": "Intel64 Family 6 Model 158 Stepping 12, GenuineIntel", "PROCESSOR_LEVEL": "6",
    "PROCESSOR_REVISION": "9e0c", "ProgramData": "C:\\ProgramData", "ProgramFiles": "C:\\Program Files",
    "PUBLIC": "C:\\Users\\Public", "SystemDrive": "C:", "SystemRoot": WINDOWS_DIR, "TEMP": TEMP_DIR, "TMP": TEMP_DIR,
    "USERDOMAIN": HOST, "USERNAME": USER, "USERPROFILE": USER_HOME, "windir": WINDOWS_DIR,
}
# Keys without their root, in lower case. Each value has a type (1 text, 4 number) and its data.
REGISTRY = {
    "hardware\\description\\system\\centralprocessor\\0": {
        "processornamestring": (1, "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz"), "vendoridentifier": (1, "GenuineIntel"),
        "identifier": (1, "Intel64 Family 6 Model 158 Stepping 12"), "~mhz": (4, 3600)},
    "hardware\\description\\system\\bios": {
        "biosvendor": (1, "American Megatrends Inc."), "biosversion": (1, "2801"), "biosreleasedate": (1, "07/14/2023"),
        "systemmanufacturer": (1, "ASUSTeK COMPUTER INC."), "systemproductname": (1, "PRIME Z390-A"),
        "baseboardmanufacturer": (1, "ASUSTeK COMPUTER INC."), "baseboardproduct": (1, "PRIME Z390-A")},
    "software\\microsoft\\windows nt\\currentversion": {
        "productname": (1, "Windows 10 Pro"), "currentbuild": (1, "19045"), "currentbuildnumber": (1, "19045"),
        "displayversion": (1, "22H2"), "releaseid": (1, "2009"), "editionid": (1, "Professional"),
        "systemroot": (1, "C:\\Windows")},
    "software\\microsoft\\windows nt\\currentversion\\winlogon": {
        "shell": (1, "explorer.exe"), "userinit": (1, SYSTEM_DIR + "\\userinit.exe,")},
    "software\\microsoft\\cryptography": {"machineguid": (1, "7e9a4c12-3b5d-4f8a-9c21-6e8b0d4f2a19")},
    "software\\microsoft\\windows\\currentversion\\run": {}, "software\\microsoft\\windows\\currentversion\\runonce": {},
    "software\\microsoft\\windows\\currentversion\\policies\\system": {"enablelua": (4, 1)},
    "software\\microsoft\\windows\\currentversion\\explorer\\advanced": {}, "software\\classes\\exefile\\shell\\open\\command": {},
    "software\\policies\\microsoft\\windows defender": {}, "system\\currentcontrolset\\services\\disk\\enum": {
        "0": (1, "SCSI\\Disk&Ven_Samsung&Prod_SSD_970_EVO\\4&2a1f&0&000000"), "count": (4, 1)},
    "control panel\\desktop": {}, "environment": {},
}
ROOTS = {0x80000000: "HKCR", 0x80000001: "HKCU", 0x80000002: "HKLM", 0x80000003: "HKU", 0x80000005: "HKCC"}
ROOT_NAMES = re.compile(r"^(?:registry\\(?:machine|user\\[^\\]+)|hklm|hkcu|hkcr|hku|hkcc|hkey_\w+)(?:\\|$)")
MAX_VALUES = 64


def _make_sid(authority, *parts):
    return struct.pack(f"<BB6s{len(parts)}I", 1, len(parts), bytes((0, 0, 0, 0, 0, authority)), *parts)


USER_SID = _make_sid(5, 21, 1004336348, 1177238915, 682003330, 1001)
EVERYONE, ADMINISTRATORS, USERS = _make_sid(1, 0), _make_sid(5, 32, 544), _make_sid(5, 32, 545)
GROUP_SIDS = (EVERYONE, ADMINISTRATORS, USERS, _make_sid(5, 4), _make_sid(5, 11))
HIGH_INTEGRITY = _make_sid(16, 0x3000)


class Desktop(Callbacks):
    """Memory, disks, files, processes, names and clocks."""

    ENVIRONMENT = ENVIRONMENT
    INJECTABLE = {pid: name for pid, _, name in PROCESSES if pid and name not in PROTECTED}

    # Time and input

    def _init_desktop(self):
        self.clock_reads = 0
        self.clock_hooks = {}
        self.registry = {key: dict(values) for key, values in (self.start.registry or REGISTRY).items()}
        self.reg_handles, self.key_names = {}, {}
        self.registry_written = []
        self._init_callbacks()

    def _watch_clock(self, base, code):
        """Answer the RDTSC instructions in this code with emulated time.

        A sample that times itself would see how slow the emulator is. Unicorn cannot trap the instruction itself.
        """
        for match in RDTSC.finditer(code):
            address = base + match.start()
            nearby = code[max(0, match.start() - 128):match.start() + 128]
            if len(nearby) == 256 and len(set(nearby)) > MAX_CODE_VARIETY:
                continue  # The same bytes by chance, in packed data.
            if len(self.clock_hooks) < MAX_CLOCK_HOOKS and address not in self.clock_hooks:
                self.clock_hooks[address] = self.mu.hook_add(self.uc.UC_HOOK_CODE, self._on_rdtsc, len(match[0]), address, address)

    def _on_rdtsc(self, mu, address, size, length):
        if bytes(mu.mem_read(address, 2)) != b"\x0f\x31" and length == 2:
            return  # The code has changed since.
        self.clock_reads += 1
        self.tsc += 180 if self.clock_reads < READING_CLOCK else CYCLES_PER_MS // 10
        low, high, pointer = self.CLOCK_REGISTERS
        mu.reg_write(low, self.tsc & DWORD)
        mu.reg_write(high, self.tsc >> 32)
        mu.reg_write(pointer, address + length)

    def _cursor(self):
        return 960, 540

    def api_GetCursorPos(self, a):
        x, y = self._cursor()
        moment = self.win32.clock() // 200
        self._w32(a[0], x + moment % 7, y + moment % 5)
        return 1

    def api_GetLastInputInfo(self, a):
        now = self.win32.clock()
        self._w32(a[0] + 4, now - now % 2000)
        return 1

    def api_GetAsyncKeyState(self, a):
        # Some loaders wait for a click. Nobody types here.
        return 0x8001 if a[0] & DWORD == 1 and self.win32.clock() // 100 % 20 == 0 else 0

    def api_GetKeyboardLayout(self, a):
        return 0x04090409

    def api_GetKeyboardLayoutList(self, a):
        if a[0] & DWORD and a[1]:
            self._wp(a[1], 0x04090409)
        return 1

    def api_GetTimeZoneInformation(self, a):
        zone = bytearray(172)
        for offset, text in ((4, "GMT Standard Time"), (88, "GMT Daylight Time")):
            zone[offset:offset + 2 * len(text)] = text.encode("utf-16le")
        struct.pack_into("<i", zone, 168, -60)
        self.mu.mem_write(a[0], bytes(zone))
        return 1

    # Hardware

    def api_GlobalMemoryStatusEx(self, a):
        room = 0x7FFE0000 if self.PTR == 4 else 0x7FFFFFFE0000
        self.mu.mem_write(a[0], struct.pack("<II7Q", 64, 41, MEMORY, 9 * GB, 19 * GB, 11 * GB, room, room - (64 << 20), 0))
        return 1

    def api_GlobalMemoryStatus(self, a):
        most = 0x7FFFFFFF if self.PTR == 4 else 1 << 63
        self._w32(a[0], 32 if self.PTR == 4 else 56, 41)
        self._wp(a[0] + 8, *(min(size, most) for size in (MEMORY, 9 * GB, 19 * GB, 11 * GB, 0x7FFE0000, 0x7BFE0000)))
        return 0

    def api_GetSystemPowerStatus(self, a):
        self.mu.mem_write(a[0], struct.pack("<BBBBII", 1, 128, 255, 0, DWORD, DWORD))
        return 1

    def api_GetPwrCapabilities(self, a):
        self.mu.mem_write(a[0], bytes((1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 1, 0, 0, 1)) + bytes(62))
        return 1

    def api_GetDiskFreeSpaceEx(self, a, wide):
        for pointer, value in zip(a[1:4], (DISK_FREE, DISK_SIZE, DISK_FREE)):
            if pointer:
                self.mu.mem_write(pointer, struct.pack("<Q", value))
        return 1

    def api_GetDiskFreeSpace(self, a, wide):
        for pointer, value in zip(a[1:5], (8, 512, DISK_FREE // 4096, DISK_SIZE // 4096)):
            if pointer:
                self._w32(pointer, value)
        return 1

    def api_GetDriveType(self, a, wide):
        root = self._text(a[0], wide, 260) if a[0] else "C:\\"
        return 3 if root[:2].casefold() == "c:" else 1

    def api_GetLogicalDrives(self, a):
        return 1 << 2

    def api_GetVolumeInformation(self, a, wide):
        for pointer, value in ((a[3], VOLUME), (a[4], 255), (a[5], 0x03E72EFF)):
            if pointer:
                self._w32(pointer, value)
        for pointer, room, text in ((a[1], a[2], "Windows"), (a[6], a[7], "NTFS")):
            if pointer and room & DWORD > len(text):
                self._store_text(pointer, text, wide)
        return 1

    def api_CreateFile(self, a, wide):
        path = self._text(a[0], wide)
        if any(name in path.lower() for name in VM_NAMES):
            self._check(f"OpenFile({path})")
        elif re.fullmatch(r"\\\\[.?]\\(physicaldrive0|c:)\\?", path, re.I):
            if a[1] & 0xF0000000:  # Reading or writing the raw disk takes an administrator.
                return self.win32.fail(5) or self.INVALID_HANDLE
            handle = self._handle()
            self.objects[handle] = {"kind": "disk"}
            return handle
        return super().api_CreateFile(a, wide)

    def api_DeviceIoControl(self, a):
        if self.objects.get(a[0], {}).get("kind") != "disk":
            return self.win32.fail(6)
        geometry = struct.pack("<QIIII", DISK_SIZE // (255 * 63 * 512), 12, 255, 63, 512)
        model = b"Samsung SSD 970 EVO 1TB\0"
        reply = {0x70000: geometry, 0x700A0: geometry + struct.pack("<Q", DISK_SIZE), 0x7405C: struct.pack("<Q", DISK_SIZE),
                 0x2D1400: struct.pack("<IIBBBBIIIIII", 40, 40 + len(model), 0, 0, 0, 1, 0, 40, 0, 0, 17, 0) +
                 bytes(4) + model}.get(a[1] & DWORD)
        if reply is None:
            return self.win32.fail(1)
        reply = reply[:a[5] & DWORD]
        self.mu.mem_write(a[4], reply)
        if a[6]:
            self._w32(a[6], len(reply))
        return 1

    # Names

    def _give_name(self, buffer, size, name, wide, counts_end, error):
        """Store a name the way GetUserName and its relatives do. size points at the room in characters."""
        room = self._u32(size)
        self._w32(size, len(name) + (counts_end or room <= len(name)))
        if room <= len(name):
            return self.win32.fail(error)
        self._store_text(buffer, name, wide)
        return 1

    def api_GetUserName(self, a, wide):
        return self._give_name(a[0], a[1], USER, wide, True, 122)

    def api_GetComputerName(self, a, wide):
        return self._give_name(a[0], a[1], HOST, wide, False, 111)

    def api_GetComputerNameEx(self, a, wide):
        return self._give_name(a[1], a[2], HOST if a[0] & 3 != 2 else "", wide, False, 234)

    def _environment_value(self, name):
        return next((value for key, value in self.environment.items() if key.casefold() == name.casefold()), None)

    def _set_environment(self, name, value):
        for key in [key for key in self.environment if key.casefold() == name.casefold()]:
            del self.environment[key]
        if value is not None and len(self.environment) < MAX_VALUES:
            self.environment[name] = value[:1024]
        self._environment_changed()

    def _environment_changed(self):
        pass

    def _expand(self, text):
        return re.sub(r"%([^%]+)%", lambda m: self._environment_value(m[1]) or m[0], text)

    def api_GetEnvironmentStrings(self, a, wide):
        block = "\0".join(f"{name}={value}" for name, value in self.environment.items()) + "\0"
        return self._store_text(self._heap(2 * len(block) + 2), block, wide)

    def api_SetEnvironmentVariable(self, a, wide):
        self._set_environment(self._text(a[0], wide, 256), self._text(a[1], wide, 4096) if a[1] else None)
        return 1

    def api_GetEnvironmentVariable(self, a, wide):
        value = self._environment_value(self._text(a[0], wide, 256))
        if value is None:
            return self.win32.fail(203)
        if a[2] & DWORD <= len(value):
            return len(value) + 1
        self._store_text(a[1], value, wide)
        return len(value)

    def api_ExpandEnvironmentStrings(self, a, wide):
        text = self._expand(self._text(a[0], wide, 4096))
        if a[2] & DWORD > len(text):
            self._store_text(a[1], text, wide)
        return len(text) + 1

    def api_CommandLineToArgv(self, a, wide):
        arguments = split_command_line(self._text(a[0], True, 32768) or self.win32.program)
        self._w32(a[1], len(arguments))
        block = self._heap(self.PTR * (len(arguments) + 1) + sum(2 * len(value) + 2 for value in arguments))
        position, pointers = block + self.PTR * (len(arguments) + 1), []
        for value in arguments:
            pointers.append(position)
            self._store_text(position, value, True)
            position += 2 * len(value) + 2
        self._wp(block, *pointers, 0)
        return block

    def next_starts(self):
        """The ways in which the sample started its own file, each with what this run left on the PC."""
        old = self.win32.own_file
        disk = {**self.win32.disk, old["path"].casefold(): {**old, "known": old["data"]}}
        files = {key: {k: v for k, v in item.items() if k != "launches"} for key, item in disk.items()}
        return [Start(bytes(data), launch, {key: item for key, item in files.items() if key != launch.path.casefold()},
                      self.registry, self.environment)
                for launch, data in self.win32.restarts.items()]

    # Windows of the desktop itself, which lead to the running Explorer

    def api_FindWindow(self, a, wide):
        """The taskbar and the desktop. The host class answers for everything else."""
        name = self._text(a[0], wide, 64).casefold() if a[0] >> 16 else ""
        return DESKTOP_WINDOWS.get(name, self.NO_WINDOW)

    def api_FindWindowEx(self, a, wide):
        return self.api_FindWindow(a[2:], wide) if not a[1] else self.NO_WINDOW

    def api_GetWindowThreadProcessId(self, a):
        own = self._own_window(a[0])
        if a[1]:
            self._w32(a[1], PROCESS_ID if own else EXPLORER)
        return THREAD_ID if own else EXPLORER + FIRST_THREAD

    # The access token of an administrator who agreed to the UAC question

    def api_OpenThreadToken(self, a):
        return self.win32.fail(1008)  # ERROR_NO_TOKEN: the thread does not impersonate anyone.

    def api_OpenProcessToken(self, a):
        self._wp(a[2], self._object("token"))
        return 1

    def nt_OpenProcessToken(self, a):
        return 0 if self.api_OpenProcessToken(a) else 0xC0000022

    def api_GetTokenInformation(self, a):
        _, kind, buffer, room, needed = a[:5]
        kind, room = kind & DWORD, room & DWORD
        sids = {1: (USER_SID,), 2: GROUP_SIDS, 4: (USER_SID,), 25: (HIGH_INTEGRITY,)}.get(kind)
        if sids is None:
            # Session 1, a full elevated token, and no virtualization.
            data = struct.pack("<I", {12: 1, 18: 2, 20: 1}.get(kind, 0))
        else:
            entry = 2 * self.PTR if kind != 4 else self.PTR
            header = self.PTR if kind == 2 else 0
            position, data = header + entry * len(sids), len(sids).to_bytes(header, "little") if header else b""
            for index, sid in enumerate(sids):
                data += (buffer + position + sum(map(len, sids[:index]))).to_bytes(self.PTR, "little")
                data += (7).to_bytes(entry - self.PTR, "little") if entry > self.PTR else b""
            data += b"".join(sids)
        if needed:
            self._w32(needed, len(data))
        if not buffer or room < len(data):
            return self.win32.fail(122)
        self.mu.mem_write(buffer, data)
        return 1

    def api_AllocateAndInitializeSid(self, a):
        count = min(a[1] & 0xFF, 8)
        sid = self._heap(8 + 4 * count)
        authority = bytes(self.mu.mem_read(a[0], 6))
        self.mu.mem_write(sid, bytes((1, count)) + authority + b"".join(struct.pack("<I", part & DWORD) for part in a[2:2 + count]))
        self._wp(a[10], sid)
        return 1

    def api_CreateWellKnownSid(self, a):
        sid = {1: EVERYONE, 26: ADMINISTRATORS, 27: USERS}.get(a[0] & DWORD, USER_SID)
        room = self._u32(a[3])
        self._w32(a[3], len(sid))
        if not a[2] or room < len(sid):
            return self.win32.fail(122)
        self.mu.mem_write(a[2], sid)
        return 1

    def _sid(self, address):
        return bytes(self.mu.mem_read(address, 8 + 4 * min(self.mu.mem_read(address + 1, 1)[0], 15)))

    def api_EqualSid(self, a):
        return 1 if self._sid(a[0]) == self._sid(a[1]) else 0

    def api_GetLengthSid(self, a):
        return len(self._sid(a[0]))

    def api_CheckTokenMembership(self, a):
        self._w32(a[2], 1 if self._sid(a[1]) in GROUP_SIDS + (USER_SID,) else 0)
        return 1

    def api_FreeSid(self, a):
        return 0

    def api_GetSidLengthRequired(self, a):
        return 8 + 4 * (a[0] & 0xFF)

    def api_InitializeSid(self, a):
        self.mu.mem_write(a[0], bytes((1, a[2] & 0xFF)) + bytes(self.mu.mem_read(a[1], 6)))
        return 1

    def api_GetSidSubAuthorityCount(self, a):
        return a[0] + 1

    def api_GetSidIdentifierAuthority(self, a):
        return a[0] + 2

    def api_GetSidSubAuthority(self, a):
        return a[0] + 8 + 4 * (a[1] & 0xFF)

    def api_ConvertSidToStringSid(self, a, wide):
        sid = self._sid(a[0])
        parts = struct.unpack(f"<{len(sid) // 4 - 2}I", sid[8:])
        text = "-".join(map(str, ("S-1", int.from_bytes(sid[2:8], "big"), *parts)))
        self._wp(a[1], self._store_text(self._heap(2 * len(text) + 2), text, wide))
        return 1

    def api_LookupAccountSid(self, a, wide):
        name, kind = {ADMINISTRATORS: ("Administrators", 4), USERS: ("Users", 4), EVERYONE: ("Everyone", 5),
                      USER_SID: (USER, 1)}.get(self._sid(a[1]), ("", 0))
        if not name:
            return self.win32.fail(1332)
        self._w32(a[6], kind)
        named = self._give_name(a[2], a[3], name, wide, False, 122)
        return self._give_name(a[4], a[5], HOST if kind == 1 else "BUILTIN" if kind == 4 else "", wide, False, 122) and named

    def api_LookupPrivilegeValue(self, a, wide):
        known = {"seshutdownprivilege": 19, "sedebugprivilege": 20, "setcbprivilege": 7, "seimpersonateprivilege": 29}
        self._w32(a[2], known.get(self._text(a[1], wide, 64).lower(), 23), 0)
        return 1

    def api_IsUserAnAdmin(self, a):
        return 1

    # Registry

    def _norm_reg_key(self, path):
        return ROOT_NAMES.sub("", path.replace("/", "\\").strip("\\").lower())

    def _lookup_reg_value(self, key, name):
        return self.registry.get(key, {}).get(name.lower())

    def _open_key(self, parent, path, result, create=False):
        root = self.key_names.get(parent) or ROOTS.get(parent & DWORD, "")
        full = "\\".join(part for part in (root, path.strip("\\")) if part)
        key = self._norm_reg_key(full)
        if any(name in key for name in VM_NAMES):
            self._check(f"RegOpenKey({full})")
            return 2
        if create:
            self.registry.setdefault(key, {})
        elif not any(known == key or known.startswith(key + "\\") for known in self.registry):
            return 2
        handle = self._handle()
        self.reg_handles[handle], self.key_names[handle] = key, full
        self._wp(result, handle)
        return 0

    def api_RegOpenKeyEx(self, a, wide):
        return self._open_key(a[0], self._text(a[1], wide) if a[1] else "", a[4])

    def api_RegOpenKey(self, a, wide):
        return self._open_key(a[0], self._text(a[1], wide) if a[1] else "", a[2])

    def api_RegCreateKeyEx(self, a, wide):
        if a[8]:
            self._w32(a[8], 1)
        return self._open_key(a[0], self._text(a[1], wide), a[7], True)

    def api_RegCreateKey(self, a, wide):
        return self._open_key(a[0], self._text(a[1], wide) if a[1] else "", a[2], True)

    def api_RegDeleteValue(self, a, wide):
        return 0 if self._delete_value(a[0], self._text(a[1], wide) if a[1] else "") else 2

    def _delete_value(self, key, name):
        if self.registry.get(self.reg_handles.get(key), {}).pop(name.lower(), None) is None:
            return False
        self.win32.registry_actions(self.key_names[key], "delete", name, "", True)
        return True

    def _delete_key(self, path, recursive=False, keep=False):
        key = self._norm_reg_key(path)
        if not key:
            return 5
        found = [name for name in self.registry if name == key or name.startswith(key + "\\")]
        if not recursive and any(name != key for name in found):
            return 5
        for name in found:
            if keep and name == key:
                self.registry[name].clear()
            else:
                del self.registry[name]
        if found:
            self.win32.registry_actions(path, "delete", "", "", True, all_values=True, recursive=recursive)
        return 0 if found else 2

    def api_RegDeleteKey(self, a, wide, recursive=False):
        root = self.key_names.get(a[0]) or ROOTS.get(a[0] & DWORD)
        if not root or not a[1] and not recursive:
            return 6 if not root else 87
        subkey = self._text(a[1], wide).strip("\\") if a[1] else ""
        return self._delete_key("\\".join(filter(None, (root, subkey))), recursive, keep=recursive and not subkey)

    api_RegDeleteKeyEx = api_RegDeleteKey

    def api_RegDeleteTree(self, a, wide):
        return self.api_RegDeleteKey(a[:2], wide, True)

    api_SHDeleteKey = api_RegDeleteTree

    def nt_DeleteKey(self, a):
        if a[0] not in self.reg_handles:
            return 0xC0000008  # STATUS_INVALID_HANDLE
        return {0: 0, 2: 0xC000017C, 5: 0xC0000121}[self._delete_key(self.key_names[a[0]])]

    def api_RegQueryInfoKey(self, a, wide):
        for pointer in (a[2], *a[4:10]):  # Subkeys and values are not listed, so there seem to be none.
            if pointer:
                self._w32(pointer, 0)
        return 0

    def api_RegCloseKey(self, a):
        self.reg_handles.pop(a[0], None)
        return 0

    def api_RegSetValueEx(self, a, wide):
        return self._set_value(a[0], self._text(a[1], wide) if a[1] else "", *a[3:6], wide)

    def _set_value(self, key, name, kind, address, size, wide):
        if key not in self.reg_handles:
            return 6
        path = self.reg_handles[key]
        if path not in self.registry and not any(other.startswith(path + "\\") for other in self.registry):
            return 1018  # ERROR_KEY_DELETED
        kind, data = kind & DWORD, self._bytes(address, min(size & DWORD, 1 << 20))
        if not self._hold(len(data)):
            return 8  # ERROR_NOT_ENOUGH_MEMORY
        self.registry.setdefault(path, {})[name.lower()] = kind, data
        if kind in (1, 2, 7):
            shown = data.decode("utf-16le" if wide else "latin-1", "replace").rstrip("\0").replace("\0", " | ")[:1024]
        else:
            shown = str(int.from_bytes(data, "little")) if kind in (4, 11) else f"{len(data)} bytes"
        self._note_registry(self.key_names[key], name, shown)
        return 0

    def _note_registry(self, key, name, shown):
        self._note_registrations(self.win32.registry_actions(key, "create", name, self._expand(shown), True))
        self._show_value(key, name, shown)

    def _note_registrations(self, actions):
        """Remember what a registry value or a service sets to run later, tied to that registration."""
        for command, run, service, registration, folder in actions:
            self.win32.note_started(command, service=service, cwd=folder, run=run, registration=registration)

    def _show_value(self, key, name, shown):
        if len(self.registry_written) < MAX_VALUES:
            self.registry_written.append({"key": key, "name": name, "value": shown})

    def _value_bytes(self, data, wide):
        if isinstance(data, int):
            return struct.pack("<I", data)
        return (data + "\0").encode("utf-16le" if wide else "latin-1") if isinstance(data, str) else data

    def _give_value(self, found, wide, kind, buffer, size):
        if found is None:
            return 2
        data = self._value_bytes(found[1], wide)
        if kind:
            self._w32(kind, found[0])
        if size:
            room = self._u32(size)
            self._w32(size, len(data))
            if buffer and room < len(data):
                return 234
            if buffer:
                self.mu.mem_write(buffer, data)
        return 0

    def api_RegQueryValueEx(self, a, wide):
        found = self._lookup_reg_value(self.reg_handles.get(a[0], ""), self._text(a[1], wide) if a[1] else "")
        return self._give_value(found, wide, a[3], a[4], a[5])

    def api_RegGetValue(self, a, wide):
        path = "\\".join(part for part in (self.reg_handles.get(a[0], ""), self._text(a[1], wide) if a[1] else "") if part)
        found = self._lookup_reg_value(self._norm_reg_key(path), self._text(a[2], wide) if a[2] else "")
        return self._give_value(found, wide, a[4], a[5], a[6])

    def api_RegEnumKeyEx(self, a, wide):
        return 259

    api_RegEnumValue = api_RegEnumKeyEx

    # Files that come with Windows or belong to its user. Only their names exist.

    def _file_names(self):
        """Every file by its case-folded path, with its size."""
        found = {f"{WINDOWS_DIR}\\{name}": 0x31400 for name in WINDOWS_FILES}
        found.update((f"{SYSTEM_DIR}\\{name}", 0x4A000) for name in (*SYSTEM_PROGRAMS, *self._system_files()))
        found.update((f"{USER_HOME}\\{name}", 0x2C1A) for name in USER_FILES)
        found.update((item["path"], len(item["data"])) for item in self.win32.disk.values())
        found[self.win32.own_file["path"]] = len(self.data)
        return {path.casefold(): (path, size) for path, size in found.items()}

    def _attributes(self, path):
        """The attributes and size of a file or folder, or None."""
        if any(name in path.lower() for name in VM_NAMES):
            self._check(f"FileProbe({path})")
            return None
        full = self.win32.full_path(path).rstrip("\\").casefold()
        if full == "c:" or full in self.win32.directories:
            return 0x10, 0
        known = self._file_names().get(full)
        return (0x20, known[1]) if known else None

    def api_GetFileAttributes(self, a, wide):
        found = self._attributes(self._text(a[0], wide))
        if found is None:
            self.win32.last_error = 2
        return found[0] if found else DWORD

    def api_GetFileAttributesEx(self, a, wide):
        found = self._attributes(self._text(a[0], wide))
        if found is None:
            return self.win32.fail(2)
        self.mu.mem_write(a[2], struct.pack("<IQQQII", found[0], *[FILE_TIME] * 3, 0, found[1]))
        return 1

    def _listing(self, pattern):
        """Names, attributes and sizes of what matches a search pattern."""
        if any(name in pattern.lower() for name in VM_NAMES):
            self._check(f"FileProbe({pattern})")
            return []
        folder, mask = ntpath.split(self.win32.full_path(pattern))
        if not re.search(r"[*?]", mask):
            found = self._attributes(pattern)
            path = self._file_names().get(self.win32.full_path(pattern).casefold(), (pattern, 0))[0]
            return [(ntpath.basename(path.rstrip("\\")), *found)] if found else []
        inside = folder.rstrip("\\").casefold() + "\\"
        found = [] if len(inside) <= 3 else [(".", 0x10, 0), ("..", 0x10, 0)]
        for path, attributes, size in [(path, 0x10, 0) for path in self.win32.directories.values()] + [
                (path, 0x20, size) for path, size in self._file_names().values()]:
            if path.casefold().startswith(inside) and "\\" not in path[len(inside):].rstrip("\\") and path[len(inside):]:
                found.append((path[len(inside):], attributes, size))
        mask = "*" if mask == "*.*" else re.sub(r"\[", "[[]", mask.casefold())
        return [item for item in found if fnmatch.fnmatchcase(item[0].casefold(), mask)]

    def _next_file(self, search, address, wide):
        name, attributes, size = search["found"].pop(0)
        data = struct.pack("<IQQQIIII", attributes, *[FILE_TIME] * 3, 0, size, 0, 0)
        self.mu.mem_write(address, data + bytes(548 if wide else 276))
        self._store_text(address + 44, name[:259], wide)
        return 1

    def _find_first(self, path, address, wide):
        found = self._listing(self._text(path, wide))
        if not found:
            return self.win32.fail(2) or self.INVALID_HANDLE
        handle = self._handle()
        self.objects[handle] = {"kind": "search", "found": found}
        self._next_file(self.objects[handle], address, wide)
        return handle

    def api_FindFirstFile(self, a, wide):
        return self._find_first(a[0], a[1], wide)

    def api_FindFirstFileEx(self, a, wide):
        return self._find_first(a[0], a[2], wide)

    def api_FindNextFile(self, a, wide):
        search = self.objects.get(a[0], {})
        if search.get("kind") != "search":
            return self.win32.fail(6)
        return self._next_file(search, a[1], wide) if search["found"] else self.win32.fail(18)

    def api_FindClose(self, a):
        return 1 if self.objects.pop(a[0], None) else self.win32.fail(6)

    # Processes and modules

    def _processes(self):
        return PROCESSES + ((unpack_win32io.PROCESS_ID, EXPLORER, self.filename),)

    def _process_information(self, buffer):
        """The answer to NtQuerySystemInformation for running processes, for a buffer at this address."""
        out, processes = b"", self._processes()
        for index, (pid, parent, name) in enumerate(processes):
            text = name.encode("utf-16le") + b"\0\0"
            head = 0xB8 if self.PTR == 4 else 0x100
            entry = bytearray(head + len(text) + 7 & ~7)
            struct.pack_into("<II", entry, 0, len(entry) if index + 1 < len(processes) else 0, 1)
            struct.pack_into("<HHIIII" if self.PTR == 4 else "<HH4xQQQQ", entry, 0x38, len(text) - 2, len(text),
                             buffer + len(out) + head, 8, pid, parent)
            entry[head:head + len(text)] = text
            out += entry
        return out

    def api_CreateToolhelp32Snapshot(self, a):
        self._check("CreateToolhelp32Snapshot")
        handle = self._handle()
        self.objects[handle] = {"kind": "snapshot"}
        return handle

    def _walk(self, handle, kind, first, entries, fill):
        """Shared Toolhelp iteration. Fails with ERROR_NO_MORE_FILES after the last entry."""
        state = self.objects.get(handle, {})
        if state.get("kind") != "snapshot":
            return self.win32.fail(6)
        position = 0 if first else state.get(kind, 0)
        if position >= len(entries):
            return self.win32.fail(18)
        state[kind] = position + 1
        fill(*entries[position])
        return 1

    def _process_entry(self, wide, a, first):
        def fill(pid, parent, name):
            heap = a[1] + (12 if self.PTR == 4 else 16)
            self._w32(a[1] + 4, 0, pid)
            self._wp(heap, 0)
            self._w32(heap + self.PTR, 0, 8, parent, 8, 0)
            self._store_text(heap + self.PTR + 20, name, wide)
        return self._walk(a[0], "process", first, self._processes(), fill)

    def _module_entry(self, wide, a, first):
        def fill(base, size, name):
            pointer, head = a[1], 32 if self.PTR == 4 else 48
            self._w32(pointer + 4, 1, unpack_win32io.PROCESS_ID, 0xFFFF, 0xFFFF)
            self._wp(pointer + (20 if self.PTR == 4 else 24), base)
            self._w32(pointer + (24 if self.PTR == 4 else 32), size)
            self._wp(pointer + (28 if self.PTR == 4 else 40), base)
            self._store_text(pointer + head, name, wide)
            path = self.win32.program if base == self.base else f"{SYSTEM_DIR}\\{name}"
            self._store_text(pointer + head + 256 * (2 if wide else 1), path, wide)
        return self._walk(a[0], "module", first, [(self.base, self.size, self.filename), *self._loaded_modules()], fill)

    def api_Process32First(self, a):
        return self._process_entry(False, a, True)

    def api_Process32Next(self, a):
        return self._process_entry(False, a, False)

    def api_Process32FirstW(self, a):
        return self._process_entry(True, a, True)

    def api_Process32NextW(self, a):
        return self._process_entry(True, a, False)

    def api_Module32First(self, a):
        return self._module_entry(False, a, True)

    def api_Module32Next(self, a):
        return self._module_entry(False, a, False)

    def api_Module32FirstW(self, a):
        return self._module_entry(True, a, True)

    def api_Module32NextW(self, a):
        return self._module_entry(True, a, False)

    def _thread_entry(self, a, first):
        def fill(pid):
            self._w32(a[1] + 4, 0, THREAD_ID if pid == PROCESS_ID else pid + FIRST_THREAD, pid, 8, 0, 0)
        return self._walk(a[0], "thread", first, [(pid,) for pid, _, _ in self._processes() if pid], fill)

    def api_Thread32First(self, a):
        return self._thread_entry(a, True)

    def api_Thread32Next(self, a):
        return self._thread_entry(a, False)

    def api_EnumProcesses(self, a):
        found = [pid for pid, _, _ in self._processes()][:(a[1] & DWORD) // 4]
        self._w32(a[0], *found)
        self._w32(a[2], 4 * len(found))
        return 1

    api_K32EnumProcesses = api_EnumProcesses
