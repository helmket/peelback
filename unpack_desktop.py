"""The ordinary Windows PC that a sample finds around itself, shared by both emulators.

Loaders look for a sandbox before they decode anything: little memory, a small disk, few processes, a mouse
that never moves, a clock that disagrees with itself. The mixin below answers like a PC that somebody uses.
A host class provides guest memory (mu, _rp, _wp, _u32, _w32), _heap, _text, _store_text, _handle, _check,
_loaded_modules, _system_files, win32, objects and tsc.
"""

import fnmatch
from functools import lru_cache
from hashlib import sha256
import ipaddress
import ntpath
import re
import struct
import uuid

from unpack_callbacks import Callbacks
from unpack_cpu import CPU, CYCLES_PER_MS, PROCESSORS, REVISION
from unpack_start import split_command_line, Start
import unpack_win32io
from unpack_win32io import PROCESS_ID, SYSTEM_DIR, TEMP_DIR, THREAD_ID, USER_HOME, WINDOWS_DIR

DWORD = 0xFFFFFFFF
GB = 1 << 30

# The facts about the PC, each written once. Every function, registry key, file and table below is made from them,
# and unpack_wmi may read them, so that all sources tell a sample the same.
HOST, USER, WORKGROUP = "DESKTOP-7K4M9Q2", "Alex", "WORKGROUP"
INSTALLED_MEMORY = 16 * GB
MEMORY = 0x3FD5F1 * 4096  # What is left of the two modules after the hardware took its share.
MEMORY_MODULES = tuple({"slot": slot, "bank": bank, "size": 8 * GB, "speed": 3200, "maker": "Corsair",
                        "part": "CMK16GX4M2B3200C16", "serial": serial}
                       for slot, bank, serial in (("DIMM_A2", "BANK 1", "00000000"), ("DIMM_B2", "BANK 3", "00000001")))
BIOS = {"vendor": "American Megatrends Inc.", "version": "2801", "date": "07/14/2023", "oem": "ALASKA", "table": "A M I"}
BOARD = {"maker": "ASUSTeK COMPUTER INC.", "product": "PRIME Z390-A", "version": "Rev X.0x", "serial": "190654987302118"}
MACHINE = {"maker": "ASUS", "product": "System Product Name", "version": "System Version", "family": "To be filled by O.E.M.",
           "serial": "System Serial Number", "sku": "SKU", "uuid": "8c6b4f1e-2d9a-4b77-a3f0-049226d84c71"}
GPU = {"name": "NVIDIA GeForce RTX 2070", "maker": "NVIDIA", "vendor": 0x10DE, "device": 0x1F07, "subsystem": 0x86881043,
       "driver": "31.0.15.3623", "memory": 8 * GB, "bios": "Version 90.06.2E.40.9F"}
MONITOR = {"name": "DELL U2419H", "id": "DELA0EC", "width": 1920, "height": 1080, "hz": 60, "bits": 32}
DISK = {"model": "Samsung SSD 970 EVO 1TB", "serial": "S467NX0M118429K", "firmware": "2B2QEXE7", "size": 1000204886016,
        "enum": "SCSI\\Disk&Ven_NVMe&Prod_Samsung_SSD_970\\5&2a1f8c3b&0&000000"}
# The system volume, which shares the disk with the EFI, reserved and recovery partitions.
DISK_SIZE, DISK_FREE = 999271952384, 620244250624
VOLUME, VOLUME_GUID = 0x8E4A21C9, "{5a1f0c3e-7b2d-4e19-9c64-1d8a3f5b2e70}"
ADAPTER = {"name": "Ethernet", "description": "Intel(R) Ethernet Connection (7) I219-V", "mac": bytes.fromhex("049226d84c71"),
           "guid": "{4D1F8A2B-93C6-4E57-B0AD-2C7E61F9D834}", "address": "192.168.1.47", "mask": "255.255.255.0",
           "gateway": "192.168.1.1", "server": "192.168.1.1", "index": 12, "speed": 1000000000}
SCREEN = MONITOR["width"], MONITOR["height"]
MACHINE_SID = "S-1-5-21-1004336348-1177238915-682003330"
# Seconds since 1970. The emulators count their ticks from BOOTED, so the clock says that the PC started just before.
INSTALLED = 1692090000  # 2023-08-15
BOOTED = unpack_win32io.FILETIME_BASE // 10_000_000 - 11644473600
PRINTERS = (("Microsoft Print to PDF", "Microsoft Print To PDF", "PORTPROMPT:"),
            ("Microsoft XPS Document Writer", "Microsoft XPS Document Writer v4", "PORTPROMPT:"),
            ("HP LaserJet Pro M404-M405", "HP LaserJet Pro M404-M405 PCL 6", "USB001"))
# Installed programs: registry name, shown name, version, publisher, day, folder in Program Files, program.
SOFTWARE = (
    ("Google Chrome", "Google Chrome", "130.0.6723.117", "Google LLC", "20230815", "Google\\Chrome\\Application", "chrome.exe"),
    ("7-Zip", "7-Zip 23.01 (x64)", "23.01", "Igor Pavlov", "20230816", "7-Zip", "7zFM.exe"),
    ("VLC media player", "VLC media player", "3.0.20", "VideoLAN", "20230902", "VideoLAN\\VLC", "vlc.exe"),
    ("Mozilla Firefox 132.0 (x64 en-US)", "Mozilla Firefox (x64 en-US)", "132.0", "Mozilla", "20240110", "Mozilla Firefox",
     "firefox.exe"),
    ("Notepad++", "Notepad++ (64-bit x64)", "8.6.2", "Notepad++ Team", "20240204", "Notepad++", "notepad++.exe"),
    ("{90160000-008C-0000-1000-0000000FF1CE}", "Microsoft 365 Apps for enterprise - en-us", "16.0.17928.20156",
     "Microsoft Corporation", "20230820", "Microsoft Office\\root\\Office16", "WINWORD.EXE"),
    ("Steam", "Steam", "2.10.91.91", "Valve Corporation", "20231003", "Steam", "steam.exe"),
    ("Discord", "Discord", "1.0.9166", "Discord Inc.", "20231012", "Discord", "Discord.exe"),
    ("Spotify", "Spotify", "1.2.50.335", "Spotify AB", "20231012", "Spotify", "Spotify.exe"),
    ("OneDriveSetup.exe", "Microsoft OneDrive", "24.216.1027.0002", "Microsoft Corporation", "20240308",
     "Microsoft OneDrive", "OneDrive.exe"),
    ("Git_is1", "Git", "2.43.0", "The Git Development Community", "20240117", "Git\\cmd", "git.exe"),
    ("Python 3.12", "Python 3.12.1 (64-bit)", "3.12.1150.0", "Python Software Foundation", "20240219", "Python312",
     "python.exe"),
    ("Zoom", "Zoom Workplace", "6.2.6.49050", "Zoom Video Communications, Inc.", "20240411", "Zoom\\bin", "Zoom.exe"),
    ("Intel Graphics", "Intel(R) Chipset Device Software", "10.1.18", "Intel Corporation", "20230815", "Intel", "setup.exe"),
    ("NVIDIA Display", "NVIDIA Graphics Driver 536.23", "536.23", "NVIDIA Corporation", "20230815",
     "NVIDIA Corporation\\NVSMI", "nvidia-smi.exe"),
    ("Realtek HD Audio", "Realtek High Definition Audio Driver", "6.0.9235.1", "Realtek Semiconductor Corp.", "20230815",
     "Realtek\\Audio\\HDA", "RtkNGUI64.exe"),
    ("{9F4D-VCRT-X64}", "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33130", "14.38.33130.0",
     "Microsoft Corporation", "20230815", "Common Files", "vcredist.exe"),
    ("Adobe Acrobat", "Adobe Acrobat (64-bit)", "24.003.20180", "Adobe", "20231120", "Adobe\\Acrobat DC\\Acrobat",
     "Acrobat.exe"),
)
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
# Name, shown name, kind (k kernel, f file system, o own process, s shared), start type, running, and the program or driver.
SERVICE_TABLE = """
AudioSrv|Windows Audio|o|2|1|svchost.exe -k LocalServiceNetworkRestricted -p
BFE|Base Filtering Engine|s|2|1|svchost.exe -k LocalServiceNoNetworkFirewall -p
BITS|Background Intelligent Transfer Service|s|3|0|svchost.exe -k netsvcs -p
BrokerInfrastructure|Background Tasks Infrastructure Service|s|2|1|svchost.exe -k DcomLaunch -p
CryptSvc|Cryptographic Services|s|2|1|svchost.exe -k NetworkService -p
DcomLaunch|DCOM Server Process Launcher|s|2|1|svchost.exe -k DcomLaunch -p
Dhcp|DHCP Client|s|2|1|svchost.exe -k LocalServiceNetworkRestricted -p
DiagTrack|Connected User Experiences and Telemetry|o|2|1|svchost.exe -k utcsvc -p
Dnscache|DNS Client|s|2|1|svchost.exe -k NetworkService -p
EventLog|Windows Event Log|s|2|1|svchost.exe -k LocalServiceNetworkRestricted -p
EventSystem|COM+ Event System|s|2|1|svchost.exe -k LocalService -p
FontCache|Windows Font Cache Service|s|2|1|svchost.exe -k LocalService -p
LanmanServer|Server|s|2|1|svchost.exe -k netsvcs -p
LanmanWorkstation|Workstation|s|2|1|svchost.exe -k NetworkService -p
MpsSvc|Windows Defender Firewall|s|2|1|svchost.exe -k LocalServiceNoNetworkFirewall -p
NlaSvc|Network Location Awareness|s|2|1|svchost.exe -k NetworkService -p
NVDisplay.ContainerLocalSystem|NVIDIA Display Container LS|o|2|1|C:\\Program Files\\NVIDIA Corporation\\Display.NvContainer\\NVDisplay.Container.exe
PlugPlay|Plug and Play|s|3|1|svchost.exe -k DcomLaunch -p
Power|Power|s|2|1|svchost.exe -k DcomLaunch -p
ProfSvc|User Profile Service|s|2|1|svchost.exe -k netsvcs -p
RpcSs|Remote Procedure Call (RPC)|s|2|1|svchost.exe -k rpcss -p
SamSs|Security Accounts Manager|s|2|1|lsass.exe
Schedule|Task Scheduler|s|2|1|svchost.exe -k netsvcs -p
SecurityHealthService|Windows Security Service|o|3|1|SecurityHealthService.exe
SENS|System Event Notification Service|s|2|1|svchost.exe -k netsvcs -p
Spooler|Print Spooler|o|2|1|spoolsv.exe
SysMain|SysMain|s|2|1|svchost.exe -k LocalSystemNetworkRestricted -p
Themes|Themes|s|2|1|svchost.exe -k netsvcs -p
TrustedInstaller|Windows Modules Installer|o|3|0|C:\\Windows\\servicing\\TrustedInstaller.exe
UserManager|User Manager|s|2|1|svchost.exe -k netsvcs -p
VSS|Volume Shadow Copy|o|3|0|vssvc.exe
W32Time|Windows Time|s|3|1|svchost.exe -k LocalService
WdNisSvc|Microsoft Defender Antivirus Network Inspection Service|o|3|1|C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\NisSrv.exe
WinDefend|Microsoft Defender Antivirus Service|o|2|1|C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe
Winmgmt|Windows Management Instrumentation|s|2|1|svchost.exe -k netsvcs -p
wscsvc|Security Center|s|2|1|svchost.exe -k LocalServiceNetworkRestricted -p
WSearch|Windows Search|o|2|1|SearchIndexer.exe /Embedding
wuauserv|Windows Update|s|3|0|svchost.exe -k netsvcs -p
ACPI|Microsoft ACPI Driver|k|0|1|ACPI.sys
AFD|Ancillary Function Driver for Winsock|k|1|1|afd.sys
BasicDisplay|BasicDisplay|k|1|1|BasicDisplay.sys
CLFS|Common Log (CLFS)|k|0|1|CLFS.sys
disk|Disk Driver|k|0|1|disk.sys
e1dexpress|Intel(R) PRO/1000 PCI Express Network Connection Driver D|k|3|1|e1d68x64.sys
fltmgr|FltMgr|f|0|1|fltmgr.sys
HDAudBus|Microsoft UAA Bus Driver for High Definition Audio|k|3|1|HDAudBus.sys
HidUsb|Microsoft HID Class Driver|k|3|1|hidusb.sys
intelppm|Intel Processor Driver|k|3|1|intelppm.sys
IntcAzAudAddService|Service for Realtek HD Audio (WDM)|k|3|1|RTKVHD64.sys
kbdclass|Keyboard Class Driver|k|3|1|kbdclass.sys
kbdhid|Keyboard HID Driver|k|3|1|kbdhid.sys
MEIx64|Intel(R) Management Engine Interface|k|3|1|TeeDriverW10x64.sys
monitor|Microsoft Monitor Class Function Driver Service|k|3|1|monitor.sys
mouclass|Mouse Class Driver|k|3|1|mouclass.sys
mouhid|Mouse HID Driver|k|3|1|mouhid.sys
NDIS|NDIS System Driver|k|0|1|ndis.sys
Ntfs|Ntfs|f|0|1|Ntfs.sys
nvlddmkm|nvlddmkm|k|3|1|nvlddmkm.sys
partmgr|Partition driver|k|0|1|partmgr.sys
pci|PCI Bus Driver|k|0|1|pci.sys
stornvme|Microsoft Standard NVM Express Driver|k|0|1|stornvme.sys
Tcpip|TCP/IP Protocol Driver|k|0|1|tcpip.sys
usbccgp|Microsoft USB Generic Parent Driver|k|3|1|usbccgp.sys
usbhub|Microsoft USB Standard Hub Driver|k|3|1|usbhub.sys
USBSTOR|USB Mass Storage Driver|k|3|0|USBSTOR.SYS
USBXHCI|USB xHCI Compliant Host Controller|k|0|1|USBXHCI.SYS
volmgr|Volume Manager Driver|k|0|1|volmgr.sys
volsnap|Volume Shadow Copy driver|k|0|1|volsnap.sys
WdFilter|Microsoft Defender Antivirus Mini-Filter Driver|f|0|1|WdFilter.sys
"""
SERVICE_KINDS = {"k": 1, "f": 2, "o": 0x10, "s": 0x20}


def _services():
    for line in SERVICE_TABLE.split("\n"):
        if line:
            name, shown, kind, start, running, program = line.split("|")
            if kind in "kf":
                program = "System32\\drivers\\" + program
            elif ":" not in program:
                program = SYSTEM_DIR + "\\" + program
            yield {"name": name, "display": shown, "type": SERVICE_KINDS[kind], "start": int(start),
                   "running": running == "1", "program": program}


SERVICES_OF_THE_PC = tuple(_services())
ENVIRONMENT = {
    "ALLUSERSPROFILE": "C:\\ProgramData", "APPDATA": USER_HOME + "\\AppData\\Roaming", "COMPUTERNAME": HOST,
    "ComSpec": SYSTEM_DIR + "\\cmd.exe", "HOMEDRIVE": "C:", "HOMEPATH": USER_HOME[2:],
    "LOCALAPPDATA": USER_HOME + "\\AppData\\Local", "NUMBER_OF_PROCESSORS": str(PROCESSORS), "OS": "Windows_NT",
    "PATH": "C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem", "PROCESSOR_ARCHITECTURE": "AMD64",
    "PROCESSOR_IDENTIFIER": CPU["identifier"] + ", " + CPU["vendor"], "PROCESSOR_LEVEL": "6",
    "PROCESSOR_REVISION": f"{REVISION:04x}", "ProgramData": "C:\\ProgramData", "ProgramFiles": "C:\\Program Files",
    "PUBLIC": "C:\\Users\\Public", "SystemDrive": "C:", "SystemRoot": WINDOWS_DIR, "TEMP": TEMP_DIR, "TMP": TEMP_DIR,
    "CommonProgramFiles": "C:\\Program Files\\Common Files", "DriverData": SYSTEM_DIR + "\\Drivers\\DriverData",
    "LOGONSERVER": "\\\\" + HOST, "PATHEXT": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
    "ProgramFiles(x86)": "C:\\Program Files (x86)", "ProgramW6432": "C:\\Program Files", "SESSIONNAME": "Console",
    "OneDrive": USER_HOME + "\\OneDrive", "USERDOMAIN_ROAMINGPROFILE": HOST,
    "USERDOMAIN": HOST, "USERNAME": USER, "USERPROFILE": USER_HOME, "windir": WINDOWS_DIR,
}
WINDOWS_FILES = ("explorer.exe", "notepad.exe", "regedit.exe", "win.ini", "system.ini", "bfsvc.exe", "HelpPane.exe",
                 "hh.exe", "splwow64.exe", "write.exe", "WindowsUpdate.log")
SYSTEM_PROGRAMS = ("cmd.exe", "svchost.exe", "rundll32.exe", "regsvr32.exe", "notepad.exe", "calc.exe", "conhost.exe",
                   "taskhostw.exe", "dllhost.exe", "drivers\\etc\\hosts", "WindowsPowerShell\\v1.0\\powershell.exe",
                   # The tools that droppers and admin scripts start.
                   "wbem\\WMIC.exe", *(f"{name}.exe" for name in (
                       "at", "attrib", "auditpol", "bcdedit", "bitsadmin", "certutil", "cipher", "cmstp", "cscript", "curl",
                       "diskpart", "forfiles", "fsutil", "icacls", "mshta", "msiexec", "net", "net1", "netsh", "odbcconf", "pcalua",
                       "ping", "powercfg", "reg", "sc", "schtasks", "setx", "shutdown", "subst", "takeown", "taskkill", "tasklist",
                       "timeout", "vssadmin", "wevtutil", "whoami", "wscript")))
# Other files of the system folder. They are there to be found, not to be started.
SYSTEM_DATA = (
    "lsass.exe", "services.exe", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "spoolsv.exe", "taskmgr.exe",
    "SearchIndexer.exe", "SecurityHealthService.exe", "SecurityHealthSystray.exe", "vssvc.exe", "dwm.exe", "ctfmon.exe",
    "fontdrvhost.exe", "sihost.exe", "userinit.exe", "ntoskrnl.exe", "winload.exe", "winload.efi", "license.rtf",
    "drivers\\etc\\services", "drivers\\etc\\protocol", "drivers\\etc\\networks", "config\\SYSTEM", "config\\SOFTWARE",
    "config\\SAM")
DRIVER_FILES = tuple(sorted({
    *(service["program"].rsplit("\\", 1)[1] for service in SERVICES_OF_THE_PC if service["type"] < 0x10),
    "acpiex.sys", "bam.sys", "beep.sys", "bowser.sys", "cdrom.sys", "cng.sys", "CompositeBus.sys", "dfsc.sys", "dxgkrnl.sys",
    "dxgmms2.sys", "fileinfo.sys", "http.sys", "kbdhid.sys", "ks.sys", "ksecdd.sys", "luafv.sys", "mountmgr.sys",
    "mrxsmb.sys", "msfs.sys", "msisadrv.sys", "mup.sys", "netbios.sys", "netbt.sys", "npfs.sys", "nsiproxy.sys", "null.sys",
    "portcls.sys", "rdbss.sys", "srv2.sys", "storport.sys", "tdx.sys", "usbd.sys", "vdrvroot.sys", "vga.sys", "watchdog.sys",
    "Wdf01000.sys", "win32k.sys", "wmiacpi.sys", "ws2ifsl.sys"}))
FONTS = (
    ("Arial", "arial.ttf"), ("Arial Bold", "arialbd.ttf"), ("Bahnschrift", "bahnschrift.ttf"), ("Calibri", "calibri.ttf"),
    ("Calibri Bold", "calibrib.ttf"), ("Cambria", "cambria.ttc"), ("Candara", "candara.ttf"), ("Comic Sans MS", "comic.ttf"),
    ("Consolas", "consola.ttf"), ("Constantia", "constan.ttf"), ("Corbel", "corbel.ttf"), ("Courier New", "cour.ttf"),
    ("Ebrima", "ebrima.ttf"), ("Franklin Gothic Medium", "framd.ttf"), ("Gabriola", "gabriola.ttf"), ("Gadugi", "gadugi.ttf"),
    ("Georgia", "georgia.ttf"), ("Impact", "impact.ttf"), ("Lucida Console", "lucon.ttf"), ("Malgun Gothic", "malgun.ttf"),
    ("Marlett", "marlett.ttf"), ("Microsoft Sans Serif", "micross.ttf"), ("MS Gothic", "msgothic.ttc"),
    ("Palatino Linotype", "pala.ttf"), ("Segoe Print", "segoepr.ttf"), ("Segoe UI", "segoeui.ttf"),
    ("Segoe UI Bold", "segoeuib.ttf"), ("SimSun", "simsun.ttc"), ("Sylfaen", "sylfaen.ttf"), ("Symbol", "symbol.ttf"),
    ("Tahoma", "tahoma.ttf"), ("Times New Roman", "times.ttf"), ("Trebuchet MS", "trebuc.ttf"), ("Verdana", "verdana.ttf"),
    ("Webdings", "webdings.ttf"), ("Wingdings", "wingding.ttf"), ("Yu Gothic", "YuGothR.ttc"), ("Calibri Light", "calibril.ttf"))
# What the user keeps in the profile, newest last.
DOCUMENTS = (
    "Documents\\CV Alex.docx", "Documents\\Insurance.pdf", "Documents\\Recipes.docx", "Documents\\Budget 2023.xlsx",
    "Documents\\Lease agreement.pdf", "Documents\\Tax return 2023.pdf", "Documents\\Meeting notes.docx",
    "Documents\\Passwords old.txt", "Documents\\Holiday plan.docx", "Documents\\Car service.pdf", "Documents\\Reading list.txt",
    "Desktop\\Budget 2024.xlsx", "Desktop\\notes.txt", "Desktop\\Project plan.docx", "Desktop\\screenshot 2024-10-02.png",
    "Downloads\\ChromeSetup.exe", "Downloads\\invoice_1183.pdf", "Downloads\\7z2301-x64.exe", "Downloads\\vlc-3.0.20-win64.exe",
    "Downloads\\SteamSetup.exe", "Downloads\\DiscordSetup.exe", "Downloads\\boarding_pass.pdf", "Downloads\\photos.zip",
    "Downloads\\Zoom_Installer.exe", "Downloads\\bank_statement_sep.pdf", "Downloads\\driver_setup.msi",
    *(f"Pictures\\IMG_{number}.jpg" for number in range(2041, 2067)),
    *(f"Pictures\\Screenshots\\Screenshot ({number}).png" for number in range(1, 9)),
    *(f"Videos\\Captures\\clip{number}.mp4" for number in range(1, 4)),
    *(f"Music\\Track {number:02d}.mp3" for number in range(1, 13)))
RECENT_NAMES = (
    "Budget 2024.xlsx", "notes.txt", "CV Alex.docx", "Insurance.pdf", "Recipes.docx", "IMG_2041.jpg", "IMG_2042.jpg",
    "invoice_1183.pdf", "Project plan.docx", "Lease agreement.pdf", "boarding_pass.pdf", "Meeting notes.docx",
    "Holiday plan.docx", "Screenshot (4).png", "bank_statement_sep.pdf", "Downloads", "Documents", "Pictures", "This PC")
BROWSER = "AppData\\Local\\Google\\Chrome\\User Data\\"
USER_FILES = (
    *DOCUMENTS, "Desktop\\Google Chrome.lnk", "Desktop\\Steam.lnk", "Desktop\\Discord.lnk",
    *("AppData\\Roaming\\Microsoft\\Windows\\Recent\\" + name + ".lnk" for name in RECENT_NAMES),
    BROWSER + "Local State", BROWSER + "Default\\History", BROWSER + "Default\\Cookies", BROWSER + "Default\\Login Data",
    BROWSER + "Default\\Web Data", BROWSER + "Default\\Bookmarks", BROWSER + "Default\\Preferences",
    "AppData\\Roaming\\Mozilla\\Firefox\\profiles.ini", "AppData\\Roaming\\discord\\Local State",
    "AppData\\Roaming\\Spotify\\prefs", "AppData\\Local\\IconCache.db", "NTUSER.DAT")
PROGRAM_FILES = (
    *(f"C:\\Program Files\\{folder}\\{name}" for _, _, _, _, _, folder, program in SOFTWARE
      for name in (program, "uninstall.exe")),
    "C:\\Program Files\\Windows Defender\\MsMpEng.exe", "C:\\Program Files\\Windows NT\\Accessories\\wordpad.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe", "C:\\Users\\Public\\Desktop\\VLC media player.lnk")
PC_FILES = (*(f"{WINDOWS_DIR}\\{name}" for name in WINDOWS_FILES),
            *(f"{SYSTEM_DIR}\\{name}" for name in (*SYSTEM_PROGRAMS, *SYSTEM_DATA)),
            *(f"{SYSTEM_DIR}\\drivers\\{name}" for name in DRIVER_FILES),
            *(f"{WINDOWS_DIR}\\Fonts\\{file}" for _, file in FONTS),
            *(f"{USER_HOME}\\{name}" for name in USER_FILES), *PROGRAM_FILES)


def _folders(paths):
    found = {"C:\\Users\\Public\\Downloads", WINDOWS_DIR + "\\Prefetch"}
    for path in paths:
        folder = ntpath.dirname(path)
        while len(folder) > 3:
            found.add(folder)
            folder = ntpath.dirname(folder)
    return tuple(sorted(found))


PC_FOLDERS = _folders(PC_FILES)
_PC_PATHS = {path.casefold() for path in PC_FILES}


def file_time(path):
    """When a file or folder of the PC was last written: Windows before it was installed, the user's since then."""
    lower = path.casefold()
    spread = int.from_bytes(sha256(lower.encode("utf-8", "replace")).digest()[:4], "little")
    if lower.startswith(("c:\\windows", "c:\\program")):
        return _unix_filetime(INSTALLED - 60 * 86400 + spread % (59 * 86400))
    return _unix_filetime(INSTALLED + 3600 + spread % (BOOTED - INSTALLED - 2 * 86400))


def file_size(path):
    spread = int.from_bytes(sha256(path.casefold().encode("utf-8", "replace")).digest()[4:8], "little")
    return 4096 + spread % 0x60000


_PC_LISTING = {path.casefold(): (path, file_size(path)) for path in PC_FILES}


CLASSES = {"DiskDrive": "{4d36e967-e325-11ce-bfc1-08002be10318}", "Display": "{4d36e968-e325-11ce-bfc1-08002be10318}",
           "Net": "{4d36e972-e325-11ce-bfc1-08002be10318}", "Mouse": "{4d36e96f-e325-11ce-bfc1-08002be10318}",
           "Keyboard": "{4d36e96b-e325-11ce-bfc1-08002be10318}", "Monitor": "{4d36e96e-e325-11ce-bfc1-08002be10318}",
           "MEDIA": "{4d36e96c-e325-11ce-bfc1-08002be10318}", "USB": "{36fc9e60-c465-11cf-8056-444553540000}",
           "Processor": "{50127dc3-0f36-415e-a6cc-4cb3be910b65}", "System": "{4d36e97d-e325-11ce-bfc1-08002be10318}",
           "SCSIAdapter": "{4d36e97b-e325-11ce-bfc1-08002be10318}", "HIDClass": "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}",
           "AudioEndpoint": "{c166523c-fe0c-4a94-a586-f1a80cfbbf3e}", "Printer": "{4d36e979-e325-11ce-bfc1-08002be10318}"}


def _pci(vendor, device, subsystem=0x86941043, revision=0x0A):
    return f"PCI\\VEN_{vendor:04X}&DEV_{device:04X}&SUBSYS_{subsystem:08X}&REV_{revision:02X}"


# Plug and play devices: instance path, class, description, maker, driver service.
DEVICES = (
    (_pci(0x8086, 0x3E30) + "\\3&11583659&0&00", "System", "8th Gen Intel Core Processor Host Bridge/DRAM Registers", "Intel", ""),
    (_pci(0x8086, 0xA305) + "\\3&11583659&0&F8", "System", "Intel(R) Z390 Chipset LPC/eSPI Controller", "Intel", "msisadrv"),
    (_pci(0x8086, 0xA36D) + "\\3&11583659&0&A0", "USB", "Intel(R) USB 3.1 eXtensible Host Controller - 1.10", "Intel",
     "USBXHCI"),
    (_pci(0x8086, 0xA360) + "\\3&11583659&0&B0", "System", "Intel(R) Management Engine Interface", "Intel", "MEIx64"),
    (_pci(0x8086, 0xA348) + "\\3&11583659&0&FB", "MEDIA", "Intel(R) High Definition Audio", "Microsoft", "HDAudBus"),
    (_pci(0x8086, 0x15BC) + "\\3&11583659&0&FE", "Net", ADAPTER["description"], "Intel", "e1dexpress"),
    (_pci(GPU["vendor"], GPU["device"], GPU["subsystem"], 0xA1) + "\\4&2283f625&0&0008", "Display", GPU["name"], GPU["maker"],
     "nvlddmkm"),
    (_pci(0x144D, 0xA808, 0xA801144D, 0x00) + "\\4&1a2b3c4d&0&00E8", "SCSIAdapter", "Standard NVM Express Controller",
     "Samsung", "stornvme"),
    (DISK["enum"], "DiskDrive", DISK["model"], "(Standard disk drives)", "disk"),
    (f"DISPLAY\\{MONITOR['id']}\\5&1a2b3c4d&0&UID4352", "Monitor", "Generic PnP Monitor", "Dell Inc.", "monitor"),
    ("USB\\ROOT_HUB30\\4&2f8c1a7b&0&0", "USB", "USB Root Hub (USB 3.0)", "(Standard USB HUBs)", "usbhub"),
    ("USB\\VID_046D&PID_C52B\\5&2c3d4e5f&0&3", "USB", "USB Composite Device", "Logitech", "usbccgp"),
    ("USB\\VID_046D&PID_C31C\\5&2c3d4e5f&0&4", "USB", "USB Composite Device", "Logitech", "usbccgp"),
    ("HID\\VID_046D&PID_C52B&MI_01&Col01\\7&1b2c3d4e&0&0000", "Mouse", "HID-compliant mouse", "Microsoft", "mouhid"),
    ("HID\\VID_046D&PID_C31C&MI_00\\7&2c3d4e5f&0&0000", "Keyboard", "HID Keyboard Device", "Logitech", "kbdhid"),
    ("HDAUDIO\\FUNC_01&VEN_10EC&DEV_0887&SUBSYS_10438694\\4&1c2d3e4f&0&0001", "MEDIA", "Realtek High Definition Audio",
     "Realtek", "IntcAzAudAddService"),
    *((f"ACPI\\GenuineIntel_-_Intel64_Family_6_Model_158_-_{CPU['brand'].replace(' ', '_')}\\_{index}", "Processor",
       CPU["brand"], "Intel", "intelppm") for index in range(CPU["threads"])),
    ("ACPI\\PNP0C0C\\aa", "System", "ACPI Power Button", "(Standard system devices)", ""),
    ("ACPI\\PNP0C14\\MXM2_0", "System", "Microsoft Windows Management Interface for ACPI", "Microsoft", "WmiAcpi"),
    ("USBSTOR\\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\\4C530001230908117455&0", "DiskDrive", "SanDisk Ultra USB Device",
     "(Standard disk drives)", "disk"),
)


def _device_values(instance, kind, text, maker, service):
    """The values that Windows keeps under Enum for a device."""
    hardware = instance.rsplit("\\", 1)[0]
    if hardware.startswith("SCSI"):
        hardware = f"SCSI\\DiskNVMe____Samsung_SSD_970_EVO_1TB"
    values = {"DeviceDesc": text, "HardwareID": [hardware], "Class": kind, "ClassGUID": CLASSES[kind], "Mfg": maker,
              "Driver": CLASSES[kind] + "\\0000", "ConfigFlags": 0}
    if service:
        values["Service"] = service
    if kind in ("DiskDrive", "Net", "Display", "Processor", "Monitor"):
        values["FriendlyName"] = text
    return values


def _unix_filetime(seconds):
    return (seconds + 11644473600) * 10_000_000


def _registry_source():
    """Every key of the PC with its values, written with the capitals that enumeration gives back."""
    keys, hardware, machine, control = {}, "HARDWARE\\DESCRIPTION\\System", "SOFTWARE\\Microsoft", "SYSTEM\\CurrentControlSet"
    version, windows = machine + "\\Windows NT\\CurrentVersion", machine + "\\Windows\\CurrentVersion"
    explorer = windows + "\\Explorer"
    keys[hardware] = {
        "SystemBiosVersion": ["ALASKA - 1072009", BIOS["version"], "American Megatrends - 5000E"],
        "VideoBiosVersion": [GPU["bios"]], "SystemBiosDate": BIOS["date"][:6] + BIOS["date"][-2:], "Identifier": "AT/AT COMPATIBLE"}
    for index in range(CPU["threads"]):
        keys[f"{hardware}\\CentralProcessor\\{index}"] = {
            "ProcessorNameString": CPU["brand"], "VendorIdentifier": CPU["vendor"], "Identifier": CPU["identifier"],
            "~MHz": CPU["mhz"], "FeatureSet": 0x3D3B3FFF}
    keys[hardware + "\\BIOS"] = {
        "BIOSVendor": BIOS["vendor"], "BIOSVersion": BIOS["version"], "BIOSReleaseDate": BIOS["date"],
        "SystemManufacturer": MACHINE["maker"], "SystemProductName": MACHINE["product"], "SystemVersion": MACHINE["version"],
        "SystemFamily": MACHINE["family"], "SystemSKU": MACHINE["sku"], "BaseBoardManufacturer": BOARD["maker"],
        "BaseBoardProduct": BOARD["product"], "BaseBoardVersion": BOARD["version"]}
    for table in ("DSDT", "FADT", "RSDT"):
        keys[f"HARDWARE\\ACPI\\{table}\\{BIOS['oem']}\\A_M_I_\\01072009"] = {}
    keys["HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0"] = {
        "Identifier": "NVMe    " + DISK["model"][:16], "Type": "DiskPeripheral", "SerialNumber": DISK["serial"],
        "DeviceIdentifierPage": b""}
    keys["HARDWARE\\DEVICEMAP\\SERIALCOMM"] = {"\\Device\\Serial0": "COM1"}
    keys[version] = {
        "ProductName": "Windows 10 Pro", "CurrentBuild": "19045", "CurrentBuildNumber": "19045", "CurrentVersion": "6.3",
        "CurrentMajorVersionNumber": 10, "CurrentMinorVersionNumber": 0, "DisplayVersion": "22H2", "ReleaseId": "2009",
        "EditionID": "Professional", "InstallationType": "Client", "UBR": 5011, "SystemRoot": WINDOWS_DIR,
        "BuildLab": "19041.vb_release.191206-1406", "BuildLabEx": "19041.1.amd64fre.vb_release.191206-1406",
        "InstallDate": INSTALLED, "InstallTime": (11, _unix_filetime(INSTALLED)), "ProductId": "00330-80000-00000-AA423",
        "RegisteredOwner": USER, "RegisteredOrganization": "", "PathName": WINDOWS_DIR}
    keys[version + "\\Winlogon"] = {"Shell": "explorer.exe", "Userinit": SYSTEM_DIR + "\\userinit.exe,",
                                    "LastUsedUsername": USER}
    sid = MACHINE_SID + "-1001"
    keys[f"{version}\\ProfileList\\{sid}"] = {"ProfileImagePath": (2, USER_HOME), "Flags": 0, "State": 0}
    keys[machine + "\\Cryptography"] = {"MachineGuid": "7e9a4c12-3b5d-4f8a-9c21-6e8b0d4f2a19"}
    keys[machine + "\\SQMClient"] = {"MachineId": "{2B6E4A91-8C3F-4D17-9A52-7F1C0E3B5D48}"}
    keys[windows] = {"ProgramFilesDir": "C:\\Program Files", "ProgramFilesDir (x86)": "C:\\Program Files (x86)",
                     "ProgramW6432Dir": "C:\\Program Files", "CommonFilesDir": "C:\\Program Files\\Common Files",
                     "DevicePath": (2, "%SystemRoot%\\inf"), "ProgramFilesPath": (2, "%ProgramFiles%")}
    for name in ("Run", "RunOnce", "Policies\\Explorer\\Run"):
        keys[f"{windows}\\{name}"] = {}
    keys[windows + "\\Run"] = {"SecurityHealth": (2, "%windir%\\system32\\SecurityHealthSystray.exe"),
                               "OneDrive": f'"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe" /background'}
    keys[windows + "\\Policies\\System"] = {"EnableLUA": 1, "ConsentPromptBehaviorAdmin": 5, "PromptOnSecureDesktop": 1}
    keys[explorer + "\\Advanced"] = {"Hidden": 2, "HideFileExt": 1, "ShowSuperHidden": 0}
    keys[explorer + "\\Shell Folders"] = keys[explorer + "\\User Shell Folders"] = {
        name: USER_HOME + "\\" + folder for name, folder in (
            ("Desktop", "Desktop"), ("Personal", "Documents"), ("AppData", "AppData\\Roaming"),
            ("Local AppData", "AppData\\Local"), ("My Pictures", "Pictures"), ("My Music", "Music"), ("My Video", "Videos"),
            ("Startup", "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"), ("Recent", "AppData\\Roaming"
             "\\Microsoft\\Windows\\Recent"), ("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"))}
    recent = [name for name in RECENT_NAMES]
    keys[explorer + "\\RecentDocs"] = {
        **{str(index): (name + "\0").encode("utf-16le") + bytes(2) for index, name in enumerate(recent)},
        "MRUListEx": b"".join(struct.pack("<I", index) for index in range(len(recent))) + b"\xff" * 4}
    for index, ending in enumerate(("docx", "pdf", "jpg", "txt", "xlsx")):
        keys[f"{explorer}\\RecentDocs\\.{ending}"] = {"0": (ending + "\0").encode("utf-16le"), "MRUListEx": bytes(4) + b"\xff" * 4}
    keys[explorer + "\\RunMRU"] = {"a": "cmd\\1", "b": "notepad\\1", "c": "%temp%\\1", "MRUList": "cba"}
    keys[explorer + "\\TypedPaths"] = {"url1": USER_HOME + "\\Downloads", "url2": USER_HOME + "\\Documents"}
    keys["SOFTWARE\\Microsoft\\Internet Explorer\\TypedURLs"] = {
        f"url{index}": url for index, url in enumerate((
            "https://www.google.com/", "https://www.youtube.com/", "https://outlook.live.com/", "https://www.amazon.com/",
            "https://github.com/"), 1)}
    keys["SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"] = {
        f"C:\\Program Files\\{folder}\\{program}.FriendlyAppName": shown
        for _, shown, _, _, _, folder, program in SOFTWARE}
    for name, shown, number, publisher, day, folder, program in SOFTWARE:
        target = "C:\\Program Files\\" + folder
        keys[f"{windows}\\Uninstall\\{name}"] = {
            "DisplayName": shown, "DisplayVersion": number, "Publisher": publisher, "InstallDate": day,
            "InstallLocation": target, "UninstallString": f'"{target}\\uninstall.exe"', "EstimatedSize": 40000 + 977 * len(shown)}
        keys.setdefault(f"{windows}\\App Paths\\{program}", {"": f"{target}\\{program}", "Path": target})
    for key in ("exefile\\shell\\open\\command", "comfile\\shell\\open\\command", "batfile\\shell\\open\\command"):
        keys["SOFTWARE\\Classes\\" + key] = {}
    keys["SOFTWARE\\Classes\\http\\shell\\open\\command"] = {"": '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" "%1"'}
    keys["SOFTWARE\\Policies\\Microsoft\\Windows Defender"] = {}
    keys["SOFTWARE\\Microsoft\\Windows Defender"] = {"ProductStatus": 0, "DisableAntiSpyware": 0}
    for name, driver, port in PRINTERS:
        keys[f"{control}\\Control\\Print\\Printers\\{name}"] = {"Name": name, "Printer Driver": driver, "Port": port}
    keys[version + "\\Windows"] = {"Device": "Microsoft Print to PDF,winspool,Ne00:"}
    keys[version + "\\Fonts"] = {f"{name} (TrueType)": file for name, file in FONTS}
    keys[control + "\\Services\\Disk\\Enum"] = {"0": DISK["enum"], "Count": 1, "NextInstance": 1}
    for service in SERVICES_OF_THE_PC:
        values = {"Type": service["type"], "Start": service["start"], "ErrorControl": 1, "DisplayName": service["display"],
                  "ImagePath": (2, service["program"])}
        keys.setdefault(f"{control}\\Services\\{service['name']}", {}).update(values)
    keys[control + "\\Services\\Tcpip\\Parameters"] = {"Hostname": HOST, "NV Hostname": HOST, "Domain": "",
                                                      "DataBasePath": (2, "%SystemRoot%\\System32\\drivers\\etc")}
    keys[f"{control}\\Services\\Tcpip\\Parameters\\Interfaces\\{ADAPTER['guid']}"] = {
        "EnableDHCP": 1, "DhcpIPAddress": ADAPTER["address"], "DhcpSubnetMask": ADAPTER["mask"],
        "DhcpDefaultGateway": [ADAPTER["gateway"]], "DhcpNameServer": ADAPTER["server"], "DhcpServer": ADAPTER["server"]}
    for instance, *about in DEVICES:
        keys[f"{control}\\Enum\\{instance}"] = _device_values(instance, *about)
    for name in ("ComputerName", "ActiveComputerName"):
        keys[f"{control}\\Control\\ComputerName\\{name}"] = {"ComputerName": HOST}
    keys[control + "\\Control\\SystemInformation"] = {
        "SystemManufacturer": MACHINE["maker"], "SystemProductName": MACHINE["product"], "BIOSVersion": BIOS["version"],
        "BIOSReleaseDate": BIOS["date"], "ComputerHardwareId": "{" + MACHINE["uuid"] + "}"}
    keys[control + "\\Control\\TimeZoneInformation"] = {
        "TimeZoneKeyName": "GMT Standard Time", "Bias": 0, "DaylightBias": DWORD - 59, "ActiveTimeBias": 0}
    keys[control + "\\Control\\Class\\" + CLASSES["Display"] + "\\0000"] = {
        "DriverDesc": GPU["name"], "ProviderName": "NVIDIA", "DriverVersion": GPU["driver"],
        "HardwareInformation.AdapterString": GPU["name"], "HardwareInformation.qwMemorySize": (11, GPU["memory"])}
    keys[control + "\\Control\\Class\\" + CLASSES["Net"] + "\\0000"] = {
        "DriverDesc": ADAPTER["description"], "NetCfgInstanceId": ADAPTER["guid"]}
    keys[control + "\\Control\\Session Manager\\Environment"] = {
        name: (2, value) for name, value in ENVIRONMENT.items() if name in (
            "ComSpec", "NUMBER_OF_PROCESSORS", "OS", "PATH", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
            "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "windir")}
    keys["Environment"] = {name: (2, "%USERPROFILE%\\AppData\\Local\\Temp") for name in ("TEMP", "TMP")}
    keys["Control Panel\\Desktop"] = {"Wallpaper": WINDOWS_DIR + "\\web\\wallpaper\\Windows\\img0.jpg", "ScreenSaveActive": "1"}
    keys["Control Panel\\International"] = {"LocaleName": "en-US", "sCountry": "United States", "iCountry": "1"}
    keys["SYSTEM\\MountedDevices"] = {
        "\\DosDevices\\C:": b"DMIO:ID:" + bytes.fromhex("5a1f0c3e7b2d4e199c641d8a3f5b2e70"),
        "\\??\\Volume" + VOLUME_GUID: b"DMIO:ID:" + bytes.fromhex("5a1f0c3e7b2d4e199c641d8a3f5b2e70"),
        "\\??\\Volume{0c2b7d19-88f4-11ee-9b7a-049226d84c71}": "_??_USBSTOR#Disk&Ven_SanDisk&Prod_Ultra".encode("utf-16le")}
    for index, name in enumerate(("Network", "Home-5G"), 1):
        keys[f"{version}\\NetworkList\\Profiles\\{{6E1D0A4{index}-2B7C-4A35-9F10-8C5D3E7A1B2{index}}}"] = {
            "ProfileName": name, "Category": 1, "Managed": 0}
    return keys


def _registry():
    """The keys as the emulator looks them up, and how their names are written."""
    keys, names = {}, {}
    for path, values in _registry_source().items():
        parts = path.split("\\")
        for end in range(1, len(parts) + 1):
            names["\\".join(parts[:end]).lower()] = parts[end - 1]
        found = keys.setdefault(path.lower(), {})
        for name, value in values.items():
            kind = {str: 1, int: 4, list: 7, bytes: 3, tuple: 0}[type(value)]
            if not kind:
                kind, value = value
            names[path.lower(), name.lower()] = name
            found[name.lower()] = kind, value
    return keys, names


REGISTRY, REGISTRY_NAMES = _registry()
ROOTS = {0x80000000: "HKCR", 0x80000001: "HKCU", 0x80000002: "HKLM", 0x80000003: "HKU", 0x80000005: "HKCC"}
REDIRECTED = re.compile(r"(?:(?<=^software)|(?<=^software\\classes))\\wow6432node(?=\\|$)|\bcontrolset001\b")
ROOT_NAMES = re.compile(r"^(?:registry\\(?:machine|user\\[^\\]+)|hklm|hkcu|hkcr|hku|hkcc|hkey_\w+)(?:\\|$)")
MAX_VALUES = 64
RSMB, ACPI, FIRM = (int.from_bytes(name, "big") for name in (b"RSMB", b"ACPI", b"FIRM"))
# Where the members of IP_ADAPTER_ADDRESSES stand, by the size of a pointer.
ADAPTER_OFFSETS = {8: {"size": 448, "length": 0, "name": 16, "unicast": 24, "dns": 48, "suffix": 56, "mac": 80, "speed": 184,
                       "gateway": 208},
                   4: {"size": 376, "length": 0, "name": 12, "unicast": 16, "dns": 28, "suffix": 32, "mac": 44, "speed": 144,
                       "gateway": 164}}


def _make_sid(authority, *parts):
    return struct.pack(f"<BB6s{len(parts)}I", 1, len(parts), bytes((0, 0, 0, 0, 0, authority)), *parts)


MACHINE_SID_BYTES = _make_sid(5, *map(int, MACHINE_SID.split("-")[3:]))
USER_SID = _make_sid(5, *map(int, MACHINE_SID.split("-")[3:]), 1001)
EVERYONE, ADMINISTRATORS, USERS = _make_sid(1, 0), _make_sid(5, 32, 544), _make_sid(5, 32, 545)
GROUP_SIDS = (EVERYONE, ADMINISTRATORS, USERS, _make_sid(5, 4), _make_sid(5, 11))
HIGH_INTEGRITY = _make_sid(16, 0x3000)


def _record(pointer_size, fmt, *values):
    """A C structure with its natural alignment. P is a pointer, a count repeats a number or gives the length of s."""
    out, left, widest = bytearray(), list(values), 1
    for count, code in re.findall(r"(\d*)([BHIiQPs])", fmt):
        if code == "s":
            align, data = 1, left.pop(0)[:int(count)].ljust(int(count), b"\0")
        else:
            code = ("I" if pointer_size == 4 else "Q") if code == "P" else code
            number, align = int(count or 1), struct.calcsize("<" + code)
            data, left = struct.pack(f"<{number}{code}", *left[:number]), left[number:]
        out += bytes(-len(out) % align) + data
        widest = max(widest, align)
    return bytes(out + bytes(-len(out) % widest))


def _smbios():
    """The SMBIOS tables of the board, as RawSMBIOSData."""
    tables = []

    def add(kind, fmt="", *values, strings=()):
        data = struct.pack("<" + fmt, *values)
        text = "".join(item + "\0" for item in strings).encode() + (b"\0" if strings else b"\0\0")
        tables.append(struct.pack("<BBH", kind, 4 + len(data), len(tables)) + data + text)
        return len(tables) - 1

    add(0, "BBHBBQBBBBBBH", 1, 2, 0xF000, 3, 0xFF, 0x7FCBDE90, 3, 0x0D, 5, 13, 0xFF, 0xFF, 16,
        strings=(BIOS["vendor"], BIOS["version"], BIOS["date"]))
    add(1, "4B16sBBB", 1, 2, 3, 4, uuid.UUID(MACHINE["uuid"]).bytes_le, 6, 5, 6,
        strings=(MACHINE["maker"], MACHINE["product"], MACHINE["version"], MACHINE["serial"], MACHINE["sku"], MACHINE["family"]))
    add(2, "5BBBHBB", 1, 2, 3, 4, 5, 9, 6, 3, 10, 0,
        strings=(BOARD["maker"], BOARD["product"], BOARD["version"], BOARD["serial"], "Default string", "Default string"))
    add(3, "5B4BIBBBBB", 1, 3, 2, 3, 4, 3, 3, 3, 3, 0, 0, 1, 0, 0, 5,
        strings=("Default string",) * 5)
    caches = [len(tables) + 1 + index for index in range(3)]
    add(4, "4BQBBHHHBB3H3B3BHHHHH", 1, 3, 0xC6, 2, int(CPU["id"], 16), 3, 0x8A, 100, CPU["mhz"], CPU["mhz"], 0x41, 0x32,
        *caches, 4, 5, 6, CPU["cores"], CPU["cores"], CPU["threads"], 0x00FC, 0xC6, CPU["cores"], CPU["cores"], CPU["threads"],
        strings=(CPU["socket"], "Intel(R) Corporation", CPU["brand"], "To Be Filled By O.E.M.", "To Be Filled By O.E.M.",
                 "To Be Filled By O.E.M."))
    for name, config, size, kind, ways in (("L1 Cache", 0x180, 128, 5, 7), ("L2 Cache", 0x181, 512, 5, 5),
                                           ("L3 Cache", 0x182, 4096, 5, 7)):
        add(7, "BHHHHHBBBBII", 1, config, size, size, 0x20, 0x20, 0, 5, kind, ways, size, size, strings=(name,))
    for index, (port, kind) in enumerate((("PS2", 14), ("HDMI1", 28), ("DP", 28), ("USB1", 16), ("USB2", 16), ("USB3", 16),
                                          ("USB4", 16), ("USB5", 16), ("LAN", 31), ("Line In", 29), ("Line Out", 29),
                                          ("Mic In", 29), ("SPDIF", 29), ("SATA1", 32), ("SATA2", 32), ("SATA3", 32))):
        add(8, "BBBBB", 1, 0, 2, 0, kind, strings=(port, port))
    for index, slot in enumerate(("PCIEX16_1", "PCIEX1_1", "PCIEX1_2", "PCIEX16_2", "PCIEX1_3", "PCIEX16_3")):
        add(9, "BBBBBHBBHBB", 1, 0xB6, 8, 3 if index else 4, 3, index + 1, 4, 1, 0, 0, index << 3, strings=(slot,))
    add(11, "B", 1, strings=("Default string",))
    add(12, "B", 1, strings=("Default string",))
    add(13, "BB15sB", 1, 0, bytes(15), 1, strings=("en|US|iso8859-1",))
    array = add(16, "BBBIHHQ", 3, 3, 3, 64 << 20, 0xFFFE, 4, 0)
    filled = {item["slot"]: item for item in MEMORY_MODULES}
    devices = []
    for slot, bank in (("DIMM_A1", "BANK 0"), ("DIMM_A2", "BANK 1"), ("DIMM_B1", "BANK 2"), ("DIMM_B2", "BANK 3")):
        item = filled.get(slot)
        texts = (slot, bank) + ((item["maker"], item["serial"], "9876543210", item["part"]) if item else ())
        devices.append(add(17, "HHHHHBBBBBHHBBBBBIHHHH", array, 0xFFFE, 64 if item else 0, 64 if item else 0,
                           item["size"] >> 20 if item else 0, 9, 0, 1, 2, 0x1A if item else 2, 0x80 if item else 0,
                           item["speed"] if item else 0, *((3, 4, 5, 6) if item else (0, 0, 0, 0)), 1 if item else 0, 0,
                           item["speed"] if item else 0, *(1200, 1200, 1200) if item else (0, 0, 0), strings=texts))
    mapped = add(19, "IIHBQQ", 0, INSTALLED_MEMORY // 1024 - 1, array, 2, 0, 0)
    for device in (devices[1], devices[3]):
        add(20, "IIHHBBBQQ", 0, INSTALLED_MEMORY // 1024 - 1, device, mapped, 0xFF, 0xFF, 0xFF, 0, 0)
    probe = add(28, "BBHHHHHIH", 1, 0x67, 1000, 0, 10, 10, 10, 0, 0x8000, strings=("CPU Temperature",))
    add(26, "BBHHHHHIH", 1, 0x67, 2000, 0, 10, 10, 10, 0, 1200, strings=("CPU Voltage",))
    for name in ("CPU Fan", "Chassis Fan"):
        add(27, "HBBIHB", probe, 0x67, 1, 0, 1200, 1, strings=(name,))
    add(29, "BBHHHHHIH", 1, 0x67, 100, 0, 10, 10, 10, 0, 0x8000, strings=("CPU Current",))
    add(32, "6sB", bytes(6), 0)
    for name, kind, bus, function in (("Onboard - Video", 0x83, 0, 0x10), ("Onboard - Ethernet", 0x85, 0, 0xFE),
                                      ("Onboard - Sound", 0x87, 0, 0xFB), ("Onboard - SATA", 0x89, 0, 0xB8)):
        add(41, "BBBHBB", 1, kind, 1, 0, bus, function, strings=(name,))
    add(127)
    data = b"".join(tables)
    return struct.pack("<BBBBI", 0, 3, 2, 0, len(data)) + data


def _acpi_table(signature, revision, body):
    table = bytearray(struct.pack("<4sIBB6s8sI4sI", signature, 36 + len(body), revision, 0, BIOS["oem"].encode(),
                                  BIOS["table"].encode().ljust(8), 0x01072009, b"AMI ", 0x00010013) + body)
    table[9] = -sum(table) & 0xFF
    return bytes(table)


def _acpi_tables():
    def device(name, hid):
        data = name + b"\x08_HID\x0d" + hid + b"\0"
        return b"\x5b\x82" + bytes((len(data) + 1,)) + data

    buses = (b"PNP0A08", b"PNP0000", b"PNP0100", b"PNP0103", b"PNP0200", b"PNP0303", b"PNP0501", b"PNP0800", b"PNP0B00",
             b"PNP0C02", b"PNP0C04", b"PNP0C09", b"PNP0C0B", b"PNP0C0C", b"PNP0C0E", b"PNP0C0F", b"PNP0C14", b"PNP0D80",
             b"ACPI0007", b"INT3F0D")
    aml = b"".join(device(b"D%03d" % index, hid) for index, hid in enumerate(buses * 8))
    fadt = struct.pack("<IIBB", 0x6FF00000, 0x6FF10000, 0, 1).ljust(240, b"\0")  # Byte 45: a desktop PC.
    madt = struct.pack("<II", 0xFEE00000, 1) + b"".join(struct.pack("<BBBBI", 0, 8, index, index, 1)
                                                         for index in range(CPU["threads"]))
    madt += struct.pack("<BBBBII", 1, 12, 2, 0, 0xFEC00000, 0) + struct.pack("<BBBBIH", 2, 10, 0, 0, 2, 0)
    tables = ((b"FACP", 6, fadt), (b"APIC", 4, madt), (b"HPET", 1, struct.pack("<IBBHQBHB", 0x8086A201, 0, 64, 0,
                                                                              0xFED00000, 0, 14318, 0)),
              (b"MCFG", 1, bytes(8) + struct.pack("<QHBBI", 0xE0000000, 0, 0, 0xFF, 0)),
              (b"SSDT", 2, b"\x10\x49\x04\\_PR_" + aml[:512]), (b"WSMT", 1, struct.pack("<I", 7)),
              (b"BGRT", 1, struct.pack("<HBBQII", 1, 1, 0, 0x6FE00000, 800, 300)), (b"DSDT", 2, aml))
    return {signature: _acpi_table(signature, revision, body) for signature, revision, body in tables}


@lru_cache(maxsize=1)
def _firmware():
    rom = bytearray(0x10000)
    text = f"{BIOS['vendor']}\0{BIOS['version']}\0{BIOS['date']}\0{BOARD['maker']}\0{BOARD['product']}\0".encode()
    rom[0x40:0x40 + len(text)] = text
    acpi = {int.from_bytes(name, "little"): table for name, table in _acpi_tables().items()}
    return {RSMB: {0: _smbios()}, ACPI: acpi, FIRM: {0xC0000: bytes(rom), 0xE0000: bytes(rom)}}


def firmware_tables(provider):
    """The table numbers that EnumSystemFirmwareTables gives for a provider, or None. DSDT is reached through FADT."""
    tables = _firmware().get(provider)
    return None if tables is None else [name for name in tables if name != int.from_bytes(b"DSDT", "little")]


def firmware_table(provider, name):
    tables = _firmware().get(provider, {})
    return tables.get(0 if provider == RSMB else name)


def _disk_reply(code, query):
    """What the system disk answers to DeviceIoControl, or None for a request that it does not know."""
    geometry = struct.pack("<QIIII", DISK["size"] // (255 * 63 * 512), 12, 255, 63, 512)
    if code == 0x2D1400:  # IOCTL_STORAGE_QUERY_PROPERTY
        if query == 7:  # An SSD has no seek penalty.
            return struct.pack("<IIB3x", 12, 12, 0)
        if query:
            return None
        texts = [DISK["model"], DISK["firmware"], DISK["serial"]]
        offsets, block = [], bytearray()
        for text in texts:
            offsets.append(40 + len(block))
            block += text.encode() + b"\0"
        return struct.pack("<IIBBBBIIIIII4x", 40, 40 + len(block), 0, 0, 0, 1, 0, *offsets, 17, 0) + block
    return {0x70000: geometry, 0x700A0: geometry + struct.pack("<Q", DISK["size"]),
            0x7405C: struct.pack("<Q", DISK["size"]), 0x2D1080: struct.pack("<III", 7, 0, 3),
            0x560000: struct.pack("<IxxxxIxxxxQQ", 1, 0, 122683392, DISK_SIZE)}.get(code)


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
        self.key_leaves = {}  # How the names that the program wrote are spelled.
        self.registry_written = []
        self._init_callbacks()
        self.atoms = {}
        self._add_services()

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

    # Blocks of information, whose text stands behind the fixed part

    def _records(self, buffer, fmt, rows, wide, encode=None):
        """An array of C structures with their text. A str becomes a pointer to it, None a null pointer."""
        size = len(_record(self.PTR, fmt, *(b"" if isinstance(value, bytes) else 0 for value in rows[0]))) if rows else 0
        text, packed, start = bytearray(), bytearray(), size * len(rows)
        for row in rows:
            values = []
            for value in row:
                if isinstance(value, str):
                    values.append(buffer + start + len(text))
                    text += (value + "\0").encode("utf-16le" if wide else "cp1252", "replace")
                elif isinstance(value, list):  # Several strings behind one pointer.
                    values.append(buffer + start + len(text))
                    text += "".join(item + "\0" for item in (*value, "")).encode("utf-16le" if wide else "cp1252", "replace")
                else:
                    values.append(0 if value is None else value)
            packed += _record(self.PTR, fmt, *values)
        return bytes(packed + text)

    def _give_block(self, buffer, room, needed, data, error=122):
        """Answer a function that says how much room it needs. Returns 1, or 0 with the error set."""
        if needed:
            self._w32(needed, len(data))
        if not buffer or room & DWORD < len(data):
            return self.win32.fail(error)
        self.mu.mem_write(buffer, data)
        return 1

    def _new_block(self, pointer, fmt, rows, wide):
        """Give the address of a block of records that the system allocates for the caller."""
        block = self._heap(len(self._records(0, fmt, rows, wide)))
        self.mu.mem_write(block, self._records(block, fmt, rows, wide))
        self._wp(pointer, block)
        return block

    # Firmware tables

    def api_GetSystemFirmwareTable(self, a):
        self._check("GetSystemFirmwareTable")
        table = firmware_table(a[0] & DWORD, a[1] & DWORD)
        if table is None:
            return self.win32.fail(1168 if a[0] & DWORD in (ACPI, FIRM) else 87)
        if a[2] and a[3] & DWORD >= len(table):
            self.mu.mem_write(a[2], table)
        else:
            self.win32.last_error = 122
        return len(table)

    def api_EnumSystemFirmwareTables(self, a):
        names = firmware_tables(a[0] & DWORD)
        if names is None:
            return self.win32.fail(1)
        data = struct.pack(f"<{len(names)}I", *names)
        if a[1] and a[2] & DWORD >= len(data):
            self.mu.mem_write(a[1], data)
        else:
            self.win32.last_error = 122
        return len(data)

    def api_GetFirmwareType(self, a):
        self._w32(a[0], 2)  # UEFI
        return 1

    # Disks and volumes

    def api_GetDiskFreeSpaceEx(self, a, wide):
        if a[0] and not self._on_system_volume(self._text(a[0], wide, 260)):
            return self.win32.fail(3)
        for pointer, value in zip(a[1:4], (DISK_FREE, DISK_SIZE, DISK_FREE)):
            if pointer:
                self.mu.mem_write(pointer, struct.pack("<Q", value))
        return 1

    def api_GetDiskFreeSpace(self, a, wide):
        if a[0] and not self._on_system_volume(self._text(a[0], wide, 260)):
            return self.win32.fail(3)
        for pointer, value in zip(a[1:5], (8, 512, DISK_FREE // 4096, DISK_SIZE // 4096)):
            if pointer:
                self._w32(pointer, value)
        return 1

    def _on_system_volume(self, path):
        full = self.win32.full_path(path or "C:\\").casefold()
        return full.startswith("c:") or full.startswith("\\\\?\\volume" + VOLUME_GUID)

    def api_GetDriveType(self, a, wide):
        root = self._text(a[0], wide, 260) if a[0] else "C:\\"
        return 3 if self._on_system_volume(root) else 1

    def api_GetLogicalDrives(self, a):
        return 1 << 2

    def api_GetLogicalDriveStrings(self, a, wide):
        if a[0] & DWORD < 5:
            return 5
        self._store_text(a[1], "C:\\\0", wide)
        return 4

    def api_GetVolumeInformation(self, a, wide):
        if a[0] and not self._on_system_volume(self._text(a[0], wide, 260)):
            return self.win32.fail(3)
        for pointer, value in ((a[3], VOLUME), (a[4], 255), (a[5], 0x03E72EFF)):
            if pointer:
                self._w32(pointer, value)
        for pointer, room, text in ((a[1], a[2], "Windows"), (a[6], a[7], "NTFS")):
            if pointer and room & DWORD > len(text):
                self._store_text(pointer, text, wide)
        return 1

    def _give_volume_path(self, buffer, room, text, wide):
        if room & DWORD <= len(text):
            return self.win32.fail(234)
        self._store_text(buffer, text, wide)
        return 1

    def api_GetVolumeNameForVolumeMountPoint(self, a, wide):
        if not self._on_system_volume(self._text(a[0], wide, 260)):
            return self.win32.fail(3)
        return self._give_volume_path(a[1], a[2], f"\\\\?\\Volume{VOLUME_GUID}\\", wide)

    def api_GetVolumePathName(self, a, wide):
        return self._give_volume_path(a[1], a[2], "C:\\", wide)

    def api_QueryDosDevice(self, a, wide):
        name = self._text(a[0], wide, 260).upper() if a[0] else None
        targets = {"C:": "\\Device\\HarddiskVolume3", "PHYSICALDRIVE0": "\\Device\\Harddisk0\\DR0", "NUL": "\\Device\\Null"}
        if name is not None and name not in targets:
            return self.win32.fail(2)
        answer = targets[name] + "\0\0" if name else "".join(device + "\0" for device in (*targets, ""))
        if a[2] & DWORD < len(answer):
            return self.win32.fail(122)
        self.mu.mem_write(a[1], answer.encode("utf-16le" if wide else "cp1252"))
        return len(answer)

    def api_CreateFile(self, a, wide):
        path = self._text(a[0], wide)
        if any(name in path.lower() for name in VM_NAMES) and self._file_names().get(self.win32.full_path(path).casefold()) is None:
            self._check(f"OpenFile({path})")
        else:
            device = re.fullmatch(r"(?:\\\\[.?]\\|\\\?\?\\)(physicaldrive0|c:)", path, re.I)
            if device:
                if a[1] & 0xF0000000 and a[1] & 0x40000000:  # Writing to the raw disk is not for programs to do here.
                    return self.win32.fail(5) or self.INVALID_HANDLE
                handle = self._handle()
                self.objects[handle] = {"kind": "disk"}
                return handle
        return super().api_CreateFile(a, wide)

    def api_DeviceIoControl(self, a):
        if self.objects.get(a[0], {}).get("kind") != "disk":
            return self.win32.fail(6)
        code, query = a[1] & DWORD, 0
        if code == 0x2D1400 and a[2] and a[3] & DWORD >= 4:  # The property that is asked for.
            query = self._u32(a[2])
        reply = _disk_reply(code, query)
        if reply is None:
            return self.win32.fail(1)
        short = len(reply) > a[5] & DWORD
        reply = reply[:a[5] & DWORD]
        if reply:
            self.mu.mem_write(a[4], reply)
        if a[6]:
            self._w32(a[6], len(reply))
        return self.win32.fail(122) if short and code != 0x2D1400 else 1

    # Plug and play devices

    def _setup_devices(self, a, wide):
        """SetupDiGetClassDevs: the devices of one class, one enumerator, or all of them."""
        kind = str(uuid.UUID(bytes_le=bytes(self.mu.mem_read(a[0], 16)))) if a[0] else ""
        enumerator = self._text(a[1], wide, 64).casefold() if a[1] else ""
        found = []
        for instance, name, *_ in DEVICES:
            if a[3] & 4 == 0 and kind and CLASSES[name].strip("{}").casefold() != kind:
                continue
            if enumerator and not instance.casefold().startswith((enumerator + "\\", enumerator.rstrip("\\") + "\\")):
                continue
            found.append(instance)
        handle = self._handle()
        self.objects[handle] = {"kind": "devices", "found": found}
        return handle

    def api_SetupDiGetClassDevs(self, a, wide):
        return self._setup_devices(a, wide)

    def api_SetupDiGetClassDevsEx(self, a, wide):
        return self._setup_devices(a, wide)

    def api_SetupDiEnumDeviceInfo(self, a):
        devices = self.objects.get(a[0], {}).get("found")
        index = a[1] & DWORD
        if devices is None or index >= len(devices):
            return self.win32.fail(259 if devices is not None else 6)
        entry = next(item for item in DEVICES if item[0] == devices[index])
        number = DEVICES.index(entry) + 1
        data = uuid.UUID(CLASSES[entry[1]]).bytes_le + struct.pack("<I", number) + bytes(self.PTR)
        self.mu.mem_write(a[2] + 4, data)
        return 1

    def _device_of(self, handle, data):
        """The device behind an SP_DEVINFO_DATA."""
        number = self._u32(data + 20)
        if self.objects.get(handle, {}).get("kind") != "devices" or not 0 < number <= len(DEVICES):
            return None
        return DEVICES[number - 1]

    def api_SetupDiGetDeviceRegistryProperty(self, a, wide):
        entry = self._device_of(a[0], a[1])
        if entry is None:
            return self.win32.fail(6)
        values = _device_values(*entry)
        name = {0: "DeviceDesc", 1: "HardwareID", 4: "Service", 7: "Class", 8: "ClassGUID", 9: "Driver", 11: "Mfg",
                12: "FriendlyName"}.get(a[2] & DWORD)
        value = values.get(name)
        if a[2] & DWORD == 14:
            value = f"\\Device\\NTPNP_PCI{DEVICES.index(entry):04d}"
        if value is None:
            return self.win32.fail(13)
        if a[3]:
            self._w32(a[3], 7 if isinstance(value, list) else 1)
        return self._give_block(a[4], a[5], a[6], self._value_bytes(value, wide, 1))

    def api_SetupDiGetDeviceInstanceId(self, a, wide):
        entry = self._device_of(a[0], a[1])
        if entry is None:
            return self.win32.fail(6)
        if a[4]:
            self._w32(a[4], len(entry[0]) + 1)
        if a[3] & DWORD <= len(entry[0]):
            return self.win32.fail(122)
        self._store_text(a[2], entry[0].upper(), wide)
        return 1

    def api_SetupDiDestroyDeviceInfoList(self, a):
        return 1 if self.objects.pop(a[0], None) else self.win32.fail(6)

    # Screens and printers

    def api_EnumDisplayDevices(self, a, wide):
        device, index = self._text(a[0], wide, 32) if a[0] else "", a[1] & DWORD
        if index or device and device.upper() != "\\\\.\\DISPLAY1":
            return 0
        if device:
            texts = ("\\\\.\\DISPLAY1\\Monitor0", "Generic PnP Monitor", 3,
                     f"MONITOR\\{MONITOR['id']}\\{CLASSES['Monitor']}\\0001", "Monitor\\0001")
        else:
            texts = ("\\\\.\\DISPLAY1", GPU["name"], 5, _pci(GPU["vendor"], GPU["device"], GPU["subsystem"], 0xA1),
                     "Video\\0000")
        unit = 2 if wide else 1
        size = 4 + 32 * unit + 128 * unit + 4 + 2 * 128 * unit
        if self._u32(a[2]) < size:
            return 0
        position = a[2] + 4
        for text, room in zip(texts, (32, 128, None, 128, 128)):
            if room is None:
                self._w32(position, text)
                position += 4
            else:
                self._store_text(position, text[:room - 1], wide)
                position += room * unit
        return 1

    def api_EnumDisplaySettings(self, a, wide):
        mode = a[1] & DWORD
        modes = ((800, 600, 60), (1024, 768, 60), (1280, 720, 60), (1600, 900, 60), (*SCREEN, MONITOR["hz"]))
        if mode < 0xFFFFFFFE and mode >= len(modes):
            return 0
        width, height, hz = modes[mode] if mode < len(modes) else modes[-1]
        start = 68 if wide else 36  # dmSize stands behind the device name, two WORDs of versions before it.
        self.mu.mem_write(a[2] + start, struct.pack("<H", 220 if wide else 156))
        bits = 168 if wide else 104
        self._w32(a[2] + bits, MONITOR["bits"], width, height, 0, hz)
        return 1

    api_EnumDisplaySettingsEx = api_EnumDisplaySettings

    def api_EnumPrinters(self, a, wide):
        level, names = a[2] & DWORD, [name for name, _, _ in PRINTERS]
        fmt, rows = {
            1: ("IPPP", [(0x800000, name, name, "") for name in names]),
            2: ("13P8I", [(None, name, "", port, driver, "", "", None, None, "winprint", "RAW", "", None,
                           0x40, 1, 1, 0, 0, 0, 0, 0) for name, driver, port in PRINTERS]),
            4: ("PPI", [(name, None, 0x40) for name in names]),
            5: ("PPIII", [(name, port, 0x40, 15000, 45000) for name, _, port in PRINTERS])}.get(level, (None, None))
        if fmt is None:
            return self.win32.fail(124)
        data = self._records(a[3], fmt, rows, wide)
        if a[5]:
            self._w32(a[5], len(data))
        if a[6]:
            self._w32(a[6], len(PRINTERS) if a[3] and a[4] & DWORD >= len(data) else 0)
        if not a[3] or a[4] & DWORD < len(data):
            return self.win32.fail(122)
        self.mu.mem_write(a[3], data)
        return 1

    def api_GetDefaultPrinter(self, a, wide):
        return self._give_name(a[0], a[1], PRINTERS[0][0], wide, True, 122)

    # Services that Windows came with

    def _add_services(self):
        for service in SERVICES_OF_THE_PC:
            self.services[service["name"].casefold()] = {
                "name": service["name"].casefold(), "command": service["program"], "system": service["program"],
                "state": 4 if service["running"] else 1, "display": service["display"], "type": service["type"],
                "start": service["start"], "shown": service["name"]}

    def api_StartService(self, a, wide):
        service = self._service(a[0])
        if service and service.get("system") == service["command"]:  # Its program is part of Windows.
            if service["state"] == 4:
                return self.win32.fail(1056)
            service["state"] = 4
            return 1
        return super().api_StartService(a, wide)

    def _service_rows(self, kinds, state):
        for name, service in sorted(self.services.items()):
            kind, running = service.get("type", 0x10), service["state"] != 1
            if kind & kinds and state & (1 if running else 2):
                pid = 900 + 112 * (len(name) % 24) if running and kind >= 0x10 else 0
                yield (service.get("shown", name), service.get("display", name), kind, service["state"],
                       1 if running else 0, 0, 0, 0, 0), pid

    def _list_services(self, wide, extended, kinds, state, buffer, room, needed, count, resume):
        rows = list(self._service_rows(kinds, state))
        start = self._u32(resume) if resume else 0
        fmt = "PPIIIIIIIII" if extended else "PPIIIIIII"
        rows = [row + (pid, 0) if extended else row for row, pid in rows][start:]
        fit = len(rows)
        while fit and len(self._records(0, fmt, rows[:fit], wide)) > room & DWORD:
            fit -= 1
        if fit:
            self.mu.mem_write(buffer, self._records(buffer, fmt, rows[:fit], wide))
        self._w32(count, fit)
        rest = len(self._records(0, fmt, rows[fit:], wide)) if fit < len(rows) else 0
        self._w32(needed, rest)
        if resume:
            self._w32(resume, start + fit if rest else 0)
        return self.win32.fail(234) if rest else 1

    def api_EnumServicesStatusEx(self, a, wide):
        return self._list_services(wide, True, a[2] & DWORD, a[3] & DWORD, a[4], a[5], a[6], a[7], a[8])

    def api_EnumServicesStatus(self, a, wide):
        return self._list_services(wide, False, a[1] & DWORD, a[2] & DWORD, a[3], a[4], a[5], a[6], a[7])

    def api_GetServiceDisplayName(self, a, wide):
        service = self.services.get(self._text(a[1], wide, 256).casefold())
        if not service:
            return self.win32.fail(1060)
        return self._give_name(a[2], a[3], service.get("display", service["name"]), wide, False, 122)

    def api_QueryServiceConfig(self, a, wide):
        service = self._service(a[0])
        if service is None:
            return self.win32.fail(6)
        row = (service.get("type", 0x10), service.get("start", 3), 1, service["command"], "", 0, [], "LocalSystem",
               service.get("display", service["name"]))
        return self._give_block(a[1], a[2], a[3], self._records(a[1], "IIIPPIPPP", [row], wide))

    # The network adapters

    def api_GetAdaptersInfo(self, a):
        def address(ip, mask):
            return 0, ip.encode(), mask.encode(), 0

        everywhere = "255.255.255.255"
        data = _record(self.PTR, "PI260s132sI8sIIIP" + "P16s16sI0P" * 3 + "i" + "P16s16sI0P" * 2 + "QQ", 0, 1,
                       ADAPTER["guid"].encode(), ADAPTER["description"].encode(), 6, ADAPTER["mac"], ADAPTER["index"], 6, 1, 0,
                       *address(ADAPTER["address"], ADAPTER["mask"]), *address(ADAPTER["gateway"], everywhere),
                       *address(ADAPTER["server"], everywhere), 0, *address("", ""), *address("", ""), BOOTED, BOOTED + 86400)
        return self._give_table(a[0], a[1], data)

    def _give_table(self, buffer, size, data):
        """The way in which the IP helper functions say how much room they need."""
        if not size:
            return 87
        room = self._u32(size)
        self._w32(size, len(data))
        if not buffer or room < len(data):
            return 111  # ERROR_BUFFER_OVERFLOW
        self.mu.mem_write(buffer, data)
        return 0

    def api_GetAdaptersAddresses(self, a):
        return self._give_table(a[3], a[4], self._adapter_addresses(a[3]))

    def _adapter_addresses(self, base):
        """IP_ADAPTER_ADDRESSES with the address, gateway and name server of the one adapter."""
        ptr, offsets = self.PTR, ADAPTER_OFFSETS[self.PTR]
        block = bytearray(offsets["size"])

        def put(name, fmt, *values):
            packed = _record(ptr, fmt, *values)
            block[offsets[name]:offsets[name] + len(packed)] = packed

        def extra(data):
            block.extend(bytes(-len(block) % 8))
            block.extend(data)
            return base + len(block) - len(data)

        def node(ip, unicast=False):
            where = extra(struct.pack("<HH4s8x", 2, 0, ipaddress.IPv4Address(ip).packed))
            if unicast:  # Origins and state, the lifetimes of a lease, and the length of the prefix.
                return extra(_record(ptr, "IIPPi0PiiiIIIB", 64 if ptr == 8 else 48, 0, 0, where, 16, 3, 3, 4,
                                     86400, 86400, 86400, 24))
            return extra(_record(ptr, "IIPPi0P", 32 if ptr == 8 else 24, 0, 0, where, 16))

        texts = [extra((ADAPTER[key] + "\0").encode("utf-16le")) for key in ("description", "name")]
        put("length", "II", offsets["size"], ADAPTER["index"])
        put("name", "P", extra(ADAPTER["guid"].encode() + b"\0"))
        put("unicast", "P", node(ADAPTER["address"], True))
        put("dns", "P", node(ADAPTER["server"]))
        put("suffix", "PPP", extra(bytes(2)), *texts)
        put("mac", "8sIIIII", ADAPTER["mac"], 6, 0x1C5, 1500, 6, 1)
        put("speed", "QQ", ADAPTER["speed"], ADAPTER["speed"])
        put("gateway", "P", node(ADAPTER["gateway"]))
        return bytes(block)

    def api_GetNetworkParams(self, a):
        data = _record(self.PTR, "132s132sP" + "P16s16sI0P" + "I260sIII", HOST.encode(), b"", 0, 0, ADAPTER["server"].encode(),
                       b"", 0, 1, b"", 0, 0, 1)
        return self._give_table(a[0], a[1], data)

    def api_WNetGetProviderName(self, a, wide):
        if a[0] & DWORD != 0x20000:  # Only the Windows network itself is installed.
            return 1222
        room = self._u32(a[2])
        name = "Microsoft Windows Network"
        self._w32(a[2], len(name) + 1)
        if room <= len(name):
            return 234
        self._store_text(a[1], name, wide)
        return 0

    def api_InternetGetConnectedState(self, a):
        if a[0]:
            self._w32(a[0], 0x12)  # Through a network, with an adapter that is configured.
        return 1

    def api_IsNetworkAlive(self, a):
        if a[0]:
            self._w32(a[0], 1)
        return 1

    def api_UuidCreateSequential(self, a):
        data = struct.pack("<IHH", (self.win32.clock() * 10000) & DWORD, 0xB3F1, 0x11EF) + b"\x9a\x3c" + ADAPTER["mac"]
        self.mu.mem_write(a[0], data)
        return 0

    # Who and where the PC is

    def api_GetUserNameEx(self, a, wide):
        name = {2: f"{HOST}\\{USER}", 3: USER}.get(a[0] & DWORD)
        if name is None:
            return self.win32.fail(1332)
        return self._give_name(a[1], a[2], name, wide, False, 234)

    def api_GetUserProfileDirectory(self, a, wide):
        return self._give_name(a[1], a[2], USER_HOME, wide, True, 122)

    def api_NetGetJoinInformation(self, a):
        self._wp(a[1], self._store_text(self._heap(2 * len(WORKGROUP) + 2), WORKGROUP, True))
        self._w32(a[2], 2)  # NetSetupWorkgroupName
        return 0

    def api_NetWkstaGetInfo(self, a):
        level = a[1] & DWORD
        rows = {100: ("IPPII", (500, HOST, WORKGROUP, 10, 0)), 101: ("IPPIIP", (500, HOST, WORKGROUP, 10, 0, "")),
                102: ("IPPIIPI", (500, HOST, WORKGROUP, 10, 0, "", 1))}.get(level)
        if rows is None:
            return 124
        self._new_block(a[2], rows[0], [rows[1]], True)
        return 0

    # Accounts of this computer. A password that is handed over is never read.

    def api_NetUserAdd(self, a):
        level = a[1] & DWORD
        if level not in (1, 2, 3, 4) or not a[2]:
            return 124 if a[2] else 87
        self.win32.note_change("Added a Windows user", self._text(self._rp(a[2]), True, 256))
        return 0

    def api_NetUserSetInfo(self, a):
        level, name = a[2] & DWORD, self._text(a[1], True, 256) if a[1] else ""
        if not name or not a[3]:
            return 87
        password = level == 1003 and self._rp(a[3]) or level in (1, 2, 3, 4) and self._rp(a[3] + self.PTR)
        self.win32.note_change("Changed the password of a Windows user" if password else "Changed a Windows user", name)
        return 0

    def api_NetLocalGroupAddMembers(self, a):
        level, count = a[2] & DWORD, a[4] & DWORD
        if level not in (0, 3) or not (a[1] and a[3] and count):
            return 124 if level not in (0, 3) else 87
        group = self._text(a[1], True, 256)
        for index in range(min(count, 16)):
            member = self._rp(a[3] + index * self.PTR)
            if level == 3:
                name = self._text(member, True, 256)
            else:
                name = USER if self._sid(member) == USER_SID else "a user that is given by its SID"
            self.win32.note_change("Added a user to a group", f"{name} to {group}")
        return 0

    def api_DsRoleGetPrimaryDomainInformation(self, a):
        if a[1] & DWORD != 1:
            return 87
        self._new_block(a[2], "IIPPP16s", [(0, 0, WORKGROUP, None, None, b"")], True)
        return 0

    def api_NetApiBufferFree(self, a):
        return 0

    api_DsRoleFreeMemory = api_WTSFreeMemory = api_NetApiBufferFree

    def api_WTSGetActiveConsoleSessionId(self, a):
        return 1

    def api_ProcessIdToSessionId(self, a):
        self._w32(a[1], 0 if a[0] & DWORD in (0, 4) else 1)
        return 1

    def api_WTSQuerySessionInformation(self, a, wide):
        kind = a[2] & DWORD
        value = {5: USER, 7: HOST, 6: "Console", 4: 1, 8: 0, 16: 0}.get(kind)
        if value is None:
            return self.win32.fail(50)
        if isinstance(value, str):
            data = (value + "\0").encode("utf-16le" if wide else "cp1252")
        else:
            data = struct.pack("<H" if kind == 16 else "<I", value)
        self._new_block(a[3], f"{len(data)}s", [(data,)], wide)
        self._w32(a[4], len(data))
        return 1

    # What the Windows of the PC is

    def api_GetProductInfo(self, a):
        self._w32(a[4], 0x30)  # PRODUCT_PROFESSIONAL
        return 1

    def api_IsNativeVhdBoot(self, a):
        self._w32(a[0], 0)
        return 1

    def api_GetPhysicallyInstalledSystemMemory(self, a):
        self.mu.mem_write(a[0], struct.pack("<Q", INSTALLED_MEMORY // 1024))
        return 1

    # Atoms, which a program may use to see that what it wrote stays

    def _atom_table(self, name):
        return self.atoms.setdefault(name, {})

    def _add_atom(self, table, a, wide, add):
        if a[0] >> 16 == 0:
            return a[0]
        name = self._text(a[0], wide, 256)
        atoms = self._atom_table(table)
        found = atoms.get(name.casefold())
        if found is None and add and len(atoms) < 1024:
            found = atoms[name.casefold()] = [0xC000 + len(atoms), name, 0]
        if found is None:
            return self.win32.fail(2)
        found[2] += add
        return found[0]

    def _atom_name(self, table, a, wide):
        found = next((item for item in self._atom_table(table).values() if item[0] == a[0] & 0xFFFF), None)
        if found is None or not found[2] or a[2] & DWORD <= 0:
            return self.win32.fail(6)
        text = found[1][:(a[2] & DWORD) - 1]
        self._store_text(a[1], text, wide)
        return len(text)

    def _delete_atom(self, table, a):
        found = next((item for item in self._atom_table(table).values() if item[0] == a[0] & 0xFFFF), None)
        if found:
            found[2] -= 1
            if found[2] <= 0:
                del self._atom_table(table)[found[1].casefold()]
        return 0

    def api_GlobalAddAtom(self, a, wide):
        return self._add_atom("global", a, wide, True)

    def api_GlobalFindAtom(self, a, wide):
        return self._add_atom("global", a, wide, False)

    def api_GlobalGetAtomName(self, a, wide):
        return self._atom_name("global", a, wide)

    def api_GlobalDeleteAtom(self, a):
        return self._delete_atom("global", a)

    def api_AddAtom(self, a, wide):
        return self._add_atom("local", a, wide, True)

    def api_FindAtom(self, a, wide):
        return self._add_atom("local", a, wide, False)

    def api_GetAtomName(self, a, wide):
        return self._atom_name("local", a, wide)

    def api_DeleteAtom(self, a):
        return self._delete_atom("local", a)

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

    def api_LookupAccountName(self, a, wide):
        name = self._text(a[1], wide, 256).rsplit("\\", 1)[-1].casefold()
        sid, domain, kind = {USER.casefold(): (USER_SID, HOST, 1), "administrators": (ADMINISTRATORS, "BUILTIN", 4),
                             "users": (USERS, "BUILTIN", 4), "everyone": (EVERYONE, "", 5),
                             HOST.casefold(): (MACHINE_SID_BYTES, HOST, 3)}.get(name, (None, "", 0))
        if sid is None:
            return self.win32.fail(1332)
        room, chars = self._u32(a[3]), self._u32(a[5])
        self._w32(a[3], len(sid))
        fits = a[2] and room >= len(sid) and chars > len(domain)
        self._w32(a[5], len(domain) + (not fits))
        if not fits:
            return self.win32.fail(122)
        self.mu.mem_write(a[2], sid)
        self._store_text(a[4], domain, wide)
        self._w32(a[6], kind)
        return 1

    def api_LookupPrivilegeValue(self, a, wide):
        known = {"seshutdownprivilege": 19, "sedebugprivilege": 20, "setcbprivilege": 7, "seimpersonateprivilege": 29}
        self._w32(a[2], known.get(self._text(a[1], wide, 64).lower(), 23), 0)
        return 1

    def api_IsUserAnAdmin(self, a):
        return 1

    # Registry

    def _norm_reg_key(self, path):
        key = ROOT_NAMES.sub("", path.replace("/", "\\").strip("\\").lower())
        # Both views of the 32-bit software keys and both names of the control set lead to the same keys here.
        return REDIRECTED.sub(lambda found: "currentcontrolset" if found[0] == "controlset001" else "", key)

    def _lookup_reg_value(self, key, name):
        return self.registry.get(key, {}).get(name.lower())

    def _key_of(self, handle):
        """The key behind a handle or a predefined root, or None."""
        found = self.reg_handles.get(handle)
        return "" if found is None and handle & DWORD in ROOTS else found

    def _subkeys(self, key):
        """The names of the keys inside a key, in the order in which Windows lists them."""
        inside, found = key + "\\" if key else "", {}
        for path in self.registry:
            if path.startswith(inside):
                leaf = path[len(inside):].split("\\", 1)[0]
                if leaf and leaf not in found:
                    found[leaf] = REGISTRY_NAMES.get(inside + leaf) or self.key_leaves.get(inside + leaf, leaf)
        return [found[leaf] for leaf in sorted(found)]

    def _values(self, key):
        """The values of a key with their names, the default value first."""
        return [(REGISTRY_NAMES.get((key, name)) or self.key_leaves.get((key, name), name), kind, data)
                for name, (kind, data) in self.registry.get(key, {}).items()]

    def _open_key(self, parent, path, result, create=False):
        root = self.key_names.get(parent) or ROOTS.get(parent & DWORD, "")
        full = "\\".join(part for part in (root, path.strip("\\")) if part)
        key = self._norm_reg_key(full)
        if any(name in key for name in VM_NAMES) and not create and key not in self.registry:
            self._check(f"RegOpenKey({full})")
            return 2
        if create:
            if key not in self.registry:
                parts = self._norm_reg_key_case(full)
                for end in range(1, len(parts) + 1):
                    self.key_leaves.setdefault("\\".join(parts[:end]).lower(), parts[end - 1])
                self.registry[key] = {}
        elif key and not any(known == key or known.startswith(key + "\\") for known in self.registry):
            return 2
        handle = self._handle()
        self.reg_handles[handle], self.key_names[handle] = key, full
        self._wp(result, handle)
        return 0

    def _norm_reg_key_case(self, full):
        parts = full.strip("\\").split("\\")
        return parts[len(parts) - len(self._norm_reg_key(full).split("\\")):][:32]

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

    def _in_key(self, parent, subkey, wide, create, change):
        """Do something with a key that a function names by itself, without handing its handle to the program."""
        place = self._heap(self.PTR)
        status = self._open_key(parent, self._text(subkey, wide) if subkey else "", place, create)
        if status:
            return status
        handle = self._rp(place)
        status = change(handle)
        self.reg_handles.pop(handle, None)
        return status

    def api_RegSetKeyValue(self, a, wide):
        name = self._text(a[2], wide) if a[2] else ""
        return self._in_key(a[0], a[1], wide, True, lambda key: self._set_value(key, name, *a[3:6], wide))

    api_SHSetValue = api_RegSetKeyValue

    def api_RegSetValue(self, a, wide):
        size = (len(self._text(a[3], wide)) + 1) * (2 if wide else 1) if a[3] else 0
        return self._in_key(a[0], a[1], wide, True, lambda key: self._set_value(key, "", 1, a[3], size, wide))

    def api_RegDeleteKeyValue(self, a, wide):
        name = self._text(a[2], wide) if a[2] else ""
        return self._in_key(a[0], a[1], wide, False, lambda key: 0 if self._delete_value(key, name) else 2)

    api_SHDeleteValue = api_RegDeleteKeyValue

    def api_RegDeleteValue(self, a, wide):
        return 0 if self._delete_value(a[0], self._text(a[1], wide) if a[1] else "") else 2

    def _delete_value(self, key, name):
        if self.registry.get(self.reg_handles.get(key), {}).pop(name.lower(), None) is None:
            return False
        self.win32.registry_actions(self.key_names[key], "delete", name, "", True)
        self.win32.note_change("Deleted a registry value", self.key_names[key] + "\\" + name)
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
            self.win32.note_change("Deleted a registry key", path)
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
        key = self._key_of(a[0])
        if key is None:
            return 6
        subkeys, values = self._subkeys(key), self._values(key)
        counts = (len(subkeys), max(map(len, subkeys), default=0), 0, len(values), max((len(v[0]) for v in values), default=0),
                  max((len(self._value_bytes(v[2], wide, v[1])) for v in values), default=0), 0)
        for pointer, count in zip(a[4:11], counts):
            if pointer:
                self._w32(pointer, count)
        if a[11]:
            self.mu.mem_write(a[11], struct.pack("<Q", _unix_filetime(INSTALLED)))
        return 0

    def _give_key_name(self, a, wide, buffer, size, name):
        room = size if size is not None else 0
        if len(name) >= room:
            return 234
        self._store_text(buffer, name, wide)
        return 0

    def api_RegEnumKeyEx(self, a, wide):
        key = self._key_of(a[0])
        if key is None:
            return 6
        subkeys, index = self._subkeys(key), a[1] & DWORD
        if index >= len(subkeys):
            return 259
        status = self._give_key_name(a, wide, a[2], self._u32(a[3]), subkeys[index])
        if not status:
            self._w32(a[3], len(subkeys[index]))
            if a[7]:
                self.mu.mem_write(a[7], struct.pack("<Q", _unix_filetime(INSTALLED)))
        return status

    def api_RegEnumKey(self, a, wide):
        key = self._key_of(a[0])
        if key is None:
            return 6
        subkeys, index = self._subkeys(key), a[1] & DWORD
        return self._give_key_name(a, wide, a[2], a[3] & DWORD, subkeys[index]) if index < len(subkeys) else 259

    def api_RegEnumValue(self, a, wide):
        key = self._key_of(a[0])
        if key is None:
            return 6
        values, index = self._values(key), a[1] & DWORD
        if index >= len(values):
            return 259
        name, kind, data = values[index]
        if len(name) >= self._u32(a[3]):
            return 234
        self._store_text(a[2], name, wide)
        self._w32(a[3], len(name))
        return self._give_value((kind, data), wide, a[5], a[6], a[7])

    def nt_EnumerateKey(self, a):
        key = self._key_of(a[0])
        if key is None:
            return 0xC0000008
        subkeys, index = self._subkeys(key), a[1] & DWORD
        if index >= len(subkeys):
            return 0x8000001A  # STATUS_NO_MORE_ENTRIES
        if a[2] & DWORD != 0:  # KeyBasicInformation
            return 0xC0000003
        name = subkeys[index].encode("utf-16le")
        return self._give_information(a[3], a[4], a[5], struct.pack("<QII", _unix_filetime(INSTALLED), 0, len(name)) + name)

    def nt_EnumerateValueKey(self, a):
        key = self._key_of(a[0])
        if key is None:
            return 0xC0000008
        values, index = self._values(key), a[1] & DWORD
        if index >= len(values):
            return 0x8000001A
        name, kind, data = values[index]
        name, data, form = name.encode("utf-16le"), self._value_bytes(data, True, kind), a[2] & DWORD
        if form == 0:  # KeyValueBasicInformation
            return self._give_information(a[3], a[4], a[5], struct.pack("<III", 0, kind, len(name)) + name)
        if form == 1:  # KeyValueFullInformation
            start = 20 + len(name) + 3 & ~3
            head = struct.pack("<IIIII", 0, kind, start, len(data), len(name)) + name
            return self._give_information(a[3], a[4], a[5], head.ljust(start, b"\0") + data)
        if form == 2:  # KeyValuePartialInformation
            return self._give_information(a[3], a[4], a[5], struct.pack("<III", 0, kind, len(data)) + data)
        return 0xC0000003

    def _give_information(self, buffer, room, needed, answer):
        """The way in which the native registry and device functions give a block of information."""
        if needed:
            self._w32(needed, len(answer))
        if room & DWORD < len(answer):
            return 0xC0000023  # STATUS_BUFFER_TOO_SMALL
        self.mu.mem_write(buffer, answer)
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
        if kind in (1, 2, 7) and not wide:  # Windows keeps text in UTF-16, whichever function wrote it.
            data = data.decode("cp1252", "replace").encode("utf-16le")
        if not self._hold(len(data)):
            return 8  # ERROR_NOT_ENOUGH_MEMORY
        self.key_leaves.setdefault((path, name.lower()), name)
        self.registry.setdefault(path, {})[name.lower()] = kind, data
        if kind in (1, 2, 7):
            shown = data.decode("utf-16le", "replace").rstrip("\0").replace("\0", " | ")[:1024]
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

    def _value_bytes(self, data, wide, kind=3):
        """The bytes of a value as a wide or an ANSI function gives them. Text written by a program is in UTF-16."""
        if isinstance(data, int):
            return data.to_bytes(8 if kind == 11 else 4, "little")
        if isinstance(data, list):
            data = "".join(item + "\0" for item in data)
        if isinstance(data, str):
            return (data + "\0").encode("utf-16le" if wide else "cp1252", "replace")
        if kind in (1, 2, 7) and not wide:
            return data.decode("utf-16le", "replace").encode("cp1252", "replace")
        return data

    def _give_value(self, found, wide, kind, buffer, size):
        if found is None:
            return 2
        data = self._value_bytes(found[1], wide, found[0])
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

    # Files that come with Windows or belong to its user. Only their names exist.

    def _file_names(self):
        """Every file by its case-folded path, with its size."""
        found = dict(_PC_LISTING)
        for path in (f"{SYSTEM_DIR}\\{name}" for name in self._system_files()):
            found[path.casefold()] = path, file_size(path)
        for key in [key for key in self.win32.removed_paths if key in found]:
            del found[key]
        found.update((item["path"].casefold(), (item["path"], len(item["data"]))) for item in self.win32.disk.values())
        found[self.win32.own_file["path"].casefold()] = self.win32.own_file["path"], len(self.data)
        return found

    def _file_time(self, path):
        full = self.win32.full_path(path)
        item = self.win32.disk.get(full.casefold())
        if item and not item.get("readonly"):  # The program wrote it just now.
            return unpack_win32io.FILETIME_BASE + self.win32.clock() * 10000
        return file_time(full)

    def _attributes(self, path):
        """The attributes and size of a file or folder, or None."""
        if any(name in path.lower() for name in VM_NAMES):
            self._check(f"FileProbe({path})")
            return None
        full = self.win32.full_path(path).rstrip("\\").casefold()
        if full == "c:" or full in self.win32.directories:
            return self._shown_attributes(full, 0x10), 0
        known = self._file_names().get(full)
        return (self._shown_attributes(full, 0x20), known[1]) if known else None

    def _shown_attributes(self, key, default):
        """default is 0x10 for a folder and 0x20 for a file that the sample did not change."""
        attributes = self.win32.file_attributes.get(key)
        return default if attributes is None else attributes | default & 0x10 or 0x80

    def api_SetFileAttributes(self, a, wide):
        path = self._text(a[0], wide)
        found = self._attributes(path)
        if found is None:
            return self.win32.fail(2)
        self.win32.set_attributes(self.win32.full_path(path).rstrip("\\"), a[1], bool(found[0] & 0x10))
        return 1

    def api_GetFileAttributes(self, a, wide):
        found = self._attributes(self._text(a[0], wide))
        if found is None:
            self.win32.last_error = 2
        return found[0] if found else DWORD

    def api_GetFileAttributesEx(self, a, wide):
        found = self._attributes(self._text(a[0], wide))
        if found is None:
            return self.win32.fail(2)
        when = self._file_time(self._text(a[0], wide))
        self.mu.mem_write(a[2], struct.pack("<IQQQII", found[0], *[when] * 3, 0, found[1]))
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
                found.append((path[len(inside):], self._shown_attributes(path.casefold(), attributes), size))
        mask = "*" if mask == "*.*" else re.sub(r"\[", "[[]", mask.casefold())
        return [item for item in found if fnmatch.fnmatchcase(item[0].casefold(), mask)]

    def _next_file(self, search, address, wide):
        name, attributes, size = search["found"].pop(0)
        when = self._file_time(search["folder"] + name)
        data = struct.pack("<IQQQIIII", attributes, *[when] * 3, 0, size, 0, 0)
        self.mu.mem_write(address, data + bytes(548 if wide else 276))
        self._store_text(address + 44, name[:259], wide)
        return 1

    def _find_first(self, path, address, wide):
        found = self._listing(self._text(path, wide))
        if not found:
            return self.win32.fail(2) or self.INVALID_HANDLE
        handle = self._handle()
        folder = ntpath.dirname(self.win32.full_path(self._text(path, wide))).rstrip("\\") + "\\"
        self.objects[handle] = {"kind": "search", "found": found, "folder": folder}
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
