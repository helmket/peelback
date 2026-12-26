"""The PC that a sample finds around itself, asked by a real program."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import unpack_desktop
import unpack_unicorn
from unpack import PE
from unpack_child import NothingUnpacked
from unpack_start import Start

MACHINES = ("x86_64-w64-mingw32", "i686-w64-mingw32")
LIBRARIES = ("psapi", "iphlpapi", "setupapi", "ws2_32", "winspool", "shlwapi", "netapi32", "mpr", "advapi32", "gdi32", "user32")

# Each question that fails is printed by its line, so a wrong answer names itself.
QUESTIONS = r"""
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <setupapi.h>
#include <winsvc.h>
#include <winspool.h>
#include <winioctl.h>
#include <winternl.h>
#include <shlwapi.h>
#include <lm.h>
#include <psapi.h>
#include <stdio.h>
static int checks, wrong;
#define ASK(x) do { checks++; if (!(x)) { wrong++; printf("line %d\n", __LINE__); } } while (0)
static const GUID disks = {0x4d36e967, 0xe325, 0x11ce, {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};
static BYTE big[65536];
static DWORD subkeys(const char *path) {
    HKEY key; DWORD count = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &key)) return 0;
    RegQueryInfoKeyA(key, 0, 0, 0, &count, 0, 0, 0, 0, 0, 0, 0);
    RegCloseKey(key);
    return count;
}
static void registry(void) {
    HKEY key; char text[256]; WCHAR wide[64]; DWORD size, type, i, found = 0;
    ASK(subkeys("SYSTEM\\CurrentControlSet\\Enum\\PCI") >= 6);
    ASK(subkeys("SYSTEM\\ControlSet001\\Enum\\SCSI") == 1);
    ASK(subkeys("HARDWARE\\DESCRIPTION\\System\\CentralProcessor") == 4);
    ASK(subkeys("HARDWARE\\ACPI\\DSDT") == 1 && !subkeys("HARDWARE\\ACPI\\DSDT\\VBOX__"));
    ASK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 0, KEY_READ, &key));
    for (i = 0; size = sizeof text, !RegEnumKeyExA(key, i, text, &size, 0, 0, 0, 0); i++) found += !strcmp(text, "Google Chrome");
    ASK(found == 1 && i > 10);
    ASK(!RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\MarkerKey\\Inner", 0, 0, 0, KEY_ALL_ACCESS, 0, &key, 0));
    ASK(!RegSetValueExA(key, "Token", 0, REG_SZ, (const BYTE *)"abc", 4));
    size = sizeof wide;
    ASK(!RegQueryValueExW(key, L"token", 0, &type, (BYTE *)wide, &size) && size == 8 && !wcscmp(wide, L"abc"));
    size = sizeof text;
    DWORD length = sizeof text;
    ASK(!RegEnumValueA(key, 0, text, &length, 0, &type, big, &size) && !strcmp(text, "Token") && !strcmp((char *)big, "abc"));
    ASK(!RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\MarkerKey", 0, KEY_READ, &key));
    size = sizeof text;
    ASK(!RegEnumKeyExA(key, 0, text, &size, 0, 0, 0, 0) && !strcmp(text, "Inner"));
}
static void firmware(void) {
    DWORD size = GetSystemFirmwareTable(0x52534D42, 0, 0, 0), names[32], i, count = 0, desktop = 0, sum;
    ASK(size > 1000 && size == GetSystemFirmwareTable(0x52534D42, 0, big, sizeof big) && size == 8 + *(DWORD *)(big + 4));
    for (BYTE *p = big + 8; p + 4 <= big + size; count++) {
        p += p[1];
        while (p[0] || p[1]) p++;
        p += 2;
    }
    ASK(count > 40);
    size = EnumSystemFirmwareTables(0x41435049, names, sizeof names);
    ASK(size >= 20 && size <= sizeof names);
    for (i = 0; i < size / 4; i++) {
        DWORD length = GetSystemFirmwareTable(0x41435049, names[i], big, sizeof big);
        BYTE total = 0;
        for (sum = 0; sum < length; sum++) total += big[sum];
        ASK(length >= 36 && length == *(DWORD *)(big + 4) && !total && !memcmp(big, &names[i], 4));
        if (!memcmp(big, "FACP", 4)) desktop = big[45] == 1;
    }
    ASK(desktop);
}
static void disk(void) {
    char text[512] = {0}; DWORD got; ULARGE_INTEGER free_bytes, size; LONGLONG length = 0; STORAGE_PROPERTY_QUERY query = {0};
    ASK(GetLogicalDriveStringsA(sizeof text, text) == 4 && !strcmp(text, "C:\\"));
    ASK(GetDiskFreeSpaceExA("C:\\", 0, &size, &free_bytes) && size.QuadPart > 900000000000ULL && free_bytes.QuadPart < size.QuadPart);
    HANDLE drive = CreateFileA("\\\\.\\PhysicalDrive0", GENERIC_READ, 3, 0, OPEN_EXISTING, 0, 0);
    ASK(drive != INVALID_HANDLE_VALUE);
    ASK(DeviceIoControl(drive, IOCTL_DISK_GET_LENGTH_INFO, 0, 0, &length, 8, &got, 0) && length >= (LONGLONG)size.QuadPart);
    ASK(DeviceIoControl(drive, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof query, big, 512, &got, 0));
    STORAGE_DEVICE_DESCRIPTOR *about = (void *)big;
    ASK(strstr((char *)big + about->ProductIdOffset, "Samsung SSD") == (char *)big + about->ProductIdOffset);
    ASK(big[about->SerialNumberOffset] == 'S');
    HDEVINFO set = SetupDiGetClassDevsA(&disks, 0, 0, DIGCF_PRESENT);
    SP_DEVINFO_DATA device = {sizeof device};
    ASK(SetupDiEnumDeviceInfo(set, 0, &device));
    ASK(SetupDiGetDeviceRegistryPropertyA(set, &device, SPDRP_HARDWAREID, 0, (BYTE *)text, sizeof text, 0));
    ASK(!strncmp(text, "SCSI\\Disk", 9));
}
static void services(void) {
    SC_HANDLE manager = OpenSCManagerA(0, 0, SC_MANAGER_ENUMERATE_SERVICE);
    DWORD needed = 0, count = 0, resume = 0, i, disk_driver = 0, guest = 0;
    ASK(EnumServicesStatusExA(manager, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL, big, sizeof big, &needed,
                              &count, &resume, 0) && count > 20);
    ENUM_SERVICE_STATUS_PROCESSA *list = (void *)big;
    for (i = 0; i < count; i++) {
        disk_driver += !strcmp(list[i].lpServiceName, "disk");
        guest += !strncmp(list[i].lpServiceName, "VBox", 4) || !strncmp(list[i].lpServiceName, "vm", 2);
    }
    ASK(disk_driver == 1 && !guest);
    ASK(!EnumServicesStatusExA(manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, big, 80, &needed, &count,
                               &resume, 0) && GetLastError() == ERROR_MORE_DATA && needed);
    SC_HANDLE defender = OpenServiceA(manager, "WinDefend", SERVICE_ALL_ACCESS);
    ASK(defender && QueryServiceConfigA(defender, (void *)big, sizeof big, &needed));
    ASK(strstr(((QUERY_SERVICE_CONFIGA *)big)->lpBinaryPathName, "MsMpEng.exe") != 0);
    ASK(!StartServiceA(defender, 0, 0) && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING);
}
static void network(void) {
    ULONG room = sizeof big; char text[256]; DWORD size = sizeof text;
    ASK(GetAdaptersInfo((void *)big, &room) == 0);
    IP_ADAPTER_INFO *card = (void *)big;
    ASK(card->AddressLength == 6 && card->Address[0] == 4 && card->Address[1] == 0x92 && card->Address[2] == 0x26);
    ASK(!strcmp(card->IpAddressList.IpAddress.String, "192.168.1.47") && !strcmp(card->GatewayList.IpAddress.String, "192.168.1.1"));
    room = sizeof big;
    ASK(GetAdaptersAddresses(AF_UNSPEC, 0, 0, (void *)big, &room) == 0);
    IP_ADAPTER_ADDRESSES *full = (void *)big;
    ASK(full->PhysicalAddressLength == 6 && full->IfType == 6 && full->OperStatus == 1 && wcsstr(full->Description, L"Intel"));
    ASK(((struct sockaddr_in *)full->FirstUnicastAddress->Address.lpSockaddr)->sin_addr.s_addr == inet_addr("192.168.1.47"));
    ASK(((struct sockaddr_in *)full->FirstGatewayAddress->Address.lpSockaddr)->sin_addr.s_addr == inet_addr("192.168.1.1"));
    ASK(full->FirstUnicastAddress->OnLinkPrefixLength == 24);
    ASK(WNetGetProviderNameA(0x00250000, text, &size) != NO_ERROR);
    WSADATA data; WSAStartup(0x202, &data);
    char own[64]; gethostname(own, sizeof own);
    struct hostent *self = gethostbyname(own);
    ASK(self && *(ULONG *)self->h_addr == inet_addr("192.168.1.47"));
    size = sizeof text;
    ASK(GetComputerNameExA(ComputerNameDnsHostname, text, &size) && !strcmp(text, own));
    BOOLEAN (WINAPI *user)(int, char *, ULONG *) = (void *)GetProcAddress(LoadLibraryA("secur32"), "GetUserNameExA");
    size = sizeof text;
    ASK(user(2, text, &size) && strstr(text, own) == text && strstr(text, "\\Alex"));
    WKSTA_INFO_100 *station = 0;
    ASK(!NetWkstaGetInfo(0, 100, (void *)&station) && station->wki100_ver_major == 10);
    LPWSTR domain = 0; NETSETUP_JOIN_STATUS joined = NetSetupUnknownStatus;
    ASK(!NetGetJoinInformation(0, &domain, &joined) && joined == NetSetupWorkgroupName && !wcscmp(domain, L"WORKGROUP"));
}
static void screen(void) {
    DISPLAY_DEVICEA display = {sizeof display}; DEVMODEA mode = {0}; DWORD needed, count, size = 256; char text[256];
    ASK(EnumDisplayDevicesA(0, 0, &display, 0) && strstr(display.DeviceString, "NVIDIA") && display.StateFlags & 4);
    mode.dmSize = sizeof mode;
    ASK(EnumDisplaySettingsA(0, ENUM_CURRENT_SETTINGS, &mode) && mode.dmPelsWidth == 1920 && mode.dmPelsHeight == 1080);
    ASK(EnumPrintersA(PRINTER_ENUM_LOCAL, 0, 2, big, sizeof big, &needed, &count) && count == 3);
    ASK(!strcmp(((PRINTER_INFO_2A *)big)->pPrinterName, "Microsoft Print to PDF"));
    ASK(GetDefaultPrinterA(text, &size) && !strcmp(text, "Microsoft Print to PDF"));
}
static void files(void) {
    WIN32_FIND_DATAA found; FILETIME now; int count = 0, late = 0;
    GetSystemTimeAsFileTime(&now);
    HANDLE list = FindFirstFileA("C:\\Users\\Alex\\Documents\\*", &found);
    do if (!(found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        count++;
        late += CompareFileTime(&found.ftLastWriteTime, &now) >= 0;
    } while (FindNextFileA(list, &found));
    ASK(count > 8 && !late);
    ASK(PathFileExistsA("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"));
    ASK(GetFileAttributesA("C:\\Windows\\System32\\drivers\\disk.sys") != INVALID_FILE_ATTRIBUTES);
    ASK(GetFileAttributesA("C:\\Windows\\System32\\drivers\\VBoxMouse.sys") == INVALID_FILE_ATTRIBUTES);
    ATOM atom = GlobalAddAtomA("MarkerAtom");
    char text[64];
    ASK(atom && GlobalFindAtomA("markeratom") == atom && GlobalGetAtomNameA(atom, text, 64) && !strcmp(text, "MarkerAtom"));
    BOOL vhd = TRUE;
    BOOL (WINAPI *native)(BOOL *) = (void *)GetProcAddress(GetModuleHandleA("kernel32"), "IsNativeVhdBoot");
    ASK(native(&vhd) && !vhd);
}
static void drivers(void) {
    void *bases[512];
    char text[260];
    BYTE sid[68];
    DWORD size = 0, length = sizeof sid, chars = sizeof text;
    SID_NAME_USE use;
    ASK(EnumDeviceDrivers(bases, sizeof bases, &size) && size >= 40 * sizeof *bases);
    ASK(GetDeviceDriverBaseNameA(bases[0], text, sizeof text) && !lstrcmpiA(text, "ntoskrnl.exe"));
    ASK(LookupAccountNameA(NULL, "Alex", sid, &length, text, &chars, &use) && use == SidTypeUser && text[0]);
}

int main(void) {
    registry(); firmware(); disk(); services(); network(); screen(); files(); drivers();
    printf("%d checks, %d wrong\n", checks, wrong);
    return 0;
}
"""


class FactTests(unittest.TestCase):
    def test_the_sources_agree(self):
        keys, names = unpack_desktop.REGISTRY, unpack_desktop.REGISTRY_NAMES
        processors = [key for key in keys if key.startswith("hardware\\description\\system\\centralprocessor\\")]
        self.assertEqual(len(processors), unpack_desktop.CPU["threads"])
        for key in processors:
            self.assertEqual(keys[key]["processornamestring"], (1, unpack_desktop.CPU["brand"]))
        self.assertEqual(int(unpack_desktop.ENVIRONMENT["NUMBER_OF_PROCESSORS"]), unpack_desktop.CPU["threads"])
        self.assertEqual(sum(item["size"] for item in unpack_desktop.MEMORY_MODULES), unpack_desktop.INSTALLED_MEMORY)
        self.assertLess(unpack_desktop.MEMORY, unpack_desktop.INSTALLED_MEMORY)
        smbios = unpack_desktop.firmware_table(unpack_desktop.RSMB, 0)
        for text in (unpack_desktop.BOARD["product"], unpack_desktop.BIOS["version"], unpack_desktop.CPU["brand"]):
            self.assertIn(text.encode(), smbios)
        self.assertLess(unpack_desktop.INSTALLED, unpack_desktop.BOOTED)
        for path in unpack_desktop.PC_FILES:
            self.assertLess(unpack_desktop.file_time(path), unpack_desktop.BOOTED * 10_000_000 + 116444736000000000, path)
        for key, values in keys.items():
            self.assertTrue(all((key, name) in names for name in values), key)


@unittest.skipIf(unpack_unicorn.unicorn_problem() or not all(shutil.which(machine + "-gcc") for machine in MACHINES),
                 "unicorn or mingw-w64 is missing")
class ProgramTests(unittest.TestCase):
    def test_a_program_finds_an_ordinary_desktop_pc(self):
        for machine in MACHINES:
            with self.subTest(machine), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                (root / "pc.c").write_text(QUESTIONS)
                subprocess.run([machine + "-gcc", "-w", "-Os", "-s", str(root / "pc.c"), "-o", str(root / "pc.exe"),
                                *("-l" + name for name in LIBRARIES)], check=True)
                data = (root / "pc.exe").read_bytes()
                try:  # A program that carries nothing gives its report with the refusal.
                    details = unpack_unicorn.run_unicorn_unpack(data, PE.parse(data), Start.first(data, "pc.exe"), root / "out",
                                                                60, None)[4]
                except NothingUnpacked as result:
                    details = result.details
                printed = details["behavior"]["printed"]
                self.assertEqual(printed[-1].rsplit(", ", 1)[-1], "0 wrong", printed)


if __name__ == "__main__":
    unittest.main()
