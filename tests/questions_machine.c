/* al-khaser AntiVM questions about the processor and memory, AntiDump and AntiAnalysis. */
#include "questions.h"
#include <powrprof.h>

static void processor(void)
{
    int r[4], missing[4];
    SYSTEM_INFO system;
    GetSystemInfo(&system);
    check("processors", system.dwNumberOfProcessors < 2 || *(DWORD *)(peb() + PICK(0x64, 0xB8)) < 2, system.dwNumberOfProcessors);
    unsigned char table[16] = {0};
    __asm__ volatile("sidt %0" : "=m"(table));
    check("sidt", table[5] == 0xFF && PICK(1, 0), table[5]);
    memset(table, 0, sizeof(table));
    __asm__ volatile("sgdt %0" : "=m"(table));
    check("sgdt", table[5] == 0xFF && PICK(1, 0), table[5]);
    unsigned short local = 0x55, task = 0x55;
    __asm__ volatile("sldt %0" : "=r"(local));
    __asm__ volatile("str %0" : "=r"(task));
    check("sldt", local != 0, local);
    check("str", task != 0x40, task);
    __cpuid(r, 1);
    check("hypervisor bit", r[2] < 0, (unsigned)r[2] >> 31);
    __cpuid(r, 0x40000000);
    __cpuid(missing, 0x13371337);
    check("hypervisor vendor", memcmp(r, missing, sizeof r), (unsigned)r[1]);
}

static void machine(void)
{
    MEMORYSTATUSEX memory = { sizeof(memory) };
    GlobalMemoryStatusEx(&memory);
    check("memory", memory.ullTotalPhys < 4ULL << 30, memory.ullTotalPhys >> 30);
    ULARGE_INTEGER total = {0};
    GetDiskFreeSpaceExA("C:\\", NULL, &total, NULL);
    check("disk size", total.QuadPart < 80ULL << 30, total.QuadPart >> 30);
    DWORD start = GetTickCount();
    Sleep(600000);
    check("sleep is not skipped", GetTickCount() - start < 540000, GetTickCount() - start);
    SYSTEM_POWER_CAPABILITIES power = {0};
    LONG status = CallNtPowerInformation(SystemPowerCapabilities, NULL, 0, &power, sizeof(power));
    check("power capabilities", status || !(power.SystemS1 | power.SystemS2 | power.SystemS3 | power.SystemS4)
          || !power.ThermalControl, power.SystemS3);
    WCHAR name[] = L"Kernel-VMDetection-Private";
    UNICODE_STRING license = { sizeof(name) - 2, sizeof(name), name };
    ULONG type = 0, value = 0x55, size = 0;
    LONG (NTAPI *query)(UNICODE_STRING *, ULONG *, void *, ULONG, ULONG *) = ntdll("NtQueryLicenseValue");
    status = query ? query(&license, &type, &value, sizeof(value), &size) : -1;
    check("license says virtual machine", status == 0 && value != 0, (DWORD)status);
}

static void dump(void)
{
    BYTE *image = (BYTE *)GetModuleHandleA(NULL);
    DWORD old, need = 0;
    BOOL changed = VirtualProtect(image, 4096, PAGE_READWRITE, &old);
    check("header can be erased", !changed, old);
    SecureZeroMemory(image, 4096);
    BYTE *head = *(BYTE **)(peb() + PICK(0x0C, 0x18)) + PICK(0x0C, 0x10);
    BYTE *entry = *(BYTE **)head;
    DWORD *image_size = (DWORD *)(entry + PICK(0x20, 0x40));
    DWORD before = *image_size;
    check("loader entry of the program", *(BYTE **)(entry + PICK(0x18, 0x30)) != image || !before, before);
    *image_size = 0x100000;
    HMODULE list[64];
    MODULEINFO details = {0};
    check("calls after the header is gone", GetModuleHandleA(NULL) != (HMODULE)image || !ntdll("NtClose")
          || !EnumProcessModules(GetCurrentProcess(), list, sizeof(list), &need) || list[0] != (HMODULE)image
          || !GetModuleInformation(GetCurrentProcess(), (HMODULE)image, &details, sizeof(details)), details.SizeOfImage);
}

static void tools(void)
{
    static const char *names[] = {"ollydbg.exe", "processhacker.exe", "procmon.exe", "procexp.exe", "idaq.exe", "idaq64.exe",
        "wireshark.exe", "dumpcap.exe", "x32dbg.exe", "x64dbg.exe", "windbg.exe", "fiddler.exe", "ghidra.exe", "autoruns.exe",
        "tcpview.exe", "lordpe.exe", "petools.exe", "dnspy.exe", "pestudio.exe", "systeminformer.exe"};
    PROCESSENTRY32 entry = { sizeof(entry) };
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    int found = 0, count = 0;
    for (BOOL more = Process32First(snapshot, &entry); more; more = Process32Next(snapshot, &entry), count++)
        for (int i = 0; i < (int)(sizeof(names) / sizeof(names[0])); i++)
            if (!lstrcmpiA(entry.szExeFile, names[i])) found++;
    check("analysis tools running", found || count < 40, count);
}

int main(void)
{
    processor();
    machine();
    tools();
    dump();
    return 0;
}
