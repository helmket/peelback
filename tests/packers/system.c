/* Asks Windows a number of small questions and prints which answers are wrong.
   Every answer below also holds on a real PC, so the program tests the emulators against Windows itself. */

#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <bcrypt.h>
#include <objbase.h>
#include <oleauto.h>
#include <psapi.h>
#include <setjmp.h>
#include <sddl.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <stdio.h>
#include <wchar.h>
#include <winternl.h>

#define CHECK(condition) do { checks++; if (!(condition)) { failures++; printf("line %d: %s\n", __LINE__, #condition); } } while (0)

static int checks, failures, started;

static BOOL CALLBACK start(PINIT_ONCE once, PVOID argument, PVOID *context)
{
    (void)once, (void)context;
    started += *(int *)argument;
    return TRUE;
}

static FARPROC find(const char *name)
{
    return GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
}

static void memory(void)
{
    HANDLE heap = GetProcessHeap();
    char *block = HeapAlloc(heap, 0, 10), *text;
    HGLOBAL global;
    BSTR name;

    strcpy(block, "012345678");
    CHECK(HeapSize(heap, 0, block) == 10);
    block = HeapReAlloc(heap, HEAP_ZERO_MEMORY, block, 100000);
    CHECK(block && !strcmp(block, "012345678") && !block[10] && !block[99999]);
    CHECK(HeapSize(heap, 0, block) == 100000);
    CHECK(!HeapReAlloc(heap, HEAP_REALLOC_IN_PLACE_ONLY, block, 1 << 24));
    HeapFree(heap, 0, block);

    text = malloc(1);
    for (int size = 1; size <= 4000; size++) {
        text = realloc(text, size);
        text[size - 1] = (char)size;
    }
    CHECK(text[0] == 1 && text[1000] == (char)1001 && text[3999] == (char)4000);
    CHECK(_msize(text) >= 4000);
    free(text);

    global = GlobalAlloc(GMEM_FIXED, 33);
    CHECK(GlobalSize(global) >= 33);
    GlobalFree(global);

    name = SysAllocStringLen(L"payload", 4);
    CHECK(SysStringLen(name) == 4 && SysStringByteLen(name) == 8 && !wcscmp(name, L"payl"));
    CHECK(SysReAllocString(&name, L"stage two") && !wcscmp(name, L"stage two") && SysStringLen(name) == 9);
    SysFreeString(name);
}

static void threads(void)
{
    INIT_ONCE once = INIT_ONCE_STATIC_INIT, lazy = INIT_ONCE_STATIC_INIT;
    SLIST_HEADER *list = _aligned_malloc(sizeof(SLIST_HEADER), 16);
    SLIST_ENTRY *entries = _aligned_malloc(2 * sizeof(SLIST_ENTRY), 16);
    BOOL pending = FALSE;
    void *context = NULL;
    int step = 1;

    CHECK(DecodePointer(EncodePointer(&step)) == &step);
    InitOnceExecuteOnce(&once, start, &step, NULL);
    InitOnceExecuteOnce(&once, start, &step, NULL);
    CHECK(started == 1);
    CHECK(InitOnceBeginInitialize(&lazy, 0, &pending, &context) && pending);
    CHECK(InitOnceComplete(&lazy, 0, list));
    CHECK(InitOnceBeginInitialize(&lazy, 0, &pending, &context) && !pending && context == list);

    InitializeSListHead(list);
    CHECK(!InterlockedPushEntrySList(list, entries));
    CHECK(InterlockedPushEntrySList(list, entries + 1) == entries && QueryDepthSList(list) == 2);
    CHECK(InterlockedPopEntrySList(list) == entries + 1);
    CHECK(InterlockedFlushSList(list) == entries && !InterlockedFlushSList(list));
}

static void modules(void)
{
    typedef NTSTATUS (NTAPI *load_dll)(PWSTR, PULONG, PUNICODE_STRING, PVOID *);
    typedef NTSTATUS (NTAPI *find_export)(PVOID, PANSI_STRING, ULONG, PVOID *);
    typedef IMAGE_NT_HEADERS *(NTAPI *find_header)(PVOID);
    typedef void *(NTAPI *find_data)(PVOID, BOOLEAN, USHORT, PULONG);
    typedef PEB *(NTAPI *find_peb)(void);
    HMODULE kernel = GetModuleHandleW(L"kernel32"), self = GetModuleHandleW(NULL), found = NULL, list[256];
    IMAGE_NT_HEADERS *header = ((find_header)find("RtlImageNtHeader"))(self);
    MODULEINFO information;
    UNICODE_STRING name;
    ANSI_STRING export;
    WCHAR path[MAX_PATH], base[MAX_PATH];
    void *module = NULL, *address = NULL;
    DWORD size = 0;

    CHECK(kernel && kernel == GetModuleHandleA("KERNEL32.DLL") && !GetModuleHandleA("not_loaded.dll"));
    CHECK(GetLastError() == ERROR_MOD_NOT_FOUND);
    CHECK(GetModuleHandleExW(0, L"kernel32.dll", &found) && found == kernel);
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)modules, &found) && found == self);
    CHECK(!GetModuleHandleExW(0, L"not_loaded.dll", &found) && !found);

    RtlInitUnicodeString(&name, L"kernel32.dll");
    CHECK(name.Length == 24 && name.MaximumLength == 26);
    CHECK(((load_dll)find("LdrLoadDll"))(NULL, NULL, &name, &module) == 0 && module == kernel);
    module = NULL;
    CHECK(((load_dll)find("LdrGetDllHandle"))(NULL, NULL, &name, &module) == 0 && module == kernel);
    RtlInitAnsiString(&export, "VirtualAlloc");
    CHECK(((find_export)find("LdrGetProcedureAddress"))(kernel, &export, 0, &address) == 0 && address);
    RtlInitAnsiString(&export, "VirtualAllocWithoutModel");
    CHECK(((find_export)find("LdrGetProcedureAddress"))(kernel, &export, 0, &address) < 0);
    CHECK(!GetProcAddress(kernel, "FlsGetValueNever") && GetLastError() == ERROR_PROC_NOT_FOUND);
    CHECK(((find_peb)find("RtlGetCurrentPeb"))() == NtCurrentTeb()->ProcessEnvironmentBlock);

    CHECK(header == (IMAGE_NT_HEADERS *)((char *)self + ((IMAGE_DOS_HEADER *)self)->e_lfanew));
    CHECK(((find_data)find("RtlImageDirectoryEntryToData"))(self, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &size) ==
          (char *)self + header->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress && size);
    CHECK(GetModuleInformation(GetCurrentProcess(), self, &information, sizeof information));
    CHECK(information.lpBaseOfDll == self && information.SizeOfImage == header->OptionalHeader.SizeOfImage);
    CHECK(EnumProcessModules(GetCurrentProcess(), list, sizeof list, &size) && list[0] == self && size >= 2 * sizeof *list);
    CHECK(GetModuleFileNameExW(GetCurrentProcess(), NULL, path, MAX_PATH));
    CHECK(GetModuleBaseNameW(GetCurrentProcess(), NULL, base, MAX_PATH) && !_wcsicmp(PathFindFileNameW(path), base));
}

static BOOL run(char *place, char answer)
{
    char code[] = {0xB8, answer, 0, 0, 0, 0xC3};

    memcpy(place, code, sizeof code);
    FlushInstructionCache(GetCurrentProcess(), place, sizeof code);
    return ((int (*)(void))place)() == answer;
}

static void rewritten_code(void)
{
    typedef void *(__cdecl *copy_bytes)(void *, const void *, size_t);
    copy_bytes copy = (copy_bytes)GetProcAddress(LoadLibraryA("msvcrt.dll"), "memcpy");
    HANDLE self = GetCurrentProcess();
    char *place = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char code[] = {0xB8, 0, 0, 0, 0, 0xC3};
    DWORD old;
    BOOL answers = copy && place;

    for (int i = 1; i <= 6 && answers; i++) {
        code[1] = i;
        if (i % 2)
            copy(place, code, sizeof code);
        else
            answers = WriteProcessMemory(self, place, code, sizeof code, NULL);
        answers = answers && VirtualProtect(place, 0x1000, PAGE_EXECUTE_READ, &old) &&
                  FlushInstructionCache(self, place, sizeof code) && ((int (*)(void))place)() == i &&
                  VirtualProtect(place, 0x1000, PAGE_READWRITE, &old);
    }
    CHECK(answers);
    VirtualFree(place, 0, MEM_RELEASE);
}

static void pages(void)
{
    typedef NTSTATUS (NTAPI *protect_memory)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
    MEMORY_BASIC_INFORMATION region;
    char *block = VirtualAlloc(NULL, 0x5000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE), *address = NULL, *own = NULL;
    void *unaligned, *first, *second;
    SIZE_T passed = 0;
    SIZE_T size;
    DWORD old = 0;

    CHECK(run(block, 1) && VirtualFree(block, 0, MEM_RELEASE));
    CHECK(VirtualQuery(block, &region, sizeof region) && region.State == MEM_FREE && !region.AllocationBase && region.Protect == PAGE_NOACCESS);
    CHECK(IsBadReadPtr(block, 1) && !VirtualFree(block, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(VirtualAlloc(block, 0x5000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE) == block && run(block, 2));

    memset(block, 'x', 0x5000);
    CHECK(VirtualFree(block + 0x1000, 0x2000, MEM_DECOMMIT) && block[0xFFF] == 'x' && block[0x3000] == 'x');
    CHECK(IsBadReadPtr(block + 0x1000, 1) && IsBadWritePtr(block, 0x1001) && !IsBadWritePtr(block, 0x1000));
    CHECK(!VirtualProtect(block, 0x5000, PAGE_READONLY, &old) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(VirtualQuery(block + 0x1000, &region, sizeof region) && region.State == MEM_RESERVE && region.RegionSize == 0x2000);
    CHECK(region.AllocationBase == block && region.AllocationProtect == PAGE_EXECUTE_READWRITE && !region.Protect);
    CHECK(VirtualAlloc(block + 0x1000, 0x2000, MEM_COMMIT, PAGE_EXECUTE_READWRITE) == block + 0x1000 && !block[0x1000]);
    CHECK(VirtualQuery(block, &region, sizeof region) && region.RegionSize == 0x5000 && region.Type == MEM_PRIVATE);
    CHECK(VirtualProtect(block + 0x2000, 0x1000, PAGE_READONLY, &old) && old == PAGE_EXECUTE_READWRITE);
    CHECK(IsBadWritePtr(block + 0x2000, 1) && !IsBadReadPtr(block, 0x5000));
    CHECK(VirtualQuery(block, &region, sizeof region) && region.RegionSize == 0x2000 && region.Protect == PAGE_EXECUTE_READWRITE);
    CHECK(!VirtualFree(block, 0x5000, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!VirtualFree(block + 0x1000, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS && VirtualFree(block, 0, MEM_RELEASE));
    CHECK(!VirtualAlloc(block, 0x1000, MEM_COMMIT, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_ADDRESS);

    block = VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    VirtualFree(block, 0, MEM_RELEASE);
    first = VirtualAlloc(block, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    second = VirtualAlloc(block + 0x10000, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(first == block && second == block + 0x10000 &&
          !VirtualProtect(block + 0xF000, 0x2000, PAGE_READONLY, &old));
    unaligned = block + 0x3123;
    size = 0x1100;
    CHECK(!((protect_memory)find("NtProtectVirtualMemory"))(GetCurrentProcess(), &unaligned, &size, PAGE_READONLY, &old) &&
          unaligned == block + 0x3000 && size == 0x2000 && old == PAGE_READWRITE);
    VirtualFree(first, 0, MEM_RELEASE);
    VirtualFree(second, 0, MEM_RELEASE);

    while (VirtualQuery(address, &region, sizeof region) == sizeof region) {
        if (region.AllocationBase == GetModuleHandle(NULL) && !own)
            own = region.BaseAddress;
        passed += region.RegionSize;
        address = (char *)region.BaseAddress + region.RegionSize;
    }
    CHECK(own == (char *)GetModuleHandle(NULL) && passed == (SIZE_T)address);
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER && address > (char *)&region);
}

static void text(void)
{
    typedef NTSTATUS (NTAPI *append_text)(PUNICODE_STRING, PCWSTR);
    typedef BOOLEAN (NTAPI *equal_text)(PUNICODE_STRING, PUNICODE_STRING, BOOLEAN);
    WCHAR wide[64] = L"C:\\one\\two.exe", *part;
    char narrow[64] = "Loader", *message = NULL;
    WORD kinds[4];
    UNICODE_STRING left, right;
    ANSI_STRING ansi;
    GUID guid, other;

    CHECK(!wcscmp(PathFindFileNameW(wide), L"two.exe") && !wcscmp(PathFindExtensionW(wide), L".exe"));
    CHECK(PathRemoveFileSpecW(wide) && !wcscmp(wide, L"C:\\one"));
    CHECK(PathAppendW(wide, L"three.dll") && !wcscmp(wide, L"C:\\one\\three.dll"));
    CHECK(PathCombineW(wide, L"C:\\one", L"..\\four") && !wcscmp(wide, L"C:\\four"));
    CHECK(PathFileExistsW(L"C:\\Windows\\System32\\kernel32.dll") && !PathFileExistsW(L"C:\\nothing.here"));
    CHECK((part = StrStrIW(L"one Two three", L"tWO")) && !wcscmp(part, L"Two three") && !StrStrW(part, L"two"));
    CHECK(!StrCmpIW(L"Same", L"sAME") && !StrCmpNIA("payload", "PAYment", 3) && StrToIntA("-42x") == -42);
    CHECK(!strcmp(CharUpperA(narrow), "LOADER") && !strcmp(CharLowerA(narrow), "loader"));
    CHECK(MulDiv(7, 5, 2) == 18 && MulDiv(-7, 5, 2) == -18 && MulDiv(1, 1, 0) == -1);
    CHECK(CompareStringOrdinal(L"b", -1, L"A", -1, TRUE) == CSTR_GREATER_THAN);
    CHECK(IsValidCodePage(1252) && !IsValidCodePage(4242));
    CHECK(GetStringTypeW(CT_CTYPE1, L"aZ 7", 4, kinds) && kinds[0] & C1_LOWER && kinds[1] & C1_UPPER);
    CHECK(kinds[2] & C1_SPACE && kinds[3] & C1_DIGIT && !(kinds[3] & C1_ALPHA));
    CHECK(LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_UPPERCASE, L"abc", 4, wide, 64) == 4 && !wcscmp(wide, L"ABC"));
    CHECK(FormatMessageA(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM, NULL, 2, 0, (char *)&message, 0, NULL) > 5);
    CHECK(message && strlen(message) > 5);

    RtlInitAnsiString(&ansi, "two");
    CHECK(RtlAnsiStringToUnicodeString(&right, &ansi, TRUE) == 0 && right.Length == 6 && !wcscmp(right.Buffer, L"two"));
    left.Buffer = wide, left.Length = 0, left.MaximumLength = sizeof wide;
    CHECK(((append_text)find("RtlAppendUnicodeToString"))(&left, L"TW") == 0);
    CHECK(((append_text)find("RtlAppendUnicodeToString"))(&left, L"O") == 0 && !wcscmp(wide, L"TWO"));
    CHECK(((equal_text)find("RtlEqualUnicodeString"))(&left, &right, TRUE));
    CHECK(!((equal_text)find("RtlEqualUnicodeString"))(&left, &right, FALSE));

    CHECK(!CoCreateGuid(&guid) && !CoCreateGuid(&other) && memcmp(&guid, &other, sizeof guid));
    CHECK(StringFromGUID2(&guid, wide, 64) == 39 && !CLSIDFromString(wide, &other) && !memcmp(&guid, &other, sizeof guid));
}

static void system_state(void)
{
    typedef NTSTATUS (NTAPI *read_version)(OSVERSIONINFOW *);
    SYSTEMTIME moment = {2024, 2, 0, 29, 12, 34, 56, 0}, back;
    FILETIME time, later;
    BY_HANDLE_FILE_INFORMATION information;
    OSVERSIONINFOW version = {.dwOSVersionInfoSize = sizeof version};
    BOOL emulated = 2;
    WORD date, clock;
    WCHAR path[MAX_PATH], *known = NULL;
    char narrow[64];
    BYTE random[16] = {0}, zero[16] = {0};
    char plain[] = "Plaintext";
    struct { DWORD size, room; char *text; } cipher = {9, 9, plain}, key = {3, 3, "Key"};
    DWORD unused, size;
    UINT length;
    VS_FIXEDFILEINFO *fixed;
    void *block;
    HANDLE file;

    CHECK(SystemTimeToFileTime(&moment, &time) && FileTimeToSystemTime(&time, &back));
    CHECK(back.wYear == 2024 && back.wDay == 29 && back.wDayOfWeek == 4 && back.wSecond == 56);
    CHECK(FileTimeToDosDateTime(&time, &date, &clock) && date == (44 << 9 | 2 << 5 | 29) && clock == (12 << 11 | 34 << 5 | 28));
    GetSystemTimeAsFileTime(&later);
    CHECK(CompareFileTime(&time, &later) == -1 && CompareFileTime(&later, &later) == 0);

    CHECK(GetDateFormatA(LOCALE_INVARIANT, 0, &moment, "ddd, dd MMM yyyy", narrow, 64) == 17 && !strcmp(narrow, "Thu, 29 Feb 2024"));
    CHECK(GetTimeFormatA(LOCALE_INVARIANT, 0, &moment, "H:mm:ss 'h'", narrow, 64) == 11 && !strcmp(narrow, "12:34:56 h"));

    CHECK(((read_version)find("RtlGetVersion"))(&version) == 0 && version.dwMajorVersion >= 6 && version.dwPlatformId == 2);
    CHECK(IsWow64Process(GetCurrentProcess(), &emulated) && emulated == (sizeof(void *) == 4));
    CHECK(GetProcessId(GetCurrentProcess()) == GetCurrentProcessId());
    size = MAX_PATH;
    CHECK(QueryFullProcessImageNameW(GetCurrentProcess(), 0, path, &size) && size == wcslen(path) && StrStrIW(path, L"system"));
    CHECK(!((LONG (WINAPI *)(void *, void *))GetProcAddress(LoadLibraryA("advapi32"), "SystemFunction032"))(&cipher, &key));
    CHECK(!memcmp(plain, "\xBB\xF3\x16\xE8\xD9\x40\xAF\x0A\xD3", 9));
    CHECK(GetUserDefaultLocaleName(path, MAX_PATH) == (int)wcslen(path) + 1 && wcslen(path) >= 2);
    CHECK(((BOOLEAN (NTAPI *)(void *, ULONG))GetProcAddress(LoadLibraryA("advapi32"), "SystemFunction036"))(random, 16));
    CHECK(memcmp(random, zero, 16));

    CHECK(!SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, path) && StrStrIW(path, L"\\AppData\\Roaming"));
    CHECK(!SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, NULL, &known) && StrStrIW(known, L"\\AppData\\Local"));
    CHECK(SearchPathW(NULL, L"kernel32", L".dll", MAX_PATH, path, &known) && !_wcsicmp(known, L"kernel32.dll"));
    size = GetFileVersionInfoSizeW(L"kernel32.dll", &unused);
    block = malloc(size);
    CHECK(size && GetFileVersionInfoW(L"kernel32.dll", 0, size, block));
    CHECK(VerQueryValueW(block, L"\\", (void **)&fixed, &length) && length >= 52 && fixed->dwSignature == 0xFEEF04BD);

    GetModuleFileNameW(NULL, path, MAX_PATH);
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(GetFileInformationByHandle(file, &information) && information.nFileSizeLow == GetFileSize(file, NULL));
    CloseHandle(file);
}

static void account(void)
{
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    HANDLE token = NULL;
    DWORD size = 0, name_size = 64, domain_size = 64;
    TOKEN_MANDATORY_LABEL *label;
    SID_NAME_USE use;
    WCHAR name[64], domain[64], *shown = NULL;
    PSID group = NULL;
    LUID debug = {0, 1};
    HKEY key;

    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    GetTokenInformation(token, TokenIntegrityLevel, NULL, 0, &size);
    label = malloc(size);
    CHECK(size && GetTokenInformation(token, TokenIntegrityLevel, label, size, &size));
    CHECK(*GetSidSubAuthorityCount(label->Label.Sid) == 1 && *GetSidSubAuthority(label->Label.Sid, 0) >= SECURITY_MANDATORY_MEDIUM_RID);
    CHECK(AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &group));
    CHECK(GetLengthSid(group) == GetSidLengthRequired(2) && GetSidIdentifierAuthority(group)->Value[5] == 5);
    CHECK(ConvertSidToStringSidW(group, &shown) && !wcscmp(shown, L"S-1-5-32-544"));
    CHECK(LookupAccountSidW(NULL, group, name, &name_size, domain, &domain_size, &use) && !wcscmp(name, L"Administrators"));
    CHECK(LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &debug) && debug.LowPart == 20 && !debug.HighPart);

    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\PeelbackCheck", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &key, NULL));
    CHECK(!RegSetValueExW(key, L"One", 0, REG_SZ, (const BYTE *)L"1", 4) && !RegDeleteValueW(key, L"One"));
    CHECK(RegDeleteValueW(key, L"One") == ERROR_FILE_NOT_FOUND);
    RegCloseKey(key);
    CHECK(!RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\PeelbackCheck"));
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\PeelbackCheck", 0, KEY_READ, &key) == ERROR_FILE_NOT_FOUND);
}

static void files(void)
{
    WCHAR path[MAX_PATH], renamed[MAX_PATH];
    char data[64] = {0};
    FILE *file;
    WIN32_FIND_DATAW found;
    STARTUPINFOW startup = {sizeof startup};
    PROCESS_INFORMATION child;

    GetTempPathW(MAX_PATH, path);
    PathAppendW(path, L"peelback-check.txt");
    file = _wfopen(path, L"w");
    fprintf(file, "%s %04d\n", "start", 42);
    fputs("end", file);
    fputc('!', file);
    fclose(file);
    file = _wfopen(path, L"rb");
    CHECK(file && fread(data, 1, sizeof data, file) == 16 && !strcmp(data, "start 0042\r\nend!"));
    fclose(file);
    GetTempPathW(MAX_PATH, renamed);
    PathAppendW(renamed, L"peelback-renamed.txt");
    CHECK(MoveFileW(path, renamed));
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(FindFirstFileW(path, &found) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    file = _wfopen(renamed, L"rb");
    CHECK(file && fread(data, 1, sizeof data, file) == 16 && !strcmp(data, "start 0042\r\nend!"));
    if (file) fclose(file);
    CHECK(DeleteFileW(renamed));
    CHECK(CreateFileW(renamed, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!SearchPathW(NULL, renamed, NULL, MAX_PATH, path, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!CreateProcessW(renamed, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child) &&
          GetLastError() == ERROR_FILE_NOT_FOUND);
}

static void file_handles(void)
{
    WCHAR path[MAX_PATH];
    DWORD done;
    HANDLE file, alias = INVALID_HANDLE_VALUE, other, self = GetCurrentProcess();
    char a = 0, b = 0, c = 0;
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    GetTempPathW(MAX_PATH, path);
    PathAppendW(path, L"peelback-handles.txt");
    file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE | DELETE, share, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    WriteFile(file, "ab", 2, &done, NULL);
    SetFilePointer(file, 0, NULL, FILE_BEGIN);
    other = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(other == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    other = CreateFileW(path, GENERIC_READ, share, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(DuplicateHandle(self, file, self, &alias, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
          ReadFile(file, &a, 1, &done, NULL) && ReadFile(alias, &b, 1, &done, NULL) &&
          ReadFile(other, &c, 1, &done, NULL) && a == 'a' && b == 'b' && c == 'a');
    CloseHandle(file);
    CloseHandle(alias);
    CloseHandle(other);
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
    CHECK(!DuplicateHandle(self, (HANDLE)0x143954, self, &alias, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
          GetLastError() == ERROR_INVALID_HANDLE);
}

static DWORD WINAPI answer(void *pipe)
{
    char text[8] = {0};
    DWORD count = 0;

    ConnectNamedPipe(pipe, NULL);
    ReadFile(pipe, text, 4, &count, NULL);
    WriteFile(pipe, count == 4 && !strcmp(text, "ping") ? "pong!" : "wrong", 5, &count, NULL);
    FlushFileBuffers(pipe);
    DisconnectNamedPipe(pipe);
    return 0;
}

static void pipes(void)
{
    const WCHAR *name = L"\\\\.\\pipe\\PeelbackCheck";
    HANDLE read, write, thread;
    DWORD count = 0, waiting = 0;
    char text[8] = {0}, *views[2];
    WCHAR path[MAX_PATH], linked[MAX_PATH];
    OVERLAPPED place = {0};

    CHECK(CreatePipe(&read, &write, NULL, 0) && WriteFile(write, "abcdef", 6, &count, NULL) && count == 6);
    CHECK(PeekNamedPipe(read, text, 2, &count, &waiting, NULL) && count == 2 && waiting == 6 && text[1] == 'b');
    CHECK(ReadFile(read, text, 4, &count, NULL) && count == 4 && !memcmp(text, "abcd", 4));
    CloseHandle(write);
    CHECK(ReadFile(read, text, 4, &count, NULL) && count == 2 && !memcmp(text, "ef", 2));
    CHECK(!ReadFile(read, text, 4, &count, NULL) && GetLastError() == ERROR_BROKEN_PIPE);
    CloseHandle(read);

    CHECK(CreateFileW(name, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == 2);
    read = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 64, 64, 0, NULL);
    thread = CreateThread(NULL, 0, answer, read, 0, NULL);
    write = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(write != INVALID_HANDLE_VALUE && WriteFile(write, "ping", 4, &count, NULL));
    CHECK(ReadFile(write, text, 5, &count, NULL) && count == 5 && !memcmp(text, "pong!", 5));
    CloseHandle(write);
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    CloseHandle(read);

    GetTempPathW(MAX_PATH, path);
    PathCombineW(linked, path, L"peelback-link.txt");
    PathAppendW(path, L"peelback-place.txt");
    write = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(write, "0123456789", 10, &count, NULL);
    place.Offset = 7;
    CHECK(ReadFile(write, text, 2, &count, &place) && !memcmp(text, "78", 2) && place.InternalHigh == 2);
    CloseHandle(write);
    thread = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    views[0] = MapViewOfFile(thread, FILE_MAP_WRITE, 0, 0x10000, 0x100);
    views[1] = MapViewOfFile(thread, FILE_MAP_READ, 0, 0, 0);
    strcpy(views[0], "seen twice");
    CHECK(!strcmp(views[1] + 0x10000, "seen twice"));
    CHECK(UnmapViewOfFile(views[0]) && !strcmp(views[1] + 0x10000, "seen twice") && UnmapViewOfFile(views[1]));
    CHECK(CreateHardLinkW(linked, path, NULL) && GetFileAttributesW(linked) != INVALID_FILE_ATTRIBUTES);
    CHECK(DeleteFileW(path) && DeleteFileW(linked));
}

static HANDLE event, semaphore;
static volatile LONG rounds, freed, awake;
static DWORD slot;
static void *back;

static DWORD WINAPI worker(void *argument)
{
    WaitForSingleObject(event, INFINITE);
    TlsSetValue(slot, argument);
    for (int round = 0; round < 10; round++) {
        InterlockedIncrement(&rounds);
        Sleep(1);
    }
    ReleaseSemaphore(semaphore, 1, NULL);
    return TlsGetValue(slot) == argument ? (DWORD)(DWORD_PTR)argument : 0;
}

static void CALLBACK fiber(void *argument)
{
    InterlockedAdd(&rounds, *(int *)argument);
    SwitchToFiber(back);
}

static void CALLBACK timer(void *argument, BOOLEAN fired)
{
    (void)fired;
    SetEvent(argument);
}

static void WINAPI release_slot(void *value)
{
    freed += value != NULL;
}

static VOID CALLBACK queued(ULONG_PTR value)
{
    rounds += (LONG)value;
}

static DWORD registered_timeout, pool_result;

static void CALLBACK registered_wait(void *finished, BOOLEAN timed_out)
{
    registered_timeout = timed_out;
    SetEvent(finished);
}

static void CALLBACK pool_wait(PTP_CALLBACK_INSTANCE instance, void *finished, PTP_WAIT wait, TP_WAIT_RESULT result)
{
    (void)instance, (void)wait;
    pool_result = result;
    SetEvent(finished);
}

static void callback_timeouts(void)
{
    HANDLE pending = CreateEventW(NULL, TRUE, FALSE, NULL), finished = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE registration;
    PTP_WAIT wait = CreateThreadpoolWait(pool_wait, finished, NULL);
    FILETIME due = {0xFFFCF2C0, 0xFFFFFFFF}; /* 20 ms from now */

    CHECK(RegisterWaitForSingleObject(&registration, pending, registered_wait, finished, 20, WT_EXECUTEONLYONCE) &&
          WaitForSingleObject(finished, 5000) == WAIT_OBJECT_0 && registered_timeout == TRUE);
    ResetEvent(finished);
    SetThreadpoolWait(wait, pending, &due);
    CHECK(WaitForSingleObject(finished, 5000) == WAIT_OBJECT_0 && pool_result == WAIT_TIMEOUT);
}

static DWORD WINAPI mutex_waiter(void *mutex)
{
    if (WaitForSingleObject(mutex, 0) != WAIT_TIMEOUT ||
        ReleaseMutex(mutex) || GetLastError() != ERROR_NOT_OWNER)
        return 1;
    return WaitForSingleObject(mutex, INFINITE) == WAIT_OBJECT_0 ? 0 : 2;
}

static void mutexes(void)
{
    DWORD code;
    HANDLE mutex = CreateMutexW(NULL, TRUE, L"Local\\PeelbackSystemMutex");
    CHECK(mutex && GetLastError() == ERROR_SUCCESS);
    HANDLE second = CreateMutexW(NULL, TRUE, L"Local\\PeelbackSystemMutex");
    CHECK(second && GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(WaitForSingleObject(second, 0) == WAIT_OBJECT_0);
    HANDLE worker = CreateThread(NULL, 0, mutex_waiter, second, 0, NULL);
    Sleep(10);
    CHECK(worker && WaitForSingleObject(worker, 0) == WAIT_TIMEOUT);
    CHECK(ReleaseMutex(mutex));
    CHECK(ReleaseMutex(second));
    CHECK(!ReleaseMutex(mutex) && GetLastError() == ERROR_NOT_OWNER);
    CHECK(WaitForSingleObject(worker, INFINITE) == WAIT_OBJECT_0 && GetExitCodeThread(worker, &code) && code == 0);
    CHECK(WaitForSingleObject(mutex, 0) == WAIT_ABANDONED);
    CHECK(ReleaseMutex(mutex));
    CloseHandle(worker);
    CloseHandle(second);
    CloseHandle(mutex);
}

static void waiting(void)
{
    HANDLE threads[3], fired, queue = NULL;
    DWORD code = 0, index;
    int hundred = 100;
    ULONGLONG before;
    MSG message;

    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    semaphore = CreateSemaphoreW(NULL, 0, 3, NULL);
    slot = TlsAlloc();
    for (int i = 0; i < 3; i++)
        threads[i] = CreateThread(NULL, 0, worker, (void *)(DWORD_PTR)(i + 1), 0, NULL);
    CHECK(WaitForSingleObject(threads[0], 0) == WAIT_TIMEOUT && GetExitCodeThread(threads[0], &code) && code == STILL_ACTIVE);
    SetEvent(event);
    CHECK(WaitForMultipleObjects(3, threads, TRUE, INFINITE) == WAIT_OBJECT_0 && rounds == 30);
    CHECK(GetExitCodeThread(threads[2], &code) && code == 3 && !TlsGetValue(slot));
    CHECK(!WaitForSingleObject(semaphore, 0) && !WaitForSingleObject(semaphore, 0) && !WaitForSingleObject(semaphore, 0));
    CHECK(WaitForSingleObject(semaphore, 5) == WAIT_TIMEOUT);
    ResetEvent(event);
    CHECK(WaitForSingleObject(event, 0) == WAIT_TIMEOUT);

    PeekMessageW(&message, NULL, 0, 0, PM_NOREMOVE);
    CHECK(MsgWaitForMultipleObjects(1, &event, FALSE, 20, QS_ALLINPUT) == WAIT_TIMEOUT);
    PostThreadMessageW(GetCurrentThreadId(), WM_APP, 7, 0);
    CHECK(MsgWaitForMultipleObjects(1, &event, FALSE, INFINITE, QS_ALLINPUT) == WAIT_OBJECT_0 + 1);
    CHECK(PeekMessageW(&message, NULL, 0, 0, PM_REMOVE) && message.message == WM_APP && message.wParam == 7);
    CHECK(MsgWaitForMultipleObjectsEx(1, threads, INFINITE, QS_ALLINPUT, 0) == WAIT_OBJECT_0);

    before = GetTickCount64();
    Sleep(50);
    CHECK(GetTickCount64() - before >= 30 && GetTickCount64() - before < 5000);
    fired = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(CreateTimerQueueTimer(&queue, NULL, timer, fired, 10, 0, WT_EXECUTEONLYONCE) && !WaitForSingleObject(fired, 5000));
    QueueUserAPC(queued, GetCurrentThread(), 1000);
    CHECK(SleepEx(1, TRUE) == WAIT_IO_COMPLETION && rounds == 1030);

    back = ConvertThreadToFiber(NULL);
    SwitchToFiber(CreateFiber(0, fiber, &hundred));
    CHECK(rounds == 1130);
    index = FlsAlloc(release_slot);
    CHECK(FlsSetValue(index, &hundred) && FlsGetValue(index) == &hundred && FlsFree(index) && freed == 1);
}

static DWORD WINAPI sleeper(void *result)
{
    awake = 1;
    *(DWORD *)result = SleepEx(INFINITE, TRUE);
    return 0;
}

static VOID CALLBACK first_part(ULONG_PTR value)
{
    rounds = rounds * 10 + (LONG)value;
}

static DWORD WINAPI second_part(void *value)
{
    first_part((ULONG_PTR)value);
    ((void (NTAPI *)(NTSTATUS))find("RtlExitUserThread"))(77);
    return 1;
}

static NTSTATUS open_file(HANDLE *file, WCHAR *path, ULONG access, ULONG disposition, IO_STATUS_BLOCK *status)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;

    RtlInitUnicodeString(&name, path);
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    return NtCreateFile(file, access | SYNCHRONIZE, &attributes, status, NULL, FILE_ATTRIBUTE_NORMAL, 0, disposition,
                        0x20, NULL, 0);
}

static void native(void)
{
    STARTUPINFOA startup = {sizeof startup};
    PROCESS_INFORMATION child;
    char copy[MAX_PATH + 16];
    typedef NTSTATUS (NTAPI *Transfer)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, LARGE_INTEGER *, ULONG *);
    typedef NTSTATUS (NTAPI *FileInformation)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);
    typedef NTSTATUS (NTAPI *Handles)(HANDLE *, ULONG, void *, ULONG, ULONG);
    HANDLE file, thread, both[2], key;
    IO_STATUS_BLOCK status;
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING name;
    LARGE_INTEGER place = {{0}}, limit;
    ULONGLONG standard[3] = {0}, now[2], partial[4];
    DWORD result = 0, code = 0;
    ULONG size;
    WCHAR path[MAX_PATH + 4] = L"\\??\\";
    char text[8] = {0};
    void *image = NULL;
    SIZE_T length = 0;

    GetTempPathW(MAX_PATH, path + 4);
    PathAppendW(path + 4, L"peelback-native.txt");
    CHECK(!open_file(&file, path, GENERIC_READ | GENERIC_WRITE, 5, &status));
    CHECK(!((Transfer)find("NtWriteFile"))(file, NULL, NULL, NULL, &status, "native file", 11, NULL, NULL) && status.Information == 11);
    place.QuadPart = 7;
    CHECK(!((Transfer)find("NtReadFile"))(file, NULL, NULL, NULL, &status, text, 8, &place, NULL) && status.Information == 4);
    CHECK(!memcmp(text, "file", 4));
    CHECK(((Transfer)find("NtReadFile"))(file, NULL, NULL, NULL, &status, text, 8, NULL, NULL) == (NTSTATUS)0xC0000011);
    CHECK(!((FileInformation)find("NtQueryInformationFile"))(file, &status, standard, 24, 5) && standard[1] == 11);
    place.QuadPart = 6;
    CHECK(!((FileInformation)find("NtSetInformationFile"))(file, &status, &place, 8, 20) && GetFileSize(file, NULL) == 6);
    CHECK(SetFileInformationByHandle(file, FileEndOfFileInfo, &standard[1], 8) && GetFileSize(file, NULL) == 11);
    CHECK(!NtClose(file) && open_file(&file, L"\\??\\C:\\Windows\\no such file", GENERIC_READ, 1, &status) == (NTSTATUS)0xC0000034);
    CHECK(DeleteFileW(path + 4));

    CHECK(!((NTSTATUS (NTAPI *)(void *))find("NtQuerySystemTime"))(&now[0]) && now[0] >> 32 > 0x01D00000);
    CHECK(!((NTSTATUS (NTAPI *)(void *, void *))find("NtQueryPerformanceCounter"))(&now[0], &now[1]) && now[1]);
    CHECK(!((NTSTATUS (NTAPI *)(HANDLE *, ULONG, void *, BOOLEAN))find("NtCreateMutant"))(&both[0], MUTEX_ALL_ACCESS, NULL, FALSE));
    CHECK(!((Handles)find("NtCreateSemaphore"))(&both[1], SEMAPHORE_ALL_ACCESS, NULL, 0, 5));
    limit.QuadPart = -100000;
    CHECK(((NTSTATUS (NTAPI *)(ULONG, HANDLE *, int, BOOLEAN, LARGE_INTEGER *))find("NtWaitForMultipleObjects"))(
              2, both, 0, FALSE, &limit) == WAIT_TIMEOUT);
    CHECK(!((NTSTATUS (NTAPI *)(HANDLE, ULONG, ULONG *))find("NtReleaseSemaphore"))(both[1], 1, NULL));
    CHECK(!((NTSTATUS (NTAPI *)(ULONG, HANDLE *, int, BOOLEAN, LARGE_INTEGER *))find("NtWaitForMultipleObjects"))(
              2, both, 0, FALSE, &limit));

    RtlInitUnicodeString(&name, L"\\KnownDlls\\kernel32.dll");
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    CHECK(!((NTSTATUS (NTAPI *)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *))find("NtOpenSection"))(&file, SECTION_MAP_READ, &attributes));
    CHECK(((NTSTATUS (NTAPI *)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, void *, SIZE_T *, int, ULONG, ULONG))find("NtMapViewOfSection"))(
              file, GetCurrentProcess(), &image, 0, 0, NULL, &length, 1, 0, PAGE_READONLY) >= 0);
    CHECK(!memcmp(image, "MZ", 2) && length > 0x1000);
    file = CreateFileW(L"C:\\Windows\\System32\\ntdll.dll", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    image = MapViewOfFile(CreateFileMappingW(file, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL), FILE_MAP_READ, 0, 0, 0);
    CHECK(image && !memcmp(image, "MZ", 2));
    GetTempPathA(sizeof copy, copy);
    strcat(copy, "clean.dll");
    CHECK(CopyFileA("C:\\Windows\\System32\\ntdll.dll", copy, FALSE) && GetFileAttributesA(copy) != INVALID_FILE_ATTRIBUTES);
    DeleteFileA(copy);
    CHECK(CreateProcessA("C:\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &startup, &child));
    CHECK(ReadProcessMemory(child.hProcess, GetModuleHandleA("ntdll.dll"), copy, 2, NULL) && !memcmp(copy, "MZ", 2));
    CHECK(SuspendThread(child.hThread) == 1 && ResumeThread(child.hThread) == 2);
    CHECK(QueueUserAPC(first_part, child.hThread, 1) && WaitForSingleObject(child.hProcess, 0) == WAIT_TIMEOUT);
    CHECK(WaitForSingleObject(child.hThread, 0) == WAIT_TIMEOUT && GetExitCodeProcess(child.hProcess, &code) && code == STILL_ACTIVE);
    CHECK(TerminateProcess(child.hProcess, 73) && WaitForSingleObject(child.hProcess, 5000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(child.hProcess, &code) && code == 73);
    CHECK(WaitForSingleObject(child.hThread, 0) == WAIT_OBJECT_0 && GetExitCodeThread(child.hThread, &code) && code == 73);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);

    SHELLEXECUTEINFOW execute = {sizeof execute, SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC};
    execute.lpFile = L"C:\\Windows\\System32\\cmd.exe";
    execute.lpParameters = L"/c exit 0";
    execute.nShow = SW_HIDE;
    CHECK(ShellExecuteExW(&execute) && execute.hProcess && WaitForSingleObject(execute.hProcess, 5000) == WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(execute.hProcess, &code) && code == 0 && CloseHandle(execute.hProcess));
    execute.fMask = SEE_MASK_NOASYNC;
    execute.hProcess = NULL;
    CHECK(ShellExecuteExW(&execute) && !execute.hProcess);

    RtlInitUnicodeString(&name, L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion");
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    CHECK(!((NTSTATUS (NTAPI *)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *))find("NtOpenKey"))(&key, KEY_READ, &attributes));
    RtlInitUnicodeString(&name, L"SystemRoot");
    CHECK(((NTSTATUS (NTAPI *)(HANDLE, UNICODE_STRING *, int, void *, ULONG, ULONG *))find("NtQueryValueKey"))(
              key, &name, 2, partial, 12, &size) == (NTSTATUS)0x80000005 && size == 12 + 2 * sizeof "C:\\Windows");
    CHECK(((DWORD *)partial)[1] == REG_SZ);
    NtClose(key);

    rounds = 0;
    thread = CreateThread(NULL, 0, second_part, (void *)3, CREATE_SUSPENDED, NULL);
    QueueUserAPC(first_part, thread, 1);
    QueueUserAPC(first_part, thread, 2);
    ResumeThread(thread);
    CHECK(!WaitForSingleObject(thread, 5000) && rounds == 123);
    CHECK(GetExitCodeThread(thread, &code) && code == 77);

    thread = CreateThread(NULL, 0, sleeper, &result, 0, NULL);
    while (!awake)
        Sleep(1);
    Sleep(20);
    CHECK(QueueUserAPC(first_part, thread, 4) && !WaitForSingleObject(thread, 5000));
    CHECK(rounds == 1234 && result == WAIT_IO_COMPLETION);
    CHECK(SignalObjectAndWait(event, thread, 5000, FALSE) == WAIT_OBJECT_0);
}

static void section_views(void)
{
    typedef NTSTATUS (NTAPI *CreateSection)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
    typedef NTSTATUS (NTAPI *MapSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, int, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *UnmapSection)(HANDLE, void *);
    CreateSection create = (CreateSection)find("NtCreateSection");
    MapSection map = (MapSection)find("NtMapViewOfSection");
    UnmapSection unmap = (UnmapSection)find("NtUnmapViewOfSection");
    HANDLE section = NULL, process = GetCurrentProcess();
    LARGE_INTEGER maximum, offset;
    void *whole = NULL, *part = NULL;
    SIZE_T entire = 0, length = 0x1234;
    BOOL shared = FALSE;

    maximum.QuadPart = 0x20000;
    offset.QuadPart = 0x10000;
    if (!create(&section, SECTION_MAP_READ | SECTION_MAP_WRITE, NULL, &maximum, PAGE_READWRITE, SEC_COMMIT, NULL) &&
        !map(section, process, &whole, 0, 0, NULL, &entire, 2, 0, PAGE_READWRITE) &&
        !map(section, process, &part, 0, 0, &offset, &length, 2, 0, PAGE_READWRITE)) {
        ((char *)whole)[0] = 'a';
        ((char *)whole)[0x10000] = 'b';
        if (*(char *)part == 'b')
            *(char *)part = 'c';
        shared = length == 0x2000 && ((char *)whole)[0] == 'a' && ((char *)whole)[0x10000] == 'c';
    }
    CHECK(shared);
    if (part)
        unmap(process, part);
    if (whole)
        unmap(process, whole);
    if (section)
        NtClose(section);

    section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    whole = MapViewOfFileEx(section, FILE_MAP_WRITE, 0, 0, 0x20000, (void *)0x32000000);
    part = NULL;
    length = 0x1000;
    shared = FALSE;
    if (whole && !map(section, process, &part, 0, 0, &offset, &length, 2, 0, PAGE_READWRITE)) {
        char *third = MapViewOfFileEx(section, FILE_MAP_WRITE, 0, 0x10000, 0x2000, (void *)0x33000000);
        CloseHandle(section);
        ((volatile char *)whole)[0x10000] = 'a';
        if (third && *(volatile char *)part == 'a' && *(volatile char *)third == 'a') {
            *(volatile char *)part = 'b';
            shared = UnmapViewOfFile(third) && ((volatile char *)whole)[0x10000] == 'b';
        }
        unmap(process, part);
        UnmapViewOfFile(whole);
    }
    CHECK(shared);
}

static BOOL ends_with(const WCHAR *text, USHORT size, const WCHAR *end)
{
    size_t length = wcslen(end);

    return size / 2 >= length && !_wcsnicmp(text + size / 2 - length, end, length);
}

static void questions(void)
{
    typedef NTSTATUS (NTAPI *Question)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (NTAPI *SystemQuestion)(int, void *, ULONG, ULONG *);
    Question process = (Question)find("NtQueryInformationProcess"), about = (Question)find("NtQueryInformationThread");
    SystemQuestion about_system = (SystemQuestion)find("NtQuerySystemInformation");
    HANDLE self = GetCurrentProcess(), thread;
    ULONG_PTR words[8] = {0}, port = 1;
    ULONG size = 0, flags = 0;
    CONTEXT context = {0};
    SYSTEM_BASIC_INFORMATION basic;
    SYSTEM_INFO system;
    BYTE answer[2] = {9, 9};
    DECLSPEC_ALIGN(8) BYTE name[1024];  // Windows refuses a buffer that is not aligned for these questions.
    UNICODE_STRING *path = (UNICODE_STRING *)name;
    DWORD id = 0, code = 0;

    CHECK(!process(self, 0, words, 6 * sizeof *words, &size) && size == 6 * sizeof *words);
    CHECK(words[1] == (ULONG_PTR)NtCurrentTeb()->ProcessEnvironmentBlock && words[4] == GetCurrentProcessId());
    CHECK(process(self, 0, words, 4, NULL) == (NTSTATUS)0xC0000004);
    CHECK(!process(self, 7, &port, sizeof port, NULL) && !port);
    CHECK(process(self, 0x1E, &port, sizeof port, NULL) == (NTSTATUS)0xC0000353);
    CHECK(!process(self, 0x1F, &flags, 4, NULL) && flags == 1);
    CHECK(!process(self, 0x1B, name, sizeof name, &size) && size == sizeof *path + path->MaximumLength);
    CHECK(ends_with(path->Buffer, path->Length, L".exe") && path->Buffer[0] == '\\');
    CHECK(!about_system(0, &basic, sizeof basic, &size) && size == sizeof basic);
    GetSystemInfo(&system);
    CHECK((DWORD)basic.NumberOfProcessors == system.dwNumberOfProcessors);
    CHECK(!about_system(0x23, answer, 2, NULL) && !answer[0]);
    CHECK(about_system(5, words, sizeof words, &size) == (NTSTATUS)0xC0000004 && size > sizeof words);
    CHECK(!((NTSTATUS (NTAPI *)(HANDLE, void *, int, void *, SIZE_T, SIZE_T *))find("NtQueryVirtualMemory"))(
              self, (void *)find("NtClose"), 2, name, sizeof name, NULL));
    CHECK(ends_with(path->Buffer, path->Length, L"\\ntdll.dll"));

    rounds = 0;
    thread = CreateThread(NULL, 0, second_part, (void *)5, CREATE_SUSPENDED, &id);
    CHECK(!about(thread, 0, words, sizeof(ULONG_PTR) * 5 + 8, NULL) && words[2] == GetCurrentProcessId() && words[3] == id);
    CHECK(!about(GetCurrentThread(), 0, words, sizeof(ULONG_PTR) * 5 + 8, NULL) && words[1] == (ULONG_PTR)NtCurrentTeb());
    context.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(thread, &context));
#ifdef _WIN64
    CHECK(context.Rcx == (ULONG_PTR)second_part && context.Rdx == 5 && context.Rip == (ULONG_PTR)find("RtlUserThreadStart"));
    context.Rdx = 6;
#else
    CHECK(context.Eax == (ULONG_PTR)second_part && context.Ebx == 5 && context.Eip == (ULONG_PTR)find("RtlUserThreadStart"));
    context.Ebx = 6;
#endif
    CHECK(SetThreadContext(thread, &context) && ResumeThread(thread) == 1);
    CHECK(!WaitForSingleObject(thread, 5000) && GetExitCodeThread(thread, &code) && code == 77 && rounds == 6);
}

static LONG CALLBACK handler(EXCEPTION_POINTERS *exception)
{
    if (exception->ExceptionRecord->ExceptionCode != 0xE0001234 || exception->ExceptionRecord->NumberParameters != 2)
        return EXCEPTION_CONTINUE_SEARCH;
    rounds = (LONG)exception->ExceptionRecord->ExceptionInformation[1];
    return EXCEPTION_CONTINUE_EXECUTION;
}

static LONG CALLBACK ignore_exception(EXCEPTION_POINTERS *exception)
{
    (void)exception;
    return EXCEPTION_CONTINUE_SEARCH;
}

static char *fault_page;
static volatile unsigned write_faults;

static LONG CALLBACK resume_write(EXCEPTION_POINTERS *exception)
{
    const EXCEPTION_RECORD *record = exception->ExceptionRecord;
    DWORD old;
    if (record->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || record->ExceptionInformation[0] != 1 ||
        record->ExceptionInformation[1] != (ULONG_PTR)fault_page)
        return EXCEPTION_CONTINUE_SEARCH;
    ++write_faults;
    return VirtualProtect(fault_page, 1, PAGE_READWRITE, &old) ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}

static void page_faults(void)
{
    char *memory = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *veh = AddVectoredExceptionHandler(1, resume_write);
    DWORD old;

    fault_page = memory + 0x1000;
    if (VirtualProtect(fault_page, 1, PAGE_NOACCESS, &old) && VirtualProtect(memory, 0x3000, PAGE_READWRITE, &old))
        *(volatile char *)fault_page = 3;
    CHECK(*fault_page == 3 && write_faults == 0);
    if (VirtualProtect(fault_page, 1, PAGE_READONLY, &old))
        *(volatile char *)fault_page = 4;
    CHECK(*fault_page == 4 && write_faults == 1);
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(memory, 0, MEM_RELEASE);
}

static void process_memory(void)
{
    HANDLE self = GetCurrentProcess();
    char *page = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    char a = 3, b = 0;
    DWORD old;
    SIZE_T done = 99;

    *page = 1;
    VirtualProtect(page, 1, PAGE_NOACCESS, &old);
    CHECK(!ReadProcessMemory(self, page, &b, 1, &done) && GetLastError() == ERROR_PARTIAL_COPY && !done);
    CHECK(!WriteProcessMemory(self, page, &a, 1, NULL) && GetLastError() == ERROR_NOACCESS);
    VirtualProtect(page, 1, PAGE_READONLY, &old);
    CHECK(!WriteProcessMemory(self, page, &a, 1, NULL) && *page == 1);
    VirtualProtect(page, 1, PAGE_EXECUTE_READ, &old);
    CHECK(WriteProcessMemory(self, page, &a, 1, &done) && done == 1 && *page == a);
    VirtualFree(page, 0, MEM_RELEASE);
}

static BOOL CALLBACK enum_exception(HWND window, LPARAM value)
{
    ULONG_PTR parameters[] = {1, (ULONG_PTR)value};
    (void)window;
    RaiseException(0xE0001234, 0, 2, parameters);
    return FALSE;
}

static void enumeration(void)
{
    void *veh = AddVectoredExceptionHandler(1, handler);
    HWND window = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
    CHECK(window && !EnumWindows(enum_exception, 81) && rounds == 81);
    if (window)
        DestroyWindow(window);
    RemoveVectoredExceptionHandler(veh);
}

static void address_space(void)
{
    MEMORY_BASIC_INFORMATION region;
    ULONG_PTR parameters[2] = {1, 77};
    SYSTEM_INFO machine;
    DWORD old = 0;
    char *memory = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *first = AddVectoredExceptionHandler(0, ignore_exception);
    void *veh = AddVectoredExceptionHandler(0, handler), *later;
    HANDLE mapping;
    int *view, *other, *whole, *copy;

    CHECK(memory && !((DWORD_PTR)memory & 0xFFFF) && !memory[0x2FFF]);
    CHECK(VirtualProtect(memory + 0x1000, 0x1000, PAGE_READONLY, &old) && old == PAGE_READWRITE);
    CHECK(VirtualQuery(memory + 0x1234, &region, sizeof region) == sizeof region && region.BaseAddress == memory + 0x1000);
    CHECK(region.Protect == PAGE_READONLY && region.State == MEM_COMMIT && region.AllocationBase == memory);
    CHECK(VirtualFree(memory, 0, MEM_RELEASE));
    if (RemoveVectoredExceptionHandler(first)) {
        later = AddVectoredExceptionHandler(0, ignore_exception);
        if (later && later != veh && RemoveVectoredExceptionHandler(later))
            RaiseException(0xE0001234, 0, 2, parameters);
    }
    CHECK(rounds == 77 && RemoveVectoredExceptionHandler(veh));

    mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    view = MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    CHECK(view && !view[100]);
    view[100] = 5;
    other = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
    CHECK(other && other[100] == 5);
    copy = MapViewOfFile(mapping, FILE_MAP_COPY, 0, 0, 0);
    if (copy && copy[100] == 5)
        copy[100] = 7;
    CHECK(copy && copy[100] == 7 && view[100] == 5 && other[100] == 5 && UnmapViewOfFile(copy));
    CHECK(UnmapViewOfFile(view) && UnmapViewOfFile(other));
    mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    view = MapViewOfFileEx(mapping, FILE_MAP_WRITE, 0, 0, 0x10000, (void *)0x31000000);
    CHECK(view == (int *)0x31000000);
    view[0] = 9;
    other = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0x10000, 0x1000);
    whole = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
    other[0] = 6;
    CHECK(whole && whole[0] == 9 && whole[0x10000 / sizeof *whole] == 6);
    GetSystemInfo(&machine);
    CHECK(machine.dwPageSize == 4096 && machine.dwAllocationGranularity == 65536 && machine.dwNumberOfProcessors >= 1);
}

static void surroundings(void)
{
    PROCESSENTRY32W process = {.dwSize = sizeof process};
    WIN32_FIND_DATAW entry;
    HANDLE list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0), search;
    WCHAR value[MAX_PATH], path[MAX_PATH], **arguments;
    int count = 0, seen = 0;
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BYTE digest[32];
    DWORD size = 16;

    CHECK(Process32FirstW(list, &process));
    do
        seen += process.th32ProcessID == GetCurrentProcessId();
    while (Process32NextW(list, &process));
    CHECK(seen == 1 && GetLastError() == ERROR_NO_MORE_FILES);
    CloseHandle(list);

    CHECK(SetEnvironmentVariableW(L"PeelbackCheck", L"value") && GetEnvironmentVariableW(L"PEELBACKCHECK", value, MAX_PATH) == 5);
    CHECK(ExpandEnvironmentStringsW(L"<%PeelbackCheck%>", value, MAX_PATH) == 8 && !wcscmp(value, L"<value>"));
    CHECK(SetEnvironmentVariableW(L"PeelbackCheck", NULL) && !GetEnvironmentVariableW(L"PeelbackCheck", value, MAX_PATH));
    CHECK(GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    arguments = CommandLineToArgvW(L"\"a b\" c \\\"d", &count);
    CHECK(count == 3 && !wcscmp(arguments[0], L"a b") && !wcscmp(arguments[2], L"\"d"));

    GetTempPathW(MAX_PATH, path);
    PathAppendW(path, L"peelback-folder");
    CHECK(CreateDirectoryW(path, NULL) && PathIsDirectoryW(path) && !CreateDirectoryW(path, NULL));
    CHECK(GetLastError() == ERROR_ALREADY_EXISTS && RemoveDirectoryW(path) && !PathFileExistsW(path));
    CHECK((search = FindFirstFileW(L"C:\\Windows\\System32\\kernel32.*", &entry)) != INVALID_HANDLE_VALUE);
    CHECK(!_wcsicmp(entry.cFileName, L"kernel32.dll") && entry.nFileSizeLow && FindClose(search));

    CHECK(CryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    CHECK(CryptCreateHash(provider, CALG_MD5, 0, 0, &hash) && CryptHashData(hash, (const BYTE *)"abc", 3, 0));
    CHECK(CryptGetHashParam(hash, HP_HASHVAL, digest, &size, 0) && digest[0] == 0x90 && digest[15] == 0x72);
    CHECK(!BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0));
    CHECK(!BCryptHash(algorithm, NULL, 0, (BYTE *)"abc", 3, digest, 32) && digest[0] == 0xBA && digest[31] == 0xAD);
}

static void resources(void)
{
    char text[32];
    wchar_t *pointer = NULL;
    HRSRC found = FindResourceA(NULL, "#7", (char *)RT_RCDATA);
    HBITMAP picture, section;
    BITMAP shape;
    DWORD pixels[4] = {0}, *memory = NULL;
    HDC screen = GetDC(NULL), context = CreateCompatibleDC(screen);
    HGDIOBJ before;
    BITMAPINFO info = {{sizeof(BITMAPINFOHEADER), 2, -2, 1, 32, BI_RGB}};

    CHECK(found && SizeofResource(NULL, found) == 7 && !memcmp(LockResource(LoadResource(NULL, found)), "payload", 7));
    found = FindResourceW(GetModuleHandleW(NULL), L"named", (wchar_t *)RT_RCDATA);
    CHECK(found && *(DWORD *)LockResource(LoadResource(NULL, found)) == 0x56781234 && !FindResourceA(NULL, "none", (char *)RT_RCDATA));
    CHECK(LoadStringA(GetModuleHandleW(NULL), 100, text, 32) == 10 && !strcmp(text, "first text"));
    CHECK(LoadStringA(GetModuleHandleW(NULL), 101, text, 4) == 3 && !strcmp(text, "sec") && !LoadStringA(GetModuleHandleW(NULL), 300, text, 32));
    CHECK(LoadStringW(GetModuleHandleW(NULL), 101, (wchar_t *)&pointer, 0) == 6 && !wcsncmp(pointer, L"second", 6));

    picture = LoadBitmapA(GetModuleHandleW(NULL), "PIC");
    CHECK(picture && GetObjectA(picture, sizeof(shape), &shape) == sizeof(shape) && shape.bmWidth == 2 && shape.bmHeight == 2);
    CHECK(shape.bmBitsPixel == 32 && shape.bmWidthBytes == 8 && !shape.bmBits);
    CHECK(GetBitmapBits(picture, sizeof(pixels), pixels) == 16 && (pixels[0] & 0xFFFFFF) == 0x090807 && (pixels[3] & 0xFFFFFF) == 0x060504);
    before = SelectObject(context, picture);
    CHECK(before && GetPixel(context, 1, 0) == 0x0A0B0C && GetPixel(context, 0, 1) == 0x010203 && GetPixel(context, 2, 0) == CLR_INVALID);
    CHECK(SelectObject(context, before) == picture);
    CHECK(GetDIBits(screen, picture, 0, 2, pixels, &info, DIB_RGB_COLORS) == 2 && (pixels[2] & 0xFFFFFF) == 0x030201);
    info.bmiHeader.biHeight = 2;
    CHECK(GetDIBits(screen, picture, 0, 2, pixels, &info, DIB_RGB_COLORS) == 2 && (pixels[0] & 0xFFFFFF) == 0x030201);
    CHECK(DeleteObject(picture));

    picture = LoadImageA(GetModuleHandleW(NULL), "PIC", IMAGE_BITMAP, 0, 0, LR_CREATEDIBSECTION);
    CHECK(GetObjectA(picture, sizeof(shape), &shape) && shape.bmBitsPixel == 24 && shape.bmBits && ((BYTE *)shape.bmBits)[8] == 7);
    CHECK(GetBitmapBits(picture, sizeof(pixels), pixels) == 12 && pixels[0] == 0x0A090807);
    section = CreateDIBSection(screen, &info, DIB_RGB_COLORS, (void **)&memory, NULL, 0);
    CHECK(section && memory && !memory[3]);
    memory[3] = 0x112233;
    before = SelectObject(context, section);
    CHECK(GetPixel(context, 1, 0) == 0x332211 && GetBitmapBits(section, 8, pixels) == 8 && pixels[1] == 0x112233);
    SelectObject(context, before);
    DeleteObject(section);
    section = CreateBitmap(1, 2, 1, 32, "abcdefgh");
    CHECK(GetBitmapBits(section, 8, text) == 8 && !memcmp(text, "abcdefgh", 8) && DeleteObject(section));
    DeleteDC(context);
    ReleaseDC(NULL, screen);
}

static void runtime(void)
{
    char text[128], *end, *next = NULL;
    wchar_t wide[64];
    int first = 0, second = 0;
    unsigned char bytes[2];
    int (__cdecl *scan)(const char *, const char *, ...);
    const unsigned short *kinds;

    CHECK(sprintf(text, "%-5s|%05d|%#x|%c|%.2s|%5.1f", "ab", 42, 255, 'z', "xyz", 2.25) == 27);
    CHECK(!strcmp(text, "ab   |00042|0xff|z|xy|  2.2") || !strcmp(text, "ab   |00042|0xff|z|xy|  2.3"));
    CHECK(_snwprintf(wide, 64, L"%s-%hs-%08lX", L"wide", "narrow", 0xABCDEFUL) == 20 && !wcscmp(wide, L"wide-narrow-00ABCDEF"));
    CHECK(strtoul("0x1fz", &end, 16) == 31 && *end == 'z' && strtol("-0755", NULL, 0) == -493 && atoi(" 12a") == 12);
    CHECK(sscanf("7 and 1f", "%d and %x", &first, &second) == 2 && first == 7 && second == 31);
    CHECK(sscanf("9fE0,key=a b", "%2hhx%2hhX,%*[^=]=%31s", &bytes[0], &bytes[1], text) == 3);
    CHECK(bytes[0] == 0x9F && bytes[1] == 0xE0 && !strcmp(text, "a") && sscanf("x", "%d", &first) == 0);
    scan = (void *)GetProcAddress(LoadLibraryA("msvcrt.dll"), "sscanf");  /* MinGW's own sscanf reads sets differently. */
    CHECK(scan("]^_ab", "%[a-Z]", text) == 1 && !strcmp(text, "]^_a"));
    CHECK(scan("]-a.d*\\k", "%[]a-]%[.*\\d]", text, text + 64) == 2 && !strcmp(text, "]-a") && !strcmp(text + 64, ".d*\\"));
    CHECK(scan("x[&y9", "%[^0-9]", text) == 1 && !strcmp(text, "x[&y"));
    CHECK(sprintf(text, "%+d|%06d|%#06x|%.3e|%g", 5, -42, 26, 1234.5, 0.5) == 30);
    CHECK(!strcmp(text, "+5|-00042|0x001a|1.234e+03|0.5") || !strcmp(text, "+5|-00042|0x001a|1.235e+03|0.5"));
    strcpy(text, "one,two;three");
    CHECK(!strcmp(strtok_s(text, ",;", &next), "one") && !strcmp(strtok_s(NULL, ",;", &next), "two"));
    CHECK(!strcmp(strrchr("a/b/c", '/'), "/c") && strspn("aab1", "ab") == 3 && !_stricmp("ABC", "abc") && strstr("payload", "load"));
    CHECK(memcmp("abc", "abd", 3) < 0 && memchr("abc", 'c', 3) && wcstol(L"77", NULL, 8) == 63 && tolower('Q') == 'q');
    CHECK(!strcmp(_strrev(strcpy(text, "abc")), "cba") && strcspn("abc:d", ":") == 3 && *strpbrk("a,b", ",;") == ',');
    CHECK(isxdigit('f') && !isxdigit('g') && isspace('\t') && !isalpha('1') && isupper('A') && !isdigit('x') && isprint(' '));
    CHECK(mbrtowc(wide, "ab", 2, NULL) == 1 && wide[0] == 'a' && mbrtowc(wide, "", 1, NULL) == 0);
    CHECK(((u_short(WINAPI *)(u_short))GetProcAddress(LoadLibraryA("ws2_32.dll"), "htons"))(0x1234) == 0x3412);
    CHECK(((u_short(WINAPI *)(u_short))GetProcAddress(LoadLibraryA("ws2_32.dll"), MAKEINTRESOURCEA(9)))(0x1234) == 0x3412);
    CHECK(*(int *)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "__mb_cur_max") == 1);
    kinds = *(const unsigned short **)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "_pctype");
    CHECK((kinds['A'] & 0x103) && (kinds['7'] & 4) && (kinds[' '] & 8) && !(kinds['x'] & 0x84) && !kinds[-1]);
    CHECK(((int (__cdecl *)(int, int))GetProcAddress(GetModuleHandleA("msvcrt.dll"), "_isctype"))('f', 0x80));
#ifndef _WIN64
    CHECK(*((int *(__cdecl *)(void))GetProcAddress(GetModuleHandleA("msvcrt.dll"), "__p___mb_cur_max"))() == 1);
    CHECK(((void *(__cdecl *)(void))GetProcAddress(GetModuleHandleA("msvcrt.dll"), "__p__iob"))());
#else
    CHECK(((void *(__cdecl *)(void))GetProcAddress(GetModuleHandleA("msvcrt.dll"), "__iob_func"))());
    CHECK(((int (__cdecl *)(void))GetProcAddress(GetModuleHandleA("msvcrt.dll"), "___mb_cur_max_func"))() == 1);
#endif
    srand(1);
    CHECK(rand() == 41 && rand() == 18467 && rand() == 6334);
}

int guarded(void (*body)(void), int (*filter)(EXCEPTION_POINTERS *), void (*last)(int));

static char steps[32], *reserved;
static jmp_buf jump;

static void step(char what)
{
    steps[strlen(steps)] = what;
}

static void finished(int abnormal)
{
    step(abnormal ? 'F' : 'f');
}

static void bad_write(void)
{
    step('w');
    *(volatile char *)0x40 = 1;
    step('!');
}

static void break_point(void)
{
    __asm__ volatile("int3; nop");
}

static volatile unsigned breakpoints;

static LONG CALLBACK resume_breakpoint(EXCEPTION_POINTERS *exception)
{
    if (exception->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    ++breakpoints;
#ifdef _WIN64
    ++exception->ContextRecord->Rip;
#else
    ++exception->ContextRecord->Eip;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void repeated_breakpoints(void)
{
    void *veh = AddVectoredExceptionHandler(1, resume_breakpoint);
    for (int i = 0; i < 600; i++)
        break_point();
    CHECK(breakpoints == 600 && RemoveVectoredExceptionHandler(veh));
}

static void raise_own(void)
{
    ULONG_PTR details[2] = {7, 8};

    RaiseException(0xE0001234, 0, 2, details);
}

static void use_reserved(void)
{
    ((volatile char *)reserved)[0x1005] = 7;
    step('u');
}

static void jump_out(void)
{
    longjmp(jump, 9);
}

static int only_bad_write(EXCEPTION_POINTERS *raised)
{
    EXCEPTION_RECORD *record = raised->ExceptionRecord;

    step('?');
    return record->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && record->ExceptionInformation[0] == 1 && record->ExceptionInformation[1] == 0x40;
}

static int only_own(EXCEPTION_POINTERS *raised)
{
    EXCEPTION_RECORD *record = raised->ExceptionRecord;

    step('o');
    return record->ExceptionCode == 0xE0001234 && record->NumberParameters == 2 && record->ExceptionInformation[1] == 8;
}

static int only_break_point(EXCEPTION_POINTERS *raised)
{
    return raised->ExceptionRecord->ExceptionCode == EXCEPTION_BREAKPOINT;
}

static int commit(EXCEPTION_POINTERS *raised)
{
    step('c');
    VirtualAlloc((void *)raised->ExceptionRecord->ExceptionInformation[1], 1, MEM_COMMIT, PAGE_READWRITE);
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void inner(void)
{
    step(guarded(raise_own, only_bad_write, finished) ? '!' : '-');
}

static int took(const char *expected)
{
    int right = !strcmp(steps, expected);

    memset(steps, 0, sizeof steps);
    return right;
}

static void exceptions(void)
{
    volatile int times = 0;
    MEMORY_BASIC_INFORMATION region;

    CHECK(guarded(bad_write, only_bad_write, finished) == 1 && took("w?F"));
    CHECK(guarded(break_point, only_break_point, finished) == 1 && took("F"));
    CHECK(guarded(inner, only_own, finished) == 1 && took("?oFF"));

    reserved = VirtualAlloc(NULL, 0x4000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(VirtualQuery(reserved, &region, sizeof region) && region.State == MEM_RESERVE && region.RegionSize == 0x4000);
    CHECK(guarded(use_reserved, commit, finished) == 0 && took("cuf") && reserved[0x1005] == 7);
    CHECK(VirtualQuery(reserved, &region, sizeof region) && region.State == MEM_RESERVE && region.RegionSize == 0x1000);
    CHECK(VirtualAlloc(reserved + 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE) == reserved + 0x1000 && reserved[0x1005] == 7);
    CHECK(!VirtualAlloc(reserved, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(VirtualFree(reserved, 0, MEM_RELEASE) && VirtualAlloc(reserved, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == reserved);
    CHECK(!reserved[5] && VirtualFree(reserved, 0, MEM_RELEASE));

    if (setjmp(jump) == 0) {
        times++;
        jump_out();
    } else
        times += 2;
    CHECK(times == 3);
}

int main(void)
{
    memory();
    pages();
    rewritten_code();
    threads();
    modules();
    text();
    system_state();
    account();
    files();
    file_handles();
    pipes();
    waiting();
    mutexes();
    callback_timeouts();
    native();
    section_views();
    questions();
    address_space();
    page_faults();
    process_memory();
    enumeration();
    surroundings();
    resources();
    runtime();
    exceptions();
    repeated_breakpoints();
    printf("%d checks, %d wrong\n", checks, failures);
    return failures;
}
