/* al-khaser AntiDebug, plus how exceptions reach handlers. */
#include "questions.h"

static volatile LONG seen_code, seen_count, order, filtered;
static volatile ULONG_PTR seen_address, seen_ip, seen_flags, seen_dr, seen_info;
static BYTE *volatile trap_at;

static LONG CALLBACK record(EXCEPTION_POINTERS *p)
{
    EXCEPTION_RECORD *r = p->ExceptionRecord;
    seen_code = r->ExceptionCode;
    seen_count++;
    seen_address = (ULONG_PTR)r->ExceptionAddress;
    seen_ip = p->ContextRecord->IP;
    seen_flags = p->ContextRecord->EFlags;
    seen_dr = p->ContextRecord->Dr0 | p->ContextRecord->Dr1 | p->ContextRecord->Dr2 | p->ContextRecord->Dr3;
    seen_info = r->NumberParameters > 1 ? r->ExceptionInformation[1] : 0;
    if (r->ExceptionCode == 0x80000003 && *(BYTE *)p->ContextRecord->IP == 0xCC) p->ContextRecord->IP++;
    if (r->ExceptionCode == 0xC000001D)                                 /* ud2 has two bytes, vmcall three */
        p->ContextRecord->IP += ((BYTE *)p->ContextRecord->IP)[1] == 0x01 ? 3 : 2;
    if (r->ExceptionCode == 0xC0000096) p->ContextRecord->IP += 1;      /* in, out, hlt */
    if (r->ExceptionCode == 0xC0000005) {                               /* the code jumped to is a ret */
        DWORD old;
        VirtualProtect((void *)r->ExceptionInformation[1], 1, PAGE_EXECUTE_READWRITE, &old);
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void reset(void) { seen_code = seen_count = 0; seen_address = seen_ip = seen_flags = seen_dr = seen_info = 0; }

static LONG WINAPI last_resort(EXCEPTION_POINTERS *p)
{
    filtered = p->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static LONG CALLBACK first_handler(EXCEPTION_POINTERS *p) { order = order * 10 + 1; return EXCEPTION_CONTINUE_SEARCH; }
static LONG CALLBACK second_handler(EXCEPTION_POINTERS *p) { order = order * 10 + 2; return EXCEPTION_CONTINUE_SEARCH; }
static LONG CALLBACK resume_handler(EXCEPTION_POINTERS *p) { order = order * 10 + 4; return EXCEPTION_CONTINUE_EXECUTION; }
static LONG WINAPI order_filter(EXCEPTION_POINTERS *p) { order = order * 10 + 3; return EXCEPTION_CONTINUE_EXECUTION; }

static volatile LONG tls_process, tls_thread;
static void NTAPI tls_callback(PVOID module, DWORD reason, PVOID context)
{
    if (reason == DLL_PROCESS_ATTACH) tls_process++;
    if (reason == DLL_THREAD_ATTACH) tls_thread++;
}
__attribute__((section(".CRT$XLF"), used)) PIMAGE_TLS_CALLBACK tls_entry = tls_callback;
static DWORD WINAPI idle(void *p) { return 0; }

static DWORD parent_of(void)
{
    ULONG_PTR basic[6] = {0};
    ((query_t)ntdll("NtQueryInformationProcess"))((HANDLE)-1, 0, basic, sizeof(basic), NULL);
    return (DWORD)basic[5];
}

static DWORD process_id(const char *name)
{
    PROCESSENTRY32 entry = { sizeof(entry) };
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    DWORD found = 0;
    for (BOOL more = Process32First(snapshot, &entry); more; more = Process32Next(snapshot, &entry))
        if (!lstrcmpiA(entry.szExeFile, name)) found = entry.th32ProcessID;
    CloseHandle(snapshot);
    return found;
}

static int bad_module(const char *path)
{
    char own[MAX_PATH], windows[MAX_PATH];
    GetModuleFileNameA(NULL, own, MAX_PATH);
    GetWindowsDirectoryA(windows, MAX_PATH);
    if (!lstrcmpiA(path, own)) return 0;
    return _strnicmp(path, windows, strlen(windows)) != 0;
}

static void modules(void)
{
    HMODULE list[256];
    DWORD need = 0, count, bad = 0, toolhelp = 0, walked = 0, i;
    char name[MAX_PATH];
    for (DWORD flag = 0; flag <= 3; flag += 3) {
        BOOL done = EnumProcessModulesEx(GetCurrentProcess(), list, sizeof(list), &need, flag);
        for (i = 0; done && i < need / sizeof(HMODULE); i++)
            if (!GetModuleFileNameExA(GetCurrentProcess(), list[i], name, MAX_PATH) || bad_module(name)) bad++;
        check(flag ? "EnumProcessModulesEx all" : "EnumProcessModulesEx default", !done || bad, need / sizeof(HMODULE));
    }
    count = need / sizeof(HMODULE);
    MODULEENTRY32 entry = { sizeof(entry) };
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    for (BOOL more = Module32First(snapshot, &entry); more; more = Module32Next(snapshot, &entry), toolhelp++)
        if (bad_module(entry.szExePath)) bad++;
    check("Toolhelp modules", bad || !toolhelp, toolhelp);
    BYTE *head = *(BYTE **)(peb() + PICK(0x0C, 0x18)) + PICK(0x14, 0x20);
    for (BYTE *node = *(BYTE **)head; node != head && walked < 256; node = *(BYTE **)node, walked++) {
        BYTE *base = *(BYTE **)(node + PICK(0x10, 0x20));
        if (!GetModuleFileNameA((HMODULE)base, name, MAX_PATH) || bad_module(name)) bad++;
    }
    check("PEB module list", bad || !walked, walked);
    check("module lists agree", walked != toolhelp || walked != count, walked * 10000 + toolhelp * 100 + count);
    bad = 0;
    DWORD mapped = 0, hidden = 0;
    MEMORY_BASIC_INFORMATION info;
    for (BYTE *at = 0; VirtualQuery(at, &info, sizeof(info)); at = (BYTE *)info.BaseAddress + info.RegionSize) {
        if (info.State != MEM_COMMIT || info.BaseAddress != info.AllocationBase) continue;
        HMODULE owner;
        int module = GetModuleHandleExA(6, (char *)info.BaseAddress, &owner);
        if (module) {
            MODULEINFO details;
            if (!GetModuleInformation(GetCurrentProcess(), owner, &details, sizeof(details))) bad++;
        } else if (!(info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) && !memcmp(info.BaseAddress, "MZ", 2)) {
            hidden++;
        }
        if (GetMappedFileNameA(GetCurrentProcess(), info.BaseAddress, name, MAX_PATH)) {
            mapped++;
            if (!strstr(name, "\\Device\\")) bad++;
        }
        if ((ULONG_PTR)info.BaseAddress + info.RegionSize <= (ULONG_PTR)at) break;
    }
    check("memory walk modules", bad, mapped);
    check("memory walk hidden images", hidden, hidden);
}

static void headers(const char *library)
{
    BYTE *memory = (BYTE *)GetModuleHandleA(library);
    char path[MAX_PATH], title[64];
    GetModuleFileNameA((HMODULE)memory, path, MAX_PATH);
    HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE section = file == INVALID_HANDLE_VALUE ? NULL : CreateFileMappingA(file, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    BYTE *disk = section ? MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0) : NULL;
    snprintf(title, sizeof(title), "%s from disk", library);
    check(title, !disk, disk != NULL);
    if (!disk) return;
    IMAGE_NT_HEADERS *a = (void *)(memory + ((IMAGE_DOS_HEADER *)memory)->e_lfanew);
    IMAGE_NT_HEADERS *b = (void *)(disk + ((IMAGE_DOS_HEADER *)disk)->e_lfanew);
    snprintf(title, sizeof(title), "%s headers", library);
    check(title, a->FileHeader.TimeDateStamp != b->FileHeader.TimeDateStamp
          || a->OptionalHeader.SizeOfImage != b->OptionalHeader.SizeOfImage
          || a->FileHeader.NumberOfSections != b->FileHeader.NumberOfSections, a->FileHeader.TimeDateStamp);
    /* What unhooking code does: compare the first bytes of every export with those of the file's copy. */
    IMAGE_DATA_DIRECTORY *dir = &b->OptionalHeader.DataDirectory[0];
    IMAGE_EXPORT_DIRECTORY *exports = (void *)(disk + dir->VirtualAddress);
    DWORD *names = (DWORD *)(disk + exports->AddressOfNames), *functions = (DWORD *)(disk + exports->AddressOfFunctions);
    WORD *ordinals = (WORD *)(disk + exports->AddressOfNameOrdinals);
    DWORD differ = 0, asked = 0, missing = 0, outside = 0;
    for (DWORD i = 0; i < exports->NumberOfNames; i++) {
        const char *name = (const char *)(disk + names[i]);
        DWORD rva = functions[ordinals[i]];
        if (rva >= dir->VirtualAddress && rva < dir->VirtualAddress + dir->Size) continue;
        BYTE *live = (BYTE *)GetProcAddress((HMODULE)memory, name);
        if (!live) { missing++; continue; }
        if (live < memory || live >= memory + a->OptionalHeader.SizeOfImage) { outside++; continue; }
        if (i % 4) continue;
        asked++;
        if (memcmp(live, disk + rva, 5)) differ++;
    }
    snprintf(title, sizeof(title), "%s export bytes", library);
    check(title, differ || !asked, differ);
    snprintf(title, sizeof(title), "%s exports resolve", library);
    check(title, missing || outside, missing * 10000 + outside);
}

static void queries(void)
{
    query_t process = (query_t)ntdll("NtQueryInformationProcess");
    ULONG_PTR value = 0x55;
    ULONG size = 0;
    LONG status;
    BOOL remote = 1;
    BYTE *heap = (BYTE *)GetProcessHeap();
    check("IsDebuggerPresent", IsDebuggerPresent(), 0);
    check("PEB.BeingDebugged", peb()[2], peb()[2]);
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    check("CheckRemoteDebuggerPresent", remote, remote);
    check("PEB.NtGlobalFlag", *(DWORD *)(peb() + PICK(0x68, 0xBC)) & 0x70, *(DWORD *)(peb() + PICK(0x68, 0xBC)));
    check("heap Flags", *(DWORD *)(heap + PICK(0x40, 0x70)) != 2, *(DWORD *)(heap + PICK(0x40, 0x70)));
    check("heap ForceFlags", *(DWORD *)(heap + PICK(0x44, 0x74)) != 0, *(DWORD *)(heap + PICK(0x44, 0x74)));
    status = process((HANDLE)-1, 7, &value, sizeof(value), NULL);
    check("ProcessDebugPort", status || value, value);
    value = 0x55;
    status = process((HANDLE)-1, 0x1F, &value, 4, NULL);
    check("ProcessDebugFlags", status || (DWORD)value != 1, (DWORD)value);
    value = 0x55;
    status = process((HANDLE)-1, 0x1E, &value, sizeof(value), NULL);
    check("ProcessDebugObject", status != (LONG)0xC0000353 || value, (DWORD)status);
    /* Windows tests both places before it answers. If one is no good, the buffer keeps what it had. */
    ULONG *nowhere = (ULONG *)1;
    for (ULONG kind = 7; kind <= 0x1F; kind += kind == 7 ? 0x17 : 1) {
        ULONG size = kind == 0x1F ? 4 : sizeof(value);
        value = 0x5A5A;
        status = process((HANDLE)-1, kind, &value, size, nowhere);
        check("debug question, no place for the length", status != (LONG)0xC0000005 || value != 0x5A5A, (DWORD)status);
        status = process((HANDLE)-1, kind, &value, 0, nowhere);
        check("debug question, no room and no place", status != (LONG)0xC0000005 || value != 0x5A5A, (DWORD)status);
        status = process((HANDLE)-1, kind, (BYTE *)&value + 1, size, NULL);
        check("debug question, odd address", status != (LONG)0x80000002 || value != 0x5A5A, (DWORD)status);
    }
    value = 0x5A5A;
    status = ((four_t)ntdll("NtQuerySystemInformation"))(0x23, &value, 2, nowhere);
    check("system question, no place for the length", status != (LONG)0xC0000005 || value != 0x5A5A, (DWORD)status);
    status = ((query_t)ntdll("NtQueryInformationThread"))((HANDLE)-2, 0x11, &value, 1, nowhere);
    check("thread question, no place for the length", status != (LONG)0xC0000005 || value != 0x5A5A, (DWORD)status);
    HMODULE wudf = LoadLibraryA("wudfplatform.dll");
    const char *wudfs[] = {"WudfIsAnyDebuggerPresent", "WudfIsKernelDebuggerPresent", "WudfIsUserDebuggerPresent"};
    for (int i = 0; i < 3; i++) {
        int (*ask)(void) = wudf ? (void *)GetProcAddress(wudf, wudfs[i]) : NULL;
        int answer = ask ? ask() : -1;
        check(wudfs[i], answer != 0, (DWORD)answer);
    }
    status = ((query_t)ntdll("NtSetInformationThread"))((HANDLE)-2, 0x11, NULL, 0, NULL);
    __attribute__((aligned(8))) BYTE hidden = 0x55;
    LONG again = ((query_t)ntdll("NtQueryInformationThread"))((HANDLE)-2, 0x11, &hidden, 1, NULL);
    check("ThreadHideFromDebugger", status || again || hidden != 1, hidden);
    reset();
    check("CloseHandle invalid", CloseHandle((HANDLE)(ULONG_PTR)0x99999999) || GetLastError() != 6 || seen_count, GetLastError());
    status = ((LONG (NTAPI *)(ULONG, void *, ULONG, void *, ULONG, ULONG *))ntdll("NtSystemDebugControl"))(10, 0, 0, 0, 0, 0);
    check("NtSystemDebugControl", status != (LONG)0xC0000354 && status != (LONG)0xC0000002 && status != (LONG)0xC0000022,
          (DWORD)status);
    check("OutputDebugString", (SetLastError(0x29A), OutputDebugStringA("random"), 0), 0);
    CONTEXT context = {0};
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    BOOL got = GetThreadContext(GetCurrentThread(), &context);
    check("hardware breakpoints", !got || context.Dr0 || context.Dr1 || context.Dr2 || context.Dr3, got);
    BYTE *code = (BYTE *)queries;
    int traps = 0;
    for (int i = 0; i < 16; i++) traps += code[i] == 0xCC;
    check("software breakpoints", traps, traps);
    DWORD parent = parent_of(), shell = 0;
    GetWindowThreadProcessId(GetShellWindow(), &shell);
    char path[MAX_PATH] = "", windows[MAX_PATH];
    HANDLE opened = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, parent);
    GetModuleFileNameExA(opened, NULL, path, MAX_PATH);
    GetWindowsDirectoryA(windows, MAX_PATH);
    strcat(windows, "\\explorer.exe");
    printf("parent path: %s\n", path);
    check("parent is explorer.exe", lstrcmpiA(path, windows), parent);
    check("parent is the shell window's process", parent != shell, shell);
    check("parent is explorer in the process list", parent != process_id("explorer.exe"), process_id("explorer.exe"));
    DWORD (*csrss)(void) = (void *)ntdll("CsrGetProcessId");
    DWORD id = csrss ? csrss() : process_id("csrss.exe");
    HANDLE other = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id);
    check("open csrss.exe", other != NULL || !id, id);
    HANDLE debug = NULL;
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, NULL, 0, NULL, NULL);
    status = ((LONG (NTAPI *)(HANDLE *, ULONG, void *, ULONG))ntdll("NtCreateDebugObject"))(&debug, 0x1F000F, &attributes, 0);
    static ULONG_PTR memory[512];
    query_t object = (query_t)ntdll("NtQueryObject");
    LONG typed = object(debug, 2, memory, sizeof(memory), NULL);
    ULONG *counts = (ULONG *)((BYTE *)memory + sizeof(UNICODE_STRING));
    check("debug object type", status || typed || !counts[0], counts[0]);
    CloseHandle(debug);
    status = object(NULL, 3, &size, sizeof(size), &size);
    BYTE *all = VirtualAlloc(NULL, size + 4096, MEM_COMMIT, PAGE_READWRITE);
    status = object((HANDLE)-1, 3, all, size, NULL);
    int found = 0;
    ULONG objects = 0;
    if (!status) {
        BYTE *at = all + sizeof(void *);
        for (ULONG i = 0; i < *(ULONG *)all && i < 100; i++) {
            UNICODE_STRING *name = (UNICODE_STRING *)at;
            if (!wcscmp(name->Buffer, L"DebugObject")) { found = 1; objects = *(ULONG *)(at + sizeof(*name)); }
            at = (BYTE *)name->Buffer + name->MaximumLength;
            at = (BYTE *)(((ULONG_PTR)at + sizeof(void *) - 1) & ~(sizeof(void *) - 1));
        }
    }
    check("all object types", status || !found || objects, (DWORD)status);
    int yields = 0;
    for (int i = 0; i < 0x20; i++) {
        Sleep(0xF);
        if (((LONG (NTAPI *)(void))ntdll("NtYieldExecution"))() != 0x40000024) yields++;
    }
    check("NtYieldExecution", yields > 3, yields);
    HANDLE mutex = CreateMutexA(NULL, FALSE, NULL);
    SetHandleInformation(mutex, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    reset();
    check("CloseHandle protected", CloseHandle(mutex) || seen_count, GetLastError());
    BYTE kernel[2] = {0x55, 0x55};
    status = ((four_t)ntdll("NtQuerySystemInformation"))(35, kernel, 2, NULL);
    check("kernel debugger information", status || kernel[0] || !kernel[1], kernel[0] * 256 + kernel[1]);
    check("SharedUserData.KdDebuggerEnabled", *(BYTE *)0x7FFE02D4, *(BYTE *)0x7FFE02D4);
    struct { DWORD assigned, listed; ULONG_PTR ids[32]; } job = {0};
    BOOL inside = QueryInformationJobObject(NULL, JobObjectBasicProcessIdList, &job, sizeof(job), NULL);
    check("process job", inside && (job.assigned != 1 || job.ids[0] != GetCurrentProcessId()), inside);
    BOOL member = 1;
    IsProcessInJob(GetCurrentProcess(), NULL, &member);
    check("IsProcessInJob", member, member);
}

static void write_watch(void)
{
    static void *pages[4096];
    ULONG_PTR count;
    DWORD granularity;
    for (int round = 0; round < 3; round++) {
        BYTE *buffer = VirtualAlloc(NULL, 4096 * 4096, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_EXECUTE_READWRITE);
        if (!buffer) { check("write watch alloc", 1, GetLastError()); return; }
        count = 4096;
        if (round == 0) {
            *(int *)buffer = 1234;
            UINT status = GetWriteWatch(0, buffer, 4096, pages, &count, &granularity);
            check("write watch of a write", status || count != 1, count);
        } else if (round == 1) {
            int failed = 0;
            failed += !GlobalGetAtomNameA(0, (char *)buffer, 1);
            failed += !GetEnvironmentVariableA("%invalid?[]<>@\\;*!-{}#:/~%", (char *)buffer, 4096 * 4096);
            DWORD *type = (DWORD *)buffer;
            failed += !GetBinaryTypeA("%invalid?[]<>@\\;*!-{}#:/~%", type);
            failed += !HeapQueryInformation(0, (HEAP_INFORMATION_CLASS)69, buffer, 4096, NULL);
            failed += !ReadProcessMemory(INVALID_HANDLE_VALUE, (void *)0x69696969, buffer, 4096, NULL);
            failed += !GetThreadContext(INVALID_HANDLE_VALUE, (CONTEXT *)buffer);
            failed += GetWriteWatch(0, write_watch, 0, NULL, NULL, (DWORD *)buffer) != 0;
            UINT status = GetWriteWatch(0, buffer, 4096, pages, &count, &granularity);
            check("write watch after failed calls", failed != 7 || status || count, failed * 100 + count);
        } else {
            BYTE *at = buffer;
            *at++ = 0x51;
#ifdef _WIN64
            *at++ = 0x48;
#endif
            *at++ = 0xB9;
            void *target = (void *)IsDebuggerPresent;
            memcpy(at, &target, sizeof(target)); at += sizeof(target);
            memcpy(at, "\xFF\xD1\x59\xC3", 4);
            ResetWriteWatch(buffer, 4096 * 4096);
            int answer = ((int (*)(void))buffer)();
            UINT status = GetWriteWatch(0, buffer, 4096, pages, &count, &granularity);
            check("write watch of run code", answer || status || count, count);
        }
        VirtualFree(buffer, 0, MEM_RELEASE);
    }
}

static void pages(void)
{
    BYTE *image = (BYTE *)GetModuleHandleA(NULL);
    MODULEINFO details = {0};
    GetModuleInformation(GetCurrentProcess(), (HMODULE)image, &details, sizeof(details));
    int bad = 0, code = 0;
    MEMORY_BASIC_INFORMATION info;
    for (DWORD at = 0; at < details.SizeOfImage; at += 4096) {
        if (VirtualQuery(image + at, &info, sizeof(info)) < sizeof(info) || (info.Protect & PAGE_NOACCESS)
            || !info.AllocationProtect || !info.Protect) bad++;
        if (info.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) code++;
    }
    check("page exception breakpoints", bad || !code, bad);
    PSAPI_WORKING_SET_EX_INFORMATION set = { image + 0x1000 };
    BOOL done = QueryWorkingSetEx(GetCurrentProcess(), &set, sizeof(set));
    check("working set of own code", !done || !set.VirtualAttributes.Valid || !set.VirtualAttributes.Shared,
          set.VirtualAttributes.Flags & 0xFFFF);
}

static void exceptions(void)
{
    void *handler = AddVectoredExceptionHandler(1, record);
    reset();
    __asm__ volatile(PICK("pushfl; orl $0x100, (%%esp); popfl; nop",
                          "pushfq; orq $0x100, (%%rsp); popfq; nop") ::: "memory", "cc");
    check("trap flag", seen_code != (LONG)0x80000004 || seen_count != 1 || (seen_flags & 0x100), seen_count);
    /* The single step over an instruction arrives behind it. */
    static const struct { const char *name; BYTE bytes[4]; int size; } stepped[] = {
        {"trap flag over cpuid", {0x0F, 0xA2}, 2}, {"trap flag over rdtsc", {0x0F, 0x31}, 2},
        {"trap flag over pushf", {0x9C, PICK(0x58, 0x58)}, 1},
#ifndef _WIN64
        {"trap flag over pop ss", {0x17, 0x90}, 2},           /* the trap waits for the nop */
#endif
    };
    for (int i = 0; i < (int)(sizeof(stepped) / sizeof(stepped[0])); i++) {
        BYTE *code = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE), *at = code;
        *at++ = 0x53;                                                   /* push (r|e)bx */
        if (i == 3) *at++ = 0x16;                                       /* push ss */
        *at++ = 0x9C; *at++ = 0x81; *at++ = 0x0C; *at++ = 0x24;         /* pushf; or [sp], 0x100 */
        *(DWORD *)at = 0x100; at += 4;
        *at++ = 0x9D;                                                   /* popf: the next instruction is stepped */
        int size = stepped[i].size;
        memcpy(at, stepped[i].bytes, size);
        BYTE *after = at + size;
        at += size;
        if (i == 2) *at++ = 0x58;                                       /* pop what pushf left */
        *at++ = 0x90; *at++ = 0x90; *at++ = 0x5B; *at++ = 0xC3;
        reset();
        ((void (*)(void))code)();
        check(stepped[i].name, seen_code != (LONG)0x80000004 || seen_count != 1 || seen_address != (ULONG_PTR)after,
              seen_count ? (ULONG_PTR)(seen_address - (ULONG_PTR)code) : 0x999);
        VirtualFree(code, 0, MEM_RELEASE);
    }
    reset();
    trap_at = NULL;
    __asm__ volatile("xor %%eax, %%eax; int $0x2d; nop" ::: "eax", "memory");
    check("int 2d", seen_code != (LONG)0x80000003 || seen_count != 1, seen_count);
    reset();
    __asm__ volatile("int3" ::: "memory");
    check("int 3", seen_code != (LONG)0x80000003 || seen_count != 1 || seen_address != seen_ip, seen_count);
    reset();
    __asm__ volatile(".byte 0xf1" ::: "memory");
    check("icebp", seen_code != (LONG)0x80000004 || seen_count != 1, seen_count);
    reset();
    __asm__ volatile("ud2" ::: "memory");
    check("ud2", seen_code != (LONG)0xC000001D || seen_count != 1 || seen_dr, seen_count);
    reset();
    __asm__ volatile(".byte 0x0f, 0x01, 0xc1" ::: "eax", "memory");       /* vmcall */
    check("vmcall faults", seen_code != (LONG)0xC000001D && seen_code != (LONG)0xC0000096, (DWORD)seen_code);
    reset();
    unsigned short port = 0x5658;
    unsigned value = 0x564D5868;
    __asm__ volatile("inl %1, %0" : "+a"(value) : "d"(port));
    check("in faults", seen_code != (LONG)0xC0000096 || seen_address != seen_ip, (DWORD)seen_code);
    /* A guard page raises once; a page without access raises with the address in the record. */
    DWORD old;
    BYTE *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    page[0] = 0xC3;
    VirtualProtect(page, 4096, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &old);
    reset();
    ((void (*)(void))page)();
    ((void (*)(void))page)();
    check("page guard run", seen_code != (LONG)0x80000001 || seen_count != 1 || seen_info != (ULONG_PTR)page, seen_count);
    VirtualProtect(page, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
    reset();
    volatile BYTE read = page[5];
    read = page[5];
    check("page guard read", seen_code != (LONG)0x80000001 || seen_count != 1 || seen_info != (ULONG_PTR)page + 5, seen_count);
    VirtualProtect(page, 4096, PAGE_NOACCESS, &old);
    reset();
    read = page[7];
    check("no access read", seen_code != (LONG)0xC0000005 || seen_count != 1 || seen_info != (ULONG_PTR)page + 7, seen_count);
    RemoveVectoredExceptionHandler(handler);

    LPTOP_LEVEL_EXCEPTION_FILTER before = SetUnhandledExceptionFilter(last_resort);
    filtered = 0;
    RaiseException(EXCEPTION_FLT_DIVIDE_BY_ZERO, 0, 0, NULL);
    check("unhandled exception filter", filtered != (LONG)EXCEPTION_FLT_DIVIDE_BY_ZERO, (DWORD)filtered);
    SetUnhandledExceptionFilter(before);
}

static void handler_order(void)
{
    void *one = AddVectoredExceptionHandler(0, first_handler);
    void *two = AddVectoredExceptionHandler(1, second_handler);
    LPTOP_LEVEL_EXCEPTION_FILTER before = SetUnhandledExceptionFilter(order_filter);
    order = 0;
    RaiseException(0xE0001234, 0, 0, NULL);
    check("handler order", order != 213, order);
    void *three = AddVectoredContinueHandler(0, resume_handler);
    order = 0;
    RaiseException(0xE0001234, 0, 0, NULL);
    check("continue handler", order != 2134, order);
    RemoveVectoredContinueHandler(three);
    SetUnhandledExceptionFilter(before);
    RemoveVectoredExceptionHandler(one);
    RemoveVectoredExceptionHandler(two);
}

int main(void)
{
    queries();
    write_watch();
    pages();
    exceptions();
    handler_order();
    modules();
    headers("ntdll.dll");
    headers("kernel32.dll");
    WaitForSingleObject(CreateThread(NULL, 0, idle, NULL, 0, NULL), 5000);
    check("TLS process callback", tls_process != 1, tls_process);
    check("TLS thread callback", tls_thread < 1, tls_thread);
    return 0;
}
