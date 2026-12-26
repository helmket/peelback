/* al-khaser TimingAttacks, and whether the clocks agree with each other. */
#include "questions.h"
#include <mmsystem.h>
#include <ipexport.h>
#include <icmpapi.h>

static volatile LONG fired, apcs;
static LARGE_INTEGER apc_time[3];

static void CALLBACK on_timer(HWND window, UINT message, UINT_PTR id, DWORD time) { fired = 1; }
static void CALLBACK on_event(UINT id, UINT message, DWORD_PTR user, DWORD_PTR a, DWORD_PTR b) { fired = 1; }
static void CALLBACK on_queue(PVOID event, BOOLEAN timed) { SetEvent(event); }
static void CALLBACK on_apc(void *argument, DWORD low, DWORD high)
{
    if (apcs < 3) { apc_time[apcs].LowPart = low; apc_time[apcs].HighPart = high; }
    apcs++;
}

static unsigned long long file_time(void)
{
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    return (unsigned long long)now.dwHighDateTime << 32 | now.dwLowDateTime;
}

static void clocks(void)
{
    LARGE_INTEGER frequency, a, b;
    QueryPerformanceFrequency(&frequency);
    DWORD tick = GetTickCount(), multimedia = timeGetTime(), shared = *(volatile DWORD *)0x7FFE0320;
    unsigned long long tick64 = GetTickCount64(), time = file_time(), stamp = __rdtsc();
    QueryPerformanceCounter(&a);
    Sleep(1000);
    stamp = __rdtsc() - stamp;
    QueryPerformanceCounter(&b);
    long long spent[] = {
        GetTickCount() - tick, timeGetTime() - multimedia, GetTickCount64() - tick64, (file_time() - time) / 10000,
        (b.QuadPart - a.QuadPart) * 1000 / frequency.QuadPart,
        (long long)(*(volatile DWORD *)0x7FFE0320 - shared) * *(DWORD *)0x7FFE0004 >> 24, stamp / 3600000,
    };
    const char *names[] = {"GetTickCount", "timeGetTime", "GetTickCount64", "file time", "performance counter",
                           "shared tick count", "time stamp counter"};
    for (int i = 0; i < 7; i++)
        check(names[i], spent[i] < 950 || spent[i] > 1100, spent[i]);
}

static void waits(void)
{
    DWORD start = GetTickCount();
#define TOOK(name, ms) \
    check(name, GetTickCount() - start < (ms) - 20 || GetTickCount() - start > (ms) * 2, GetTickCount() - start); \
    start = GetTickCount()
    LARGE_INTEGER delay;
    delay.QuadPart = -600 * 10000LL * 1000;
    ((LONG (NTAPI *)(BOOLEAN, LARGE_INTEGER *))ntdll("NtDelayExecution"))(FALSE, &delay);
    TOOK("NtDelayExecution ten minutes", 600000);
    MSG message;
    fired = 0;
    UINT_PTR id = SetTimer(NULL, 0, 600000, on_timer);
    while (!fired && GetMessageA(&message, NULL, 0, 0) > 0) DispatchMessageA(&message);
    KillTimer(NULL, id);
    TOOK("SetTimer", 600000);
    fired = 0;
    MMRESULT event = timeSetEvent(3000, 1, on_event, 0, TIME_ONESHOT);
    while (!fired && GetTickCount() - start < 20000) Sleep(10);      /* other threads run when this one gives way */
    check("timeSetEvent", !event || !fired, GetTickCount() - start);
    start = GetTickCount();
    HANDLE never = CreateEventA(NULL, TRUE, FALSE, NULL), both[2] = {never, CreateEventA(NULL, FALSE, FALSE, NULL)};
    check("WaitForSingleObject", WaitForSingleObject(never, 600000) != WAIT_TIMEOUT, 0);
    TOOK("WaitForSingleObject time", 600000);
    check("WaitForMultipleObjects", WaitForMultipleObjects(2, both, FALSE, 600000) != WAIT_TIMEOUT, 0);
    TOOK("WaitForMultipleObjects time", 600000);
    for (int i = 0; i < 1000; i++) Sleep(600);
    TOOK("sleep loop", 600000);
    HANDLE timer = CreateWaitableTimerA(NULL, TRUE, NULL);
    delay.QuadPart = -600 * 10000LL * 1000;
    BOOL set = SetWaitableTimer(timer, &delay, 0, NULL, NULL, FALSE);
    check("waitable timer", !set || WaitForSingleObject(timer, INFINITE) != WAIT_OBJECT_0, set);
    TOOK("waitable timer time", 600000);
    HANDLE queue = CreateTimerQueue(), done = CreateEventA(NULL, FALSE, FALSE, NULL), entry = NULL;
    BOOL made = CreateTimerQueueTimer(&entry, queue, on_queue, done, 3000, 0, WT_EXECUTEDEFAULT);
    check("timer queue", !made || WaitForSingleObject(done, 30000) != WAIT_OBJECT_0, made);
    TOOK("timer queue time", 3000);
    HANDLE periodic = CreateWaitableTimerA(NULL, FALSE, NULL);
    delay.QuadPart = -1000000;
    apcs = 0;
    SetWaitableTimer(periodic, &delay, 500, on_apc, NULL, FALSE);
    for (int i = 0; i < 10 && apcs < 3; i++) SleepEx(1000, TRUE);
    CancelWaitableTimer(periodic);
    long long first = (apc_time[1].QuadPart - apc_time[0].QuadPart) / 10000;
    long long second = (apc_time[2].QuadPart - apc_time[1].QuadPart) / 10000;
    check("periodic timer routine times", apcs < 3 || first < 400 || first > 700 || second < 400 || second > 700, second);
    HANDLE icmp = IcmpCreateFile();
    char data[32] = "Data Buffer", reply[128];
    start = GetTickCount();
    IcmpSendEcho(icmp, 0xE0 /* 224.0.0.0 */, data, sizeof(data), NULL, reply, sizeof(reply), 5000);
    check("IcmpSendEcho takes its time", icmp == INVALID_HANDLE_VALUE || GetTickCount() - start < 4900, GetTickCount() - start);
    IcmpCloseHandle(icmp);
}

static void cycles(void)
{
    int fast = 1, registers[4];
    for (int i = 0; i < 10 && fast; i++) {
        unsigned long long a = __rdtsc();
        GetProcessHeap();
        unsigned long long b = __rdtsc();
        CloseHandle(0);
        unsigned long long c = __rdtsc();
        if ((DWORD)(b - a) && (DWORD)(c - b) / (DWORD)(b - a) >= 10) fast = 0;
    }
    check("rdtsc around CloseHandle", fast, fast);
    unsigned long long sum = 0;
    for (int i = 0; i < 10; i++) {
        unsigned long long a = __rdtsc();
        __cpuid(registers, 0);
        sum += __rdtsc() - a;
    }
    check("rdtsc around cpuid", sum / 10 >= 1000 || !sum, sum / 10);
}

int main(void)
{
    cycles();
    clocks();
    waits();
    return 0;
}
