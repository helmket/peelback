/* Shared by the question programs: they ask what al-khaser asks and print "name: value OK|DETECTED". */
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <intrin.h>
#include <stdio.h>
#include <string.h>

typedef LONG (NTAPI *query_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (NTAPI *four_t)(ULONG, void *, ULONG, ULONG *);

static void check(const char *name, int detected, unsigned long long value)
{
    printf("%s: %llx %s\n", name, value, detected ? "DETECTED" : "OK");
}

static void *ntdll(const char *name) { return (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name); }
static BYTE *peb(void)
{
#ifdef _WIN64
    return (BYTE *)__readgsqword(0x60);
#else
    return (BYTE *)__readfsdword(0x30);
#endif
}
#ifdef _WIN64
#define IP Rip
#define SP Rsp
#define PICK(narrow, wide) wide
#else
#define IP Eip
#define SP Esp
#define PICK(narrow, wide) narrow
#endif
