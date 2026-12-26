"""Native COM ABI probes for both guest widths."""

from hashlib import sha256
import json
from pathlib import Path
from shutil import which
import subprocess
import tempfile
import unittest

from tests.test_cli import pe_fixture
from unpack import PE
from unpack_oep import NothingUnpacked
from unpack_start import Start
from unpack_unicorn import run_unicorn_unpack, unicorn_problem

COMPILERS = {32: 'i686-w64-mingw32-gcc', 64: 'x86_64-w64-mingw32-gcc'}
BASE = r"""
#define COBJMACROS
#include <windows.h>
#include <oleauto.h>
#include <stdio.h>
#include <wchar.h>
#define CHECK(x) do { ++checks; if (!(x)) { printf("line %d: %s\n", __LINE__, #x); ++bad; } } while (0)
#define HR(expr) do { HRESULT checked_hr = (expr); CHECK(SUCCEEDED(checked_hr)); if (FAILED(checked_hr)) return 1; } while (0)
#define DONE() do { printf("%d checks, %d wrong\n", checks, bad); return bad != 0; } while (0)
static int checks, bad;
static BSTR s(const wchar_t *text) { return SysAllocString(text); }
"""

WMI = r"""
#include <wbemidl.h>
static int query(IWbemServices *services, const wchar_t *text, const wchar_t *name, VARTYPE type, CIMTYPE cim) {
    IEnumWbemClassObject *items = NULL;
    IWbemClassObject *item = NULL;
    VARIANT value;
    ULONG read = 0;
    CIMTYPE actual = 0;
    HR(IWbemServices_ExecQuery(services, s(L"WQL"), s(text), WBEM_FLAG_FORWARD_ONLY, NULL, &items));
    HR(IEnumWbemClassObject_Next(items, WBEM_INFINITE, 1, &item, &read));
    CHECK(read == 1);
    if (!read) return 1;
    VariantInit(&value);
    HR(IWbemClassObject_Get(item, name, 0, &value, &actual, NULL));
    CHECK(V_VT(&value) == type && actual == cim);
    CHECK(IWbemClassObject_Get(item, L"PropertyThatDoesNotExist", 0, &value, NULL, NULL) == WBEM_E_NOT_FOUND);
    VariantClear(&value);
    IWbemClassObject_Release(item);
    IEnumWbemClassObject_Release(items);
    return 0;
}
int main(void) {
    IWbemLocator *locator = NULL;
    IWbemServices *services = NULL;
    IClassFactory *factory = NULL;
    IUnknown *identity = NULL;
    IEnumWbemClassObject *items = NULL;
    GUID parsed;
    WCHAR guid[39];
    CLSID unknown = {0xbeeebeee};
    VARIANT value;
    SAFEARRAY *array, *copy;
    LONG index = -1, result = 0;
    HR(CoInitializeEx(NULL, COINIT_MULTITHREADED));
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_FALSE);
    CHECK(CoInitialize(NULL) == RPC_E_CHANGED_MODE);
    CHECK(StringFromGUID2(&CLSID_WbemLocator, guid, 39) == 39);
    HR(CLSIDFromString(guid, &parsed));
    CHECK(IsEqualGUID(&parsed, &CLSID_WbemLocator));
    CHECK(CoCreateInstance(&unknown, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&identity) == REGDB_E_CLASSNOTREG);
    HR(CoGetClassObject(&CLSID_WbemLocator, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&factory));
    HR(IClassFactory_CreateInstance(factory, NULL, &IID_IWbemLocator, (void **)&locator));
    HR(IWbemLocator_QueryInterface(locator, &IID_IUnknown, (void **)&identity));
    CHECK((void *)identity == (void *)locator);
    IUnknown_Release(identity);
    IClassFactory_Release(factory);
    HR(IWbemLocator_ConnectServer(locator, s(L"ROOT\\CIMV2"), NULL, NULL, NULL, 0, NULL, NULL, &services));
    HR(CoSetProxyBlanket((IUnknown *)services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                         RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE));
    query(services, L"SELECT Manufacturer FROM Win32_BIOS", L"Manufacturer", VT_BSTR, CIM_STRING);
    query(services, L"SELECT TotalPhysicalMemory FROM Win32_ComputerSystem", L"TotalPhysicalMemory", VT_BSTR, CIM_UINT64);
    query(services, L"SELECT Name FROM Win32_Processor WHERE Name LIKE '%' AND NumberOfCores <> 0", L"Name", VT_BSTR, CIM_STRING);
    query(services, L"SELECT ProcessId, Name FROM Win32_Process WHERE Name LIKE '%.exe'", L"ProcessId", VT_I4, CIM_UINT32);
    CHECK(IWbemServices_ExecQuery(services, s(L"WQL"), s(L"SELECT * FROM Win32_DoesNotExist"),
                                 0, NULL, &items) == WBEM_E_INVALID_CLASS);
    array = SafeArrayCreateVector(VT_I4, index, 2);
    CHECK(array != NULL);
    result = 51;
    HR(SafeArrayPutElement(array, &index, &result));
    HR(SafeArrayCopy(array, &copy));
    HR(SafeArrayDestroy(array));
    result = 0;
    HR(SafeArrayGetElement(copy, &index, &result));
    CHECK(result == 51 && SafeArrayGetDim(copy) == 1);
    VariantInit(&value);
    V_VT(&value) = VT_ARRAY | VT_I4;
    V_ARRAY(&value) = copy;
    HR(VariantClear(&value));
    CHECK(V_VT(&value) == VT_EMPTY);
    IWbemServices_Release(services);
    IWbemLocator_Release(locator);
    CoUninitialize();
    CoUninitialize();
    DONE();
}
"""

TASK = r"""
#include <taskschd.h>
int main(int argc, char **argv) {
    if (argc > 1) return 0;
    ITaskService *service = NULL;
    ITaskFolder *folder = NULL;
    ITaskDefinition *definition = NULL;
    IActionCollection *actions = NULL;
    ITriggerCollection *triggers = NULL;
    ITrigger *trigger = NULL;
    IAction *action = NULL;
    IExecAction *exec = NULL;
    IRegisteredTask *registered = NULL, *registered_xml = NULL;
    IRunningTask *running = NULL;
    VARIANT empty, user;
    BSTR path = NULL;
    WCHAR self[MAX_PATH], target[MAX_PATH], xml[1024];
    HANDLE file;
    DWORD written;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    GetFullPathNameW(L"task-child.exe", MAX_PATH, target, NULL);
    CHECK(CopyFileW(self, target, FALSE));
    VariantInit(&empty);
    VariantInit(&user);
    V_VT(&user) = VT_BSTR;
    V_BSTR(&user) = s(L"");
    HR(CoInitializeEx(NULL, COINIT_MULTITHREADED));
    HR(CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&service));
    HR(ITaskService_Connect(service, empty, empty, empty, empty));
    HR(ITaskService_GetFolder(service, s(L"\\"), &folder));
    HR(ITaskService_NewTask(service, 0, &definition));
    HR(ITaskDefinition_get_Triggers(definition, &triggers));
    HR(ITriggerCollection_Create(triggers, TASK_TRIGGER_LOGON, &trigger));
    ITrigger_Release(trigger);
    ITriggerCollection_Release(triggers);
    HR(ITaskDefinition_get_Actions(definition, &actions));
    HR(IActionCollection_Create(actions, TASK_ACTION_EXEC, &action));
    HR(IAction_QueryInterface(action, &IID_IExecAction, (void **)&exec));
    HR(IExecAction_put_Path(exec, s(target)));
    HR(IExecAction_put_Arguments(exec, s(L"--hello")));
    HR(IExecAction_get_Path(exec, &path));
    CHECK(!wcscmp(path, target));
    HR(ITaskFolder_RegisterTaskDefinition(folder, s(L"Peelback.Test"), definition, TASK_CREATE_OR_UPDATE, user,
                                          empty, TASK_LOGON_INTERACTIVE_TOKEN, empty, &registered));
    HR(IRegisteredTask_Run(registered, empty, &running));
    IRunningTask_Release(running);
    swprintf(xml, 1024, L"<Task version='1.2' xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'>"
             L"<Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>"
             L"<Actions><Exec><Command>%ls</Command><Arguments>--xml</Arguments></Exec></Actions></Task>", target);
    HR(ITaskFolder_RegisterTask(folder, s(L"Peelback.Test.XML"), s(xml), TASK_CREATE_OR_UPDATE, user,
                                 empty, TASK_LOGON_INTERACTIVE_TOKEN, empty, &registered_xml));
    IRegisteredTask_Release(registered_xml);
    file = CreateFileW(target, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    if (file != INVALID_HANDLE_VALUE) {
        CHECK(SetFilePointer(file, 0, NULL, FILE_END) != INVALID_SET_FILE_POINTER);
        CHECK(WriteFile(file, "!", 1, &written, NULL) && written == 1);
        CloseHandle(file);
    }
    IRegisteredTask_Release(registered);
    IExecAction_Release(exec);
    IAction_Release(action);
    IActionCollection_Release(actions);
    ITaskDefinition_Release(definition);
    ITaskFolder_Release(folder);
    ITaskService_Release(service);
    CoUninitialize();
    DONE();
}
"""

SHORTCUT = r"""
#include <shlobj.h>
int main(void) {
    IShellLinkW *link = NULL;
    IPersistFile *persist = NULL;
    WCHAR arguments[MAX_PATH];
    WCHAR path[MAX_PATH], actual[MAX_PATH];
    WCHAR target[] = L"C:\\Windows\\notepad.exe";
    GetFullPathNameW(L"peelback.lnk", MAX_PATH, path, NULL);
    HR(CoInitialize(NULL));
    HR(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&link));
    HR(IShellLinkW_SetPath(link, target));
    HR(IShellLinkW_SetDescription(link, L"Harmless Peelback test"));
    HR(IShellLinkW_SetWorkingDirectory(link, L"C:\\Windows"));
    HR(IShellLinkW_SetArguments(link, L"hello world"));
    HR(IShellLinkW_GetPath(link, actual, MAX_PATH, NULL, SLGP_RAWPATH));
    CHECK(!wcsicmp(actual, target));
    HR(IShellLinkW_QueryInterface(link, &IID_IPersistFile, (void **)&persist));
    HR(IPersistFile_Save(persist, path, TRUE));
    CHECK(GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES);
    HR(IPersistFile_Load(persist, path, STGM_READ));
    HR(IShellLinkW_GetArguments(link, arguments, MAX_PATH));
    CHECK(!wcscmp(arguments, L"hello world"));
    IPersistFile_Release(persist);
    IShellLinkW_Release(link);
    CoUninitialize();
    DONE();
}
"""


AUTOMATION = r"""
#include <bits.h>
#include <wbemidl.h>
static HRESULT member(IDispatch *obj, WCHAR *name, WORD flags, VARIANT *values, UINT count, VARIANT *result) {
    DISPID id, put = DISPID_PROPERTYPUT;
    DISPPARAMS params = {values, (flags & DISPATCH_PROPERTYPUT) ? &put : NULL, count, !!(flags & DISPATCH_PROPERTYPUT)};
    HRESULT status = IDispatch_GetIDsOfNames(obj, &IID_NULL, &name, 1, LOCALE_USER_DEFAULT, &id);
    if (FAILED(status)) return status;
    return IDispatch_Invoke(obj, id, &IID_NULL, LOCALE_USER_DEFAULT, flags, &params, result, NULL, NULL);
}
static HRESULT make(const WCHAR *name, IDispatch **obj) {
    CLSID clsid;
    HRESULT status = CLSIDFromProgID(name, &clsid);
    if (FAILED(status)) return status;
    return CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)obj);
}
static VARIANT text(const WCHAR *value) {
    VARIANT result;
    VariantInit(&result);
    V_VT(&result) = VT_BSTR;
    V_BSTR(&result) = s(value);
    return result;
}
int main(void) {
    IDispatch *shell, *shortcut, *xml, *wmi, *rows, *row, *app, *child;
    IWbemLocator *locator;
    IWbemServices *services;
    IEnumWbemClassObject *unused = NULL;
    IWbemClassObject *process, *signature, *input, *output;
    IBackgroundCopyManager *bits;
    IBackgroundCopyJob *job;
    BG_JOB_STATE state;
    GUID job_id;
    VARIANT arg[2], result;
    HR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED));
    HR(make(L"WScript.Shell", &shell));
    arg[0] = text(L"dispatch.lnk");
    HR(member(shell, L"CreateShortcut", DISPATCH_METHOD, arg, 1, &result));
    CHECK(V_VT(&result) == VT_DISPATCH);
    shortcut = V_DISPATCH(&result);
    arg[0] = text(L"C:\\Windows\\notepad.exe");
    HR(member(shortcut, L"TargetPath", DISPATCH_PROPERTYPUT, arg, 1, NULL));
    HR(member(shortcut, L"TargetPath", DISPATCH_PROPERTYGET, NULL, 0, &result));
    CHECK(V_VT(&result) == VT_BSTR && !wcscmp(V_BSTR(&result), V_BSTR(arg)));
    HR(member(shortcut, L"Save", DISPATCH_METHOD, NULL, 0, NULL));
    arg[0] = text(L"value"); arg[1] = text(L"HKCU\\Software\\Peelback\\Evidence");
    HR(member(shell, L"RegWrite", DISPATCH_METHOD, arg, 2, NULL));
    arg[0] = text(L"cmd.exe /d /c exit 3");
    HR(member(shell, L"Run", DISPATCH_METHOD, arg, 1, &result));
    CHECK(V_VT(&result) == VT_I4 && V_I4(&result) == 0);
    arg[0] = text(L"cmd.exe /d /c exit 4");
    HR(member(shell, L"Exec", DISPATCH_METHOD, arg, 1, &result));
    CHECK(V_VT(&result) == VT_DISPATCH);
    child = V_DISPATCH(&result);
    HR(member(child, L"ProcessID", DISPATCH_PROPERTYGET, NULL, 0, &result));
    CHECK(V_VT(&result) == VT_I4 && V_I4(&result) > 0);
    HR(make(L"Shell.Application", &app));
    arg[0] = text(L"/d /c exit 5"); arg[1] = text(L"C:\\Windows\\System32\\cmd.exe");
    HR(member(app, L"ShellExecute", DISPATCH_METHOD, arg, 2, NULL));
    HR(make(L"Msxml2.XMLHTTP.6.0", &xml));
    arg[0] = text(L"https://xmlhttp.example.invalid/test"); arg[1] = text(L"GET");
    HR(member(xml, L"open", DISPATCH_METHOD, arg, 2, NULL));
    CHECK(member(xml, L"send", DISPATCH_METHOD, NULL, 0, NULL) == HRESULT_FROM_WIN32(12029));
    HR(CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER,
                        &IID_IBackgroundCopyManager, (void **)&bits));
    HR(IBackgroundCopyManager_CreateJob(bits, L"Offline proof", BG_JOB_TYPE_DOWNLOAD, &job_id, &job));
    HR(IBackgroundCopyJob_AddFile(job, L"https://bits.example.invalid/test", L"C:\\Windows\\Temp\\bits.bin"));
    HR(IBackgroundCopyJob_Resume(job));
    HR(IBackgroundCopyJob_GetState(job, &state));
    CHECK(state == BG_JOB_STATE_TRANSIENT_ERROR);
    CHECK(GetFileAttributesW(L"C:\\Windows\\Temp\\bits.bin") == INVALID_FILE_ATTRIBUTES);
    HR(CoGetObject(L"winmgmts:root\\cimv2", NULL, &IID_IDispatch, (void **)&wmi));
    arg[0] = text(L"SELECT Name FROM Win32_Processor");
    HR(member(wmi, L"ExecQuery", DISPATCH_METHOD, arg, 1, &result));
    rows = V_DISPATCH(&result);
    HR(member(rows, L"Count", DISPATCH_PROPERTYGET, NULL, 0, &result));
    CHECK(V_VT(&result) == VT_I4 && V_I4(&result) == 1);
    VariantInit(arg);
    V_VT(arg) = VT_I4;
    HR(member(rows, L"ItemIndex", DISPATCH_METHOD, arg, 1, &result));
    row = V_DISPATCH(&result);
    HR(member(row, L"Name", DISPATCH_PROPERTYGET, NULL, 0, &result));
    CHECK(V_VT(&result) == VT_BSTR && SysStringLen(V_BSTR(&result)) > 0);
    HR(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&locator));
    HR(IWbemLocator_ConnectServer(locator, s(L"ROOT\\CIMV2"), NULL, NULL, NULL, 0, NULL, NULL, &services));
    HR(IWbemServices_GetObject(services, s(L"Win32_Process"), 0, NULL, &process, NULL));
    HR(IWbemClassObject_GetMethod(process, L"Create", 0, &signature, NULL));
    HR(IWbemClassObject_SpawnInstance(signature, 0, &input));
    arg[0] = text(L"cmd.exe /d /c exit 0");
    HR(IWbemClassObject_Put(input, L"CommandLine", 0, arg, 0));
    HR(IWbemServices_ExecMethod(services, s(L"Win32_Process"), s(L"Create"), 0, NULL, input, &output, NULL));
    HR(IWbemClassObject_Get(output, L"ReturnValue", 0, &result, NULL, NULL));
    CHECK(V_VT(&result) == VT_I4 && V_I4(&result) == 0);
    HR(IWbemClassObject_Get(output, L"ProcessId", 0, &result, NULL, NULL));
    CHECK(V_VT(&result) == VT_I4 && V_I4(&result) > 0);
    CHECK(IWbemServices_CreateClassEnum(services, NULL, 0, NULL, &unused) == E_NOTIMPL);
    DONE();
}

"""


def compile_probe(root, bits, name, source):
    code, exe = root / (name + '.c'), root / (name + '.exe')
    code.write_text(BASE + source)
    result = subprocess.run([COMPILERS[bits], '-Os', '-s', str(code), '-o', str(exe),
                             '-lole32', '-loleaut32', '-lwbemuuid', '-ltaskschd', '-lbits', '-lgdi32', '-luuid'],
                            capture_output=True)
    if result.returncode:
        raise AssertionError(result.stderr.decode(errors='replace'))
    return exe

PICTURE = r"""
#include <initguid.h>
#include <olectl.h>
static const IID picture_iid = {0x7bf80980, 0xbf32, 0x101a, {0x8b, 0xbb, 0, 0xaa, 0, 0x30, 0x0c, 0xab}};
int main(void) {
    IStream *stream = NULL, *copy = NULL;
    IPicture *picture = NULL;
    STATSTG stat;
    LARGE_INTEGER move;
    ULARGE_INTEGER at, size;
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, 70), same = NULL;
    BITMAPFILEHEADER *file = GlobalLock(memory);
    BITMAPINFOHEADER *info = (BITMAPINFOHEADER *)(file + 1);
    BITMAP bitmap;
    BYTE byte = 0;
    ULONG count = 0;
    OLE_HANDLE handle = 0;
    OLE_XSIZE_HIMETRIC width = 0;
    SHORT type = 0;
    ZeroMemory(file, 70);
    file->bfType = 0x4d42;
    file->bfSize = 70;
    file->bfOffBits = 54;
    info->biSize = 40;
    info->biWidth = info->biHeight = 2;
    info->biPlanes = 1;
    info->biBitCount = 24;
    ((BYTE *)file)[54] = 0x5a;
    GlobalUnlock(memory);
    HR(CreateStreamOnHGlobal(memory, TRUE, &stream));
    HR(GetHGlobalFromStream(stream, &same));
    CHECK(same == memory);
    move.QuadPart = -16;
    HR(IStream_Seek(stream, move, STREAM_SEEK_END, &at));
    HR(IStream_Stat(stream, &stat, STATFLAG_NONAME));
    CHECK(stat.type == STGTY_STREAM && at.QuadPart == stat.cbSize.QuadPart - 16);
    CHECK(IStream_Seek(stream, move, STREAM_SEEK_SET, NULL) == STG_E_SEEKERROR);
    move.QuadPart = 54;
    HR(IStream_Seek(stream, move, STREAM_SEEK_SET, NULL));
    HR(IStream_Read(stream, &byte, 1, &count));
    CHECK(byte == 0x5a && count == 1);
    HR(CreateStreamOnHGlobal(NULL, TRUE, &copy));
    move.QuadPart = 0;
    HR(IStream_Seek(stream, move, STREAM_SEEK_SET, NULL));
    size.QuadPart = 70;
    HR(IStream_CopyTo(stream, copy, size, NULL, &at));
    CHECK(at.QuadPart == 70);
    HR(IStream_Seek(copy, move, STREAM_SEEK_SET, NULL));
    HR(OleLoadPicture(copy, 70, FALSE, &picture_iid, (void **)&picture));
    HR(IPicture_get_Width(picture, &width));
    HR(IPicture_get_Type(picture, &type));
    HR(IPicture_get_Handle(picture, &handle));
    CHECK(width == 53 && type == PICTYPE_BITMAP);
    CHECK(GetObjectA((HGDIOBJ)(ULONG_PTR)handle, sizeof bitmap, &bitmap) && bitmap.bmWidth == 2 && bitmap.bmHeight == 2);
    IPicture_Release(picture);
    HR(IStream_Seek(copy, move, STREAM_SEEK_SET, NULL));
    HR(IStream_Write(copy, "XX", 2, &count));
    HR(IStream_Seek(copy, move, STREAM_SEEK_SET, NULL));
    CHECK(FAILED(OleLoadPicture(copy, 70, FALSE, &picture_iid, (void **)&picture)) && !picture);
    CHECK(!IStream_Release(copy) && !IStream_Release(stream));
    DONE();
}
"""


RUNTIME = r"""
static const BYTE program[] = {PROGRAM};
static const GUID meta_host = {0x9280188d, 0x0e8e, 0x4867, {0xb3, 0x0c, 0x7f, 0xa8, 0x38, 0x84, 0xe8, 0xde}};
static const GUID meta_host_iid = {0xd332db9e, 0xb9b3, 0x4125, {0x82, 0x07, 0xa1, 0x48, 0x84, 0xf5, 0x32, 0x16}};
static const GUID runtime_iid = {0xbd39d1d2, 0xba2f, 0x486a, {0x89, 0xb0, 0xb4, 0xb0, 0xcb, 0x46, 0x68, 0x91}};
static const GUID host = {0xcb2f6723, 0xab3a, 0x11d2, {0x9c, 0x40, 0x00, 0xc0, 0x4f, 0xa3, 0x0a, 0x3e}};
static const GUID host_iid = {0xcb2f6722, 0xab3a, 0x11d2, {0x9c, 0x40, 0x00, 0xc0, 0x4f, 0xa3, 0x0a, 0x3e}};
static const GUID domain_iid = {0x05f696dc, 0x2b29, 0x3663, {0xad, 0x8b, 0xc4, 0x38, 0x9c, 0xf2, 0xa7, 0x13}};
#define SLOT(object, index, ...) ((HRESULT (WINAPI *)(void *, ##__VA_ARGS__))(*(void ***)(object))[index])
int main(void) {
    HRESULT (WINAPI *create)(const CLSID *, const IID *, void **);
    IUnknown *runtime = NULL, *unknown = NULL;
    void *meta = NULL, *info = NULL, *domain = NULL, *assembly = NULL, *entry = NULL, *bytes = NULL;
    SAFEARRAY *raw, *parameters = NULL;
    BOOL loadable = FALSE;
    WCHAR version[32];
    DWORD size = 32;
    VARIANT empty, result;
    LONG last = -1;
    create = (void *)GetProcAddress(LoadLibraryW(L"mscoree.dll"), "CLRCreateInstance");
    CHECK(create);
    HR(create(&meta_host, &meta_host_iid, &meta));
    HR(SLOT(meta, 3, const WCHAR *, const IID *, void **)(meta, L"v4.0.30319", &runtime_iid, &info));
    HR(SLOT(info, 3, WCHAR *, DWORD *)(info, version, &size));
    CHECK(size == 11 && !wcscmp(version, L"v4.0.30319"));
    HR(SLOT(info, 10, BOOL *)(info, &loadable));
    CHECK(loadable);
    HR(SLOT(info, 9, const CLSID *, const IID *, void **)(info, &host, &host_iid, (void **)&runtime));
    HR(SLOT(runtime, 10)(runtime));
    HR(SLOT(runtime, 13, IUnknown **)(runtime, &unknown));
    HR(IUnknown_QueryInterface(unknown, &domain_iid, &domain));
    raw = SafeArrayCreateVector(VT_UI1, 0, sizeof program);
    HR(SafeArrayAccessData(raw, &bytes));
    memcpy(bytes, program, sizeof program);
    HR(SafeArrayUnaccessData(raw));
    HR(SLOT(domain, 45, SAFEARRAY *, void **)(domain, raw, &assembly));
    HR(SLOT(assembly, 16, void **)(assembly, &entry));
    HR(SLOT(entry, 18, SAFEARRAY **)(entry, &parameters));
    HR(SafeArrayGetUBound(parameters, 1, &last));
    CHECK(last == 0);
    VariantInit(&empty);
    HR(SLOT(entry, 37, VARIANT, SAFEARRAY *, VARIANT *)(entry, empty, NULL, &result));
    CHECK(V_VT(&result) == VT_EMPTY);
    HR(SafeArrayDestroy(raw));
    DONE();
}
"""


@unittest.skipIf(unicorn_problem(), 'Unicorn unavailable')
class ComTests(unittest.TestCase):
    def probe(self, root, bits, name, source):
        if not which(COMPILERS[bits]):
            self.skipTest(f'{COMPILERS[bits]} unavailable')
        exe = compile_probe(root, bits, name, source)
        data = exe.read_bytes()
        try:
            report = run_unicorn_unpack(data, PE.parse(data), Start.first(data, name + '.exe'), root / 'out', 20)[4]
        except NothingUnpacked as error:
            report = error.details
        self.assertEqual(report['ended'], 'exit')
        self.assertFalse(report['model_errors'], report)
        printed = report['behavior']['printed']
        self.assertEqual(len(printed), 1, (printed, report['unimplemented_apis']))
        self.assertRegex(printed[0], r'^\d+ checks, 0 wrong$')
        return report

    def test_wmi_and_automation_values(self):
        for bits in COMPILERS:
            with self.subTest(bits=bits), tempfile.TemporaryDirectory() as folder:
                self.probe(Path(folder), bits, 'wmi', WMI)

    def test_scheduler_registration_and_run(self):
        for bits in COMPILERS:
            with self.subTest(bits=bits), tempfile.TemporaryDirectory() as folder:
                report = self.probe(Path(folder), bits, 'task', TASK)
                launches = {(item['run'], item['command'].split()[-1]): item for item in report['started_files']}
                self.assertEqual(set(launches), {('started', '--hello'), ('scheduled', '--hello'), ('scheduled', '--xml')}, launches)
                data = (Path(folder) / 'task.exe').read_bytes()
                self.assertEqual(launches['started', '--hello']['program_digest'], sha256(data).hexdigest())
                self.assertEqual(launches['scheduled', '--xml']['program_digest'], sha256(data + b'!').hexdigest())

    def test_an_assembly_that_a_program_runs_itself_is_kept(self):
        for bits in COMPILERS:
            with self.subTest(bits=bits), tempfile.TemporaryDirectory() as folder:
                program = pe_fixture() + bytes(100_000)
                report = self.probe(Path(folder), bits, 'runtime', RUNTIME.replace('PROGRAM', ','.join(map(str, program)), 1))
                kept = [item for item in report['dumped_payloads'] if '.NET assembly' in item['origin']]
                self.assertEqual([(item['sha256'], item.get('started')) for item in kept], [(sha256(program).hexdigest(), True)])

    def test_shortcut_file(self):
        for bits in COMPILERS:
            with self.subTest(bits=bits), tempfile.TemporaryDirectory() as folder:
                report = self.probe(Path(folder), bits, 'shortcut', SHORTCUT)
                self.assertTrue(any(file['path'].endswith('peelback.lnk') for file in report['behavior']['files_written']))

    def test_pictures_load_from_memory(self):
        for bits in COMPILERS:
            with self.subTest(bits=bits), tempfile.TemporaryDirectory() as folder:
                self.probe(Path(folder), bits, 'picture', PICTURE)

    def test_dispatch_and_offline_effects(self):
        for bits in COMPILERS:
            with self.subTest(bits=bits), tempfile.TemporaryDirectory() as folder:
                report = self.probe(Path(folder), bits, 'automation', AUTOMATION)
                self.assertEqual(report['unimplemented_apis'], {'IWbemServices::CreateClassEnum': 1})
                self.assertEqual({command.rsplit(' ', 1)[-1] for command in report['behavior']['commands']}, {'0', '3', '4', '5'})
                self.assertTrue(any(item['name'] == 'Evidence' for item in report['behavior']['registry_written']))
                self.assertFalse(any(item['path'].endswith('bits.bin') for item in report['behavior'].get('files_written', ())))
                events = json.loads((Path(folder) / 'out' / 'network.json').read_text())['events']
                self.assertEqual([event['url'] for event in events],
                                 ['https://xmlhttp.example.invalid/test', 'https://bits.example.invalid/test'])
