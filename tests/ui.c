/* A harmless window and console program. test_ui.py compares what it prints with what Windows prints
   while a person answers the windows, moves the mouse and presses Enter. */
#define __USE_MINGW_ANSI_STDIO 0 /* The printf of the C runtime, and not one that the compiler brings along. */
#include <windows.h>
#include <stdio.h>
#include <conio.h>

static int clicks, doubles, keys, pressed;
static HHOOK mouse, keyboard;

static LRESULT CALLBACK mouse_hook(int code, WPARAM wp, LPARAM lp) {
    if (code >= 0 && wp == WM_LBUTTONUP) clicks++;
    return CallNextHookEx(mouse, code, wp, lp);
}
static LRESULT CALLBACK key_hook(int code, WPARAM wp, LPARAM lp) {
    if (code >= 0 && wp == WM_KEYDOWN) keys += ((KBDLLHOOKSTRUCT *)lp)->vkCode != 0;
    return CallNextHookEx(keyboard, code, wp, lp);
}

static LRESULT CALLBACK main_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    static int shown, ticks;
    RECT r;
    switch (m) {
    case WM_NCCREATE: printf("nccreate\n"); break;
    case WM_CREATE:
        GetWindowRect(h, &r);
        printf("create %ld %ld %ld %ld\n", r.left, r.top, r.right, r.bottom);
        SetTimer(h, 1, 500, NULL);
        CreateWindowA("BUTTON", "Cancel", WS_CHILD | WS_VISIBLE, 10, 10, 80, 30, h, (HMENU)2, NULL, NULL);
        CreateWindowA("BUTTON", "&Next >", WS_CHILD | WS_VISIBLE, 100, 10, 80, 30, h, (HMENU)100, NULL, NULL);
        return 0;
    case WM_SHOWWINDOW: if (w && !shown++) printf("showwindow\n"); break;
    case WM_TIMER: if (++ticks == 2) printf("timer\n"); return 0;
    case WM_COMMAND:
        printf("command %u\n", (unsigned)LOWORD(w));
        if (LOWORD(w) == 100) { pressed++; if (pressed == 1) SetWindowTextA((HWND)l, "Install"); else if (pressed == 2) SetWindowTextA((HWND)l, "Finish"); else DestroyWindow(h); }
        else DestroyWindow(h);
        return 0;
    case WM_DESTROY: PostQuitMessage(7); return 0;
    }
    return DefWindowProcA(h, m, w, l);
}

static INT_PTR CALLBACK dialog_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    char text[32];
    if (m == WM_INITDIALOG) { SetDlgItemTextA(h, 200, "ready"); printf("init %ld\n", (long)l); return TRUE; }
    if (m == WM_COMMAND) {
        GetDlgItemTextA(h, 200, text, sizeof text);
        printf("dialog command %u %s checked %u\n", (unsigned)LOWORD(w), text, IsDlgButtonChecked(h, 201));
        if (LOWORD(w) == IDOK) EndDialog(h, 42);
        return TRUE;
    }
    return FALSE;
}
static INT_PTR CALLBACK deaf_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return FALSE; }

static WORD *word(WORD *p, WORD v) { *p++ = v; return p; }
static WORD *wide(WORD *p, const WCHAR *s) { do *p++ = *s; while (*s++); return p; }
static WORD *item(WORD *p, DWORD style, WORD id, WORD cls, const WCHAR *text) {
    p = (WORD *)(((ULONG_PTR)p + 3) & ~(ULONG_PTR)3);
    DLGITEMTEMPLATE *t = (DLGITEMTEMPLATE *)p;
    t->style = style | WS_CHILD | WS_VISIBLE; t->dwExtendedStyle = 0; t->x = 10; t->y = 10 + id % 50; t->cx = 50; t->cy = 14; t->id = id;
    p = (WORD *)(t + 1);
    p = word(word(p, 0xFFFF), cls);
    p = wide(p, text);
    return word(p, 0);
}
static DLGTEMPLATE *build(void) {
    static DWORD memory[256];
    DLGTEMPLATE *t = (DLGTEMPLATE *)memory;
    t->style = WS_POPUP | WS_CAPTION | DS_SETFONT; t->cdit = 4; t->cx = 200; t->cy = 100;
    WORD *p = (WORD *)(t + 1);
    p = word(word(p, 0), 0); p = wide(p, L"Setup"); p = word(p, 8); p = wide(p, L"MS Shell Dlg");
    p = item(p, BS_PUSHBUTTON, IDCANCEL, 0x80, L"Cancel");
    p = item(p, BS_DEFPUSHBUTTON, IDOK, 0x80, L"OK");
    p = item(p, 0, 200, 0x82, L"label");
    p = item(p, BS_AUTOCHECKBOX, 201, 0x80, L"I &accept the agreement");
    return t;
}

static DWORD WINAPI poster(void *thread) { Sleep(300); PostThreadMessageA((DWORD)(ULONG_PTR)thread, WM_APP, 5, 0); return 0; }

int main(void) {
    WNDCLASSA wc = {0};
    MSG msg;
    POINT a, b;
    DWORD start, seen = 0;
    wc.lpfnWndProc = main_proc; wc.lpszClassName = "nag";
    RegisterClassA(&wc);
    CreateWindowExA(0, "nag", "Setup wizard", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 300, 300, 400, 200, 0, 0, 0, 0);
    while (GetMessageA(&msg, 0, 0, 0) > 0) { TranslateMessage(&msg); DispatchMessageA(&msg); }
    printf("loop %u pressed %d\n", (unsigned)msg.wParam, pressed);

    start = GetTickCount();
    int result = (int)DialogBoxIndirectParamA(NULL, build(), NULL, dialog_proc, 9);
    printf("dialog result %d read %d\n", result, GetTickCount() - start >= 1000);
    printf("deaf %d\n", (int)DialogBoxIndirectParamA(NULL, build(), NULL, deaf_proc, 0));
    printf("resource %d\n", (int)DialogBoxParamA(GetModuleHandleA(NULL), MAKEINTRESOURCEA(1), NULL, dialog_proc, 4));
    start = GetTickCount();
    int answer = MessageBoxA(NULL, "go on?", "q", MB_YESNO);
    printf("box %d %d\n", answer, GetTickCount() - start >= 1000);

    HWND modeless = CreateDialogIndirectParamA(NULL, build(), NULL, dialog_proc, 3);
    ShowWindow(modeless, SW_SHOW);
    start = GetTickCount();
    while (IsWindowVisible(modeless) && GetTickCount() - start < 20000) {
        if (PeekMessageA(&msg, 0, 0, 0, PM_REMOVE)) { if (!IsDialogMessageA(modeless, &msg)) DispatchMessageA(&msg); }
        else Sleep(10);
    }
    printf("modeless gone %d\n", !IsWindowVisible(modeless));
    DestroyWindow(modeless);

    mouse = SetWindowsHookExA(WH_MOUSE_LL, mouse_hook, NULL, 0);
    keyboard = SetWindowsHookExA(WH_KEYBOARD_LL, key_hook, NULL, 0);
    UINT_PTR limit = SetTimer(NULL, 0, 8000, NULL);
    while (GetMessageA(&msg, 0, 0, 0) > 0) if (msg.message == WM_TIMER) break;
    KillTimer(NULL, limit);
    printf("hooks clicks %d keys %d\n", clicks > 2, keys > 0);
    UnhookWindowsHookEx(mouse); UnhookWindowsHookEx(keyboard);

    start = GetTickCount();
    while (!(GetAsyncKeyState(VK_LBUTTON) & 0x8000) && GetTickCount() - start < 20000) Sleep(20);
    printf("button %d\n", GetTickCount() - start < 3000);
    GetCursorPos(&a); Sleep(700); GetCursorPos(&b);
    printf("moved %d\n", a.x != b.x || a.y != b.y);
    SetCursorPos(5, 6); GetCursorPos(&a);
    printf("set %ld %ld\n", a.x, a.y);
    LASTINPUTINFO info = {sizeof info, 0};
    GetLastInputInfo(&info);
    printf("idle %d\n", GetTickCount() - info.dwTime < 2000);
    HWND front = GetForegroundWindow();
    for (int i = 0; i < 10 && !seen; i++) { Sleep(3000); seen = GetForegroundWindow() != front; }
    printf("foreground changes %lu\n", seen);

    MSG got;
    PeekMessageA(&got, 0, 0, 0, PM_NOREMOVE);
    CreateThread(NULL, 0, poster, (void *)(ULONG_PTR)GetCurrentThreadId(), 0, NULL);
    GetMessageA(&got, 0, 0, 0);
    printf("posted %u %u\n", got.message - WM_APP, (unsigned)got.wParam);
    HANDLE event = CreateEventA(NULL, FALSE, FALSE, NULL);
    printf("msgwait %lu\n", MsgWaitForMultipleObjects(1, &event, FALSE, 500, 0));

    printf("chars %c%c%c%c|%c\n", 0x756e6547, 0x49656e69, 0x6c65746e, 0x141, 'x');
    printf("fmt %5.2s|%-4d|%04d|%+d|%#x|%I64u|%llx|%zu|%hd|%.*s|%*d|%S|%ws|%hs\n", "abc", 7, -5, 3, 255,
           123456789012ULL, 0xABCDEF012345ULL, (size_t)9, 0x12345, 2, "xyz", -4, 5, L"wide", L"ws", "narrow");
    char title[64];
    SetConsoleTitleA("probe");
    GetConsoleTitleA(title, sizeof title);
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    SetConsoleTextAttribute(out, 11);
    int ok = GetConsoleScreenBufferInfo(out, &csbi);
    printf("console %d %s %d %u %d\n", GetConsoleWindow() != 0, title, ok, csbi.wAttributes, csbi.dwSize.X);
    int c = getchar();
    int k = _getch();
    start = GetTickCount();
    while (!_kbhit()) Sleep(50);
    printf("keys %d %d %d %d\n", c, k, _getch(), GetTickCount() - start < 5000);
    char line[16] = "?";
    fgets(line, sizeof line, stdin);
    printf("line %u\n", (unsigned)strlen(line));
    int n = 0, m = 0; char word_[8];
    int fields = sscanf("12 0x1f ab", "%d %i %7s", &n, &m, word_);
    printf("scan %d %d %d %s\n", fields, n, m, word_);
    fields = sscanf("017 09", "%i %i", &n, &m);
    printf("octal %d %d %d\n", fields, n, m);
    fields = scanf("%d", &n);
    printf("typed %d\n", fields);
    RAWINPUTDEVICE device = {1, 2, RIDEV_INPUTSINK, NULL};
    device.hwndTarget = CreateWindowExA(0, "STATIC", "", 0, 0, 0, 0, 0, HWND_MESSAGE, 0, 0, 0);
    int registered = RegisterRawInputDevices(&device, 1, sizeof device);
    limit = SetTimer(NULL, 0, 8000, NULL);
    while (GetMessageA(&msg, 0, 0, 0) > 0 && msg.message != WM_INPUT && msg.message != WM_TIMER) DispatchMessageA(&msg);
    RAWINPUT raw;
    UINT size = sizeof raw;
    int read = msg.message == WM_INPUT &&
               GetRawInputData((HRAWINPUT)msg.lParam, RID_INPUT, &raw, &size, sizeof(RAWINPUTHEADER)) != (UINT)-1;
    printf("raw %d %d\n", registered, read && raw.header.dwType == RIM_TYPEMOUSE);
    printf("done\n");
    return 0;
}
