/* Asks about menus and rectangles. See questions.h. */
#include "questions.h"

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcA(h, m, w, l); }

static void built_menu(void)
{
    char text[32];
    HMENU bar = CreateMenu(), file = CreatePopupMenu();
    AppendMenuA(file, MF_STRING, 11, "&Open");
    AppendMenuA(file, MF_SEPARATOR, 0, NULL);
    AppendMenuA(file, MF_STRING | MF_GRAYED, 12, "E&xit");
    AppendMenuA(bar, MF_POPUP, (UINT_PTR)file, "&File");
    InsertMenuA(bar, 0, MF_BYPOSITION | MF_STRING, 13, "First");
    check("item count", GetMenuItemCount(file) != 3 || GetMenuItemCount(bar) != 2, GetMenuItemCount(file));
    check("no menu has no count", GetMenuItemCount((HMENU)0x1234) != -1, GetMenuItemCount((HMENU)0x1234));
    check("item id", GetMenuItemID(file, 0) != 11 || GetMenuItemID(bar, 1) != (UINT)-1, GetMenuItemID(bar, 1));
    check("submenu", GetSubMenu(bar, 1) != file || GetSubMenu(bar, 0), 0);
    check("text by id", GetMenuStringA(bar, 12, text, sizeof text, MF_BYCOMMAND) != 5 || strcmp(text, "E&xit"), text[0]);
    check("state", GetMenuState(bar, 12, MF_BYCOMMAND) != MF_GRAYED, GetMenuState(bar, 12, MF_BYCOMMAND));
    check("separator state", GetMenuState(file, 1, MF_BYPOSITION) != (MF_SEPARATOR | MF_DISABLED | MF_GRAYED)
          && GetMenuState(file, 1, MF_BYPOSITION) != MF_SEPARATOR, GetMenuState(file, 1, MF_BYPOSITION));
    check("popup state", GetMenuState(bar, 1, MF_BYPOSITION) != (0x300 | MF_POPUP), GetMenuState(bar, 1, MF_BYPOSITION));
    check("check an item", CheckMenuItem(bar, 11, MF_CHECKED) || CheckMenuItem(bar, 11, MF_UNCHECKED) != MF_CHECKED, 0);
    check("enable an item", EnableMenuItem(bar, 12, MF_ENABLED) != MF_GRAYED || EnableMenuItem(bar, 99, 0) != -1, 0);
    MENUITEMINFOA info = {sizeof info, MIIM_ID | MIIM_SUBMENU | MIIM_STRING};
    info.dwTypeData = text;
    info.cch = sizeof text;
    check("item info", !GetMenuItemInfoA(bar, 1, TRUE, &info) || info.hSubMenu != file || info.cch != 5 || strcmp(text, "&File"), info.cch);
    int items = 0;
    info.fMask = MIIM_ID;
    while (GetMenuItemInfoA(file, items, TRUE, &info)) items++;
    check("items end", items != 3, items);
    info.fMask = MIIM_DATA | MIIM_ID;
    info.dwItemData = 77;
    info.wID = 21;
    SetMenuItemInfoA(file, 0, TRUE, &info);
    info.dwItemData = 0;
    check("item data", !GetMenuItemInfoA(bar, 21, FALSE, &info) || info.dwItemData != 77, info.dwItemData);
    check("delete", !DeleteMenu(file, 1, MF_BYPOSITION) || GetMenuItemCount(file) != 2 || DeleteMenu(file, 9, MF_BYPOSITION), 0);

    WNDCLASSA cls = {0, proc, 0, 0, GetModuleHandleA(NULL), 0, 0, 0, 0, "menus"};
    RegisterClassA(&cls);
    HWND window = CreateWindowA("menus", "", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, 0, bar, cls.hInstance, 0);
    check("menu of a window", GetMenu(window) != bar, 0);
    HMENU system = GetSystemMenu(window, FALSE);
    check("system menu", !system || GetMenuState(system, SC_CLOSE, MF_BYCOMMAND) == (UINT)-1, GetMenuItemCount(system));
    check("destroyed menu", !DestroyMenu(CreateMenu()) || !DestroyWindow(window) || IsMenu(bar), 0);
}

static void loaded_menu(void)
{
    static const WORD old[] = {0, 0, MF_POPUP | MF_END, 'A', 0, 0, 31, 'b', 0, 0, 0, 0, MF_CHECKED | MF_END, 32, 'c', 0};
    HMENU menu = LoadMenuIndirectA((const void *)old), inside = GetSubMenu(menu, 0);
    check("template", GetMenuItemCount(menu) != 1 || GetMenuItemCount(inside) != 3 || GetMenuItemID(inside, 2) != 32
          || GetMenuState(menu, 32, MF_BYCOMMAND) != MF_CHECKED, GetMenuItemCount(inside));
    check("separator in a template", !(GetMenuState(inside, 1, MF_BYPOSITION) & MF_SEPARATOR), GetMenuState(inside, 1, MF_BYPOSITION));
}

static void rectangles(void)
{
    RECT a = {1, 2, 11, 22}, b, c;
    POINT in = {1, 2}, out = {11, 5};
    check("PtInRect", !PtInRect(&a, in) || PtInRect(&a, out), 0);
    b = a;
    OffsetRect(&b, 5, -2);
    check("OffsetRect", b.left != 6 || b.top != 0 || b.right != 16 || b.bottom != 20, b.left);
    check("IntersectRect", !IntersectRect(&c, &a, &b) || c.left != 6 || c.top != 2 || c.right != 11 || c.bottom != 20, c.left);
    check("UnionRect", !UnionRect(&c, &a, &b) || c.left != 1 || c.top != 0 || c.right != 16 || c.bottom != 22, c.right);
    InflateRect(&b, 1, 2);
    check("InflateRect", b.left != 5 || b.top != -2 || b.right != 17 || b.bottom != 22, b.top);
    SetRect(&b, 50, 50, 60, 60);
    check("no overlap", IntersectRect(&c, &a, &b) || !IsRectEmpty(&c) || EqualRect(&a, &b), c.left);
    CopyRect(&b, &a);
    check("CopyRect", !EqualRect(&a, &b), b.left);
}

int main(void)
{
    built_menu();
    loaded_menu();
    rectangles();
    return 0;
}
