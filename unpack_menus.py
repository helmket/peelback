"""Menus as programs build and read them. Nobody picks an entry, so a menu that pops up closes again without a choice."""

from dataclasses import dataclass, field

DWORD = 0xFFFFFFFF
MF_GRAYED, MF_BITMAP, MF_POPUP, MF_OWNERDRAW, MF_BYPOSITION, MF_SEPARATOR = 0x1, 0x4, 0x10, 0x100, 0x400, 0x800
STATES = 0x108B  # Grayed, disabled, checked, highlighted and default.
LAST, POPUP_EX, RT_MENU = 0x80, 0x1, 4
WS_CHILD = 0x40000000
MAX_MENUS, MAX_ENTRIES, MAX_DEPTH = 1024, 1024, 16
SYSTEM_ENTRIES = ((0xF120, "&Restore"), (0xF010, "&Move"), (0xF000, "&Size"), (0xF020, "Mi&nimize"), (0xF030, "Ma&ximize"),
                  (0, ""), (0xF060, "&Close\tAlt+F4"))


@dataclass
class Entry:
    kind: int = 0
    state: int = 0
    identity: int = 0
    submenu: int = 0
    text: str = ""
    data: int = 0
    pictures: list = field(default_factory=lambda: [0, 0, 0])


class Menus:
    """Mixed into the window model, which provides guest memory, windows, resources and the clock."""

    def _init_menus(self):
        self.menus, self.next_menu, self.system_menus = {}, 0x40001, {}

    def _new_menu(self, entries=()):
        if len(self.menus) >= MAX_MENUS:
            return self.win32.fail(1158)
        handle, self.next_menu = self.next_menu, self.next_menu + 2
        self.menus[handle] = list(entries)
        return handle

    def _entries(self, handle):
        return self.menus.get(handle & DWORD, ())

    def _entry(self, handle, item, by_position, depth=0):
        """The menu and the position of an entry, which an identifier also finds in submenus."""
        entries = self._entries(handle)
        item &= DWORD
        if by_position:
            return (entries, item) if item < len(entries) else (None, 0)
        for index, entry in enumerate(entries):
            if entry.submenu and depth < MAX_DEPTH:
                found = self._entry(entry.submenu, item, False, depth + 1)
                if found[0] is not None:
                    return found
            if entry.identity == item:
                return entries, index
        return None, 0

    def _find(self, handle, item, by_position):
        entries, index = self._entry(handle, item, by_position)
        return entries[index] if entries is not None else None

    # Menus from resources and memory

    def _menu_template(self, address):
        version, offset = self._fields(address, "HH")
        left = [MAX_ENTRIES]

        def name(at):
            text = self._text(at, True, 1024)
            return text, at + 2 * len(text) + 2

        def read(at, depth):
            entries, last = [], False
            while not last and left[0] > 0 and depth <= MAX_DEPTH:
                left[0] -= 1
                entry = Entry()
                if version:
                    at = at + 3 & ~3
                    entry.kind, entry.state, entry.identity, flags = self._fields(at, "IIIH")
                    entry.text, at = name(at + 14)
                    last, popup = flags & LAST, flags & POPUP_EX
                    if popup:
                        at = (at + 3 & ~3) + 4
                else:
                    flags = self._fields(at, "H")[0]
                    last, popup, at = flags & LAST, flags & MF_POPUP, at + 2
                    if not popup:
                        entry.identity, at = self._fields(at, "H")[0], at + 2
                    entry.text, at = name(at)
                    entry.kind, entry.state = flags & 0x4164, flags & 0x100B
                    if not (popup or entry.identity or entry.text):
                        entry.kind = MF_SEPARATOR
                if popup:
                    inside, at = read(at, depth + 1)
                    entry.submenu = self._new_menu(inside)
                entries.append(entry)
            return entries, at

        return self._new_menu(read(address + 4 + offset, 0)[0])

    def _load_menu(self, module, name, wide):
        entry = self._find_resource_entry(module, RT_MENU, name, wide)
        return self._menu_template(self.base + self._u32(entry)) if entry else 0

    def api_LoadMenu(self, a, wide):
        return self._load_menu(a[0], a[1], wide)

    def api_LoadMenuIndirect(self, a, wide):
        return self._menu_template(a[0]) if a[0] >= 0x10000 else 0

    def api_CreateMenu(self, a):
        return self._new_menu()

    api_CreatePopupMenu = api_CreateMenu

    def api_IsMenu(self, a):
        return int(a[0] & DWORD in self.menus)

    def api_DestroyMenu(self, a):
        pending, found = [a[0] & DWORD], a[0] & DWORD in self.menus
        while pending:
            pending += [entry.submenu for entry in self.menus.pop(pending.pop(), ()) if entry.submenu]
        return int(found)

    # The menus of windows

    def api_GetMenu(self, a):
        win = self.window(a[0])
        return win.menu if win and not win.style & WS_CHILD and win.menu in self.menus else 0

    def api_SetMenu(self, a):
        win = self.window(a[0])
        if not win or win.style & WS_CHILD:
            return self.win32.fail(1400)
        win.menu = a[1] & DWORD
        return 1

    def api_GetSystemMenu(self, a):
        win = self.window(a[0])
        if not win:
            return 0
        if a[1] & DWORD:
            self.system_menus.pop(win.hwnd, None)
            return 0
        if win.hwnd not in self.system_menus:
            self.system_menus[win.hwnd] = self._new_menu(
                Entry(kind=0 if identity else MF_SEPARATOR, identity=identity, text=text) for identity, text in SYSTEM_ENTRIES)
        return self.system_menus[win.hwnd]

    def api_DrawMenuBar(self, a):
        return int(self.window(a[0]) is not None)

    # Reading entries

    def api_GetMenuItemCount(self, a):
        return len(self._entries(a[0])) if a[0] & DWORD in self.menus else DWORD

    def api_GetMenuItemID(self, a):
        entry = self._find(a[0], a[1], True)
        return entry.identity if entry and not entry.submenu else DWORD

    def api_GetSubMenu(self, a):
        entry = self._find(a[0], a[1], True)
        return entry.submenu if entry else 0

    def api_GetMenuState(self, a):
        entry = self._find(a[0], a[1], a[2] & MF_BYPOSITION)
        if not entry:
            return DWORD
        flags = entry.kind | entry.state
        return (flags | MF_POPUP) & 0xFF | len(self._entries(entry.submenu)) << 8 if entry.submenu else flags

    def api_GetMenuString(self, a, wide):
        entry = self._find(a[0], a[1], a[4] & MF_BYPOSITION)
        if not entry:
            return 0
        return self._give_text(a[2], a[3], entry.text, wide) if a[2] and a[3] & DWORD else len(entry.text)

    def _item_info(self, address):
        """Where the fields of a MENUITEMINFO are: the pointers behind the numbers, the text length and the last bitmap."""
        pointers = address + (24 if self.PTR == 8 else 20)
        length = pointers + 5 * self.PTR
        return pointers, length, length + self.PTR

    def api_GetMenuItemInfo(self, a, wide):
        entry = self._find(a[0], a[1], a[2] & DWORD)
        if not entry or a[3] < 0x10000:
            return self.win32.fail(1456)
        size, mask = self._fields(a[3], "II")
        pointers, length, bitmap = self._item_info(a[3])
        if mask & 0x110:
            self._w32(a[3] + 8, entry.kind)
        if mask & 0x1:
            self._w32(a[3] + 12, entry.state)
        if mask & 0x2:
            self._w32(a[3] + 16, entry.identity)
        if mask & 0x4:
            self._wp(pointers, entry.submenu)
        if mask & 0x8:
            self._wp(pointers + self.PTR, *entry.pictures[:2])
        if mask & 0x20:
            self._wp(pointers + 3 * self.PTR, entry.data)
        if mask & 0x80 and size >= bitmap + self.PTR - a[3]:
            self._wp(bitmap, entry.pictures[2])
        if mask & 0x40 or mask & 0x10 and not entry.kind & (MF_BITMAP | MF_SEPARATOR | MF_OWNERDRAW):
            room, target = self._u32(length), self._rp(pointers + 4 * self.PTR)
            self._w32(length, self._give_text(target, room, entry.text, wide) if target else len(entry.text))
        return 1

    # Changing entries

    def _take_info(self, address, entry, wide):
        mask = self._fields(address, "II")[1]
        pointers, _, bitmap = self._item_info(address)
        kind, state, identity = self._fields(address + 8, "III")
        if mask & 0x110:
            entry.kind = kind
        if mask & 0x1:
            entry.state = state & STATES
        if mask & 0x2:
            entry.identity = identity
        if mask & 0x4:
            entry.submenu = self._rp(pointers) & DWORD
        if mask & 0x8:
            entry.pictures[:2] = self._rp(pointers + self.PTR), self._rp(pointers + 2 * self.PTR)
        if mask & 0x20:
            entry.data = self._rp(pointers + 3 * self.PTR)
        if mask & 0x80:
            entry.pictures[2] = self._rp(bitmap)
        if mask & 0x40 or mask & 0x10 and not kind & (MF_BITMAP | MF_SEPARATOR | MF_OWNERDRAW):
            text = self._rp(pointers + 4 * self.PTR)
            entry.text = self._text(text, wide, 1024) if text >= 0x10000 else ""
        return entry

    def _described(self, flags, identity, value, wide):
        """The entry that AppendMenu, InsertMenu and ModifyMenu describe with flags."""
        plain = not flags & (MF_BITMAP | MF_SEPARATOR | MF_OWNERDRAW)
        return Entry(flags & 0x4964, flags & STATES, 0 if flags & MF_POPUP else identity & DWORD,
                     identity & DWORD if flags & MF_POPUP else 0,
                     self._text(value, wide, 1024) if plain and value >= 0x10000 else "", 0 if plain else value)

    def _insert(self, handle, before, by_position, entry):
        entries = self.menus.get(handle & DWORD)
        if entries is None or len(entries) >= MAX_ENTRIES:
            return self.win32.fail(1401)
        place, index = self._entry(handle, before, by_position)
        if place is None:
            place, index = entries, len(entries)
        place.insert(index, entry)
        return 1

    def api_AppendMenu(self, a, wide):
        return self._insert(a[0], DWORD, True, self._described(a[1] & DWORD, a[2], a[3], wide))

    def api_InsertMenu(self, a, wide):
        return self._insert(a[0], a[1], a[2] & MF_BYPOSITION, self._described(a[2] & DWORD, a[3], a[4], wide))

    def api_InsertMenuItem(self, a, wide):
        if a[3] < 0x10000:
            return self.win32.fail(87)
        return self._insert(a[0], a[1], a[2] & DWORD, self._take_info(a[3], Entry(), wide))

    def api_SetMenuItemInfo(self, a, wide):
        entry = self._find(a[0], a[1], a[2] & DWORD)
        if not entry or a[3] < 0x10000:
            return self.win32.fail(1456)
        self._take_info(a[3], entry, wide)
        return 1

    def api_ModifyMenu(self, a, wide):
        entries, index = self._entry(a[0], a[1], a[2] & MF_BYPOSITION)
        if entries is None:
            return self.win32.fail(1456)
        entries[index] = self._described(a[2] & DWORD, a[3], a[4], wide)
        return 1

    def api_RemoveMenu(self, a):
        entries, index = self._entry(a[0], a[1], a[2] & MF_BYPOSITION)
        if entries is None:
            return self.win32.fail(1456)
        del entries[index]
        return 1

    def api_DeleteMenu(self, a):
        entry = self._find(a[0], a[1], a[2] & MF_BYPOSITION)
        removed = self.api_RemoveMenu(a)
        if entry and entry.submenu:
            self.api_DestroyMenu([entry.submenu])
        return removed

    def _mark(self, a, bits):
        entry = self._find(a[0], a[1], a[2] & MF_BYPOSITION)
        if not entry:
            return DWORD
        before, entry.state = entry.state & bits, entry.state & ~bits | a[2] & bits
        return before

    def api_CheckMenuItem(self, a):
        return self._mark(a, 0x8)

    def api_EnableMenuItem(self, a):
        return self._mark(a, 0x3)

    def api_HiliteMenuItem(self, a):
        return int(self._mark(a[1:], 0x80) != DWORD)

    def api_CheckMenuRadioItem(self, a):
        by_position = a[4] & MF_BYPOSITION
        chosen = self._find(a[0], a[3], by_position)
        for item in range(a[1] & 0xFFFF, min((a[2] & 0xFFFF) + 1, (a[1] & 0xFFFF) + MAX_ENTRIES)):
            entry = self._find(a[0], item, by_position)
            if entry:
                entry.state = entry.state & ~0x8 | 0x8 * (entry is chosen)
        return int(chosen is not None)

    def api_SetMenuDefaultItem(self, a):
        chosen = self._find(a[0], a[1], a[2] & DWORD)
        for entry in self._entries(a[0]):
            entry.state = entry.state & ~0x1000 | 0x1000 * (entry is chosen)
        return int(chosen is not None or a[1] & DWORD == DWORD)

    def api_GetMenuDefaultItem(self, a):
        for index, entry in enumerate(self._entries(a[0])):
            if entry.state & 0x1000:
                return index if a[1] & DWORD else entry.identity
        return DWORD

    def api_SetMenuItemBitmaps(self, a):
        entry = self._find(a[0], a[1], a[2] & MF_BYPOSITION)
        if entry:
            entry.pictures[:2] = a[3], a[4]
        return int(entry is not None)

    def api_SetMenuInfo(self, a):
        return int(a[0] & DWORD in self.menus)

    def api_TrackPopupMenu(self, a):
        """The person clicks somewhere else, which closes the menu."""
        if a[0] & DWORD not in self.menus:
            return self.win32.fail(1401)
        return self._after_reading(0 if a[1] & 0x100 else 1)  # TPM_RETURNCMD asks for the choice.

    api_TrackPopupMenuEx = api_TrackPopupMenu
