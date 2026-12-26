"""The PC's screen, keyboard and the person in front of them, shared by both emulators.

Windows, messages, timers, dialogs, hooks and the console are modeled as far as programs use them to unpack or to
look around first. One simulated person moves the pointer, clicks, types a little, reads a dialog and presses its
default button. Everything that person does follows from the emulated clock, so the cursor position, the key state,
the last input time, hooks, raw input and window messages tell the same story, and waiting for the person moves the
clock instead of using up host time.

An api_ method returns an int, a generator that yields (function, [arguments]) to call guest code and returns the
result, or Again to have the same call repeated later.
"""

import math
import re
import struct

import unpack_win32io
from unpack_menus import Menus
from unpack_waits import QUIET_CALLS

DWORD = 0xFFFFFFFF

WM_NULL, WM_CREATE, WM_DESTROY, WM_MOVE, WM_SIZE = 0x0000, 0x0001, 0x0002, 0x0003, 0x0005
WM_SETTEXT, WM_GETTEXT, WM_GETTEXTLENGTH, WM_PAINT, WM_CLOSE, WM_QUIT = 0x000C, 0x000D, 0x000E, 0x000F, 0x0010, 0x0012
WM_ERASEBKGND, WM_SHOWWINDOW, WM_MOUSEACTIVATE, WM_GETMINMAXINFO = 0x0014, 0x0018, 0x0021, 0x0024
WM_WINDOWPOSCHANGING, WM_WINDOWPOSCHANGED, WM_STYLECHANGING, WM_STYLECHANGED = 0x0046, 0x0047, 0x007C, 0x007D
WM_NCCREATE, WM_NCDESTROY, WM_NCCALCSIZE, WM_NCHITTEST = 0x0081, 0x0082, 0x0083, 0x0084
BM_GETCHECK, BM_SETCHECK, BM_CLICK, WM_INPUT = 0x00F0, 0x00F1, 0x00F5, 0x00FF
WM_KEYDOWN, WM_KEYUP, WM_INITDIALOG, WM_COMMAND, WM_SYSCOMMAND, WM_TIMER = 0x0100, 0x0101, 0x0110, 0x0111, 0x0112, 0x0113
WM_MOUSEMOVE, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEWHEEL, WM_CAPTURECHANGED = 0x0200, 0x0201, 0x0202, 0x020A, 0x0215

WS_CHILD, WS_VISIBLE, WS_DISABLED = 0x40000000, 0x10000000, 0x08000000
SWP_NOSIZE, SWP_NOMOVE, SWP_SHOWWINDOW, SWP_HIDEWINDOW = 0x0001, 0x0002, 0x0040, 0x0080
SC_CLOSE, IDOK, IDCANCEL, VK_RETURN, DS_SETFONT = 0xF060, 1, 2, 0x0D, 0x40
CW_USEDEFAULT = 0x80000000

SCREEN_W, SCREEN_H = 1920, 1080
DESKTOP, CONSOLE = 0x10000, 0x30010
# Windows that are on the PC already. The person has one of them in front while the program shows nothing.
DESKTOP_WINDOWS = {0x10010: ("Shell_TrayWnd", ""), 0x10020: ("Progman", "Program Manager"),
                   0x10030: ("ApplicationFrameWindow", "Settings"), 0x10040: ("Chrome_WidgetWin_1", "New Tab - Google Chrome"),
                   0x10050: ("CabinetWClass", "Documents")}
FOREGROUNDS = (0x10040, 0x10050, 0x10030, 0x10020)
FOREGROUND_MS = 7000

SYSTEM_CLASSES = {
    "button", "edit", "static", "listbox", "combobox", "comboboxex32", "combolbox",
    "scrollbar", "mdiclient", "#32770", "#32768", "richedit20a", "richedit20w",
    "richedit50w", "msctls_progress32", "msctls_trackbar32", "msctls_updown32",
    "msctls_statusbar32", "msctls_hotkey32", "systabcontrol32", "systreeview32",
    "syslistview32", "sysheader32", "toolbarwindow32", "rebarwindow32",
    "tooltips_class32", "sysdatetimepick32", "sysmonthcal32", "sysanimate32",
    "syslink", "sysipaddress32", "syspager", "nativefontctl",
}
TEMPLATE_CLASSES = {0x80: "Button", 0x81: "Edit", 0x82: "Static", 0x83: "ListBox", 0x84: "ScrollBar", 0x85: "ComboBox"}

SYSTEM_METRICS = {
    0: 1920, 1: 1080, 2: 17, 3: 17, 4: 23, 5: 1, 6: 1, 7: 3, 8: 3, 9: 17, 10: 17, 11: 32, 12: 32,
    13: 32, 14: 32, 15: 20, 16: 1920, 17: 1017, 19: 1, 20: 17, 21: 17, 28: 136, 29: 39, 30: 36,
    31: 22, 32: 4, 33: 4, 34: 136, 35: 39, 36: 4, 37: 4, 38: 75, 39: 75, 40: 0, 41: 1, 43: 3,
    45: 2, 46: 2, 47: 160, 48: 28, 49: 16, 50: 16, 51: 23, 52: 22, 53: 22, 54: 19, 55: 19,
    56: 8, 57: 160, 58: 28, 59: 1940, 60: 1100, 61: 1936, 62: 1056, 63: 3, 75: 1, 76: 0, 77: 0,
    78: 1920, 79: 1080, 80: 1, 81: 1, 83: 1, 84: 1, 92: 4,
}
# GetSysColor defaults for the Windows 10 light theme, as 0x00BBGGRR.
SYS_COLORS = {
    0: 0xC8C8C8, 1: 0x000000, 2: 0xD1B499, 3: 0xDBCDBF, 4: 0xF0F0F0, 5: 0xFFFFFF, 6: 0x646464,
    7: 0x000000, 8: 0x000000, 9: 0x000000, 10: 0xB4B4B4, 11: 0xFCF7F4, 12: 0xABABAB,
    13: 0xD77800, 14: 0xFFFFFF, 15: 0xF0F0F0, 16: 0xA0A0A0, 17: 0x6D6D6D, 18: 0x000000,
    19: 0x000000, 20: 0xFFFFFF, 21: 0x696969, 22: 0xE3E3E3, 23: 0x000000, 24: 0xE1FFFF,
    26: 0xCC6600, 27: 0xEAD1B9, 28: 0xF2E4D7, 29: 0xD77800, 30: 0xF0F0F0,
}

READ_MS = 1500  # Somebody reads a window before they answer it.
REVISIT_MS = 2500
MAX_CLICKS = 60  # On the program's windows in one run.
PATIENCE = 4  # Presses of a button that changes nothing before the person closes the window instead.
MAX_HOOK_EVENTS = 600  # About half a minute of input. A program that waits for more waits for good.
MAX_WINDOWS, MAX_QUEUE, MAX_TIMERS, MAX_HOOKS, MAX_ITEMS = 512, 4096, 64, 16, 256
MAX_TYPED_LINES = 16

# What a button says when pressing it goes on, best first, and when it does not.
AGREE_LABELS = ("yes", "ok", "next", "i agree", "agree", "accept", "i accept", "install", "continue", "finish", "run",
                "start", "unpack", "extract", "setup", "open", "enable", "allow", "update", "close this")
REFUSE_LABELS = ("cancel", "no", "quit", "exit", "close", "abort", "back", "decline", "disagree", "don't", "do not",
                 "i do not", "help", "browse", "skip", "later", "stop")


def _s32(value):
    value &= DWORD
    return value - 0x100000000 if value & 0x80000000 else value


class Again:
    """Have the running call repeated after some emulated milliseconds, DWORD for one that nothing will ever end."""

    def __init__(self, milliseconds):
        self.milliseconds = milliseconds


class Person:
    """Where the pointer is and what is pressed at any moment of the emulated clock.

    Left alone, the person goes to a new place every SLOT milliseconds and clicks there, twice in every other slot.
    A visit is a deliberate move to a window of the program; the window model posts its click.
    """

    SLOT, TRAVEL = 900, 450
    KEYS = (0x45, 0x54, 0x20, 0x41, 0x4F, 0x49, 0x4E)  # e, t, space, a, o, i, n

    def __init__(self):
        self.visit = self.warp = None
        self.busy = False  # A window of the program is in front, so there is no idle clicking.

    @staticmethod
    def _place(slot):
        mixed = (slot * 2654435761 + 0x9E37) & DWORD
        return 240 + mixed % 1440, 160 + (mixed >> 11) % 720

    @staticmethod
    def _path(start, end, share, bend):
        """A point on the way: slow at both ends and a little curved, as a hand moves."""
        eased = share * share * (3 - 2 * share)
        aside = math.sin(math.pi * eased) * bend
        x, y = (first + (last - first) * eased for first, last in zip(start, end))
        return int(round(x + aside)), int(round(y + aside / 2))

    def _idle(self, tick):
        slot, inside = divmod(tick, self.SLOT)
        if inside >= self.TRAVEL:
            return self._place(slot + 1)
        return self._path(self._place(slot), self._place(slot + 1), inside / self.TRAVEL, slot % 7 * 10 - 30)

    def position(self, tick):
        if self.warp and tick // self.SLOT == self.warp[0] // self.SLOT and tick >= self.warp[0]:
            return self.warp[1]
        visit = self.visit
        if visit and visit["start"] <= tick < visit["start"] + 1500:
            past = tick - visit["start"]
            if past < 400:
                return self._path(visit["from"], visit["to"], past / 400, 20)
            if past < 900:
                return visit["to"]
            return self._path(visit["to"], self._idle(tick), (past - 900) / 600, 0)
        return self._idle(tick)

    def _slot_events(self, slot):
        base = slot * self.SLOT
        events = [(base + at, WM_MOUSEMOVE, 0) for at in range(50, self.TRAVEL + 1, 50)]
        if self.busy:
            return events
        events += [(base + 520, WM_LBUTTONDOWN, 1), (base + 620, WM_LBUTTONUP, 1)]
        if slot & 1:
            events += [(base + 720, WM_LBUTTONDOWN, 1), (base + 800, WM_LBUTTONUP, 1)]
        if slot % 5 == 3:
            events.append((base + 660, WM_MOUSEWHEEL, -120))
        if slot % 4 == 2:
            key = self.KEYS[slot % len(self.KEYS)]
            events += [(base + 830, WM_KEYDOWN, key), (base + 880, WM_KEYUP, key)]
        return events

    def events(self, after, until):
        """(tick, message, key or wheel) of everything that happens in (after, until], the last few seconds at most."""
        after = max(after, until - 3000)
        visit = self.visit
        away = (visit["start"], visit["start"] + 1500) if visit else (0, -1)
        found = [event for slot in range(after // self.SLOT, until // self.SLOT + 1) for event in self._slot_events(slot)
                 if after < event[0] <= until and not away[0] <= event[0] <= away[1]]
        if visit and visit["act"] == "click":
            start = visit["start"]
            own = [(start + at, WM_MOUSEMOVE, 0) for at in range(50, 401, 50)]
            own += [(start + 450, WM_LBUTTONDOWN, 1), (start + 550, WM_LBUTTONUP, 1)]
            found += [event for event in own if after < event[0] <= until]
        return sorted(found)

    def next_after(self, tick):
        return next((event[0] for event in self.events(tick, tick + 3000)), tick + 100)

    def down(self, key, tick):
        """Whether a mouse button or a key is held at this moment."""
        kinds = (WM_LBUTTONDOWN, WM_LBUTTONUP) if key == 1 else (WM_KEYDOWN, WM_KEYUP)
        held = False
        for _, message, code in self.events(tick - 1000, tick):
            if message in kinds and code == key:
                held = message == kinds[0]
        return held

    def pressed(self, key, after, until):
        kind = WM_LBUTTONDOWN if key == 1 else WM_KEYDOWN
        return any(message == kind and code == key for _, message, code in self.events(after, until))


class Window:
    def __init__(self, hwnd, cls, style, exstyle, parent, x, y, w, h, text, instance, menu, thread):
        self.hwnd, self.cls, self.thread = hwnd, cls, thread
        self.proc = cls["proc"]
        self.style, self.exstyle = style & DWORD, exstyle & DWORD
        self.parent = parent if style & WS_CHILD else 0
        self.owner = 0 if style & WS_CHILD else parent
        self.menu = menu
        self.x, self.y, self.w, self.h = x, y, w, h
        self.text, self.instance = text, instance
        self.props, self.longs = {}, {}
        self.extra = bytearray(min(max(0, cls["wnd_extra"]), 4096))
        self.destroyed, self.dirty, self.check, self.dialog = False, True, 0, False
        self.shown_at = self.result = None
        self.visits = self.refused = 0  # Clicks on it, and attempts to close it.


class Windows(Menus):
    """Mixed into both emulators, which provide guest memory, threads, the clock and the guest calls."""

    def _init_ui(self):
        self._init_menus()
        self.person = Person()
        self.classes, self.class_atoms, self.atom_names = {}, {}, {}
        self.windows, self.next_hwnd = {}, 0x20000
        self.queues, self.quits, self.timers, self.next_timer_id = {}, {}, {}, 0x7FFF
        self.capture = self.focus = self.active = 0
        self.clicks = 0
        self.hooks, self.raw, self.raw_seen, self.inputs, self.raw_count = {}, {}, 0, {}, 0
        self.key_seen, self.polls = {}, (0, 0)
        self.modal, self.input_waits, self.dialog_count = {}, {}, 0
        self.console_attributes, self.console_title = 7, None
        self.typed, self.key_at = 0, None
        self.message_time, self.message_point = 0, (0, 0)

    # Guest memory

    def _fields(self, address, layout):
        """Read a structure. P stands for a field of the pointer's size."""
        layout = "<" + layout.replace("P", "Q" if self.PTR == 8 else "I")
        return struct.unpack(layout, self._bytes(address, struct.calcsize(layout)))

    def _pack(self, layout, *values):
        return struct.pack("<" + layout.replace("P", "Q" if self.PTR == 8 else "I"), *values)

    def _put(self, address, data):
        if address >= 0x10000:
            self.mu.mem_write(address, data)

    def _temporary(self, data):
        block = self._heap(max(len(data), 16))
        self._put(block, data)
        return block

    def _signed(self, value):
        value &= (1 << 8 * self.PTR) - 1
        return value - (1 << 8 * self.PTR) if value >> 8 * self.PTR - 1 else value

    def _name(self, value, wide):
        if value < 0x10000:
            return self.atom_names.get(value, f"#{value}")
        return self._text(value, wide, 1024)

    def _tid(self):
        return self._thread_id(self._this_thread())

    # Classes and windows

    def atom_for(self, name):
        key = name.lower()
        if key not in self.class_atoms:
            if len(self.class_atoms) >= MAX_QUEUE:
                return 0
            self.class_atoms[key] = 0xC100 + len(self.class_atoms)
            self.atom_names[self.class_atoms[key]] = name
        return self.class_atoms[key]

    def _default_proc(self, name="DefWindowProcW"):
        return self._module_address("user32.dll", name)

    def _default_kind(self, procedure):
        for name in ("DefWindowProcW", "DefWindowProcA", "DefDlgProcW", "DefDlgProcA"):
            if procedure == self._default_proc(name):
                return name
        return None

    def _find_class(self, name):
        key = name.lower()
        if key not in self.classes and key in SYSTEM_CLASSES:
            procedure = self._default_proc("DefDlgProcW" if key == "#32770" else "DefWindowProcW")
            self.classes[key] = {"name": name, "proc": procedure, "style": 0, "cls_extra": 0, "wnd_extra": 0,
                                 "instance": 0, "atom": self.atom_for(name), "system": True, "longs": {}}
        return self.classes.get(key)

    def window(self, hwnd):
        win = self.windows.get(hwnd & DWORD)
        return win if win and not win.destroyed else None

    def _origin(self, win):
        x, y, seen = win.x, win.y, 0
        parent = self.window(win.parent)
        while parent and seen < 32:
            x, y, seen = x + parent.x, y + parent.y, seen + 1
            parent = self.window(parent.parent)
        return x, y

    def _visible(self, win):
        for _ in range(32):
            if not win:
                return True
            if not win.style & WS_VISIBLE:
                return False
            win = self.window(win.parent)
        return True

    def _children(self, hwnd):
        return [w for w in self.windows.values() if not w.destroyed and w.parent == hwnd]

    def _root(self, win):
        for _ in range(32):
            parent = self.window(win.parent)
            if not parent:
                break
            win = parent
        return win

    def _window_rect(self, win):
        x, y = self._origin(win)
        return x, y, x + win.w, y + win.h

    def _window_changed(self, win):
        """Something on a window changed, so pressing its button again is worth a try."""
        self._root(win).visits = 0

    def _new_window(self, cls, style, exstyle, parent, x, y, w, h, text, instance, menu):
        if sum(not win.destroyed for win in self.windows.values()) >= MAX_WINDOWS:
            return None
        if len(self.windows) >= 4 * MAX_WINDOWS:
            self.windows = {hwnd: win for hwnd, win in self.windows.items() if not win.destroyed}
        hwnd = self.next_hwnd
        self.next_hwnd += 4
        owner = self.window(parent)
        thread = owner.thread if owner and style & WS_CHILD else self._tid()
        win = self.windows[hwnd] = Window(hwnd, cls, style, exstyle, parent, x, y, w, h, text, instance, menu, thread)
        if win.parent:
            self._window_changed(win)
        return win

    # Messages to window procedures

    def send(self, hwnd, message, wparam=0, lparam=0, wide=True):
        win = self.window(hwnd)
        if not win:
            return 0
        return (yield from self._call_proc(win.proc, win.hwnd, message, wparam, lparam, wide))

    def _call_proc(self, procedure, hwnd, message, wparam, lparam, wide=True):
        kind = self._default_kind(procedure)
        if kind:
            # The classes of Windows take text in the form that the sender uses.
            handler = self._dialog_proc if kind.startswith("DefDlg") else self._def_proc
            return (yield from handler(hwnd, message, wparam, lparam, wide))
        if procedure < 0x10000:
            return 0
        return (yield procedure, [hwnd, message & DWORD, wparam, lparam])

    def _def_proc(self, hwnd, message, wparam, lparam, wide=True):
        win = self.window(hwnd)
        if not win:
            return 0
        if message == WM_NCCREATE:
            name = self._fields(lparam, "4P4ii4xPPI4x" if self.PTR == 8 else "4P4iiPPI")[9] if lparam >= 0x10000 else 0
            if name >= 0x10000 and not win.text:
                win.text = self._text(name, wide, 1024)
            return 1
        if message == WM_SETTEXT:
            win.text = self._text(lparam, wide, 4096) if lparam else ""
            self._window_changed(win)
            return 1
        if message == WM_GETTEXT:
            if not wparam:
                return 0
            text = win.text[:max(0, wparam - 1)]
            self._store_text(lparam, text, wide)
            return len(text)
        if message == WM_GETTEXTLENGTH:
            return len(win.text)
        if message == WM_CLOSE:
            yield from self._destroy(hwnd)
            return 0
        if message == WM_SYSCOMMAND and wparam & 0xFFF0 == SC_CLOSE:
            yield from self.send(hwnd, WM_CLOSE, 0, 0)
            return 0
        if message in (WM_NCHITTEST, WM_MOUSEACTIVATE, WM_ERASEBKGND):
            return 1
        if message == WM_WINDOWPOSCHANGED and lparam >= 0x10000:
            flags = self._fields(lparam, "PPiiiiI")[6]
            if not flags & SWP_NOSIZE:
                yield from self.send(hwnd, WM_SIZE, 0, ((win.h & 0xFFFF) << 16) | (win.w & 0xFFFF))
            if not flags & SWP_NOMOVE:
                yield from self.send(hwnd, WM_MOVE, 0, ((win.y & 0xFFFF) << 16) | (win.x & 0xFFFF))
            return 0
        if message == WM_PAINT:
            win.dirty = False
            return 0
        if win.cls["name"].lower() == "button":
            return (yield from self._button(win, message, wparam))
        return 0

    def _button(self, win, message, wparam):
        kind = win.style & 0xF
        if message == BM_GETCHECK:
            return win.check
        if message == BM_SETCHECK:
            win.check = wparam & 3
            self._window_changed(win)
        elif message in (BM_CLICK, WM_LBUTTONUP) and not win.style & WS_DISABLED:
            if kind in (2, 3, 5, 6):
                win.check ^= 1
            elif kind in (4, 9):
                for other in self._children(win.parent):
                    if other.cls["name"].lower() == "button" and other.style & 0xF in (4, 9):
                        other.check = 0
                win.check = 1
            if kind != 7 and self.window(win.parent):
                yield from self.send(win.parent, WM_COMMAND, win.menu & 0xFFFF, win.hwnd)
        return 0

    def _dialog_proc(self, hwnd, message, wparam, lparam, wide=True):
        """DefDlgProc: ask the dialog procedure of the program, and do the default when it says FALSE."""
        win = self.window(hwnd)
        if not win:
            return 0
        procedure = win.longs.get("dialog", 0)
        if procedure:
            handled = (yield procedure, [hwnd, message & DWORD, wparam, lparam]) & DWORD
            win = self.window(hwnd)
            if handled:
                if message == WM_INITDIALOG:
                    return handled
                return int.from_bytes(win.extra[:self.PTR], "little") if win else 0
            if not win:
                return 0
        if message == WM_CLOSE:
            yield from self.send(hwnd, WM_COMMAND, IDCANCEL, 0)
            return 0
        return (yield from self._def_proc(hwnd, message, wparam, lparam, wide))

    def _create(self, exstyle, cls_arg, name_arg, style, x, y, w, h, parent, menu, instance, param, wide):
        name = self._name(cls_arg, wide)
        cls = self._find_class(name)
        if cls is None:
            self.log.append(f"CreateWindowEx: unknown class {name!r}")
            return self.win32.fail(1407)
        text = self._name(name_arg, wide) if name_arg >= 0x10000 else ""
        x, y, w, h = _s32(x), _s32(y), _s32(w), _s32(h)
        if x & DWORD == CW_USEDEFAULT:
            x, y = 100, 100
        if w & DWORD == CW_USEDEFAULT:
            w, h = 640, 480
        parent &= DWORD
        w, h, style = max(0, w), max(0, h), style & DWORD
        if not menu and not style & WS_CHILD and cls.get("menu"):
            menu = self._load_menu(cls["instance"], *cls["menu"])
        win = self._new_window(cls, style, exstyle, parent, x, y, w, h, text, instance, menu)
        if win is None:
            return self.win32.fail(1158)
        hwnd = win.hwnd
        layout = "4P4ii4xPPI4x" if self.PTR == 8 else "4P4iiPPI"
        created = self._temporary(self._pack(layout, param, instance, menu, parent, h, w, y, x, _s32(style),
                                             name_arg if name_arg >= 0x10000 else 0, cls_arg, exstyle & DWORD))
        if not style & WS_CHILD:
            limits = self._temporary(struct.pack("<10i", 0, 0, SCREEN_W, SCREEN_H, 0, 0, 136, 39,
                                                 SCREEN_W + 16, SCREEN_H + 16))
            yield from self.send(hwnd, WM_GETMINMAXINFO, 0, limits, wide)
            self._free_heap(limits)
        refused = not (yield from self.send(hwnd, WM_NCCREATE, 0, created, wide))
        if refused:
            win.destroyed = True
        else:
            rect = self._temporary(struct.pack("<4i", *self._window_rect(win)) + bytes(48))
            yield from self.send(hwnd, WM_NCCALCSIZE, 0, rect, wide)
            self._free_heap(rect)
            if _s32((yield from self.send(hwnd, WM_CREATE, 0, created, wide))) == -1:
                yield from self._destroy(hwnd)
        self._free_heap(created)
        if not self.window(hwnd):
            return 0
        yield from self.send(hwnd, WM_SIZE, 0, ((win.h & 0xFFFF) << 16) | (win.w & 0xFFFF))
        yield from self.send(hwnd, WM_MOVE, 0, ((win.y & 0xFFFF) << 16) | (win.x & 0xFFFF))
        if win.style & WS_VISIBLE:
            self._shown(win)
            yield from self.send(hwnd, WM_SHOWWINDOW, 1, 0)
        self.log.append(f"CreateWindowEx {hwnd:#x} class={name!r} text={text!r} rect=({x},{y},{w},{h}) style={style:#x}")
        return hwnd

    def _shown(self, win):
        win.shown_at, win.dirty = self.tick, True
        self._window_changed(win)
        if not win.parent:
            self.active = win.hwnd

    def _destroy(self, hwnd):
        win = self.window(hwnd)
        if not win or win.longs.get("destroying"):
            return 0
        win.longs["destroying"] = True
        yield from self.send(win.hwnd, WM_DESTROY, 0, 0)
        for child in self._children(win.hwnd):
            yield from self._destroy(child.hwnd)
        for other in [w for w in self.windows.values() if not w.destroyed and w.owner == win.hwnd]:
            yield from self._destroy(other.hwnd)
        yield from self.send(win.hwnd, WM_NCDESTROY, 0, 0)
        self._window_changed(win)
        win.destroyed = True
        if not win.style & WS_CHILD:
            self.api_DestroyMenu([win.menu])
        for key in [key for key in self.timers if key[1] == win.hwnd]:
            del self.timers[key]
        for queue in self.queues.values():
            queue[:] = [item for item in queue if item[0] != win.hwnd]
        for attribute in ("capture", "focus", "active"):
            if getattr(self, attribute) == win.hwnd:
                setattr(self, attribute, 0)
        self.log.append(f"DestroyWindow {win.hwnd:#x}")
        return 1

    def _set_position(self, hwnd, x, y, w, h, flags):
        win = self.window(hwnd)
        if not win:
            return 0
        x, y, w, h = (_s32(value) for value in (x, y, w, h))
        if flags & SWP_NOMOVE:
            x, y = win.x, win.y
        if flags & SWP_NOSIZE:
            w, h = win.w, win.h
        block = self._temporary(self._pack("PPiiiiI4x", win.hwnd, 0, x, y, w, h, flags))
        yield from self.send(hwnd, WM_WINDOWPOSCHANGING, 0, block)
        _, _, x, y, w, h, flags = self._fields(block, "PPiiiiI")
        if not flags & SWP_NOMOVE:
            win.x, win.y = x, y
        if not flags & SWP_NOSIZE:
            win.w, win.h = max(0, w), max(0, h)
        if flags & SWP_SHOWWINDOW and not win.style & WS_VISIBLE:
            win.style |= WS_VISIBLE
            self._shown(win)
        if flags & SWP_HIDEWINDOW:
            win.style &= ~WS_VISIBLE
        win.dirty = True
        self._put(block, self._pack("PPiiiiI4x", win.hwnd, 0, win.x, win.y, win.w, win.h, flags))
        yield from self.send(hwnd, WM_WINDOWPOSCHANGED, 0, block)
        self._free_heap(block)
        return 1

    def _show(self, hwnd, command):
        win = self.window(hwnd)
        if not win:
            return 0
        was_visible, wanted = int(bool(win.style & WS_VISIBLE)), bool(command)
        if wanted != bool(was_visible):
            yield from self.send(hwnd, WM_SHOWWINDOW, int(wanted), 0)
            flags = SWP_NOSIZE | SWP_NOMOVE | (SWP_SHOWWINDOW if wanted else SWP_HIDEWINDOW)
            yield from self._set_position(hwnd, 0, 0, 0, 0, flags)
        elif wanted and not win.parent:
            self.active = win.hwnd
        return was_visible

    # The person and the windows of the program

    def _front(self):
        """The window of the program that is in front of the person, or None."""
        shown = [win for win in self.windows.values()
                 if not win.destroyed and not win.parent and win.style & (WS_VISIBLE | WS_DISABLED) == WS_VISIBLE
                 and win.w >= 50 and win.h >= 30 and win.shown_at is not None]
        return max(shown, key=lambda win: (win.shown_at, win.hwnd)) if shown else None

    def _buttons(self, win):
        found, pending, rounds = [], self._children(win.hwnd), 0
        while pending and rounds < MAX_WINDOWS:
            child, rounds = pending.pop(0), rounds + 1
            if child.style & (WS_VISIBLE | WS_DISABLED) != WS_VISIBLE:
                continue
            if child.cls["name"].lower() == "button":
                found.append(child)
            pending += self._children(child.hwnd)
        return found

    def _default_button(self, win):
        """The button a person who wants to go on presses, after ticking a box that asks them to agree."""
        def label(button):
            return button.text.replace("&", "").strip().casefold().strip(" <>.\u2026")

        def refuses(button):
            text = label(button)
            return any(text == word or text.startswith(word + " ") for word in REFUSE_LABELS)

        buttons = self._buttons(win)
        for button in buttons:
            if button.style & 0xF in (2, 3, 4, 5, 6, 9) and not button.check:
                if ("agree" in label(button) or "accept" in label(button)) and not refuses(button) and "not" not in label(button):
                    return button
        push = [button for button in buttons if button.style & 0xF in (0, 1, 0xB)]
        for word in AGREE_LABELS:
            for button in push:
                if label(button) == word or label(button).startswith(word + " "):
                    return button
        usable = [button for button in push if not refuses(button)]
        return next((button for button in usable if button.style & 0xF == 1),
                    next((button for button in usable if button.menu in (IDOK, 6)), usable[0] if usable else None))

    def _quiet(self):
        return self.clock_calls - self.last_news > QUIET_CALLS

    def _plan(self):
        """Decide where the person goes next."""
        visit, win = self.person.visit, self._front()
        self.person.busy = win is not None
        if visit and not visit["done"]:
            if win and visit["window"] == win.hwnd and self.window(visit["target"]):
                return
            visit = self.person.visit = None
        elif visit and self.tick < visit["start"] + 1500:
            return  # The pointer is still where the person pressed.
        quiet = self._quiet()
        if not win or self.clicks >= MAX_CLICKS and not quiet:
            return
        button = self._default_button(win)
        act = "click"
        if self.clicks >= MAX_CLICKS or win.visits >= (PATIENCE if button else 2 * PATIENCE):
            if win.refused > 1 or not quiet and any(key[0] == win.thread for key in self.timers):
                return  # Nothing that a person does ends this, or the program counts the time itself.
            act = ("close", "end")[win.refused]
        start = max(self.tick, win.shown_at + READ_MS, visit["start"] + REVISIT_MS if visit else 0)
        target = button or win
        left, top, right, bottom = self._window_rect(target)
        self.person.visit = {"window": win.hwnd, "target": target.hwnd, "start": start, "from": self.person.position(start),
                             "to": ((left + right) // 2, (top + bottom) // 2), "act": act, "done": False}

    def _hit(self, win, x, y):
        for _ in range(32):
            for child in sorted(self._children(win.hwnd), key=lambda item: -item.hwnd):
                left, top, right, bottom = self._window_rect(child)
                if child.style & WS_VISIBLE and left <= x < right and top <= y < bottom:
                    win = child
                    break
            else:
                break
        return win

    def _deliver(self):
        """Post what the person did at the window they visit, once the moment has come."""
        visit = self.person.visit
        if not visit or visit["done"] or self.tick < visit["start"] + 550:
            return
        visit["done"] = True
        win, target = self.window(visit["window"]), self.window(visit["target"])
        if not win or not target:
            return
        win.visits += 1
        win.refused += visit["act"] != "click"
        self.clicks += 1
        x, y = visit["to"]
        if visit["act"] == "close":
            self.log.append(f"Simulated close of window {win.hwnd:#x} ({win.text!r}), which did not answer")
            self.post(win.hwnd, WM_SYSCOMMAND, SC_CLOSE, 0)
            return
        if visit["act"] == "end":
            if win.dialog and win.result is None:
                self.log.append(f"Ended dialog {win.hwnd:#x} ({win.text!r}), which ignored its button and the close button")
                win.result = IDOK
                self.post(win.hwnd, WM_NULL, 0, 0)
            return
        if target is win:
            target = self._hit(win, x, y)
        left, top = self._origin(target)
        point = (((y - top) & 0xFFFF) << 16) | ((x - left) & 0xFFFF)
        for message, wparam in ((WM_MOUSEMOVE, 0), (WM_LBUTTONDOWN, 1), (WM_LBUTTONUP, 0)):
            self.post(target.hwnd, message, wparam, point)
        if win.visits == 2 and not self._buttons(win):
            self.post(target.hwnd, WM_KEYDOWN, VK_RETURN, 0x001C0001)
            self.post(target.hwnd, WM_KEYUP, VK_RETURN, 0xC01C0001)
        self.log.append(f"Simulated click #{self.clicks} on window {target.hwnd:#x} ({target.text!r}) at screen ({x},{y})")

    def _raw_input(self):
        if not self.raw:
            return
        after, self.raw_seen = self.raw_seen, self.tick
        for when, message, code in self.person.events(after, self.tick):
            usage = 6 if message < WM_MOUSEMOVE else 2
            if usage in self.raw and self.raw_count < MAX_HOOK_EVENTS:
                self.raw_count += 1
                handle = 0x60000 + 4 * self.raw_count
                self.inputs[handle] = when, message, code
                self.post(self.raw[usage] or self.active, WM_INPUT, 0, handle)

    def _hooked(self):
        """Whether input waits for a low level hook of this thread."""
        tid = self._tid()
        return any(hook["thread"] == tid and hook["kind"] in (13, 14) and hook["count"] < MAX_HOOK_EVENTS
                   and self.person.next_after(hook["seen"]) <= self.tick for hook in self.hooks.values())

    def _run_hooks(self):
        """Call the low level hooks of this thread for the input since it last looked."""
        tid = self._tid()
        for handle, hook in list(self.hooks.items()):
            if hook["thread"] != tid or hook["kind"] not in (13, 14):
                continue
            after, hook["seen"] = hook["seen"], self.tick
            block = self._heap(48)
            for when, message, code in self.person.events(after, self.tick):
                if (message < WM_MOUSEMOVE) != (hook["kind"] == 13):
                    continue
                if handle not in self.hooks or hook["count"] >= MAX_HOOK_EVENTS:
                    break
                hook["count"] += 1
                if hook["kind"] == 14:
                    x, y = self.person.position(when)
                    data = (code << 16 & DWORD) if message == WM_MOUSEWHEEL else 0
                    self._put(block, struct.pack("<iiIII4x", x, y, data, 0, when & DWORD) + self._pack("P", 0))
                else:
                    flags = 0x80 if message == WM_KEYUP else 0
                    self._put(block, struct.pack("<IIII", code, self._scan_code(code), flags, when & DWORD) + self._pack("P", 0))
                self.message_time = when
                yield hook["proc"], [0, message, block]
            self._free_heap(block)

    @staticmethod
    def _scan_code(key):
        return {0x0D: 0x1C, 0x20: 0x39, 0x41: 0x1E, 0x45: 0x12, 0x49: 0x17, 0x4E: 0x31, 0x4F: 0x18, 0x54: 0x14}.get(key, 0)

    def _advance_input(self):
        self._plan()
        self._deliver()
        self._raw_input()

    # Message queues

    def post(self, hwnd, message, wparam, lparam):
        win = self.window(hwnd)
        queue = self.queues.setdefault(win.thread if win else self._tid(), [])
        if len(queue) < MAX_QUEUE:
            queue.append((hwnd & DWORD, message & DWORD, wparam, lparam))
        return 1

    def _take(self, wanted, low, high, remove):
        tid = self._tid()

        def matches(hwnd, message):
            if wanted and (hwnd != (0 if wanted == DWORD else wanted)):
                return False
            return not (low or high) or low <= message <= high

        queue = self.queues.get(tid, [])
        for index, item in enumerate(queue):
            if matches(item[0], item[1]):
                if remove:
                    del queue[index]
                return item
        if tid in self.quits and not queue:
            code = self.quits.pop(tid) if remove else self.quits[tid]
            return 0, WM_QUIT, code, 0
        for win in self.windows.values():
            if win.thread == tid and not win.destroyed and win.dirty and self._visible(win) and matches(win.hwnd, WM_PAINT):
                win.dirty = not remove
                return win.hwnd, WM_PAINT, 0, 0
        due = sorted((timer[0], key) for key, timer in self.timers.items() if key[0] == tid and timer[0] <= self.tick)
        for _, key in due:
            if matches(key[1], WM_TIMER):
                _, period, procedure = self.timers[key]
                if remove:
                    self.timers[key][0] = self.tick + period
                return key[1], WM_TIMER, key[2], procedure
        return None

    def _has_input(self):
        item = self._take(0, 0, 0, False)
        return item is not None

    def _write_message(self, address, item):
        hwnd, message, wparam, lparam = item
        x, y = self.person.position(self.tick)
        self.message_time, self.message_point = self.tick, (x, y)
        layout = "QI4xQQIii4x" if self.PTR == 8 else "IIIIIii"
        mask = (1 << 8 * self.PTR) - 1
        self._put(address, struct.pack("<" + layout, hwnd, message, wparam & mask, lparam & mask, self.tick & DWORD, x, y))

    def _until(self):
        """Milliseconds until something can arrive for this thread, or None when nothing will."""
        self._plan()
        tid, visit = self._tid(), self.person.visit
        # A timer that redraws a clock goes on for ever, so time then moves on to what the person does.
        ticks = [] if self._quiet() else [timer[0] for key, timer in self.timers.items() if key[0] == tid]
        if visit and not visit["done"] and (win := self.window(visit["window"])) and win.thread == tid:
            ticks.append(visit["start"] + 550)
        elif visit and visit["done"] and self.tick < visit["start"] + 1500:
            ticks.append(visit["start"] + 1500)
        ticks += [self.person.next_after(hook["seen"]) for hook in self.hooks.values()
                  if hook["thread"] == tid and hook["kind"] in (13, 14) and hook["count"] < MAX_HOOK_EVENTS]
        if self.raw and self.raw_count < MAX_HOOK_EVENTS:
            ticks.append(self.person.next_after(self.raw_seen))
        return max(1, min(ticks) - self.tick) if ticks else None

    def _pause_for(self, limit=DWORD):
        """How long a wait for input sleeps before it looks again. Another thread may post at any time."""
        until = self._until()
        if len(self._thread_ids()) > 1:
            until = min(until or 100, 100)
        return min(limit, DWORD if until is None else until)

    def _dispatch(self, hwnd, message, wparam, lparam, wide=True):
        if message == WM_TIMER and lparam:
            yield lparam, [hwnd, message, wparam, self.tick & DWORD]
            return 0
        return (yield from self.send(hwnd, message, wparam, lparam, wide))

    def _get_message(self, out, hwnd, low, high):
        self._advance_input()
        yield from self._run_hooks()
        item = self._take(hwnd, low, high, True)
        if item is None:
            return Again(self._pause_for())
        self._write_message(out, item)
        return int(item[1] != WM_QUIT)

    def api_GetMessage(self, a, wide):
        arguments = a[0], a[1] & DWORD, a[2] & DWORD, a[3] & DWORD
        if self._hooked():
            return self._get_message(*arguments)
        self._advance_input()
        item = self._take(*arguments[1:], True)
        if item is None:
            return Again(self._pause_for())
        self._write_message(a[0], item)
        return int(item[1] != WM_QUIT)

    def _peek(self, out, hwnd, low, high, remove):
        self._advance_input()
        item = self._take(hwnd, low, high, remove)
        if item is None:
            self._advance(self.tick + min(self._until() or 1, 10))  # A loop around this call waits for time to pass.
            return 0
        self._write_message(out, item)
        return 1

    def api_PeekMessage(self, a, wide):
        arguments = a[0], a[1] & DWORD, a[2] & DWORD, a[3] & DWORD, a[4] & 1
        if not self._hooked():
            return self._peek(*arguments)

        def hooked():
            self._advance_input()
            yield from self._run_hooks()
            return self._peek(*arguments)
        return hooked()

    def api_WaitMessage(self, a):
        def wait():
            self._advance_input()
            yield from self._run_hooks()
            return 1 if self._has_input() else Again(self._pause_for())
        return wait()

    def _wait_for_input(self, count, pointer, milliseconds, every, mask):
        handles = self._handles(min(count & DWORD, 63), pointer) if count & DWORD else ()
        key, milliseconds = self._call_key(), milliseconds & DWORD
        deadline = self.input_waits.get(key)
        if deadline is None:
            deadline = None if milliseconds == DWORD else self.tick + milliseconds
        self._advance_input()
        yield from self._run_hooks()
        if handles:
            result = self._wait_result(self._new_wait(handles, every, 0))
            if result != 0x102:
                self.input_waits.pop(key, None)
                return result
        if mask & DWORD and self._has_input():
            self.input_waits.pop(key, None)
            return len(handles)
        if deadline is not None and self.tick >= deadline:
            self.input_waits.pop(key, None)
            return 0x102
        self.input_waits[key] = deadline
        left = DWORD if deadline is None else deadline - self.tick
        return Again(min(self._pause_for(left), 50 if handles else DWORD))

    def api_MsgWaitForMultipleObjects(self, a):
        return self._wait_for_input(a[0], a[1], a[3], bool(a[2] & DWORD), a[4])

    def api_MsgWaitForMultipleObjectsEx(self, a):
        return self._wait_for_input(a[0], a[1], a[2], bool(a[4] & 1), a[3])

    def api_GetQueueStatus(self, a):
        self._advance_input()
        return 0x00040004 if self._has_input() else 0

    api_GetInputState = api_GetQueueStatus

    def api_DispatchMessage(self, a, wide):
        if a[0] < 0x10000:
            return 0
        hwnd, message, wparam, lparam = self._fields(a[0], "QI4xQQ" if self.PTR == 8 else "IIII")
        return self._dispatch(hwnd, message, wparam, lparam, wide)

    def api_TranslateMessage(self, a):
        return 0

    api_TranslateAccelerator = api_TranslateMDISysAccel = lambda self, a, wide=False: 0

    def api_PostMessage(self, a, wide):
        hwnd = a[0] & DWORD
        if hwnd and hwnd != 0xFFFF and not self.window(hwnd) and hwnd not in DESKTOP_WINDOWS:
            return self.win32.fail(1400)
        return 1 if hwnd in DESKTOP_WINDOWS or hwnd == 0xFFFF else self.post(hwnd, a[1], a[2], a[3])

    api_SendNotifyMessage = api_PostMessage

    def api_PostThreadMessage(self, a, wide):
        if a[0] & DWORD not in self._thread_ids():
            return self.win32.fail(1444)
        queue = self.queues.setdefault(a[0] & DWORD, [])
        if len(queue) < MAX_QUEUE:
            queue.append((0, a[1] & DWORD, a[2], a[3]))
        return 1

    def api_PostQuitMessage(self, a):
        self.quits[self._tid()] = a[0] & DWORD
        return 0

    def api_SendMessage(self, a, wide):
        return self.send(a[0], a[1] & DWORD, a[2], a[3], wide)

    def api_SendMessageTimeout(self, a, wide):
        def run():
            result = yield from self.send(a[0], a[1] & DWORD, a[2], a[3], wide)
            if a[6] >= 0x10000:
                self._wp(a[6], result)
            return 1
        return run()

    def api_CallWindowProc(self, a, wide):
        self.log.append(f"CallWindowProc calls back {a[0]:#x}")
        return self._call_proc(a[0], a[1], a[2] & DWORD, a[3], a[4], wide)

    def api_DefWindowProc(self, a, wide):
        return self._def_proc(a[0] & DWORD, a[1] & DWORD, a[2], a[3], wide)

    def api_DefDlgProc(self, a, wide):
        return self._dialog_proc(a[0] & DWORD, a[1] & DWORD, a[2], a[3], wide)

    def api_IsDialogMessage(self, a, wide):
        if a[1] < 0x10000:
            return 0
        hwnd, message, wparam, lparam = self._fields(a[1], "QI4xQQ" if self.PTR == 8 else "IIII")
        win = self.window(hwnd)
        if not win or self._root(win).hwnd != a[0] & DWORD:
            return 0

        def run():
            yield from self._dispatch(hwnd, message, wparam, lparam, wide)
            return 1
        return run()

    # Timers

    def api_SetTimer(self, a):
        win, identity = self.window(a[0]), a[1]
        tid = win.thread if win else self._tid()
        hwnd = a[0] & DWORD
        if not hwnd and (tid, 0, identity) not in self.timers:
            identity, self.next_timer_id = self.next_timer_id, self.next_timer_id - 1
        if len(self.timers) >= MAX_TIMERS and (tid, hwnd, identity) not in self.timers:
            return 0
        period = min(max(a[2] & DWORD, 10), 0x7FFFFFFF)
        self.timers[tid, hwnd, identity] = [self.tick + period, period, a[3]]
        return identity if not hwnd else identity or 1

    def api_KillTimer(self, a):
        win = self.window(a[0])
        tid = win.thread if win else self._tid()
        return int(self.timers.pop((tid, a[0] & DWORD, a[1]), None) is not None)

    # Window classes

    def api_RegisterClass(self, a, wide, extended=False):
        if a[0] < 0x10000:
            return 0
        start = a[0] + (8 if extended else self.PTR)
        style = self._u32(a[0] + (4 if extended else 0))
        procedure = self._rp(start)
        cls_extra, wnd_extra = self._fields(start + self.PTR, "ii")
        instance = self._rp(start + self.PTR + 8)
        menu, name = self._rp(start + 5 * self.PTR + 8), self._name(self._rp(start + self.PTR + 8 + 5 * self.PTR), wide)
        atom = self.atom_for(name)
        if not atom:
            return 0
        self.classes[name.lower()] = {"name": name, "proc": procedure, "style": style, "cls_extra": max(0, cls_extra),
                                      "wnd_extra": max(0, wnd_extra), "instance": instance, "atom": atom,
                                      "system": False, "longs": {}, "menu": menu and (menu, wide)}
        return atom

    def api_RegisterClassEx(self, a, wide):
        return self.api_RegisterClass(a, wide, True)

    def api_UnregisterClass(self, a, wide):
        return 1

    def api_GetClassInfo(self, a, wide, extended=False):
        cls = self._find_class(self._name(a[1], wide))
        if not cls or a[2] < 0x10000:
            return 0
        start = a[2] + (8 if extended else self.PTR)
        self._w32(a[2] + (4 if extended else 0), cls["style"])
        self._wp(start, cls["proc"])
        self._w32(start + self.PTR, cls["cls_extra"], cls["wnd_extra"])
        return cls["atom"]

    def api_GetClassInfoEx(self, a, wide):
        return self.api_GetClassInfo(a, wide, True)

    def api_RegisterWindowMessage(self, a, wide):
        return self.atom_for("msg:" + self._name(a[0], wide))

    api_RegisterClipboardFormat = api_RegisterWindowMessage

    # Window functions

    def api_CreateWindowEx(self, a, wide):
        return self._create(*(a[index] for index in range(12)), wide)

    def api_CreateWindow(self, a, wide):
        return self._create(0, *(a[index] for index in range(11)), wide)

    def api_DestroyWindow(self, a):
        return self._destroy(a[0] & DWORD)

    def api_IsWindow(self, a):
        return int(bool(self.window(a[0])) or a[0] & DWORD in (DESKTOP, *DESKTOP_WINDOWS))

    def api_IsWindowVisible(self, a):
        win = self.window(a[0])
        if win:
            return int(self._visible(win))
        return int(a[0] & DWORD in DESKTOP_WINDOWS or a[0] & DWORD == CONSOLE)

    def api_IsWindowEnabled(self, a):
        win = self.window(a[0])
        return int(bool(win and not win.style & WS_DISABLED))

    def api_EnableWindow(self, a):
        win = self.window(a[0])
        if not win:
            return 0
        was_disabled = int(bool(win.style & WS_DISABLED))
        win.style = win.style & ~WS_DISABLED if a[1] & DWORD else win.style | WS_DISABLED
        self._window_changed(win)
        return was_disabled

    def api_IsIconic(self, a):
        return 0

    api_IsZoomed = api_IsIconic

    def api_IsChild(self, a):
        child = self.window(a[1])
        for _ in range(32):
            if not child or not child.parent:
                break
            if child.parent == a[0] & DWORD:
                return 1
            child = self.window(child.parent)
        return 0

    def api_ShowWindow(self, a):
        if not self.window(a[0]):
            return int(a[0] & DWORD in (CONSOLE, *DESKTOP_WINDOWS))
        return self._show(a[0] & DWORD, a[1] & DWORD)

    api_ShowWindowAsync = api_ShowWindow

    def api_SetWindowPos(self, a):
        if not self.window(a[0]):
            return int(a[0] & DWORD == CONSOLE)
        return self._set_position(a[0] & DWORD, a[2], a[3], a[4], a[5], a[6] & DWORD)

    def api_MoveWindow(self, a):
        if not self.window(a[0]):
            return int(a[0] & DWORD == CONSOLE)
        return self._set_position(a[0] & DWORD, a[1], a[2], a[3], a[4], 0)

    def api_BeginDeferWindowPos(self, a):
        return 0x5D000

    def api_EndDeferWindowPos(self, a):
        return 1

    def api_DeferWindowPos(self, a):
        def run():
            yield from self._set_position(a[1] & DWORD, a[3], a[4], a[5], a[6], a[7] & DWORD)
            return a[0]
        return run()

    def _rectangle(self, hwnd):
        win = self.window(hwnd)
        if win:
            return self._window_rect(win)
        hwnd &= DWORD
        if hwnd == CONSOLE:
            return 120, 80, 1113, 599
        return (0, 0, SCREEN_W, SCREEN_H) if hwnd in (DESKTOP, 0x10020) else (0, 1040, SCREEN_W, SCREEN_H) if hwnd == 0x10010 else (
            (0, 0, SCREEN_W, 1040) if hwnd in DESKTOP_WINDOWS else None)

    def api_GetWindowRect(self, a):
        rect = self._rectangle(a[0])
        if rect is None or a[1] < 0x10000:
            return self.win32.fail(1400)
        self._put(a[1], struct.pack("<4i", *rect))
        return 1

    def api_GetClientRect(self, a):
        rect = self._rectangle(a[0])
        if rect is None or a[1] < 0x10000:
            return self.win32.fail(1400)
        self._put(a[1], struct.pack("<4i", 0, 0, rect[2] - rect[0], rect[3] - rect[1]))
        return 1

    def api_GetWindowPlacement(self, a):
        rect = self._rectangle(a[0])
        if rect is None or a[1] < 0x10000:
            return 0
        self._put(a[1], struct.pack("<IIIiiii4i", 44, 0, 1, -1, -1, -1, -1, *rect))
        return 1

    def api_SetWindowPlacement(self, a):
        win = self.window(a[0])
        if not win or a[1] < 0x10000:
            return 0
        left, top, right, bottom = self._fields(a[1] + 28, "4i")
        return self._set_position(win.hwnd, left, top, right - left, bottom - top, 0)

    def api_GetWindowInfo(self, a):
        win = self.window(a[0])
        if not win or a[1] < 0x10000:
            return 0
        rect = struct.pack("<4i", *self._window_rect(win))
        self._put(a[1], struct.pack("<I", 60) + rect + rect + struct.pack(
            "<IIIIIHH", win.style, win.exstyle, int(self.active == win.hwnd), 0, 0, win.cls["atom"], 0x0400))
        return 1

    def api_AdjustWindowRect(self, a):
        return 1

    api_AdjustWindowRectEx = api_AdjustWindowRectExForDpi = api_AdjustWindowRect

    # Rectangles

    def _rects(self, *addresses):
        return [self._fields(address, "4i") for address in addresses]

    def _put_rect(self, address, *sides):
        self._put(address, struct.pack("<4i", *map(_s32, sides)))
        return int(sides[0] < sides[2] and sides[1] < sides[3])

    def api_SetRect(self, a):
        self._put_rect(a[0], *map(_s32, a[1:5]))
        return 1

    def api_SetRectEmpty(self, a):
        self._put_rect(a[0], 0, 0, 0, 0)
        return 1

    def api_CopyRect(self, a):
        self._put_rect(a[0], *self._rects(a[1])[0])
        return 1

    def api_IsRectEmpty(self, a):
        left, top, right, bottom = self._rects(a[0])[0]
        return int(left >= right or top >= bottom)

    def api_EqualRect(self, a):
        first, second = self._rects(a[0], a[1])
        return int(first == second)

    def api_OffsetRect(self, a):
        (left, top, right, bottom), x, y = self._rects(a[0])[0], _s32(a[1]), _s32(a[2])
        self._put_rect(a[0], left + x, top + y, right + x, bottom + y)
        return 1

    def api_InflateRect(self, a):
        (left, top, right, bottom), x, y = self._rects(a[0])[0], _s32(a[1]), _s32(a[2])
        self._put_rect(a[0], left - x, top - y, right + x, bottom + y)
        return 1

    def api_PtInRect(self, a):
        left, top, right, bottom = self._rects(a[0])[0]
        x, y = (a[1], a[1] >> 32) if self.PTR == 8 else (a[1], a[2])
        return int(left <= _s32(x) < right and top <= _s32(y) < bottom)

    def api_IntersectRect(self, a):
        first, second = self._rects(a[1], a[2])
        sides = max(first[0], second[0]), max(first[1], second[1]), min(first[2], second[2]), min(first[3], second[3])
        return self._put_rect(a[0], *(sides if sides[0] < sides[2] and sides[1] < sides[3] else (0, 0, 0, 0)))

    def api_UnionRect(self, a):
        full = [rect for rect in self._rects(a[1], a[2]) if rect[0] < rect[2] and rect[1] < rect[3]] or [(0, 0, 0, 0)]
        return self._put_rect(a[0], *(pick(side) for pick, side in zip((min, min, max, max), zip(*full))))

    def _move_points(self, hwnd, address, count, sign):
        win = self.window(hwnd)
        if not win or address < 0x10000:
            return 0
        x, y = self._origin(win)
        for index in range(count):
            px, py = self._fields(address + 8 * index, "ii")
            self._put(address + 8 * index, struct.pack("<ii", px + sign * x, py + sign * y))
        return 1

    def api_ClientToScreen(self, a):
        return self._move_points(a[0], a[1], 1, 1)

    def api_ScreenToClient(self, a):
        return self._move_points(a[0], a[1], 1, -1)

    def api_MapWindowPoints(self, a):
        source, target = self.window(a[0]), self.window(a[1])
        from_x, from_y = self._origin(source) if source else (0, 0)
        to_x, to_y = self._origin(target) if target else (0, 0)
        x, y = from_x - to_x, from_y - to_y
        for index in range(min(a[3] & DWORD, 64) if a[2] >= 0x10000 else 0):
            px, py = self._fields(a[2] + 8 * index, "ii")
            self._put(a[2] + 8 * index, struct.pack("<ii", px + x, py + y))
        return ((y & 0xFFFF) << 16) | (x & 0xFFFF)

    def _window_at(self, x, y):
        for win in sorted(self.windows.values(), key=lambda item: -item.hwnd):
            if not win.destroyed and not win.parent and self._visible(win):
                left, top, right, bottom = self._window_rect(win)
                if left <= x < right and top <= y < bottom:
                    return self._hit(win, x, y).hwnd
        return 0x10040

    def api_WindowFromPoint(self, a):
        x, y = (a[0], a[0] >> 32) if self.PTR == 8 else (a[0], a[1])
        return self._window_at(_s32(x), _s32(y))

    def api_ChildWindowFromPoint(self, a):
        win = self.window(a[0])
        return win.hwnd if win else 0

    api_ChildWindowFromPointEx = api_ChildWindowFromPoint

    def _get_long(self, hwnd, index, size):
        win = self.window(hwnd)
        if not win:
            return 0
        fixed = {-16: win.style, -20: win.exstyle, -4: win.proc, -6: win.instance, -8: win.parent or win.owner,
                 -12: win.menu}
        if index in fixed:
            return fixed[index]
        if index >= 0 and win.dialog and index == self.PTR:
            return win.longs.get("dialog", 0)
        if index >= 0 and index + 4 <= len(win.extra):
            return int.from_bytes(win.extra[index:index + size], "little")
        return win.longs.get(index, 0)

    def _set_long(self, hwnd, index, value, size):
        win = self.window(hwnd)
        if not win:
            return 0
        value &= (1 << 8 * size) - 1
        old = self._get_long(hwnd, index, size)
        if index in (-16, -20):
            def run():
                styles = self._temporary(struct.pack("<II", old & DWORD, value & DWORD))
                yield from self.send(win.hwnd, WM_STYLECHANGING, index & (1 << 8 * self.PTR) - 1, styles)
                if index == -16:
                    win.style = value & DWORD
                else:
                    win.exstyle = value & DWORD
                yield from self.send(win.hwnd, WM_STYLECHANGED, index & (1 << 8 * self.PTR) - 1, styles)
                self._free_heap(styles)
                return old
            return run()
        if index == -4:
            win.proc = value
        elif index == -6:
            win.instance = value
        elif index == -8:
            win.owner = value & DWORD
        elif index == -12:
            win.menu = value
        elif index >= 0 and win.dialog and index == self.PTR:
            win.longs["dialog"] = value
        elif 0 <= index and index + size <= len(win.extra):
            win.extra[index:index + size] = value.to_bytes(size, "little")
        elif len(win.longs) < MAX_ITEMS or index in win.longs:
            win.longs[index] = value
        return old

    def api_GetWindowLong(self, a, wide):
        return self._get_long(a[0], _s32(a[1]), 4)

    def api_GetWindowLongPtr(self, a, wide):
        return self._get_long(a[0], _s32(a[1]), self.PTR)

    def api_SetWindowLong(self, a, wide):
        return self._set_long(a[0], _s32(a[1]), a[2], 4)

    def api_SetWindowLongPtr(self, a, wide):
        return self._set_long(a[0], _s32(a[1]), a[2], self.PTR)

    def api_GetClassLong(self, a, wide):
        win = self.window(a[0])
        if not win:
            return 0
        index = _s32(a[1])
        return win.cls["proc"] if index == -24 else win.cls["atom"] if index == -32 else win.cls["longs"].get(index, 0)

    api_GetClassLongPtr = api_GetClassLong

    def api_SetClassLong(self, a, wide):
        win = self.window(a[0])
        if not win or len(win.cls["longs"]) >= MAX_ITEMS:
            return 0
        index = _s32(a[1])
        old, win.cls["longs"][index] = win.cls["longs"].get(index, 0), a[2]
        return old

    api_SetClassLongPtr = api_SetClassLong

    def _property(self, value, wide):
        return self._name(value, wide).lower()

    def api_SetProp(self, a, wide):
        win = self.window(a[0])
        if not win or len(win.props) >= MAX_ITEMS:
            return 0
        win.props[self._property(a[1], wide)] = a[2]
        return 1

    def api_GetProp(self, a, wide):
        win = self.window(a[0])
        return win.props.get(self._property(a[1], wide), 0) if win else 0

    def api_RemoveProp(self, a, wide):
        win = self.window(a[0])
        return win.props.pop(self._property(a[1], wide), 0) if win else 0

    def api_GetParent(self, a):
        win = self.window(a[0])
        return (win.parent or win.owner) if win else 0

    def api_SetParent(self, a):
        win = self.window(a[0])
        if not win:
            return 0
        old, win.parent = win.parent, a[1] & DWORD if a[1] & DWORD != win.hwnd else 0
        return old

    def api_GetAncestor(self, a):
        win = self.window(a[0])
        if not win:
            return 0
        flag = a[1] & DWORD
        if flag == 1:
            return win.parent or DESKTOP
        root = self._root(win)
        for _ in range(32 if flag == 3 else 0):
            if not self.window(root.owner):
                break
            root = self.window(root.owner)
        return root.hwnd

    def api_GetWindow(self, a):
        win = self.window(a[0])
        if not win:
            return 0
        command = a[1] & DWORD
        if command == 4:
            return win.owner
        if command == 5:
            return min((child.hwnd for child in self._children(win.hwnd)), default=0)
        if command > 3:
            return 0
        siblings = sorted(other.hwnd for other in self._children(win.parent))
        if command < 2:
            return siblings[-command]
        place = siblings.index(win.hwnd) + (1 if command == 2 else -1)
        return siblings[place] if 0 <= place < len(siblings) else 0

    def api_GetTopWindow(self, a):
        return min((child.hwnd for child in self._children(a[0] & DWORD)), default=0)

    def api_GetDesktopWindow(self, a):
        return DESKTOP

    def api_GetShellWindow(self, a):
        return 0x10020

    def api_GetLastActivePopup(self, a):
        return a[0]

    def _own_window(self, handle):
        return self.window(handle) is not None

    def api_FindWindow(self, a, wide):
        """A window of the program, or else one of the desktop. The host class answers for everything else."""
        cls = self._name(a[0], wide).casefold() if a[0] else None
        title = self._text(a[1], wide, 1024) if len(a) > 1 and a[1] else None
        for win in self.windows.values():
            if not win.destroyed and not win.parent and (cls or title is not None):
                if (cls is None or win.cls["name"].casefold() == cls) and (title is None or win.text == title):
                    return win.hwnd
        return super().api_FindWindow(a, wide)

    def _title_and_class(self, hwnd):
        win = self.window(hwnd)
        if win:
            return win.text, win.cls["name"]
        hwnd &= DWORD
        if hwnd == CONSOLE:
            return self._console_title(), "ConsoleWindowClass"
        cls, title = DESKTOP_WINDOWS.get(hwnd, ("", ""))
        return title, cls

    def _give_text(self, address, room, text, wide):
        room &= DWORD
        if address < 0x10000 or not room:
            return 0
        text = text[:room - 1]
        self._store_text(address, text, wide)
        return len(text)

    def api_GetWindowText(self, a, wide):
        return self._give_text(a[1], a[2], self._title_and_class(a[0])[0], wide)

    api_InternalGetWindowText = lambda self, a: self.api_GetWindowText(a, True)

    def api_GetClassName(self, a, wide):
        return self._give_text(a[1], a[2], self._title_and_class(a[0])[1], wide)

    def api_GetWindowTextLength(self, a, wide):
        return len(self._title_and_class(a[0])[0])

    def api_SetWindowText(self, a, wide):
        if a[0] & DWORD == CONSOLE:
            return self.api_SetConsoleTitle([a[1]], wide)
        return self.send(a[0], WM_SETTEXT, 0, a[1], wide)

    def api_SetFocus(self, a):
        old, new = self.focus, a[0] & DWORD
        if new and not self.window(new):
            return 0
        self.focus = new
        return old

    def api_GetFocus(self, a):
        return self.focus

    def api_SetActiveWindow(self, a):
        old, new = self.active, a[0] & DWORD
        if new and not self.window(new):
            return 0
        self.active = new
        return old

    def api_GetActiveWindow(self, a):
        return self.active if self.window(self.active) else 0

    def api_SetForegroundWindow(self, a):
        if not self.window(a[0]):
            return int(a[0] & DWORD in (CONSOLE, *DESKTOP_WINDOWS))
        self.active = a[0] & DWORD
        return 1

    def api_BringWindowToTop(self, a):
        return self.api_SetForegroundWindow(a)

    def api_GetForegroundWindow(self, a):
        """The program's window when it shows one, or else what the person is using, which changes over time."""
        self._advance_input()
        active = self.window(self.active)
        if active and self._visible(active):
            return active.hwnd
        front = self._front()
        return front.hwnd if front else FOREGROUNDS[self.tick // FOREGROUND_MS % len(FOREGROUNDS)]

    def api_SetCapture(self, a):
        old, self.capture = self.capture, a[0] & DWORD
        return old

    def api_GetCapture(self, a):
        return self.capture

    def api_ReleaseCapture(self, a):
        old, self.capture = self.capture, 0
        if not self.window(old):
            return 1

        def run():
            yield from self.send(old, WM_CAPTURECHANGED, 0, 0)
            return 1
        return run()

    def api_InvalidateRect(self, a):
        win = self.window(a[0])
        if win:
            win.dirty = True
        return 1

    api_InvalidateRgn = api_RedrawWindow = api_UpdateWindow = api_InvalidateRect

    def api_ValidateRect(self, a):
        win = self.window(a[0])
        if win:
            win.dirty = False
        return 1

    def api_BeginPaint(self, a):
        win = self.window(a[0])
        if win:
            win.dirty = False
            self._put(a[1], self._pack("PI", 0x01010101, 0) + struct.pack("<4i", 0, 0, win.w, win.h))
        return 0x01010101

    def api_EndPaint(self, a):
        return 1

    def api_GetSystemMetrics(self, a):
        return SYSTEM_METRICS.get(a[0] & DWORD, 0)

    def api_GetSystemMetricsForDpi(self, a):
        return self.api_GetSystemMetrics(a)

    def api_GetSysColor(self, a):
        return SYS_COLORS.get(a[0] & DWORD, 0)

    def api_GetSysColorBrush(self, a):
        return 0x1900010 + (a[0] & 0xFF) if a[0] & DWORD in SYS_COLORS else 0

    def api_LoadCursor(self, a, wide):
        return 0x10000 + (a[1] & 0xFFFF)

    api_LoadIcon = api_LoadCursor

    # Dialogs

    def _template(self, address):
        """A DLGTEMPLATE or DLGTEMPLATEEX: the dialog's style, place and title, and its controls."""
        def name(at):
            first = self._fields(at, "H")[0]
            if first == 0:
                return "", at + 2
            if first == 0xFFFF:
                return self._fields(at + 2, "H")[0], at + 4
            text = self._text(at, True, 1024)
            return text, at + 2 * len(text) + 2

        extended = self._fields(address, "HH") == (1, 0xFFFF)
        if extended:
            exstyle, style, count, x, y, w, h = self._fields(address + 8, "IIHhhhh")
            at = address + 26
        else:
            style, exstyle, count, x, y, w, h = self._fields(address, "IIHhhhh")
            at = address + 18
        menu, at = name(at)
        cls, at = name(at)
        title, at = name(at)
        if style & DS_SETFONT:
            _, at = name(at + (6 if extended else 2))
        controls = []
        for _ in range(min(count, MAX_ITEMS)):
            at = at + 3 & ~3
            if extended:
                _, item_ex, item_style, ix, iy, iw, ih, identity = self._fields(at, "IIIhhhhI")
                at += 24
            else:
                item_style, item_ex, ix, iy, iw, ih, identity = self._fields(at, "IIhhhhH")
                at += 18
            item_class, at = name(at)
            text, at = name(at)
            at += 2 + self._fields(at, "H")[0]
            controls.append((TEMPLATE_CLASSES.get(item_class, item_class), text if isinstance(text, str) else "",
                             item_style, item_ex, ix, iy, iw, ih, identity))
        return (style, exstyle, x, y, w, h, cls, title if isinstance(title, str) else "", menu), controls

    def _dialog(self, template, instance, parent, procedure, parameter, modal, wide):
        """Build a dialog from its template and let the dialog procedure set it up. Returns the window or None."""
        (style, exstyle, x, y, w, h, cls_name, title, menu), controls = self._template(template)
        cls = self._find_class(cls_name if isinstance(cls_name, str) and cls_name else "#32770") or self._find_class("#32770")
        # Dialog units to pixels for the usual font. The dialog is centred on the screen.
        width, height = max(0, w) * 7 // 4, max(0, h) * 13 // 8
        win = self._new_window(cls, style & ~WS_VISIBLE, exstyle, parent & DWORD, (SCREEN_W - width) // 2,
                               (SCREEN_H - height) // 2, width, height, title, instance, 0)
        if win is None:
            return None
        win.dialog = True
        if isinstance(menu, int):
            win.menu = self._load_menu(instance, menu, True)
        win.longs["dialog"] = procedure
        win.extra = bytearray(max(len(win.extra), 3 * self.PTR))
        first = 0
        for item_class, text, item_style, item_ex, ix, iy, iw, ih, identity in controls:
            item = self._find_class(item_class) if isinstance(item_class, str) else None
            item = item or self._find_class("Static")
            child = self._new_window(item, item_style | WS_CHILD, item_ex, win.hwnd, ix * 7 // 4, iy * 13 // 8,
                                     max(0, iw) * 7 // 4, max(0, ih) * 13 // 8, text, instance, identity)
            if child is None:
                break
            child.shown_at = self.tick
            first = first or (child.hwnd if item_style & 0x00010000 else 0)  # WS_TABSTOP
        self.dialog_count += 1
        self.log.append(f"Dialog {win.hwnd:#x} title={title!r} with {len(controls)} controls, procedure {procedure:#x}")
        if procedure:
            if (yield procedure, [win.hwnd, WM_INITDIALOG, first, parameter]) & DWORD:
                self.focus = first
        if not self.window(win.hwnd):
            return win
        if (modal or style & WS_VISIBLE) and win.result is None:
            yield from self.send(win.hwnd, WM_SHOWWINDOW, 1, 0)
            win.style |= WS_VISIBLE
            self._shown(win)
        return win

    def _modal(self, template, instance, parent, procedure, parameter, wide):
        """DialogBoxParam. The call repeats until somebody calls EndDialog."""
        key = self._call_key()
        win = self.modal.get(key)
        if win is None:
            win = yield from self._dialog(template, instance, parent, procedure, parameter, True, wide)
            if win is None:
                return (1 << 8 * self.PTR) - 1
            if len(self.modal) < MAX_ITEMS:
                self.modal[key] = win
        else:
            self._advance_input()
            yield from self._run_hooks()
            if win.result is None and not win.destroyed:
                item = self._take(0, 0, 0, True)
                if item and item[1] == WM_QUIT:
                    self.quits[self._tid()] = item[2]
                    win.result = 0
                elif item:
                    yield from self._dispatch(*item)
        if win.result is None and not win.destroyed:
            return Again(0 if self._has_input() else self._pause_for())
        self.modal.pop(key, None)
        result = win.result or 0
        yield from self._destroy(win.hwnd)
        return result

    def _resource_template(self, module, name, wide):
        entry = self._find_resource_entry(module, 5, name, wide)  # RT_DIALOG
        return self.base + self._u32(entry) if entry else 0

    def api_DialogBoxParam(self, a, wide):
        template = self._resource_template(a[0], a[1], wide)
        if not template:
            return (1 << 8 * self.PTR) - 1
        return self._modal(template, a[0], a[2], a[3], a[4], wide)

    def api_DialogBoxIndirectParam(self, a, wide):
        if a[1] < 0x10000:
            return (1 << 8 * self.PTR) - 1
        return self._modal(a[1], a[0], a[2], a[3], a[4], wide)

    def _modeless(self, template, instance, parent, procedure, parameter, wide):
        win = yield from self._dialog(template, instance, parent, procedure, parameter, False, wide)
        return win.hwnd if win and not win.destroyed else 0

    def api_CreateDialogParam(self, a, wide):
        template = self._resource_template(a[0], a[1], wide)
        return self._modeless(template, a[0], a[2], a[3], a[4], wide) if template else 0

    def api_CreateDialogIndirectParam(self, a, wide):
        return self._modeless(a[1], a[0], a[2], a[3], a[4], wide) if a[1] >= 0x10000 else 0

    def api_EndDialog(self, a):
        win = self.window(a[0])
        if not win or not win.dialog:
            return 0
        win.result = self._signed(a[1]) & (1 << 8 * self.PTR) - 1
        win.style &= ~WS_VISIBLE
        return 1

    def _item(self, dialog, identity):
        identity &= 0xFFFF
        return next((child for child in self._children(dialog & DWORD) if child.menu & 0xFFFF == identity), None)

    def api_GetDlgItem(self, a):
        child = self._item(a[0], a[1])
        return child.hwnd if child else 0

    def api_GetDlgCtrlID(self, a):
        win = self.window(a[0])
        return win.menu if win else 0

    def api_GetDlgItemText(self, a, wide):
        child = self._item(a[0], a[1])
        return self._give_text(a[2], a[3], child.text if child else "", wide)

    def api_SetDlgItemText(self, a, wide):
        child = self._item(a[0], a[1])
        return self.send(child.hwnd, WM_SETTEXT, 0, a[2], wide) if child else 0

    def api_SetDlgItemInt(self, a):
        child = self._item(a[0], a[1])
        if child:
            child.text = str(_s32(a[2]) if a[3] & DWORD else a[2] & DWORD)
            self._window_changed(child)
        return int(bool(child))

    def api_GetDlgItemInt(self, a):
        child = self._item(a[0], a[1])
        digits = child.text.strip() if child else ""
        valid = bool(re.fullmatch(r"-?[0-9]{1,10}" if a[3] & DWORD else r"[0-9]{1,10}", digits))
        if a[2]:
            self._w32(a[2], int(valid))
        return int(digits) & DWORD if valid else 0

    def api_SendDlgItemMessage(self, a, wide):
        child = self._item(a[0], a[1])
        return self.send(child.hwnd, a[2] & DWORD, a[3], a[4], wide) if child else 0

    def api_CheckDlgButton(self, a):
        child = self._item(a[0], a[1])
        if child:
            child.check = a[2] & 3
        return int(bool(child))

    def api_IsDlgButtonChecked(self, a):
        child = self._item(a[0], a[1])
        return child.check if child else 0

    def api_CheckRadioButton(self, a):
        for child in self._children(a[0] & DWORD):
            if a[1] & 0xFFFF <= child.menu & 0xFFFF <= a[2] & 0xFFFF:
                child.check = int(child.menu & 0xFFFF == a[3] & 0xFFFF)
        return 1

    # Message boxes, which a person answers after reading them

    def _after_reading(self, result):
        return self._wait((), False, READ_MS, lambda _: result)

    def api_MessageBox(self, a, wide):
        return self._after_reading(super().api_MessageBox(a, wide))

    api_MessageBoxEx = api_MessageBoxTimeout = api_MessageBox

    def _task_answer(self, common, custom, default):
        """The button a person presses in a task dialog: the default, or else the first that agrees."""
        offered = [identity for flag, identity in ((1, IDOK), (2, 6), (4, 7), (8, IDCANCEL), (0x10, 4), (0x20, 8))
                   if common & flag]
        if default and default in (*offered, *custom):
            return default
        if custom:
            return custom[0]
        return next((identity for identity in (6, IDOK, 4, 8) if identity in offered), offered[0] if offered else IDOK)

    def api_TaskDialog(self, a):
        words = [self._text(address, True, 1024) if address >= 0x10000 else "" for address in (a[2], a[3], a[4])]
        self.log.append(f"TaskDialog: {words[1][:160]!r} {words[2][:160]!r} ({words[0][:80]!r})")
        if a[7]:
            self._w32(a[7], self._task_answer(a[5] & DWORD, [], 0))
        return self._after_reading(0)

    def api_TaskDialogIndirect(self, a):
        # TASKDIALOGCONFIG is packed, so its pointers are not aligned.
        layout = "IPPIIPPPPIPi"
        values = self._fields(a[0], layout)
        _, _, _, _, common, title, _, main, content, count, buttons, default = values
        words = [self._text(address, True, 1024) if address >= 0x10000 else "" for address in (title, main, content)]
        self.log.append(f"TaskDialog: {words[1][:160]!r} {words[2][:160]!r} ({words[0][:80]!r})")
        custom = [self._fields(buttons + index * (4 + self.PTR), "I")[0] for index in range(min(count, 16))] if buttons else []
        if a[1]:
            self._w32(a[1], self._task_answer(common, custom, default))
        return self._after_reading(0)

    # Hooks

    def api_SetWindowsHookEx(self, a, wide):
        kind = _s32(a[0])
        if len(self.hooks) >= MAX_HOOKS or not a[1]:
            return self.win32.fail(87 if not a[1] else 8)
        handle = self._handle()
        self.hooks[handle] = {"kind": kind, "proc": a[1], "thread": self._tid(), "seen": self.tick, "count": 0}
        self.log.append(f"SetWindowsHookEx {({13: 'WH_KEYBOARD_LL', 14: 'WH_MOUSE_LL'}.get(kind, kind))} at {a[1]:#x}")
        return handle

    def api_UnhookWindowsHookEx(self, a):
        return int(self.hooks.pop(a[0], None) is not None)

    def api_CallNextHookEx(self, a):
        return 0

    # Mouse and keyboard

    def _poll(self):
        """A loop that asks for input without sleeping still lets time pass."""
        moment, count = self.polls
        count = count + 1 if self.tick - moment < 2 else 1
        self.polls = (self.tick if count == 1 else moment), count
        if count >= 64:
            self._advance(self.tick + 10)
            self.polls = self.tick, 0

    def _cursor(self):
        self._advance_input()
        self._poll()
        return self.person.position(self.tick)

    def api_GetCursorPos(self, a):
        if a[0] < 0x10000:
            return 0
        self._w32(a[0], *self._cursor())
        return 1

    api_GetPhysicalCursorPos = api_GetCursorPos

    def api_SetCursorPos(self, a):
        self.person.warp = self.tick, (max(0, min(_s32(a[0]), SCREEN_W - 1)), max(0, min(_s32(a[1]), SCREEN_H - 1)))
        return 1

    api_SetPhysicalCursorPos = api_SetCursorPos

    def api_GetCursorInfo(self, a):
        if a[0] < 0x10000:
            return 0
        self._put(a[0] + 4, struct.pack("<I", 1) + self._pack("P", 0x17F00) + struct.pack("<ii", *self._cursor()))
        return 1

    def api_GetLastInputInfo(self, a):
        self._advance_input()
        events = self.person.events(self.tick - 3000, self.tick)
        self._w32(a[0] + 4, events[-1][0] if events else self.tick)
        return 1

    def api_GetAsyncKeyState(self, a):
        key = a[0] & 0xFF
        self._advance_input()
        self._poll()
        after, self.key_seen[key] = self.key_seen.get(key, self.tick - 100), self.tick
        return (0x8000 if self.person.down(key, self.tick) else 0) | int(self.person.pressed(key, after, self.tick))

    def api_GetKeyState(self, a):
        key = a[0] & 0xFF
        self._poll()
        return 0xFF80 if self.person.down(key, self.tick) else 0

    def api_GetKeyboardState(self, a):
        state = bytearray(256)
        for key in (1, *Person.KEYS):
            state[key] = 0x80 if self.person.down(key, self.tick) else 0
        self._put(a[0], bytes(state))
        return 1

    def api_GetDoubleClickTime(self, a):
        return 500

    def api_GetMessagePos(self, a):
        x, y = self.message_point
        return ((y & 0xFFFF) << 16) | (x & 0xFFFF)

    def api_GetMessageTime(self, a):
        return self.message_time & DWORD

    def api_SwapMouseButton(self, a):
        return 0

    def api_RegisterRawInputDevices(self, a):
        for index in range(min(a[1] & DWORD, 16)):
            page, usage, flags, target = self._fields(a[0] + index * (8 + self.PTR), "HHIP")
            if page == 1 and usage in (2, 6):
                if flags & 1:  # RIDEV_REMOVE
                    self.raw.pop(usage, None)
                else:
                    self.raw[usage] = target & DWORD
        self.raw_seen = self.tick
        return 1

    def api_GetRawInputData(self, a):
        item = self.inputs.get(a[0])
        if item is None or not a[3]:
            return self.win32.fail(6) or DWORD
        when, message, code = item
        header = 8 + 2 * self.PTR
        if message < WM_MOUSEMOVE:
            body = struct.pack("<HHHHII", self._scan_code(code), int(message == WM_KEYUP), 0, code, message, 0)
            kind = 1
        else:
            flags = {WM_LBUTTONDOWN: 1, WM_LBUTTONUP: 2, WM_MOUSEWHEEL: 0x400}.get(message, 0)
            data = (code & 0xFFFF) if message == WM_MOUSEWHEEL else 0
            (x, y), (before_x, before_y) = self.person.position(when), self.person.position(when - 50)
            moved = (x - before_x, y - before_y) if message == WM_MOUSEMOVE else (0, 0)
            body = struct.pack("<HHIIiiI", 0, 0, flags | data << 16, 0, *moved, 0)
            kind = 0
        full = struct.pack("<II", kind, header + len(body)) + self._pack("PP", 0x10041 + kind, 0)
        full = full if a[1] & DWORD == 0x10000005 else full + body
        if not a[2]:
            self._w32(a[3], len(full))
            return 0
        if self._u32(a[3]) < len(full):
            return DWORD
        self._put(a[2], full)
        return len(full)

    def api_GetRawInputDeviceList(self, a):
        """One mouse and one keyboard."""
        if not a[1]:
            return self.win32.fail(87) or DWORD
        if a[0] and self._u32(a[1]) < 2:
            self._w32(a[1], 2)
            return self.win32.fail(122) or DWORD
        self._w32(a[1], 2)
        if not a[0]:
            return 0
        self._put(a[0], self._pack("PI", 0x10041, 0) + bytes(self.PTR - 4) + self._pack("PI", 0x10042, 1) + bytes(self.PTR - 4))
        return 2

    # The console

    def _console_title(self):
        return self.start.program if self.console_title is None else self.console_title

    def _is_console(self, handle):
        return self.win32.console and handle & DWORD in unpack_win32io.STANDARD_HANDLES

    def api_GetConsoleWindow(self, a):
        return CONSOLE if self.win32.console else 0

    def api_GetConsoleTitle(self, a, wide):
        return self._give_text(a[0], a[1], self._console_title(), wide) if self.win32.console else 0

    def api_SetConsoleTitle(self, a, wide):
        self.console_title = self._text(a[0], wide, 1024) if a[0] else ""
        return 1

    def api_SetConsoleTextAttribute(self, a):
        if not self._is_console(a[0]):
            return self.win32.fail(6)
        self.console_attributes = a[1] & 0xFFFF
        return 1

    def api_GetConsoleScreenBufferInfo(self, a):
        if not self._is_console(a[0]) or a[1] < 0x10000:
            return self.win32.fail(6)
        lines = self.win32.printed.split("\n")
        column, line = len(lines[-1]) % 120, min(len(lines) - 1, 9000)
        top = max(0, line - 29)
        self._put(a[1], struct.pack("<hhhhHhhhhhh", 120, 9001, column, line, self.console_attributes, 0, top, 119, top + 29,
                                    120, 63))
        return 1

    def api_SetConsoleCursorPosition(self, a):
        return 1 if self._is_console(a[0]) else self.win32.fail(6)

    api_SetConsoleCursorInfo = api_SetConsoleScreenBufferSize = api_SetConsoleWindowInfo = api_SetConsoleCursorPosition
    api_FlushConsoleInputBuffer = api_SetConsoleCursorPosition

    def api_GetConsoleCursorInfo(self, a):
        if not self._is_console(a[0]):
            return self.win32.fail(6)
        self._put(a[1], struct.pack("<II", 25, 1))
        return 1

    def api_SetConsoleCP(self, a):
        return int(self.win32.console)

    api_SetConsoleOutputCP = api_SetConsoleCP

    def api_FillConsoleOutputCharacter(self, a, wide):
        if not self._is_console(a[0]):
            return self.win32.fail(6)
        if a[4]:
            self._w32(a[4], a[2])
        return 1

    def api_FillConsoleOutputAttribute(self, a):
        return self.api_FillConsoleOutputCharacter(a, False)

    def _typed_line(self):
        """The line a person types when asked: they press Enter. After a few, the input ends."""
        self.typed += 1
        return "\r\n" if self.typed <= MAX_TYPED_LINES else ""

    def api_ReadConsole(self, a, wide):
        if not self._is_console(a[0]):
            return self.win32.fail(6)
        text = self._typed_line()[:a[2] & DWORD]
        if text:
            self._put(a[1], text.encode("utf-16le" if wide else "latin1"))
        if a[3]:
            self._w32(a[3], len(text))
        return self._after_reading(1)

    def api_ReadFile(self, a):
        if not self._is_console(a[0]) or a[0] & DWORD != 0x50 or a[0] in self.objects or a[0] in self.win32.files:
            return super().api_ReadFile(a)
        line = self._typed_line().encode()[:a[2] & DWORD]
        if line:
            self._put(a[1], line)
        if a[3]:
            self._w32(a[3], len(line))
        return self._after_reading(1)

    def _key_waits(self):
        """Whether the person has pressed a key that nothing has read."""
        if self.key_at is None:
            self.key_at = self.tick + READ_MS
        self._poll()
        return self.tick >= self.key_at

    def api_GetNumberOfConsoleInputEvents(self, a):
        if not self._is_console(a[0]):
            return self.win32.fail(6)
        self._w32(a[1], 2 if self._key_waits() else 0)
        return 1

    def _console_input(self, a, wide, remove):
        if not self._is_console(a[0]):
            return self.win32.fail(6)
        if not self._key_waits():
            if a[3]:
                self._w32(a[3], 0)
            return Again(self.key_at - self.tick) if remove else 1
        records = b"".join(struct.pack("<H2xiHHHHI", 1, down, 1, VK_RETURN, 0x1C, 13, 0) for down in (1, 0))
        records = records[:20 * min(a[2] & DWORD, 2)]
        self._put(a[1], records)
        if a[3]:
            self._w32(a[3], len(records) // 20)
        if remove:
            self.key_at = self.tick + READ_MS
        return 1

    def api_ReadConsoleInput(self, a, wide):
        return self._console_input(a, wide, True)

    def api_PeekConsoleInput(self, a, wide):
        return self._console_input(a, wide, False)
