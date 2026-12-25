"""Minimal user32 window manager for the x64 Unicorn sandbox.

Protected loaders often build their own forms (splash screens, demo notices)
before restoring the original program. This module keeps enough window state
for that code to run: classes, windows with positions and properties, window
procedures invoked through guest callbacks, a posted message queue, timers and
a simulated mouse click on a visible top-level window.

API handlers return an integer result, or a generator when the API must call
guest code. A generator yields (function_va, [arguments]) pairs and receives
each call's RAX; its return value becomes the API result.
"""

import struct


WM_CREATE = 0x0001
WM_DESTROY = 0x0002
WM_MOVE = 0x0003
WM_SIZE = 0x0005
WM_SETTEXT = 0x000C
WM_GETTEXT = 0x000D
WM_GETTEXTLENGTH = 0x000E
WM_PAINT = 0x000F
WM_CLOSE = 0x0010
WM_QUIT = 0x0012
WM_ERASEBKGND = 0x0014
WM_SHOWWINDOW = 0x0018
WM_SETCURSOR = 0x0020
WM_MOUSEACTIVATE = 0x0021
WM_GETMINMAXINFO = 0x0024
WM_WINDOWPOSCHANGING = 0x0046
WM_WINDOWPOSCHANGED = 0x0047
WM_STYLECHANGING = 0x007C
WM_STYLECHANGED = 0x007D
WM_NCCREATE = 0x0081
WM_NCDESTROY = 0x0082
WM_NCCALCSIZE = 0x0083
WM_NCHITTEST = 0x0084
WM_TIMER = 0x0113
WM_MOUSEMOVE = 0x0200
WM_LBUTTONDOWN = 0x0201
WM_LBUTTONUP = 0x0202
WM_CAPTURECHANGED = 0x0215

WS_CHILD = 0x40000000
WS_VISIBLE = 0x10000000
WS_DISABLED = 0x08000000

SWP_NOSIZE = 0x0001
SWP_NOMOVE = 0x0002
SWP_SHOWWINDOW = 0x0040
SWP_HIDEWINDOW = 0x0080

SCREEN_W = 1920
SCREEN_H = 1080
CW_USEDEFAULT = 0x80000000

SYSTEM_CLASSES = {
    "button", "edit", "static", "listbox", "combobox", "comboboxex32", "combolbox",
    "scrollbar", "mdiclient", "#32770", "#32768", "richedit20a", "richedit20w",
    "richedit50w", "msctls_progress32", "msctls_trackbar32", "msctls_updown32",
    "msctls_statusbar32", "msctls_hotkey32", "systabcontrol32", "systreeview32",
    "syslistview32", "sysheader32", "toolbarwindow32", "rebarwindow32",
    "tooltips_class32", "sysdatetimepick32", "sysmonthcal32", "sysanimate32",
    "syslink", "sysipaddress32", "syspager", "nativefontctl",
}

MAX_SIMULATED_CLICKS = 40
CLICK_DELAY_MS = 1500
CLICK_INTERVAL_MS = 1000


def _s32(value):
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value & 0x80000000 else value


class Window:
    def __init__(self, hwnd, cls, proc, style, exstyle, parent, x, y, w, h, text, instance, menu):
        self.hwnd = hwnd
        self.cls = cls
        self.proc = proc
        self.style = style
        self.exstyle = exstyle
        self.parent = parent if style & WS_CHILD else 0
        self.owner = 0 if style & WS_CHILD else parent
        self.x, self.y, self.w, self.h = x, y, w, h
        self.text = text
        self.instance = instance
        self.menu = menu if style & WS_CHILD else 0
        self.props = {}
        self.longs = {}
        self.extra = bytearray(max(0, cls.get("wnd_extra", 0)))
        self.destroyed = False
        self.dirty = True
        self.shown_at = None


class Win32UI:
    def __init__(self, env):
        self.env = env
        self.mu = env.mu
        self.classes = {}
        self.atoms = {}
        self.atom_names = {}
        self.next_atom = 0xC100
        self.windows = {}
        self.next_hwnd = 0x10020
        self.queue = []
        self.timers = {}
        self.next_timer_id = 0x7FFF
        self.capture = 0
        self.focus = 0
        self.active = 0
        self.clicks = 0
        self.last_click_ms = None
        self.cursor = (SCREEN_W // 2, SCREEN_H // 2)

    # ----- guest memory helpers -----

    def q(self, address):
        return struct.unpack("<Q", bytes(self.mu.mem_read(address, 8)))[0]

    def write(self, address, data):
        if address >= 0x10000:
            self.mu.mem_write(address, data)

    def wstr(self, address, limit=1024):
        if address < 0x10000:
            return ""
        raw = bytes(self.mu.mem_read(address, limit * 2))
        for index in range(0, len(raw) - 1, 2):
            if raw[index:index + 2] == b"\x00\x00":
                raw = raw[:index]
                break
        return raw.decode("utf-16le", "replace")

    def astr(self, address, limit=1024):
        if address < 0x10000:
            return ""
        return bytes(self.mu.mem_read(address, limit)).split(b"\x00", 1)[0].decode("latin-1")

    def name_arg(self, value, wide):
        if value < 0x10000:
            return self.atom_names.get(value, f"#{value}")
        return self.wstr(value) if wide else self.astr(value)

    def alloc(self, size):
        return self.env.scratch_alloc(size)

    # ----- atoms and classes -----

    def atom_for(self, name):
        key = name.lower()
        if key not in self.atoms:
            self.atoms[key] = self.next_atom
            self.atom_names[self.next_atom] = name
            self.next_atom += 1
        return self.atoms[key]

    def def_proc_va(self, wide=True):
        return self.env.api_address("user32.dll", "DefWindowProcW" if wide else "DefWindowProcA")

    def find_class(self, name):
        key = name.lower()
        if key in self.classes:
            return self.classes[key]
        if key in SYSTEM_CLASSES:
            cls = {"name": name, "proc": self.def_proc_va(), "style": 0, "cls_extra": 0,
                   "wnd_extra": 0, "instance": 0, "atom": self.atom_for(name), "system": True}
            self.classes[key] = cls
            return cls
        return None

    # ----- windows -----

    def window(self, hwnd):
        win = self.windows.get(hwnd & 0xFFFFFFFF)
        return win if win and not win.destroyed else None

    def origin(self, win):
        x, y = win.x, win.y
        parent = self.window(win.parent) if win.parent else None
        while parent:
            x += parent.x
            y += parent.y
            parent = self.window(parent.parent) if parent.parent else None
        return x, y

    def visible(self, win):
        while win:
            if not win.style & WS_VISIBLE:
                return False
            win = self.window(win.parent) if win.parent else None
        return True

    def children(self, hwnd):
        return [w for w in self.windows.values() if not w.destroyed and w.parent == hwnd]

    def rect_bytes(self, left, top, right, bottom):
        return struct.pack("<iiii", left, top, right, bottom)

    def window_rect(self, win):
        x, y = self.origin(win)
        return x, y, x + win.w, y + win.h

    # ----- message plumbing -----

    def call_proc(self, proc, hwnd, msg, wparam, lparam):
        api = self.env.api_name(proc)
        if api is not None:
            if api in ("DefWindowProcW", "DefWindowProcA", "DefDlgProcW", "DefDlgProcA"):
                return (yield from self.def_proc(hwnd, msg, wparam, lparam))
            return 0
        if proc < 0x10000:
            return 0
        result = yield (proc, [hwnd, msg & 0xFFFFFFFF, wparam, lparam])
        return result

    def send(self, hwnd, msg, wparam=0, lparam=0):
        win = self.window(hwnd)
        if not win:
            return 0
        return (yield from self.call_proc(win.proc, win.hwnd, msg, wparam, lparam))

    def def_proc(self, hwnd, msg, wparam, lparam):
        if False:
            yield None
        win = self.window(hwnd)
        if msg == WM_NCCREATE:
            if win and lparam >= 0x10000:
                name_ptr = self.q(lparam + 0x38)
                if name_ptr >= 0x10000 and not win.text:
                    win.text = self.wstr(name_ptr)
            return 1
        if msg == WM_SETTEXT:
            if win:
                win.text = self.wstr(lparam) if lparam else ""
            return 1
        if msg == WM_GETTEXT:
            if not win or wparam == 0:
                return 0
            text = win.text[:max(0, wparam - 1)]
            self.write(lparam, text.encode("utf-16le") + b"\x00\x00")
            return len(text)
        if msg == WM_GETTEXTLENGTH:
            return len(win.text) if win else 0
        if msg == WM_CLOSE:
            yield from self.destroy(hwnd)
            return 0
        if msg == WM_NCHITTEST:
            return 1
        if msg == WM_MOUSEACTIVATE:
            return 1
        if msg == WM_ERASEBKGND:
            return 1
        if msg == WM_WINDOWPOSCHANGED and win and lparam >= 0x10000:
            flags = struct.unpack("<I", bytes(self.mu.mem_read(lparam + 0x20, 4)))[0]
            if not flags & SWP_NOSIZE:
                yield from self.send(hwnd, WM_SIZE, 0, ((win.h & 0xFFFF) << 16) | (win.w & 0xFFFF))
            if not flags & SWP_NOMOVE:
                yield from self.send(hwnd, WM_MOVE, 0, ((win.y & 0xFFFF) << 16) | (win.x & 0xFFFF))
            return 0
        if msg == WM_PAINT and win:
            win.dirty = False
            return 0
        return 0

    def create(self, exstyle, cls_arg, name_arg, style, x, y, w, h, parent, menu, instance, param, wide):
        cls_name = self.name_arg(cls_arg, wide)
        cls = self.find_class(cls_name)
        if cls is None:
            self.env.log.append(f"CreateWindowEx: unknown class {cls_name!r}")
            return 0
        text = self.name_arg(name_arg, wide) if name_arg >= 0x10000 else ""
        x, y, w, h = _s32(x), _s32(y), _s32(w), _s32(h)
        if (x & 0xFFFFFFFF) == CW_USEDEFAULT or x == _s32(CW_USEDEFAULT):
            x, y = 100, 100
        if (w & 0xFFFFFFFF) == CW_USEDEFAULT or w == _s32(CW_USEDEFAULT):
            w, h = 640, 480
        w, h = max(0, w), max(0, h)
        hwnd = self.next_hwnd
        self.next_hwnd += 4
        win = Window(hwnd, cls, cls["proc"], style & 0xFFFFFFFF, exstyle & 0xFFFFFFFF,
                     parent & 0xFFFFFFFF, x, y, w, h, text, instance, menu)
        self.windows[hwnd] = win
        cs = self.alloc(0x50)
        name_ptr = name_arg if name_arg >= 0x10000 else 0
        self.write(cs, struct.pack("<QQQQiiiiIIQQI", param, instance, menu, parent, h, w, y, x,
                                   style & 0xFFFFFFFF, 0, name_ptr, cls_arg, exstyle & 0xFFFFFFFF))
        if not style & WS_CHILD:
            mmi = self.alloc(0x28)
            self.write(mmi, struct.pack("<10i", 0, 0, SCREEN_W, SCREEN_H, 0, 0, 112, 27,
                                        SCREEN_W + 16, SCREEN_H + 16))
            yield from self.send(hwnd, WM_GETMINMAXINFO, 0, mmi)
        if not (yield from self.send(hwnd, WM_NCCREATE, 0, cs)):
            win.destroyed = True
            return 0
        calc = self.alloc(0x60)
        self.write(calc, self.rect_bytes(*self.window_rect(win)))
        yield from self.send(hwnd, WM_NCCALCSIZE, 0, calc)
        if _s32((yield from self.send(hwnd, WM_CREATE, 0, cs))) == -1:
            yield from self.destroy(hwnd)
            return 0
        if not self.window(hwnd):
            return 0
        yield from self.send(hwnd, WM_SIZE, 0, ((win.h & 0xFFFF) << 16) | (win.w & 0xFFFF))
        yield from self.send(hwnd, WM_MOVE, 0, ((win.y & 0xFFFF) << 16) | (win.x & 0xFFFF))
        if win.style & WS_VISIBLE:
            win.shown_at = self.env.tick
            yield from self.send(hwnd, WM_SHOWWINDOW, 1, 0)
        self.env.log.append(f"CreateWindowEx {hwnd:#x} class={cls_name!r} text={text!r} "
                            f"rect=({x},{y},{w},{h}) style={style & 0xFFFFFFFF:#x}")
        return hwnd

    def destroy(self, hwnd):
        win = self.window(hwnd)
        if not win:
            return 0
        for child in self.children(win.hwnd):
            yield from self.destroy(child.hwnd)
        yield from self.send(win.hwnd, WM_DESTROY, 0, 0)
        yield from self.send(win.hwnd, WM_NCDESTROY, 0, 0)
        win.destroyed = True
        for key in [k for k in self.timers if k[0] == win.hwnd]:
            del self.timers[key]
        self.queue = [m for m in self.queue if m[0] != win.hwnd]
        for attr in ("capture", "focus", "active"):
            if getattr(self, attr) == win.hwnd:
                setattr(self, attr, 0)
        self.env.log.append(f"DestroyWindow {win.hwnd:#x}")
        return 1

    def set_pos(self, hwnd, x, y, w, h, flags):
        win = self.window(hwnd)
        if not win:
            return 0
        x, y, w, h = (_s32(v) for v in (x, y, w, h))
        if flags & SWP_NOMOVE:
            x, y = win.x, win.y
        if flags & SWP_NOSIZE:
            w, h = win.w, win.h
        pos = self.alloc(0x28)
        self.write(pos, struct.pack("<QQiiiiI", win.hwnd, 0, x, y, w, h, flags))
        yield from self.send(hwnd, WM_WINDOWPOSCHANGING, 0, pos)
        x, y, w, h, flags = struct.unpack("<iiiiI", bytes(self.mu.mem_read(pos + 0x10, 20)))
        if not flags & SWP_NOMOVE:
            win.x, win.y = x, y
        if not flags & SWP_NOSIZE:
            win.w, win.h = max(0, w), max(0, h)
        if flags & SWP_SHOWWINDOW and not win.style & WS_VISIBLE:
            win.style |= WS_VISIBLE
            win.shown_at = self.env.tick
        if flags & SWP_HIDEWINDOW:
            win.style &= ~WS_VISIBLE
        win.dirty = True
        self.write(pos, struct.pack("<QQiiiiI", win.hwnd, 0, win.x, win.y, win.w, win.h, flags))
        yield from self.send(hwnd, WM_WINDOWPOSCHANGED, 0, pos)
        return 1

    def show(self, hwnd, cmd):
        win = self.window(hwnd)
        if not win:
            return 0
        was_visible = 1 if win.style & WS_VISIBLE else 0
        want = cmd != 0
        if want != bool(was_visible):
            yield from self.send(hwnd, WM_SHOWWINDOW, 1 if want else 0, 0)
            flags = SWP_NOSIZE | SWP_NOMOVE | (SWP_SHOWWINDOW if want else SWP_HIDEWINDOW)
            yield from self.set_pos(hwnd, 0, 0, 0, 0, flags)
        if want and not win.parent:
            self.active = win.hwnd
        return was_visible

    # ----- message queue -----

    def post(self, hwnd, msg, wparam, lparam):
        if len(self.queue) < 4096:
            self.queue.append((hwnd & 0xFFFFFFFF, msg & 0xFFFFFFFF, wparam, lparam))
        return 1

    def click_target(self):
        """Pick a visible, enabled top-level window that has been on screen for a while."""
        now = self.env.tick
        if self.clicks >= MAX_SIMULATED_CLICKS:
            return None
        if self.last_click_ms is not None and now - self.last_click_ms < CLICK_INTERVAL_MS:
            return None
        for win in sorted(self.windows.values(), key=lambda item: -item.hwnd):
            if win.destroyed or win.parent or not self.visible(win) or win.style & WS_DISABLED:
                continue
            if win.w < 50 or win.h < 30 or win.shown_at is None or now - win.shown_at < CLICK_DELAY_MS:
                continue
            return win
        return None

    def hit_test(self, win, sx, sy):
        for child in sorted(self.children(win.hwnd), key=lambda item: -item.hwnd):
            if not child.style & WS_VISIBLE:
                continue
            left, top, right, bottom = self.window_rect(child)
            if left <= sx < right and top <= sy < bottom:
                return self.hit_test(child, sx, sy)
        return win

    def inject_click(self):
        win = self.click_target()
        if not win:
            return False
        left, top, right, bottom = self.window_rect(win)
        sx, sy = (left + right) // 2, (top + bottom) // 2
        target = self.hit_test(win, sx, sy)
        tx, ty = self.origin(target)
        lparam = (((sy - ty) & 0xFFFF) << 16) | ((sx - tx) & 0xFFFF)
        self.cursor = (sx, sy)
        self.post(target.hwnd, WM_MOUSEMOVE, 0, lparam)
        self.post(target.hwnd, WM_LBUTTONDOWN, 1, lparam)
        self.post(target.hwnd, WM_LBUTTONUP, 0, lparam)
        self.clicks += 1
        self.last_click_ms = self.env.tick
        self.env.log.append(f"Simulated click #{self.clicks} on window {target.hwnd:#x} "
                            f"({target.text!r}) at screen ({sx},{sy})")
        return True

    def next_timer_due(self):
        due = [t["due"] for t in self.timers.values()]
        return min(due) if due else None

    def has_input(self):
        if self.queue:
            return True
        due = self.next_timer_due()
        return due is not None and due <= self.env.tick

    def take_message(self, hwnd_filter, low, high, remove):
        def matches(hwnd, msg):
            if hwnd_filter not in (0, 0xFFFFFFFF) and hwnd != hwnd_filter:
                return False
            if low or high:
                return low <= msg <= high
            return True

        for index, item in enumerate(self.queue):
            if matches(item[0], item[1]):
                if remove:
                    del self.queue[index]
                return item
        if not self.queue:
            self.inject_click()
            for index, item in enumerate(self.queue):
                if matches(item[0], item[1]):
                    if remove:
                        del self.queue[index]
                    return item
        for win in self.windows.values():
            if not win.destroyed and win.dirty and self.visible(win) and matches(win.hwnd, WM_PAINT):
                if remove:
                    win.dirty = False
                return (win.hwnd, WM_PAINT, 0, 0)
        now = self.env.tick
        for key, timer in sorted(self.timers.items(), key=lambda item: item[1]["due"]):
            if timer["due"] <= now and matches(key[0], WM_TIMER):
                if remove:
                    timer["due"] = now + timer["interval"]
                return (key[0], WM_TIMER, key[1], timer["proc"])
        return None

    def write_msg(self, address, item):
        hwnd, msg, wparam, lparam = item
        self.write(address, struct.pack("<QIIQQIii", hwnd, msg, 0, wparam, lparam,
                                        self.env.tick & 0xFFFFFFFF, *self.cursor))

    def advance(self, ms):
        self.env._advance(self.env.tick + ms)

    # ----- API entry point -----

    def handle(self, fn, a):
        """Return NotImplemented, an int result or a generator for one user32 API."""
        wide = fn.endswith("W")
        base = fn[:-1] if fn[-1:] in ("A", "W") and fn not in ("ShowWindow", "DestroyWindow") else fn

        if base in ("RegisterClass", "RegisterClassEx"):
            ptr = a(0)
            if ptr < 0x10000:
                return 0
            off = 8 if base == "RegisterClassEx" else 0
            style = struct.unpack("<I", bytes(self.mu.mem_read(ptr + (4 if off else 0), 4)))[0]
            proc = self.q(ptr + 8)
            cls_extra, wnd_extra = struct.unpack("<ii", bytes(self.mu.mem_read(ptr + 0x10, 8)))
            instance = self.q(ptr + 0x18)
            name = self.name_arg(self.q(ptr + 0x40), wide)
            atom = self.atom_for(name)
            self.classes[name.lower()] = {"name": name, "proc": proc, "style": style,
                                          "cls_extra": max(0, cls_extra), "wnd_extra": max(0, wnd_extra),
                                          "instance": instance, "atom": atom, "system": False,
                                          "longs": {}}
            return atom
        if base in ("GetClassInfo", "GetClassInfoEx"):
            cls = self.find_class(self.name_arg(a(1), wide))
            out = a(2)
            if not cls or out < 0x10000:
                return 0
            if base == "GetClassInfoEx":
                self.write(out + 4, struct.pack("<IQii", cls["style"], cls["proc"], cls["cls_extra"], cls["wnd_extra"]))
            else:
                self.write(out, struct.pack("<I4xQii", cls["style"], cls["proc"], cls["cls_extra"], cls["wnd_extra"]))
            return cls["atom"]
        if base == "UnregisterClass":
            return 1
        if base in ("RegisterWindowMessage", "RegisterClipboardFormat", "GlobalAddAtom", "AddAtom"):
            return self.atom_for("msg:" + self.name_arg(a(0), wide))
        if base == "CreateWindowEx":
            return self.create(a(0), a(1), a(2), a(3), a(4), a(5), a(6), a(7), a(8), a(9), a(10), a(11), wide)
        if base == "CreateWindow":
            return self.create(0, a(0), a(1), a(2), a(3), a(4), a(5), a(6), a(7), a(8), a(9), a(10), wide)
        if fn == "DestroyWindow":
            return self.destroy(a(0))
        if fn == "IsWindow":
            return 1 if self.window(a(0)) else 0
        if fn == "IsWindowVisible":
            win = self.window(a(0))
            return 1 if win and self.visible(win) else 0
        if fn == "IsWindowEnabled":
            win = self.window(a(0))
            return 1 if win and not win.style & WS_DISABLED else 0
        if fn == "EnableWindow":
            win = self.window(a(0))
            if not win:
                return 0
            was_disabled = 1 if win.style & WS_DISABLED else 0
            if a(1) & 0xFFFFFFFF:
                win.style &= ~WS_DISABLED
            else:
                win.style |= WS_DISABLED
            return was_disabled
        if fn in ("IsIconic", "IsZoomed", "IsChild"):
            if fn == "IsChild":
                child = self.window(a(1))
                while child and child.parent:
                    if child.parent == (a(0) & 0xFFFFFFFF):
                        return 1
                    child = self.window(child.parent)
            return 0
        if fn == "ShowWindow":
            return self.show(a(0), a(1) & 0xFFFFFFFF)
        if fn == "ShowWindowAsync":
            return self.show(a(0), a(1) & 0xFFFFFFFF)
        if fn == "SetWindowPos":
            return self.set_pos(a(0), a(2), a(3), a(4), a(5), a(6) & 0xFFFFFFFF)
        if fn == "MoveWindow":
            return self.set_pos(a(0), a(1), a(2), a(3), a(4), 0)
        if fn in ("BeginDeferWindowPos",):
            return 0x5D000
        if fn == "DeferWindowPos":
            return self._deferred(a)
        if fn == "EndDeferWindowPos":
            return 1
        if fn in ("GetWindowRect", "GetClientRect"):
            win = self.window(a(0))
            if not win or a(1) < 0x10000:
                return 0
            if fn == "GetWindowRect":
                self.write(a(1), self.rect_bytes(*self.window_rect(win)))
            else:
                self.write(a(1), self.rect_bytes(0, 0, win.w, win.h))
            return 1
        if fn == "GetWindowPlacement":
            win = self.window(a(0))
            if not win or a(1) < 0x10000:
                return 0
            show = 1 if win.style & WS_VISIBLE else 0
            self.write(a(1), struct.pack("<IIIiiii", 44, 0, show, -1, -1, -1, -1)
                       + self.rect_bytes(*self.window_rect(win)))
            return 1
        if fn == "SetWindowPlacement":
            win = self.window(a(0))
            if not win or a(1) < 0x10000:
                return 0
            left, top, right, bottom = struct.unpack("<iiii", bytes(self.mu.mem_read(a(1) + 28, 16)))
            return self.set_pos(win.hwnd, left, top, right - left, bottom - top, 0)
        if fn == "GetWindowInfo":
            win = self.window(a(0))
            if not win or a(1) < 0x10000:
                return 0
            rect = self.rect_bytes(*self.window_rect(win))
            status = 1 if self.active == win.hwnd else 0
            self.write(a(1), struct.pack("<I", 60) + rect + rect
                       + struct.pack("<IIIIIHH", win.style, win.exstyle, status, 0, 0,
                                     win.cls.get("atom", 0), 0x0400))
            return 1
        if fn in ("AdjustWindowRect", "AdjustWindowRectEx", "AdjustWindowRectExForDpi"):
            return 1
        if fn in ("ClientToScreen", "ScreenToClient"):
            win = self.window(a(0))
            if not win or a(1) < 0x10000:
                return 0
            ox, oy = self.origin(win)
            px, py = struct.unpack("<ii", bytes(self.mu.mem_read(a(1), 8)))
            sign = 1 if fn == "ClientToScreen" else -1
            self.write(a(1), struct.pack("<ii", px + sign * ox, py + sign * oy))
            return 1
        if fn == "MapWindowPoints":
            src = self.window(a(0))
            dst = self.window(a(1))
            sx, sy = self.origin(src) if src else (0, 0)
            dx, dy = self.origin(dst) if dst else (0, 0)
            ox, oy = sx - dx, sy - dy
            count = a(3) & 0xFFFFFFFF
            if a(2) >= 0x10000:
                for index in range(min(count, 64)):
                    px, py = struct.unpack("<ii", bytes(self.mu.mem_read(a(2) + index * 8, 8)))
                    self.write(a(2) + index * 8, struct.pack("<ii", px + ox, py + oy))
            return ((oy & 0xFFFF) << 16) | (ox & 0xFFFF)
        if fn in ("WindowFromPoint", "ChildWindowFromPoint", "ChildWindowFromPointEx"):
            if fn == "WindowFromPoint":
                px, py = _s32(a(0)), _s32(a(0) >> 32)
                for win in sorted(self.windows.values(), key=lambda item: -item.hwnd):
                    if win.destroyed or win.parent or not self.visible(win):
                        continue
                    left, top, right, bottom = self.window_rect(win)
                    if left <= px < right and top <= py < bottom:
                        return self.hit_test(win, px, py).hwnd
                return 0
            win = self.window(a(0))
            return win.hwnd if win else 0
        if base in ("GetWindowLong", "GetWindowLongPtr"):
            return self._get_long(a(0), _s32(a(1)))
        if base in ("SetWindowLong", "SetWindowLongPtr"):
            return self._set_long(a(0), _s32(a(1)), a(2), base == "SetWindowLong")
        if base in ("GetClassLong", "GetClassLongPtr"):
            win = self.window(a(0))
            if not win:
                return 0
            index = _s32(a(1))
            if index == -24:  # GCLP_WNDPROC
                return win.cls["proc"]
            if index == -32:  # GCW_ATOM
                return win.cls.get("atom", 0)
            return win.cls.setdefault("longs", {}).get(index, 0)
        if base in ("SetClassLong", "SetClassLongPtr"):
            win = self.window(a(0))
            if not win:
                return 0
            longs = win.cls.setdefault("longs", {})
            index = _s32(a(1))
            old = longs.get(index, 0)
            longs[index] = a(2)
            return old
        if base in ("SetProp", "GetProp", "RemoveProp"):
            win = self.window(a(0))
            if not win:
                return NotImplemented if base == "GetProp" else 0
            key = self.name_arg(a(1), wide).lower() if a(1) >= 0x10000 else self.atom_names.get(a(1), f"#{a(1)}").lower()
            if base == "SetProp":
                win.props[key] = a(2)
                return 1
            if base == "GetProp":
                return win.props.get(key, 0)
            return win.props.pop(key, 0)
        if fn == "GetParent":
            win = self.window(a(0))
            if not win:
                return 0
            return win.parent or win.owner
        if fn == "GetAncestor":
            win = self.window(a(0))
            if not win:
                return 0
            flag = a(1) & 0xFFFFFFFF
            if flag == 1:
                return win.parent or 0x10010
            root = win
            while root.parent and self.window(root.parent):
                root = self.window(root.parent)
            if flag == 3:
                while root.owner and self.window(root.owner):
                    root = self.window(root.owner)
            return root.hwnd
        if fn == "GetWindow":
            win = self.window(a(0))
            if not win:
                return 0
            cmd = a(1) & 0xFFFFFFFF
            if cmd == 4:
                return win.owner
            if cmd == 5:
                kids = sorted(c.hwnd for c in self.children(win.hwnd))
                return kids[0] if kids else 0
            if cmd in (0, 1, 2, 3):
                siblings = sorted(c.hwnd for c in self.windows.values()
                                  if not c.destroyed and c.parent == win.parent)
                if cmd == 0:
                    return siblings[0]
                if cmd == 1:
                    return siblings[-1]
                pos = siblings.index(win.hwnd)
                pos += 1 if cmd == 2 else -1
                return siblings[pos] if 0 <= pos < len(siblings) else 0
            return 0
        if fn == "GetTopWindow":
            kids = sorted(c.hwnd for c in self.children(a(0) & 0xFFFFFFFF))
            return kids[0] if kids else 0
        if fn == "GetDesktopWindow":
            return 0x10010
        if fn == "SetParent":
            win = self.window(a(0))
            if not win:
                return 0
            old = win.parent
            win.parent = a(1) & 0xFFFFFFFF
            return old
        if base in ("SetWindowText",):
            return self.send(a(0), WM_SETTEXT, 0, a(1))
        if base in ("GetWindowText", "GetWindowTextLength", "GetClassName", "InternalGetWindowText"):
            win = self.window(a(0))
            if not win:
                return NotImplemented
            text = win.cls["name"] if base == "GetClassName" else win.text
            if base == "GetWindowTextLength":
                return len(text)
            if a(1) >= 0x10000 and a(2) > 0:
                text = text[:max(0, (a(2) & 0xFFFFFFFF) - 1)]
                self.write(a(1), (text.encode("utf-16le") + b"\x00\x00") if wide else (text.encode("latin-1", "replace") + b"\x00"))
                return len(text)
            return 0
        if base in ("SendMessage", "SendMessageTimeout", "SendNotifyMessage"):
            hwnd = a(0) & 0xFFFFFFFF
            if hwnd == 0xFFFF:
                return 1
            if base == "SendMessageTimeout":
                def run():
                    result = yield from self.send(hwnd, a(1), a(2), a(3))
                    if a(6) >= 0x10000:
                        self.write(a(6), struct.pack("<Q", result))
                    return 1
                return run()
            return self.send(hwnd, a(1), a(2), a(3))
        if base in ("PostMessage", "PostThreadMessage"):
            if base == "PostThreadMessage":
                return self.post(0, a(1), a(2), a(3))
            return self.post(a(0), a(1), a(2), a(3))
        if fn == "PostQuitMessage":
            return self.post(0, WM_QUIT, a(0) & 0xFFFFFFFF, 0)
        if base == "CallWindowProc":
            return self.call_proc(a(0), a(1), a(2), a(3), a(4))
        if base in ("DefWindowProc", "DefDlgProc"):
            return self.def_proc(a(0), a(1) & 0xFFFFFFFF, a(2), a(3))
        if base in ("PeekMessage", "GetMessage"):
            remove = 1 if base == "GetMessage" else a(4) & 1
            item = self.take_message(a(1) & 0xFFFFFFFF, a(2) & 0xFFFFFFFF, a(3) & 0xFFFFFFFF, remove)
            if item is None:
                if base == "GetMessage":
                    due = self.next_timer_due()
                    self.advance(max(1, min(1000, (due - self.env.tick) if due else 100)))
                    item = (0, 0, 0, 0)
                else:
                    self.advance(1)
                    return 0
            if a(0) >= 0x10000:
                self.write_msg(a(0), item)
            if base == "GetMessage":
                return 0 if item[1] == WM_QUIT else 1
            return 1
        if fn == "WaitMessage":
            if not self.has_input():
                due = self.next_timer_due()
                self.advance(max(1, min(1000, (due - self.env.tick) if due else 100)))
            return 1
        if fn in ("MsgWaitForMultipleObjects", "MsgWaitForMultipleObjectsEx"):
            count = a(0) & 0xFFFFFFFF
            timeout = (a(3) if fn == "MsgWaitForMultipleObjects" else a(2)) & 0xFFFFFFFF
            count = min(count, 63)
            handles = struct.unpack(f"<{count}Q", self.mu.mem_read(a(1), 8 * count))
            if self.has_input() and not any(map(self.env._signaled, handles)):
                return count
            due = self.next_timer_due()
            wait = timeout if timeout != 0xFFFFFFFF else 1000
            if due is not None:
                wait = min(wait, max(0, due - self.env.tick))

            def ended(result):
                if result < count:
                    return result
                return count if self.has_input() or (not self.queue and self.click_target()) else 0x102
            return self.env._wait(handles, False, max(1, wait), ended)
        if fn == "GetQueueStatus" or fn == "GetInputState":
            return 0x00040004 if self.has_input() else 0
        if base == "DispatchMessage":
            if a(0) < 0x10000:
                return 0
            raw = bytes(self.mu.mem_read(a(0), 0x30))
            hwnd, msg, _pad, wparam, lparam = struct.unpack_from("<QIIQQ", raw)
            if msg == WM_TIMER and lparam:
                return self.call_proc(lparam, hwnd, msg, wparam, self.env.tick & 0xFFFFFFFF)
            return self.send(hwnd, msg, wparam, lparam)
        if fn == "TranslateMessage":
            return 0
        if base in ("IsDialogMessage", "TranslateAccelerator", "TranslateMDISysAccel"):
            return 0
        if fn == "SetTimer":
            hwnd = a(0) & 0xFFFFFFFF
            timer_id = a(1)
            if hwnd == 0 or not self.window(hwnd):
                hwnd = 0
                existing = (0, timer_id) if timer_id and (0, timer_id) in self.timers else None
                if existing is None:
                    timer_id = self.next_timer_id
                    self.next_timer_id -= 1
            interval = max(10, a(2) & 0xFFFFFFFF)
            self.timers[(hwnd, timer_id)] = {"interval": interval, "proc": a(3),
                                             "due": self.env.tick + interval}
            return timer_id
        if fn == "KillTimer":
            return 1 if self.timers.pop((a(0) & 0xFFFFFFFF, a(1)), None) is not None else 0
        if fn in ("SetFocus", "SetActiveWindow", "SetCapture", "SetForegroundWindow"):
            attr = {"SetFocus": "focus", "SetActiveWindow": "active", "SetCapture": "capture",
                    "SetForegroundWindow": "active"}[fn]
            old = getattr(self, attr)
            new = a(0) & 0xFFFFFFFF
            if new and not self.window(new):
                return 0
            setattr(self, attr, new)
            return 1 if fn == "SetForegroundWindow" else old
        if fn in ("GetFocus", "GetActiveWindow", "GetCapture", "GetForegroundWindow"):
            return {"GetFocus": self.focus, "GetActiveWindow": self.active,
                    "GetCapture": self.capture, "GetForegroundWindow": self.active}[fn]
        if fn == "ReleaseCapture":
            old = self.capture
            self.capture = 0
            if old:
                return self._notify_capture(old)
            return 1
        if fn in ("InvalidateRect", "InvalidateRgn", "RedrawWindow", "UpdateWindow", "ValidateRect"):
            win = self.window(a(0))
            if win:
                win.dirty = fn not in ("ValidateRect",)
            return 1
        if fn == "BeginPaint":
            win = self.window(a(0))
            if win:
                win.dirty = False
                if a(1) >= 0x10000:
                    self.write(a(1), struct.pack("<QII", 0x01010101, 0, 0) + self.rect_bytes(0, 0, win.w, win.h))
            return 0x01010101
        if fn == "EndPaint":
            return 1
        return NotImplemented

    def _notify_capture(self, old):
        yield from self.send(old, WM_CAPTURECHANGED, 0, 0)
        return 1

    def _deferred(self, a):
        def run():
            yield from self.set_pos(a(1), a(3), a(4), a(5), a(6), a(7) & 0xFFFFFFFF)
            return a(0)
        return run()

    def _get_long(self, hwnd, index):
        win = self.window(hwnd)
        if not win:
            return 0
        if index == -16:
            return win.style
        if index == -20:
            return win.exstyle
        if index == -4:
            return win.proc
        if index == -6:
            return win.instance
        if index == -8:
            return win.parent or win.owner
        if index == -12:
            return win.menu
        if index >= 0:
            if index + 8 <= len(win.extra):
                return struct.unpack_from("<Q", win.extra, index)[0]
            if index + 4 <= len(win.extra):
                return struct.unpack_from("<I", win.extra, index)[0]
            return win.longs.get(index, 0)
        return win.longs.get(index, 0)

    def _set_long(self, hwnd, index, value, narrow):
        win = self.window(hwnd)
        if not win:
            return 0
        if narrow:
            value &= 0xFFFFFFFF
        old = self._get_long(hwnd, index)
        if index in (-16, -20):
            def run():
                style = self.alloc(8)
                self.write(style, struct.pack("<II", old & 0xFFFFFFFF, value & 0xFFFFFFFF))
                yield from self.send(win.hwnd, WM_STYLECHANGING, index & 0xFFFFFFFFFFFFFFFF, style)
                if index == -16:
                    win.style = value & 0xFFFFFFFF
                else:
                    win.exstyle = value & 0xFFFFFFFF
                yield from self.send(win.hwnd, WM_STYLECHANGED, index & 0xFFFFFFFFFFFFFFFF, style)
                return old
            return run()
        if index == -4:
            win.proc = value
        elif index == -6:
            win.instance = value
        elif index == -8:
            win.owner = value & 0xFFFFFFFF
        elif index == -12:
            win.menu = value
        elif index >= 0 and index + (4 if narrow else 8) <= len(win.extra):
            struct.pack_into("<I" if narrow else "<Q", win.extra, index, value)
        else:
            win.longs[index] = value
        return old
