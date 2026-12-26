import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import unpack_unicorn  # noqa: E402

BASE = 0x140000000
STACK = 0x7000000


def _skip_without_unicorn(test):
    return unittest.skipIf(unpack_unicorn.unicorn_problem(), "unicorn package not installed")(test)


def _machine():
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(BASE, 0x10000)
    mu.mem_map(STACK, 0x10000)
    return mu


def _image_with_function(mu):
    """Map a PE header, one RUNTIME_FUNCTION and its UNWIND_INFO.

    The function is `push rbp; sub rsp, 0x20` (prolog size 5) with an exception handler.
    """
    header = bytearray(0x400)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x80)
    header[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<II", header, 0x80 + 24 + 112 + 24, 0x2000, 12)
    mu.mem_write(BASE, bytes(header))
    mu.mem_write(BASE + 0x2000, struct.pack("<III", 0x1000, 0x1100, 0x3000))
    info = bytes([1 | (1 << 3), 5, 2, 0])
    info += bytes([5, 0x02 | (3 << 4)])  # offset 5: UWOP_ALLOC_SMALL 0x20
    info += bytes([1, 0x00 | (5 << 4)])  # offset 1: UWOP_PUSH_NONVOL rbp
    info += struct.pack("<I", 0x1200) + b"DATA"
    mu.mem_write(BASE + 0x3000, info)


def _context(rip, rsp):
    ctx = {name: 0 for name in unpack_unicorn.unpack_x64seh.GP_NAMES}
    ctx.update(rip=rip, rsp=rsp, eflags=0x202, xmm=[0] * 16)
    return ctx


@_skip_without_unicorn
class GuestMemoryTests(unittest.TestCase):
    def test_a_made_up_length_never_reaches_the_emulator(self):
        from unicorn import Uc, UcError, UC_MODE_32, UC_MODE_64
        from unittest import mock
        for mode in (UC_MODE_32, UC_MODE_64):
            sizes = []
            read = Uc.mem_read

            def counted(mu, address, size, read=read, sizes=sizes):
                sizes.append(size)
                return read(mu, address, size)

            with mock.patch.object(Uc, "mem_read", counted):
                mu = unpack_unicorn.unpack_unicorn_ext.new_guest(mode)
                mu.mem_map(0x400000, 0x200000)
                mu.mem_map(0x600000, 0x100000)
                mu.mem_write(0x5FFFFF, b"ab")
                self.assertEqual(len(mu.mem_read(0x400000, 0x300000)), 0x300000)
                self.assertEqual(bytes(mu.mem_read(0x5FFFFF, 2)), b"ab")
                for size in (0x300001, 0x7FFFFFFF, 0xFFFFFFFE):
                    with self.assertRaises(UcError):
                        mu.mem_read(0x400000, size)
            self.assertEqual(sizes, [0x300000, 2])


class X64UnwindTests(unittest.TestCase):
    @_skip_without_unicorn
    def test_unwind_from_body_restores_caller_and_reports_handler(self):
        seh = unpack_unicorn.unpack_x64seh
        mu = _machine()
        _image_with_function(mu)
        sp = STACK + 0x8000
        mu.mem_write(sp + 0x20, struct.pack("<QQ", 0x1111, BASE + 0x1500))
        ctx = _context(BASE + 0x1010, sp)
        tables = seh.FunctionTables(mu, BASE, 0x10000)
        handler, data, frame, image_base, function_va = seh.unwind_frame(
            mu, tables, seh.UNW_FLAG_EHANDLER, ctx)
        self.assertEqual(handler, BASE + 0x1200)
        self.assertEqual(bytes(mu.mem_read(data, 4)), b"DATA")
        self.assertEqual((frame, image_base, function_va), (sp, BASE, BASE + 0x2000))
        self.assertEqual((ctx["rbp"], ctx["rip"], ctx["rsp"]), (0x1111, BASE + 0x1500, sp + 0x30))

    @_skip_without_unicorn
    def test_a_split_function_has_the_handler_of_the_end_of_its_chain(self):
        seh = unpack_unicorn.unpack_x64seh
        mu = _machine()
        _image_with_function(mu)
        chained = bytes([1 | (seh.UNW_FLAG_CHAININFO << 3), 0, 0, 0]) + struct.pack("<III", 0x1000, 0x1100, 0x3000)
        mu.mem_write(BASE + 0x3100, chained)
        mu.mem_write(BASE + 0x2000 + 12, struct.pack("<III", 0x1200, 0x1300, 0x3100))
        mu.mem_write(BASE + 0x80 + 24 + 112 + 28, struct.pack("<I", 24))
        sp = STACK + 0x8000
        mu.mem_write(sp + 0x20, struct.pack("<QQ", 0x1111, BASE + 0x1500))
        ctx = _context(BASE + 0x1201, sp)
        handler, data, _, _, function_va = seh.unwind_frame(
            mu, seh.FunctionTables(mu, BASE, 0x10000), seh.UNW_FLAG_EHANDLER, ctx)
        self.assertEqual((handler, bytes(mu.mem_read(data, 4))), (BASE + 0x1200, b"DATA"))
        self.assertEqual((function_va, ctx["rip"]), (BASE + 0x2000 + 12, BASE + 0x1500))

    @_skip_without_unicorn
    def test_unwind_inside_prolog_skips_unexecuted_codes(self):
        seh = unpack_unicorn.unpack_x64seh
        mu = _machine()
        _image_with_function(mu)
        sp = STACK + 0x8000
        mu.mem_write(sp, struct.pack("<QQ", 0x2222, BASE + 0x1600))
        ctx = _context(BASE + 0x1001, sp)
        tables = seh.FunctionTables(mu, BASE, 0x10000)
        seh.unwind_frame(mu, tables, seh.UNW_FLAG_EHANDLER, ctx)
        self.assertEqual((ctx["rbp"], ctx["rip"], ctx["rsp"]), (0x2222, BASE + 0x1600, sp + 0x10))

    @_skip_without_unicorn
    def test_leaf_function_without_table_entry_pops_return_address(self):
        seh = unpack_unicorn.unpack_x64seh
        mu = _machine()
        _image_with_function(mu)
        sp = STACK + 0x8000
        mu.mem_write(sp, struct.pack("<Q", BASE + 0x1700))
        ctx = _context(BASE + 0x1800, sp)
        handler, _data, _frame, _base, _function = seh.unwind_frame(
            mu, seh.FunctionTables(mu, BASE, 0x10000), seh.UNW_FLAG_EHANDLER, ctx)
        self.assertEqual(handler, 0)
        self.assertEqual((ctx["rip"], ctx["rsp"]), (BASE + 0x1700, sp + 8))

    @_skip_without_unicorn
    def test_lookup_reads_updated_entries_in_the_image_table(self):
        seh = unpack_unicorn.unpack_x64seh
        mu = _machine()
        _image_with_function(mu)
        second = BASE + 0x2000 + 12
        mu.mem_write(BASE + 0x80 + 24 + 112 + 28, struct.pack("<I", 24))
        mu.mem_write(second, struct.pack("<III", 0x1200, 0x1300, 0x3000))
        tables = seh.FunctionTables(mu, BASE, 0x10000)
        self.assertEqual(tables.lookup(BASE + 0x1200), (BASE, second))
        mu.mem_write(second, struct.pack("<III", 0x1400, 0x1500, 0x3000))
        self.assertEqual(tables.lookup(BASE + 0x1400), (BASE, second))
        self.assertIsNone(tables.lookup(BASE + 0x1200))

    @_skip_without_unicorn
    def test_restored_context_single_steps_when_the_handler_sets_trap_flag(self):
        from unicorn import UC_HOOK_INTR
        seh = unpack_unicorn.unpack_x64seh
        mu = _machine()
        mu.mem_write(BASE, b"\x90\x90")
        interrupts = []
        mu.hook_add(UC_HOOK_INTR, lambda _, number, _data: interrupts.append(number))
        ctx = _context(BASE, STACK + 0x8000)
        ctx["eflags"] |= 0x100
        seh.write_context(mu, ctx)
        mu.emu_start(BASE, BASE + 2, count=1)
        self.assertEqual(interrupts, [1])

    @_skip_without_unicorn
    def test_store_context_leaves_vector_tail_alone(self):
        seh = unpack_unicorn.unpack_x64seh
        mu = _machine()
        address = STACK + 0x100
        mu.mem_write(address, b"\xAA" * seh.CONTEXT_SIZE)
        seh.store_context(mu, address, _context(0x1234, 0x5678))
        raw = bytes(mu.mem_read(address, seh.CONTEXT_SIZE))
        self.assertEqual(raw[seh.CONTEXT_WRITTEN:], b"\xAA" * (seh.CONTEXT_SIZE - seh.CONTEXT_WRITTEN))
        self.assertEqual(seh.load_context(mu, address)["rip"], 0x1234)


class _FakeEnv:
    def __init__(self, mu):
        self.mu = mu
        self.tick = 1000
        self.log = []
        self.cursor = STACK + 0x1000
        self.defproc = 0x7FF900000100

    def scratch_alloc(self, size):
        block = self.cursor
        self.cursor += (size + 0xF) & ~0xF
        return block

    def api_address(self, dll, name):
        return self.defproc

    def api_name(self, va):
        return "DefWindowProcW" if va == self.defproc else None

    def _advance(self, tick):
        self.tick = tick


def _drive(result, guest):
    """Run a Win32UI result, answering guest window procedure calls with guest(args)."""
    if isinstance(result, int):
        return result, []
    calls = []
    try:
        request = next(result)
        while True:
            func, args = request
            calls.append((func, args[1]))
            request = result.send(guest(func, args))
    except StopIteration as stop:
        return stop.value or 0, calls


class Win32UITests(unittest.TestCase):
    def setUp(self):
        if unpack_unicorn.unicorn_problem():
            self.skipTest("unicorn package not installed")
        import unpack_win32ui
        self.ui_mod = unpack_win32ui
        self.mu = _machine()
        self.env = _FakeEnv(self.mu)
        self.ui = unpack_win32ui.Win32UI(self.env)
        self.proc = BASE + 0x5000

    def _args(self, *values):
        return lambda index: values[index] if index < len(values) else 0

    def _register(self, name):
        wclass = bytearray(0x50)
        struct.pack_into("<IIQ", wclass, 0, 0x50, 0, self.proc)
        name_va = STACK + 0x4000
        self.mu.mem_write(name_va, name.encode("utf-16le") + b"\x00\x00")
        struct.pack_into("<Q", wclass, 0x40, name_va)
        self.mu.mem_write(STACK + 0x3000, bytes(wclass))
        atom, _ = _drive(self.ui.handle("RegisterClassExW", self._args(STACK + 0x3000)), None)
        self.assertTrue(atom)
        return name_va

    def _create(self, name_va, style):
        answer = lambda func, args: 1  # noqa: E731
        return _drive(self.ui.handle("CreateWindowExW", self._args(
            0, name_va, 0, style, 100, 200, 300, 150, 0, 0, BASE, 0)), answer)

    def test_create_window_sends_creation_messages_and_tracks_rect(self):
        name_va = self._register("Nag")
        hwnd, calls = self._create(name_va, 0x10000000)
        messages = [msg for func, msg in calls if func == self.proc]
        ui = self.ui_mod
        for msg in (ui.WM_NCCREATE, ui.WM_CREATE, ui.WM_SIZE, ui.WM_MOVE):
            self.assertIn(msg, messages)
        self.assertLess(messages.index(ui.WM_NCCREATE), messages.index(ui.WM_CREATE))
        rect = STACK + 0x6000
        _drive(self.ui.handle("GetWindowRect", self._args(hwnd, rect)), None)
        self.assertEqual(struct.unpack("<iiii", bytes(self.mu.mem_read(rect, 16))), (100, 200, 400, 350))

    def test_visible_top_level_window_receives_simulated_click(self):
        name_va = self._register("Nag")
        hwnd, _ = self._create(name_va, 0x10000000)
        msg = STACK + 0x6000
        seen = []
        for _ in range(4000):
            got, _ = _drive(self.ui.handle("PeekMessageW", self._args(msg, 0, 0, 0, 1)), None)
            if got:
                target, message = struct.unpack("<QI", bytes(self.mu.mem_read(msg, 12)))
                seen.append((target, message))
                if message == self.ui_mod.WM_LBUTTONUP:
                    break
        self.assertIn((hwnd, self.ui_mod.WM_LBUTTONDOWN), seen)
        self.assertIn((hwnd, self.ui_mod.WM_LBUTTONUP), seen)


if __name__ == "__main__":
    unittest.main()
