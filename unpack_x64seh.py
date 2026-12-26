"""x64 Windows exception dispatch and unwinding for the Unicorn backend.

The functions here follow the documented x64 unwind data format: RUNTIME_FUNCTION
tables, UNWIND_INFO codes, chained unwind information and language-specific
handlers. They operate on a Unicorn instance and plain dictionaries holding a
thread context, so the sandbox can implement RtlVirtualUnwind, RtlUnwindEx and
frame-based exception dispatch without real Windows code.
"""

import struct


GP_NAMES = (
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)

CONTEXT_SIZE = 0x4D0
DISPATCHER_CONTEXT_SIZE = 0x50
EXCEPTION_RECORD_SIZE = 0x98
CONTEXT_ALL = 0x0010001F

UNW_FLAG_EHANDLER = 1
UNW_FLAG_UHANDLER = 2
UNW_FLAG_CHAININFO = 4

EXCEPTION_NONCONTINUABLE = 0x01
EXCEPTION_UNWINDING = 0x02
EXCEPTION_EXIT_UNWIND = 0x04
EXCEPTION_TARGET_UNWIND = 0x20
EXCEPTION_COLLIDED_UNWIND = 0x40

STATUS_UNWIND = 0xC0000027
EXCEPTION_EXECUTE_HANDLER = 1
MAX_SCOPES = 4096

_UC_GP = None


def _uc_regs():
    global _UC_GP
    if _UC_GP is None:
        from unicorn import x86_const as c
        _UC_GP = {
            "gp": tuple(getattr(c, "UC_X86_REG_" + name.upper()) for name in GP_NAMES),
            "rip": c.UC_X86_REG_RIP,
            "eflags": c.UC_X86_REG_EFLAGS,
            "xmm": tuple(getattr(c, f"UC_X86_REG_XMM{i}") for i in range(16)),
            "mxcsr": getattr(c, "UC_X86_REG_MXCSR", None),
            "x87_control": (c.UC_X86_REG_FPCW, c.UC_X86_REG_FPSW, c.UC_X86_REG_FPTAG),
            "x87": tuple(getattr(c, f"UC_X86_REG_FP{i}") for i in range(8)),
        }
    return _UC_GP


# Flag in ContextFlags, and the bytes that it stands for: control, integer, segments, floating point, debug registers.
CONTEXT_PARTS = ((1, 0x38, 0x3A), (1, 0x42, 0x48), (1, 0x98, 0xA0), (1, 0xF8, 0x100), (2, 0x78, 0x98), (2, 0xA0, 0xF8),
                 (4, 0x3A, 0x42), (8, 0x34, 0x38), (8, 0x100, 0x300), (0x10, 0x48, 0x78))


def read_context(mu):
    """Capture the live Unicorn register state as a context dictionary."""
    regs = _uc_regs()
    ctx = {name: mu.reg_read(reg) for name, reg in zip(GP_NAMES, regs["gp"])}
    ctx["rip"] = mu.reg_read(regs["rip"])
    ctx["eflags"] = mu.reg_read(regs["eflags"]) & 0xFFFFFFFF
    ctx["xmm"] = [mu.reg_read(reg) for reg in regs["xmm"]]
    ctx["mxcsr"] = mu.reg_read(regs["mxcsr"]) if regs["mxcsr"] is not None else 0x1F80
    ctx["x87_control"] = tuple(mu.reg_read(reg) for reg in regs["x87_control"])
    ctx["x87"] = tuple(mu.reg_read(reg) for reg in regs["x87"])
    return ctx


def write_context(mu, ctx):
    """Load a context dictionary into Unicorn registers."""
    regs = _uc_regs()
    for name, reg in zip(GP_NAMES, regs["gp"]):
        mu.reg_write(reg, ctx[name] & 0xFFFFFFFFFFFFFFFF)
    mu.reg_write(regs["eflags"], ctx.get("eflags", 0x202))
    for reg, value in zip(regs["xmm"], ctx.get("xmm", ())):
        mu.reg_write(reg, value)
    if regs["mxcsr"] is not None and "mxcsr" in ctx:
        mu.reg_write(regs["mxcsr"], ctx["mxcsr"] & 0xFFFF)
    for reg, value in zip(regs["x87"], ctx.get("x87", ())):
        mu.reg_write(reg, value)
    for reg, value in zip(regs["x87_control"], ctx.get("x87_control", ())):
        mu.reg_write(reg, value)
    mu.reg_write(regs["rip"], ctx["rip"])


def copy_context(ctx):
    out = dict(ctx)
    out["xmm"] = list(ctx.get("xmm", [0] * 16))
    return out


def context_to_bytes(ctx):
    """Serialize a context dictionary as a Windows x64 CONTEXT structure."""
    out = bytearray(CONTEXT_SIZE)
    struct.pack_into("<II", out, 0x30, CONTEXT_ALL, ctx.get("mxcsr", 0x1F80) & 0xFFFFFFFF)
    struct.pack_into("<HHHHHHI", out, 0x38, 0x33, 0x2B, 0x2B, 0x53, 0x2B, 0x2B,
                     ctx.get("eflags", 0x202) & 0xFFFFFFFF)
    out[0x48:0x78] = ctx.get("debug", bytes(0x30))
    for index, name in enumerate(GP_NAMES):
        struct.pack_into("<Q", out, 0x78 + index * 8, ctx[name] & 0xFFFFFFFFFFFFFFFF)
    struct.pack_into("<Q", out, 0xF8, ctx["rip"] & 0xFFFFFFFFFFFFFFFF)
    # FltSave (XMM_SAVE_AREA32) starts at 0x100; MxCsr at +0x18, Xmm0 at +0xA0.
    control, status, tag = ctx.get("x87_control", (0x027F, 0, 0xFFFF))
    used = sum(1 << i for i in range(8) if tag >> (2 * i) & 3 != 3)
    struct.pack_into("<HHB", out, 0x100, control, status, used)
    top = status >> 11 & 7
    for index, _ in enumerate(ctx.get("x87", ())):
        struct.pack_into("<QH", out, 0x120 + index * 16, *ctx["x87"][(top + index) & 7])
    struct.pack_into("<I", out, 0x118, ctx.get("mxcsr", 0x1F80) & 0xFFFFFFFF)
    struct.pack_into("<I", out, 0x11C, 0xFFFF)
    for index, value in enumerate(ctx.get("xmm", ())):
        value &= (1 << 128) - 1
        struct.pack_into("<QQ", out, 0x1A0 + index * 16, value & 0xFFFFFFFFFFFFFFFF, value >> 64)
    return bytes(out)


CONTEXT_WRITTEN = 0x300  # header, integer registers and FltSave; Windows leaves the vector tail alone


def store_context(mu, address, ctx):
    """Write ctx into a guest CONTEXT without touching bytes Windows does not write.

    Callers such as the Delphi runtime pass CONTEXT buffers that are smaller than
    the full 0x4D0-byte structure, so the trailing vector area must stay intact.
    """
    current = bytearray(mu.mem_read(address, CONTEXT_WRITTEN))
    fresh = context_to_bytes(ctx)
    current[0x30:CONTEXT_WRITTEN] = fresh[0x30:CONTEXT_WRITTEN]
    mu.mem_write(address, bytes(current))


def load_context(mu, address):
    return context_from_bytes(bytes(mu.mem_read(address, CONTEXT_WRITTEN)) + bytes(CONTEXT_SIZE - CONTEXT_WRITTEN))


def context_from_bytes(raw):
    ctx = {name: struct.unpack_from("<Q", raw, 0x78 + index * 8)[0] for index, name in enumerate(GP_NAMES)}
    ctx["rip"] = struct.unpack_from("<Q", raw, 0xF8)[0]
    ctx["eflags"] = struct.unpack_from("<I", raw, 0x44)[0]
    ctx["mxcsr"] = struct.unpack_from("<I", raw, 0x34)[0]
    ctx["debug"] = bytes(raw[0x48:0x78])
    control, status, used = struct.unpack_from("<HHB", raw, 0x100)
    slots = [struct.unpack_from("<QH", raw, 0x120 + index * 16) for index in range(8)]
    top = status >> 11 & 7
    ctx["x87"] = tuple(slots[-top:] + slots[:-top] if top else slots)
    tag = 0
    for index, (mantissa, exponent) in enumerate(ctx["x87"]):
        exponent &= 0x7FFF
        kind = 1 if not mantissa and not exponent else 0 if 0 < exponent < 0x7FFF and mantissa >> 63 else 2
        tag |= (kind if used & (1 << index) else 3) << (2 * index)
    ctx["x87_control"] = control, status, tag
    xmm = []
    for index in range(16):
        low, high = struct.unpack_from("<QQ", raw, 0x1A0 + index * 16)
        xmm.append(low | (high << 64))
    ctx["xmm"] = xmm
    return ctx


def read_u64(mu, address):
    return struct.unpack("<Q", bytes(mu.mem_read(address, 8)))[0]


class FunctionTables:
    """RUNTIME_FUNCTION lookup over the main image and RtlAddFunctionTable tables."""

    def __init__(self, mu, image_base, image_size):
        self.mu = mu
        self.image_base = image_base
        self.image_size = image_size
        self.dynamic = []

    def _image_table(self):
        mu = self.mu
        nt_off = struct.unpack("<I", bytes(mu.mem_read(self.image_base + 0x3C, 4)))[0]
        rva, size = struct.unpack("<II", bytes(mu.mem_read(self.image_base + nt_off + 24 + 112 + 24, 8)))
        if not rva or size < 12 or rva + size > self.image_size:
            return None
        return self.image_base + rva, size // 12

    def _search(self, table_va, count, rel_pc):
        low, high = 0, count - 1
        while low <= high:
            mid = (low + high) // 2
            entry = table_va + mid * 12
            begin, end = struct.unpack("<II", self.mu.mem_read(entry, 8))
            if rel_pc < begin:
                high = mid - 1
            elif rel_pc >= end:
                low = mid + 1
            else:
                return entry
        return None

    def add(self, table_va, count, base):
        self.dynamic.append((table_va, count, base))

    def remove(self, table_va):
        before = len(self.dynamic)
        self.dynamic = [entry for entry in self.dynamic if entry[0] != table_va]
        return len(self.dynamic) < before

    def lookup(self, pc):
        """Return (image_base, runtime_function_va) for a program counter, or None."""
        if self.image_base <= pc < self.image_base + self.image_size:
            found = self._image_table()
            if found:
                entry = self._search(*found, pc - self.image_base)
                if entry is not None:
                    return self.image_base, entry
        for table_va, count, base in self.dynamic:
            if pc < base or count <= 0 or count > 0x100000:
                continue
            try:
                entry = self._search(table_va, count, pc - base)
            except Exception:
                continue
            if entry is not None:
                return base, entry
        return None


def virtual_unwind(mu, handler_type, image_base, pc, function_va, ctx):
    """Unwind one frame in place. Return (handler_va, handler_data_va, establisher_frame)."""
    begin, _end, unwind_rva = struct.unpack("<III", bytes(mu.mem_read(function_va, 12)))
    # An odd UnwindData RVA means the entry shares another function's unwind info.
    if unwind_rva & 1:
        begin, _end, unwind_rva = struct.unpack("<III", bytes(mu.mem_read(image_base + (unwind_rva & ~1), 12)))
    prolog_offset = pc - image_base - begin
    handler = 0
    handler_data = 0
    frame = None
    machine_frame = False
    primary = True
    for _depth in range(32):
        info_va = image_base + unwind_rva
        head = bytes(mu.mem_read(info_va, 4))
        flags = head[0] >> 3
        prolog_size = head[1]
        count = head[2]
        frame_reg = head[3] & 0x0F
        frame_offset = head[3] >> 4
        codes = bytes(mu.mem_read(info_va + 4, count * 2)) if count else b""

        if primary:
            frame = ctx["rsp"]
            if frame_reg:
                past_fpreg = True
                index = 0
                while index < count:
                    op = codes[index * 2 + 1] & 0x0F
                    if op == 3 and prolog_offset < codes[index * 2]:
                        past_fpreg = False
                    index += _code_slots(codes, index)
                if past_fpreg:
                    frame = ctx[GP_NAMES[frame_reg]] - frame_offset * 16

        index = 0
        while index < count:
            code_offset = codes[index * 2]
            op = codes[index * 2 + 1] & 0x0F
            info = codes[index * 2 + 1] >> 4
            slots = _code_slots(codes, index)
            if primary and prolog_offset < code_offset:
                index += slots
                continue
            if op == 0:  # UWOP_PUSH_NONVOL
                ctx[GP_NAMES[info]] = read_u64(mu, ctx["rsp"])
                ctx["rsp"] += 8
            elif op == 1:  # UWOP_ALLOC_LARGE
                if info == 0:
                    ctx["rsp"] += struct.unpack_from("<H", codes, (index + 1) * 2)[0] * 8
                else:
                    ctx["rsp"] += struct.unpack_from("<I", codes, (index + 1) * 2)[0]
            elif op == 2:  # UWOP_ALLOC_SMALL
                ctx["rsp"] += info * 8 + 8
            elif op == 3:  # UWOP_SET_FPREG
                ctx["rsp"] = frame
            elif op == 4:  # UWOP_SAVE_NONVOL
                offset = struct.unpack_from("<H", codes, (index + 1) * 2)[0] * 8
                ctx[GP_NAMES[info]] = read_u64(mu, frame + offset)
            elif op == 5:  # UWOP_SAVE_NONVOL_FAR
                offset = struct.unpack_from("<I", codes, (index + 1) * 2)[0]
                ctx[GP_NAMES[info]] = read_u64(mu, frame + offset)
            elif op in (8, 9):  # UWOP_SAVE_XMM128 / UWOP_SAVE_XMM128_FAR
                if op == 8:
                    offset = struct.unpack_from("<H", codes, (index + 1) * 2)[0] * 16
                else:
                    offset = struct.unpack_from("<I", codes, (index + 1) * 2)[0]
                low, high = struct.unpack("<QQ", bytes(mu.mem_read(frame + offset, 16)))
                ctx["xmm"][info] = low | (high << 64)
            elif op == 10:  # UWOP_PUSH_MACHFRAME
                if info:
                    ctx["rsp"] += 8
                ctx["rip"] = read_u64(mu, ctx["rsp"])
                ctx["eflags"] = read_u64(mu, ctx["rsp"] + 0x10) & 0xFFFFFFFF
                ctx["rsp"] = read_u64(mu, ctx["rsp"] + 0x18)
                machine_frame = True
            index += slots

        aligned = count + (count & 1)
        tail_va = info_va + 4 + aligned * 2
        # A split function has its handler at the end of the chain, which is past every prolog.
        if not flags & UNW_FLAG_CHAININFO and flags & handler_type and (not primary or prolog_offset >= prolog_size):
            handler_rva = struct.unpack("<I", bytes(mu.mem_read(tail_va, 4)))[0]
            if handler_rva:
                handler = image_base + handler_rva
                handler_data = tail_va + 4
        if not flags & UNW_FLAG_CHAININFO:
            break
        _b, _e, unwind_rva = struct.unpack("<III", bytes(mu.mem_read(tail_va, 12)))
        primary = False

    if not machine_frame:
        ctx["rip"] = read_u64(mu, ctx["rsp"])
        ctx["rsp"] += 8
    return handler, handler_data, frame


def _code_slots(codes, index):
    op = codes[index * 2 + 1] & 0x0F
    info = codes[index * 2 + 1] >> 4
    if op == 1:
        return 2 if info == 0 else 3
    if op in (4, 8):
        return 2
    if op in (5, 9):
        return 3
    if op == 6:  # UWOP_EPILOG (version 2), carries no unwind action
        return 1
    return 1


def unwind_frame(mu, tables, handler_type, ctx):
    """Unwind ctx to its caller. Return (handler, handler_data, frame, image_base, function_va)."""
    pc = ctx["rip"]
    found = tables.lookup(pc)
    if found is None:
        frame = ctx["rsp"]
        ctx["rip"] = read_u64(mu, ctx["rsp"])
        ctx["rsp"] += 8
        return 0, 0, frame, 0, 0
    image_base, function_va = found
    handler, data, frame = virtual_unwind(mu, handler_type, image_base, pc, function_va, ctx)
    return handler, data, frame, image_base, function_va


def scope_handler(mu, record_va, frame, dispatcher_va):
    """__C_specific_handler: ask the filters of the __try blocks around a fault, or run their __finally blocks.

    Yields the calls to make, as (function, arguments). The result is a disposition or, for a block that takes the
    exception, an unwind event for the emulator.
    """
    code, flags = struct.unpack("<II", mu.mem_read(record_va, 8))
    pc, image, _, _, target_ip, context_va, _, table, history, index = struct.unpack("<9QI", mu.mem_read(dispatcher_va, 76))
    count = min(struct.unpack("<I", mu.mem_read(table, 4))[0], MAX_SCOPES)
    scopes = list(struct.iter_unpack("<4I", mu.mem_read(table + 4, 16 * count)))
    for index, (begin, end, handler, target) in list(enumerate(scopes))[index:]:
        if not begin <= pc - image < end:
            continue
        if flags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND):
            if not target:
                mu.mem_write(dispatcher_va + 0x48, struct.pack("<I", index + 1))  # It runs once, even if it faults.
                yield image + handler, [1, frame]
            elif flags & EXCEPTION_TARGET_UNWIND and target_ip == image + target:
                break
        elif target:
            answer = EXCEPTION_EXECUTE_HANDLER
            if handler != EXCEPTION_EXECUTE_HANDLER:
                pointers = dispatcher_va - 16
                mu.mem_write(pointers, struct.pack("<QQ", record_va, context_va))
                answer = (yield image + handler, [pointers, frame]) & 0xFFFFFFFF
            if answer >> 31:
                return 0
            if answer:
                return "unwind", frame, image + target, record_va, code, context_va, history
    return 1


def pack_dispatcher_context(control_pc, image_base, function_va, frame, target_ip,
                            context_va, handler, handler_data, history=0, scope_index=0):
    return struct.pack("<QQQQQQQQQII", control_pc, image_base, function_va, frame, target_ip,
                       context_va, handler, handler_data, history, scope_index, 0)


def pack_exception_record(code, flags, address, params=(), nested=0):
    out = bytearray(EXCEPTION_RECORD_SIZE)
    params = list(params)[:15]
    struct.pack_into("<IIQQI", out, 0, code & 0xFFFFFFFF, flags & 0xFFFFFFFF, nested, address, len(params))
    for index, value in enumerate(params):
        struct.pack_into("<Q", out, 0x20 + index * 8, value & 0xFFFFFFFFFFFFFFFF)
    return bytes(out)
