"""The processor of the emulated PC: what CPUID answers, how many there are and how fast their counter runs.

It is an Intel Pentium Gold G5400, because that one has no AVX. Unicorn cannot run AVX, and a program that finds the
instructions in CPUID uses them.
"""

import struct

PROCESSORS, ALL_PROCESSORS = 4, 0xF
CPU = {"brand": "Intel(R) Pentium(R) Gold G5400 CPU @ 3.70GHz", "vendor": "GenuineIntel", "mhz": 3700, "cores": 2,
       "threads": PROCESSORS, "identifier": "Intel64 Family 6 Model 158 Stepping 10", "id": "BFEBFBFF000906EA", "socket": "LGA1151"}
REVISION = 0x9E0A
CYCLES_PER_MS = 3_696_000
PROCESSOR_FEATURES = frozenset((2, 3, 6, 8, 9, 10, 11, 12, 13, 14, 15, 17, 20, 21, 22, 23, 28, 32, 36, 37, 38, 42, 60))
XCR0 = 3  # Windows enables x87 and SSE.
CPU_LEAVES = {  # A real one also has CLFLUSHOPT and XSAVEC, which Unicorn cannot run.
    0: (0x16, 0x756E6547, 0x6C65746E, 0x49656E69),
    1: (0x906EA, 0x00100800, 0x4FFAEBBF, 0xBFEBFBFF),
    2: (0x76036301, 0x00F0B5FF, 0, 0x00C30000),
    5: (0x40, 0x40, 3, 0x11142120),
    6: (0x27F5, 2, 9, 0),
    0xA: (0x07300404, 0, 0, 0x603),
    0x15: (2, 308, 0, 0),  # Coffee Lake's 24 MHz crystal isn't reported in ECX.
    0x16: (3700, 3700, 100, 0),
    0x80000000: (0x80000008, 0, 0, 0),
    0x80000001: (0, 0, 0x121, 0x2C100000),
    **{0x80000002 + index: struct.unpack_from("<4I", CPU["brand"].encode().ljust(48, b"\0"), index * 16) for index in range(3)},
    0x80000006: (0, 0, 0x01006040, 0),
    0x80000007: (0, 0, 0, 0x100),
    0x80000008: (0x3027, 0, 0, 0),
}
CPU_SUBLEAVES = {
    (4, 0): (0x1C004121, 0x01C0003F, 0x3F, 0),
    (4, 1): (0x1C004122, 0x01C0003F, 0x3F, 0),
    (4, 2): (0x1C004143, 0x00C0003F, 0x3FF, 0),
    (4, 3): (0x1C03C163, 0x01C0003F, 0x1FFF, 6),
    (7, 0): (0, 0x02146687, 0x40000000, 0x0C000000),
    (0xB, 0): (1, 2, 0x100, 0),
    (0xB, 1): (4, PROCESSORS, 0x201, 0),
    (0xD, 0): (0x1B, 0x240, 0x440, 0),
    (0xD, 1): (1, 0, 0, 0),
    (0xD, 3): (0x40, 0x3C0, 0, 0),
    (0xD, 4): (0x40, 0x400, 0, 0),
    (0xD, 8): (0x80, 0, 1, 0),
    (0x14, 0): (1, 0xF, 7, 0),
    (0x14, 1): (0x02490002, 0x003F3FFF, 0, 0),
}


def hook_cpu(guest):
    from unicorn import UC_HOOK_INSN
    from unicorn import x86_const as x86

    regs = ((x86.UC_X86_REG_EAX, x86.UC_X86_REG_EBX, x86.UC_X86_REG_ECX, x86.UC_X86_REG_EDX) if guest.PTR == 4 else
            (x86.UC_X86_REG_RAX, x86.UC_X86_REG_RBX, x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX))

    def cpuid(mu, _):
        leaf = mu.reg_read(regs[0]) & 0xFFFFFFFF
        subleaf = mu.reg_read(regs[2]) & 0xFFFFFFFF
        known = leaf if leaf <= 0x16 or 0x80000000 <= leaf <= 0x80000008 else 0x16  # Intel answers with its last leaf.
        values = CPU_LEAVES.get(known)
        if values is None:
            values = CPU_SUBLEAVES.get((known, subleaf), (0, 0, subleaf & 0xFF if leaf == 0xB else 0, 0))
        if 0x40000000 <= leaf <= 0x400000FF:
            guest._check(f"CPUID:{leaf:#x}")
        if leaf == 0x80000001 and guest.PTR == 8:
            values = values[:3] + (values[3] | 0x800,)  # syscall works in 64-bit code only.
        guest._cpu_cycles(100)
        for register, value in zip(regs, values):
            mu.reg_write(register, value)
        return 1

    def port(mu, *_):
        """IN and OUT fault in user mode. Programs ask the VMware backdoor port and expect that fault."""
        if guest.PTR == 4:
            guest.interrupt = 13
        else:
            guest.pending_exception = (0xC0000096, mu.reg_read(x86.UC_X86_REG_RIP), 0, 0, mu.reg_read(x86.UC_X86_REG_EFLAGS))
        mu.emu_stop()
        return 0

    guest.mu.hook_add(UC_HOOK_INSN, cpuid, None, 1, 0, x86.UC_X86_INS_CPUID)
    for instruction in (x86.UC_X86_INS_IN, x86.UC_X86_INS_OUT):
        guest.mu.hook_add(UC_HOOK_INSN, port, None, 1, 0, instruction)
