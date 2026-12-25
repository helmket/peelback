#!/usr/bin/env python3
"""Regenerate winapi-x86.json.gz from an i686 mingw-w64 toolchain and, optionally, Wine's 32-bit DLLs.

The import libraries give reliable argument counts. Wine adds names they leave out, such as the decorated
C++ exports of msvcrt, and the names behind ordinals. Only names and numbers are stored.

The table holds export names and stdcall argument counts. The x86 emulator needs the counts to balance
the stack, and the names to answer stubs that search export tables by hash.
"""

import argparse
import gzip
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

DLLS = """advapi32 bcrypt cabinet comctl32 comdlg32 crypt32 cryptui dbghelp dnsapi dwmapi gdi32 gdiplus imagehlp imm32
iphlpapi kernel32 mpr msimg32 msvcrt netapi32 ntdll ole32 oleacc oleaut32 oledlg opengl32 powrprof psapi rpcrt4
secur32 setupapi shell32 shlwapi urlmon user32 userenv uxtheme version winhttp wininet winmm wintrust ws2_32
wtsapi32 authz avicap32 avrt cfgmgr32 clusapi d2d1 d3d11 d3d9 dbgeng ddraw dhcpcsvc dinput8 dsound dwrite dxgi esent
evr faultrep fltlib hid icmp ksuser ktmw32 magnification mapi32 mf mfplat mfreadwrite mscms msi mswsock ncrypt newdev
ntdsapi odbc32 odbccp32 oledlg pdh propsys rasdlg rstrtmgr samlib sensapi sfc shcore shfolder slc snmpapi tapi32 tdh
usp10 virtdisk wer wevtapi winscard winspool winusb wlanapi wmvcore wsnmp32 xinput1_3 xinput1_4 xinput9_1_0
xmllite""".split()
WINE_ONLY = """activeds avifil32 credui lz32 msacm32 mscoree msimtf msvfw32 msvcp60 msvcp140 msvcr100 msvcr110 msvcr120
msvcr70 msvcr71 msvcr80 msvcr90 netutils ninput normaliz rasapi32 resutils riched20 riched32 rtutils srvcli traffic
ucrtbase vcruntime140 wkscli wldap32 wmi wsock32""".split()
# DLLs that programs often import by ordinal.
ORDINALS = "comctl32 oleaut32 shell32 shlwapi wldap32 ws2_32 wsock32".split()
EXTENSIONS = {"winspool": "winspool.drv"}
SYMBOL = re.compile(r"__imp__([A-Za-z_][\w$]*)(?:@(\d+))?$")


def exports(nm, library):
    found = {}
    for line in subprocess.run([nm, str(library)], capture_output=True, text=True, check=True).stdout.splitlines():
        match = SYMBOL.search(line)
        if match:
            found[match[1]] = int(match[2] or 0) // 4
    return found


def wine_exports(path):
    """Read {name: argument count} and {ordinal: name} from a DLL. A count comes from the first ret."""
    import capstone
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from unpack import PE
    data = path.read_bytes()
    pe = PE.parse(data)
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    rva, size = struct.unpack_from("<II", data, nt + 24 + 96)
    if not size:
        return {}, {}
    base = pe.file_offset(rva)
    first, functions, names, functions_rva, names_rva, ordinals_rva = struct.unpack_from("<IIIIII", data, base + 16)
    found, ordinals = {}, {}
    for index in range(names):
        name_rva = struct.unpack_from("<I", data, pe.file_offset(names_rva) + 4 * index)[0]
        start = pe.file_offset(name_rva)
        name = data[start:data.index(b"\0", start)].decode("latin1")
        slot = struct.unpack_from("<H", data, pe.file_offset(ordinals_rva) + 2 * index)[0]
        target = struct.unpack_from("<I", data, pe.file_offset(functions_rva) + 4 * slot)[0]
        ordinals[first + slot] = name
        count = 0
        code = None if rva <= target < rva + size else pe.file_offset(target)
        if code is not None:
            for instruction in engine.disasm(data[code:code + 4096], 0):
                if instruction.mnemonic == "ret":
                    count = int(instruction.op_str or "0", 0) // 4
                    break
        found[name] = min(count, 32)
    return found, ordinals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nm", help="i686-w64-mingw32-nm")
    parser.add_argument("libraries", type=Path, help="toolchain directory with libkernel32.a")
    parser.add_argument("--wine", type=Path, help="Wine's i386-windows directory")
    args = parser.parse_args()
    table = {}
    for name in DLLS + list(EXTENSIONS):
        library = args.libraries / f"lib{name}.a"
        if library.is_file():
            table[EXTENSIONS.get(name, name + ".dll")] = exports(args.nm, library)
    if args.wine:
        for name in DLLS + WINE_ONLY + list(EXTENSIONS):
            file = EXTENSIONS.get(name, name + ".dll")
            if not (args.wine / file).is_file():
                continue
            found, ordinals = wine_exports(args.wine / file)
            known = table.setdefault(file, {})
            for export, count in found.items():
                if not export.startswith(("__wine", "wine_")):
                    known.setdefault(export, count)
            if name in ORDINALS:
                table.setdefault("ordinals", {})[file] = {str(number): export for number, export in ordinals.items()}
    blob = json.dumps(table, separators=(",", ":"), sort_keys=True).encode()
    Path(__file__).with_name("winapi-x86.json.gz").write_bytes(gzip.compress(blob, 9, mtime=0))
    dlls = [exports for name, exports in table.items() if name != "ordinals"]
    print(f"{len(dlls)} DLLs, {sum(map(len, dlls))} exports")


if __name__ == "__main__":
    main()
