# Real packed PE validation

## Comparison with the original programs

`tests/benchmark_packers.py` runs the unpacker with the worker's options and compares the program it would offer with the
executable the packed file was made from. A result counts as exact when the entry point is the same, every original import
and delay import is present and at least 95% of the code matches. In the exact results the code matches completely, except
for one NeoLite file (98.6%). All results come from a single pass.
The files come from [dataset-packed-pe](https://github.com/packing-box/dataset-packed-pe/tree/45bf915f1b5c8b8d46c6becf2a0da79a948fb75b).

The first set was used while the emulator was written. The second set was downloaded later: 12 other programs, picked at
random, with every packed version the dataset has of them. It exposed several faults, and the numbers show the state after
those were fixed. Neither column is a forecast for other packers.

| Packer | First set | Second set |
| --- | --- | --- |
| Alienyze | 5 of 5 | 11 of 12 |
| Amber | 1 of 1 | 5 of 6 |
| ASPack | 3 of 3 | 10 of 10 |
| BeRoEXEPacker | 4 of 4 | 12 of 12 |
| Enigma Virtual Box | 5 of 5 | 11 of 11 |
| Eronana Packer | 2 of 2 | 5 of 5 |
| eXPressor | 4 of 4 | 12 of 12 |
| FSG | 4 of 4 | 12 of 12 |
| JDPack | 3 of 3 | 9 of 9 |
| MEW | 4 of 4 | 10 of 10 |
| Molebox | 4 of 4 | 11 of 11 |
| MPRESS | 4 of 4 | 12 of 12 |
| NeoLite | 1 of 1 | 10 of 10 |
| NSPack | 4 of 4 | 11 of 11 |
| Packman | 4 of 4 | 11 of 11 |
| PECompact | 4 of 4 | 12 of 12 |
| Petite | 2 of 2 | 6 of 6 |
| RLPack | 4 of 4 | 12 of 12 |
| tElock | 1 of 1 | 1 of 1 |
| Themida | 5 of 5 | 12 of 12 |
| UPX | 4 of 4 | 12 of 12 |
| WinUpack | 3 of 3 | 11 of 11 |
| Yoda's Crypter | 4 of 4 | 12 of 12 |
| Yoda's Protector | 4 of 4 | 11 of 11 |
| Total | 83 of 83 | 241 of 243 |

The two files that are not exact are damaged. `alienyze_shmnview.exe` lost its import table when it was packed, so only its
code and entry point come back. The decoder of `amber_PsService.exe` uses one register as both address and key, and
produces garbage on a real processor too.

Resources come back unchanged except where the packer itself throws them away. MEW drops the version information and the
manifest, and a few packers keep fewer icon sizes. The directories for relocations, thread-local storage and delay imports
are put back when their tables are still in the file. Themida's own virtual machine code stays in the file.

Download the packed files and their originals into one folder as `<packer>_<name>.exe` and `<name>-original.exe`, then run:

```sh
python3 -B tests/benchmark_packers.py SAMPLES_DIR --timeout 25 --jobs 8
```

## Ordinary programs

Programs that are not packed go through the emulator too, for at most 15 seconds each. Two sets were checked:

- 210 programs from Wine, 64-bit and 32-bit
- 57 programs from other places: Visual C++ (dynamic and static runtime), Go, .NET hosts, Python launchers, installers
  and the unpacked originals above

The median took 0.3 seconds and the slowest 17 seconds. None of them is reported as packed or as a loader. The import
lists of `winedbg.exe` and both builds of `inject_dll.exe` are still pointed out, because these programs do start code in
other processes. The code-page tables in `System.Text.Encoding.CodePages.dll` look like encrypted data and are recognized
by their index, which was checked with .NET 8.0.31 and 10.0.13.

## .NET and PyInstaller builds

With .NET SDK 10.0.402, a framework-dependent `win-x64` app reports a native .NET apphost and a separate managed assembly.
Publishing with `PublishReadyToRun=true` reports ReadyToRun on the assembly. A framework-dependent single-file publish
contained three members. A self-contained publish with `EnableCompressionInSingleFile=true` contained 175 members.
All 178 extracted files matched their build inputs byte for byte. A separate assembly yielded identical library bytes
from both Costura-style resources, five resources storing a PE in different forms, and a Base64 user string.

The CArchive reader extracted 55 members from a PyInstaller 6.22.3 macOS one-file build and eight from its one-folder
build. Both contained the same compiled entry script. The Python library was packaged only in the one-file CArchive.
A PyInstaller 5.13.2 build with legacy PYZ encryption reported an encrypted PYZ.

## PyArmor

`tests/rebuild_pyarmor_samples.py` protects six small scripts with the official PyArmor trial and compares each function
that Peelback opens with what the same Python compiles from the source. It compares the instructions, the values they use,
where they jump and what catches their exceptions. Names of local variables and line numbers are lost, so they are not
compared. An instruction that does nothing (`NOP`) is left out.

| PyArmor | Python | Options | Functions that match |
| --- | --- | --- | --- |
| 9.3.2 | 3.11.18 | 12 | 21 of 21 with each option |
| 9.3.2 | 3.12.3 | 12 | 18 of 18 with each option |
| 9.3.2 | 3.13.18 | 12 | 18 of 18 with each option |
| 8.5.12 | 3.11.18 | 12 | 21 of 21 with each option |
| 8.5.12 | 3.12.3 | 12 | 18 of 18 with each option |

The options are the defaults, `--obf-code 0`, `--obf-module 0`, `--no-wrap`, `--assert-call`, `--assert-import`, `--private`,
`--restrict`, `--enable jit`, `-e` with a date, `--outer`, and `--obf-code 0 --no-wrap --assert-call` together. A script for
Windows (`--platform windows.x86_64`), one with `--enable themida` and a PyInstaller bundle made with `--pack onefile` opened,
too. The archive of that bundle was put behind a small Windows program first, because Peelback does not open Linux PyInstaller
programs.

Not tried: `--mix-str`, `--obf-code 2`, `--enable bcc` and `--enable rft`, which the trial does not allow, other PyArmor
versions, and Python 3.8 to 3.10 and 3.14. The code covers `--mix-str` and Python 3.8 to 3.14, so results there are unproven.
Older ways to protect (PyArmor 7 and before) are recognized but not opened.

## Entry point checks on individual files

Tested with Python 3 and Unicorn 2.1.4. Five packer families were sampled from
[dataset-packed-pe](https://github.com/packing-box/dataset-packed-pe/tree/45bf915f1b5c8b8d46c6becf2a0da79a948fb75b),
commit `45bf915f1b5c8b8d46c6becf2a0da79a948fb75b`. Original executables came
from the same commit. All samples were analyzed as data. The Petite 7-Zip
specimen was also launched under Wine to confirm that it runs outside the
emulator. No samples are checked into this repository.

| Family and packed sample | SHA-256 | Observed result |
| --- | --- | --- |
| ASPack `aspack_AccessEnum.exe` | `32f4d855b5005bf76a57973d3757ec88eb2443b158b0df40ecd540fc11791f34` | OEP RVA `0x7a98` and first 32 entry bytes match `AccessEnum.exe`. The virtual `.adata` section belongs to the packer and stays empty. |
| MPRESS `mpress_AccessEnum.exe` | `cfbc9e21c22a2a7dd1c32b878c27ab6717d80f18194ff8fa6566f1365b17b2d0` | OEP RVA `0x7a98` and first 32 entry bytes match `AccessEnum.exe`. |
| MPRESS `mpress_Autologon.exe` | `db68f669ab20ff07703a7f48a9ac15faf24f3d37991d842b14caf05a98740cce` | OEP RVA `0x3980` and first 32 entry bytes match `Autologon.exe`. |
| PECompact `pecompact_AccessEnum.exe` | `0f3dcd7de819326ce46f25988fe6e74850bf527a265a3cf26d96652fff9c1de0` | Automatic emulation dispatches the packer SEH handler. OEP RVA `0x7a98` and first 32 entry bytes match `AccessEnum.exe`. |
| PECompact `pecompact_Autologon.exe` | `4354fd329995dbfe1a2a2381eda9d459215a505253d6f763a8d9c750a1578ed7` | OEP RVA `0x3980` and first 32 entry bytes match `Autologon.exe`. |
| Petite `petite_AccessEnum.exe` | `e57db6fded2a4ff64039fb40ed6449e7514938527f3b3597052a0784215b3882` | The stub restores the header to read-only protection and deliberately faults on a header write. The emulated SEH chain handles that fault and the single-step handler that follows. OEP RVA `0x7a98` and first 32 entry bytes match `AccessEnum.exe`. |
| Petite `petite_7z.exe` | `b2179e39f4a9201a0cf56d8695da19226cab1c433b8fd2bfe40b5a58295a75a2` | Same fault sequence, which Wine traces confirm on a real loader. OEP RVA `0xebc5` and first 32 entry bytes match `7z.exe`. |
| WinUpack `winupack_ADExplorer.exe` | `d9bc272d96ec01fb02f07c6bbf176e82c9675ed617a5aac268dfbdc89697443f` | Compact PE loads and restores OEP RVA `0x149ec`; first 32 entry bytes match `ADExplorer.exe`. WinUpack is the UPack GUI variant. |
| WinUpack `winupack_Cacheset.exe` | `4838bd59b1d771c814216d7b7032634251f02ff4ffcc5105d1feca44e78ca676` | Exact `SizeOfHeaders` mapping avoids a corrupt back reference. OEP RVA `0x24a2` and first 32 entry bytes match `Cacheset.exe`. |
| WinUpack `winupack_Autologon.exe` | `e3bfcb52a9c63e594af9277faa2d835da801357c1a82422fb6ebe1e802f81463` | Header-resident import names now bind correctly. OEP RVA `0x3980` and first 32 entry bytes match `Autologon.exe`. |

For Enigma Protector, the input is the official 64-bit demo's
`The Enigma Protector/test64.exe` (SHA-256
`6202bbba937390618feb14446ee720bfc48534bb8694776f5b00908ccae3dde1`).
It was packed with the demo's `enigma64.exe` and its bundled
`Examples/ProtectedStrings/VC/test.enigma` project. The resulting
`test64-protected.exe` has SHA-256
`77487241fdca6652e44f8d91191a6c6a3d460492027591bd2e7c294fb6a69cc8`.
The detector identifies an Enigma Protector entry marker. The loader is
written in Free Pascal and leans on x64 table-based exception handling, so the
sandbox implements `RtlUnwindEx`, `RtlVirtualUnwind` and `RaiseException` and
walks `.pdata` to call frame handlers. The demo build also opens a nag window
and waits until someone clicks it. The sandbox keeps a small window manager for
this: it creates the window, runs its window procedure and timers, and posts a
mouse click after the window has been visible for 1.5 seconds of emulated time.
After the click, the loader probes some folders and its module list, restores
the original sections, calls the original TLS callback at RVA `0x2b00` and
jumps to the original entry at RVA `0x2b90`. In the recovered image, `.text`,
`.data` and `.rdata` match the original byte for byte. The report says
`partial` because Enigma never restores the original `.pdata`; the protected
file's exception directory points into the loader instead. The reference trace
came from a headless Wine run of the same file with a scripted click on the
nag window. The official demo installer was downloaded from
[The Enigma Protector vendor](https://enigmaprotector.com/en/downloads.html).

The corpus's `enigmavb_AccessEnum.exe` is Enigma Virtual Box. It is a different
product and is not counted as Enigma Protector validation. Its SHA-256 is
`073f98b565c5be852c5c6cc9e295e8a915a2003fea76258d42f9ddb93b56bbfe`.

To reproduce a run after downloading a sample:

```sh
PEELBACK_UNSAFE_HOST_CLI=1 python3 -B unpack.py sample.exe -o /tmp/sample-unpacked --backend-timeout 20
```

Place the packed files and their paired originals under the filenames in
`tests/validate_real_samples.py`, then run the complete entry check:

```sh
python3 -B tests/validate_real_samples.py /path/to/samples /tmp/real-validation
```

The validator checks both files' SHA-256 digests, the reported and rebuilt OEP
RVA, and 32 recovered entry bytes. It exits unsuccessfully while listed real
pairs remain unresolved. The current result is `11/11 real pairs validated`.

These are OEP and entry-byte checks, not byte-for-byte equality or runtime
validation of rebuilt executables. Each of the six families has at least one
real specimen with verified entry recovery. One Enigma Protector demo build is
a narrow sample: other Enigma versions and option sets (virtual machine, HWID
locks, registration checks) are untested.
