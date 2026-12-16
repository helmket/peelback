# Real packed PE validation

Tested with Python 3 and Unicorn 2.1.4. Five packer families were sampled from
[dataset-packed-pe](https://github.com/packing-box/dataset-packed-pe/tree/45bf915f1b5c8b8d46c6becf2a0da79a948fb75b),
commit `45bf915f1b5c8b8d46c6becf2a0da79a948fb75b`. Original executables came
from the same commit. All samples were analyzed as data. The Petite 7-Zip
specimen was also launched under Wine to confirm that it runs outside the
emulator. No samples are checked into this repository.

| Family and packed sample | SHA-256 | Observed result |
| --- | --- | --- |
| ASPack `aspack_AccessEnum.exe` | `32f4d855b5005bf76a57973d3757ec88eb2443b158b0df40ecd540fc11791f34` | OEP RVA `0x7a98` and first 32 entry bytes match `AccessEnum.exe`. Report `partial` because the virtual `.adata` section remains unfilled. |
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
python3 -B unpack.py sample.exe -o /tmp/sample-unpacked --backend-timeout 20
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
