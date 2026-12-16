# Peelback

Command-line tools for extracting archive layers and analyzing Windows executables on Windows and macOS. The core uses Python 3.9 or newer and its standard library.

Open [Peelback Review](review/index.html) in a browser to check an output folder, compare files, or read saved network logs locally. The [review guide](review/README.md) describes folder selection, scoring and saved sessions.

For a mapped PE captured from a live process, `tools/normalize_mapped_pe.py` compacts raw section offsets, aligns headers to 512 bytes, derives the IAT directory from the current import descriptors, and recomputes the PE checksum. It preserves section bytes, RVAs, the image base, entry point, and exports. Run `python3 tools/normalize_mapped_pe.py capture.dll analysis.dll --report layout.json`. The result is for static analysis. This step does not resolve missing imports, undo virtualized code, or verify loading under Windows.

## Run

Use `peelback.py` or the original `unpack.py` entry point. Both accept the same arguments. Run `python3 peelback.py --version` to check the release. For the optional Unicorn and YARA integrations, install the pinned packages in your Python environment.

```sh
python3 -m pip install -r requirements.txt
python3 peelback.py --check-deps
```

On Windows, use `py -3` in place of `python3`. The check prints the expected and installed versions and exits with code 1 if a package is missing, fails to import or has a different version. External executables have separate installation instructions below.

Windows PowerShell

```powershell
py -3 .\peelback.py .\sample.zip -o .\recovery\archive
py -3 .\peelback.py --verify .\recovery\archive
py -3 .\peelback.py .\sample.exe -o .\recovery\pe
```

macOS Terminal

```sh
python3 peelback.py sample.zip -o recovery/archive
python3 peelback.py --verify recovery/archive
python3 peelback.py sample.exe -o recovery/pe
python3 peelback.py sample.exe --yara rules/ -o recovery/yara
python3 peelback.py sample.exe --recursive -o recovery/deep
python3 peelback.py --diff recovery/old recovery/new -o recovery/diff
```

Each analysis writes `report.json` and `summary.md` into a new directory. Pass a directory for batch mode or add `--recursive` to inspect carved child PEs.

## Compare files and replay runs

```sh
python3 peelback.py --diff-bytes old.bin new.bin -o recovery/bytes
python3 peelback.py --replay recovery/archive sample.zip -o recovery/repeat
python3 peelback.py --replay recovery/bytes --diff-bytes old.bin new.bin -o recovery/bytes-repeat
```

Both comparison modes produce `diff.json` and `diff.md`. Use `--diff` for analysis reports. Use `--diff-bytes` for raw files. It compares matching offsets in 1 MiB blocks, counts extra trailing bytes separately and reports the first and last differing offsets, including any trailing bytes.

Every run includes a `session.json` manifest with input identities, a command template, effective options, software versions and source hashes. The accompanying `scripts.zip` contains the Python CLI, built-in rules and pinned requirements. Generated annotation scripts stay alongside each PE report. The integrity index covers all of them.

Pass the previous folder or its manifest to `--replay` along with the same input names and contents and a fresh destination. Repeat any explicit tool, rule, dump and password file paths. The manifest omits the password, its hash and its path. Replay checks the input hashes, the local source files and explicit file dependencies. It warns on runtime version differences. Replay uses the installed program and never runs archived scripts. External tool directories, system libraries and tools found automatically can differ between machines. For consistent results, use the same environment and explicit file paths.

## Integrity and format support

### Executable compression and application bundles

| Input | CLI | Local browser |
| --- | --- | --- |
| Stock UPX | Decompresses with the installed UPX program. Use `--upx` if it is outside PATH. | Review the saved output |
| MPRESS, ASPack, PECompact, Petite, UPack, Enigma | Detects named stubs and attempts offline Unicorn recovery. Real samples confirm entry recovery for all six families: MPRESS, ASPack, PECompact, Petite, three WinUpack variants and one Enigma Protector demo build; see [real sample results](tests/REAL_SAMPLES.md). Requires `pip install unicorn`. | Check the reported OEP against a known original |
| gzexe | Decompresses the embedded gzip stream without running the shell wrapper | Unpack |
| .NET single-file bundle | Extracts stored and Deflate members from manifest versions 1.0, 2.0 and 6.0 | Unpack |

For these formats, the CLI saves data in `layers/` and records the original names, output paths, sizes and hashes in `report.json`. The `extraction` field tracks the outer layer separately from any subsequent analysis. A blocked or partial outer extraction returns exit code 1 in single-file mode. The CLI enforces its existing 256-layer limit including the input, so large .NET distributions may be partial. Bundle members are saved as data without running each one through PE analysis.

The .NET reader follows the runtime's [manifest layout](https://github.com/dotnet/runtime/blob/main/src/installer/managed/Microsoft.NET.HostModel/Bundle/Manifest.cs) and [entry format](https://github.com/dotnet/runtime/blob/main/src/installer/managed/Microsoft.NET.HostModel/Bundle/FileEntry.cs). Bundle versions refer to the file format, not the SDK version.

Successful decompression alone cannot establish byte equality with a pre-packing build. Compare with the known original when available. The PE packer labels below are independent of these extraction results.

### Verification

Peelback checks the artifacts referenced by each report and verifies the full index before publishing the output directory. A mismatch stops publication. The report records direct checks under `integrity`. Single, batch and comparison output directories include an `integrity.json` index with relative file paths, sizes, SHA-256 hashes, selected settings, installed library versions and Python script fingerprints. The CLI shows batch progress and an estimated time remaining on stderr.

`--verify` checks the listed files and returns 0 for a match, 1 for mismatches or missing files, and 2 for invalid or empty reports. Pass a specific legacy report to check direct artifact references, including recorded section ranges. Directory mode prefers the index, which also covers nested outputs. Files added after indexing are outside the check. The index is unsigned and measures consistency with the snapshot.

The CLI and browser use the same five-point reconstruction evidence score. Each of the following earns one point when supported by evidence.

- The rebuilt file matches its hash.
- All recorded sections match and no sections are listed as missing.
- The report confirms complete imports.
- The report confirms a relocation round trip.
- The report confirms a successful Windows load test.

See `reconstruction_quality` in the PE report or the checklist in the summary. Missing evidence scores zero. The CLI does not launch the rebuilt executable. The browser recomputes the two hash checks from the files you attach.

PE reports include `packer_candidates` with the matching section names, markers and confidence for each candidate. Multiple families can appear. These labels are heuristic. The `status` and recovered records describe what was actually extracted.

[Real packed PE validation](tests/REAL_SAMPLES.md) records results against public packer-produced binaries and a known original. The check covers 11 pairs across six families. It verifies the entry point and first 32 bytes. Other versions and options can behave differently.

- **Archives and bundlers** include ZIP, ZIP self-extractors with a trailing archive, TAR, gzip, bzip2, XZ, zlib, LZMA, Electron `.asar` and PyInstaller overlays. RAR, 7z, CAB, ar, CPIO and XAR require a libarchive build with the relevant reader. Use `--libarchive` to specify the library. XZ and bzip2 accept up to 256 concatenated streams under one output limit. Damaged ZIP members are skipped with a warning where the directory is still usable.
- **Encodings & packers:** Base64, hex, UPX (auto-detected via `PATH` or `--upx`), PE overlays, and single-byte XOR (`--decode-xor` / `--xor-key`).
- **PE triage, resources & .NET:** Section entropies, compiler/packer fingerprints, PE imports/delay-imports + behavioral capability tagging, **PE exports**, **TLS callbacks**, **Imphash**, **MSVC Rich Header** decoding, **FindCrypt** crypto/compression constant scanning, `.rsrc` UAC manifest + `RT_RCDATA` blob carving, Authenticode leaf signer extraction (top-level PEs and carved drivers), IOCs (URLs, IPv4s, Windows devices/pipes, registry keys, PDBs), static inline `xorstr` (`movabs`+XOR) & stack-string recovery, embedded kernel driver (`.sys`) carving with BYOVD/LOLDrivers flagging, ECMA-335 `.NET` metadata & `Costura.Fody` compressed assembly extraction, built-in starter YARA rule pack under `rules/` (auto-loaded when `yara-python` or `yara` CLI is installed, or override via `--yara`), IDA/Ghidra annotation scripts (`annotations/apply_ida.py`, `annotations/apply_ghidra.py`), and aligned `images/rebuilt.exe` exports from mapped dumps.
- **Hardened offline Unicorn x64 & x86 sandbox:** Emulates bare-metal Windows 10 22H2 (19045) for both x64 (`PE32+`) and x86 (`PE32`) binaries with clean TEB/PEB/LDR/HEAP/`ApiSetMap`/`KUSER_SHARED_DATA`/Environment block, complete Intel Core i7-9700K `CPUID` leaves, clean SMBIOS & Registry VFS, real memory-region tracking (`VirtualQuery` / `NtQueryVirtualMemory`), real `PAGE_NOACCESS`/`PAGE_GUARD` enforcement + live **VEH / `.pdata` SEH exception dispatch**, authentic Win10 19045 `ntdll.dll` SSNs (or real DLLs via `--sys32 <dir>`), self-file/System32 VFS, Toolhelp32/`EnumWindows`/`SystemModuleInformation`, cooperative multi-threading, **Scylla-style automatic `.iatfix` IAT reconstruction** on `rebuilt.exe`, and **dynamic stage-2 PE / shellcode payload carving** under `backends/unicorn/dumped/`.

## Optional PE backends

The default run detects the format and selects compatible analysis automatically. For an x64 PE with a file-backed native entry point, it tries Mergen when installed. It imports matching vmpunpack output from a sibling `<input-stem>_unpacked` directory when present. On Windows it can also use a configured vmpunpack engine when VMProtect section names, SDK markers, or a zero-raw-size executable section layout suggest the file is still packed. On both macOS and Windows, the built-in offline Unicorn backend runs automatically for packed native x64 and x86 PEs with missing executable section data. It also attempts the six named packers when their entry layout or marker identifies a likely stub. Unicorn requires `pip install unicorn`; runs that reach an OEP candidate or payload save a mapped image and rebuilt PE. The OEP candidate requires independent validation. Packer variants using a different layout or unsupported Windows behavior may need `--backend unicorn` or a supplied `--dump`. For non-packed `.NET` assemblies, `ilspycmd` is used automatically when present on `PATH` (or via `--ilspy`). The report records the evidence behind each selection and explains skipped backends.

NoVmp evaluates VM-handler code in its own process. When automatic analysis finds VMProtect indicators, it reports NoVmp as an option for an unpacked image. Request a NoVmp run with `--backend novmp`. Use `--backend` to override automatic selection and `--no-backends` to skip optional PE tools. You can pass an existing analysis image with `--dump` and use `--dump-layout mapped` for an RVA-indexed dump.

| Backend | Windows x64 | macOS | Output |
| --- | --- | --- | --- |
| [Mergen](https://github.com/NaC-L/Mergen) | `tools/mergen/lifter.exe` | `tools/mergen/lifter` | LLVM IR for a native function. Use `--lift-va` for an absolute address. |
| [NoVmp](https://github.com/can1357/NoVmp#usage) | `tools/novmp/NoVmp.exe` | `tools/novmp/NoVmp` | VTIL for supported VMProtect x64 3.0–3.5 routines in an unpacked image. Use `--novmp-rva` to select a VM entry. |
| [vmpunpack](https://github.com/milk-analyzer/vmpunpack) | Native engine after setup | Import Windows output | Rebuilt PE and memory dump at the original entry point. |
| Unicorn (`--backend unicorn`) | `pip install unicorn` | `pip install unicorn` | Cross-platform offline x64 section recovery, OEP detection, and `images/rebuilt.exe`. |
| ILSpy (`--backend ilspy`) | `ilspycmd` on `PATH` / `--ilspy` | `ilspycmd` on `PATH` / `--ilspy` | Decompiled C# project under `backends/ilspy/project/`. |

Set `--mergen` or `--novmp` to select an executable explicitly. The CLI then checks the local tool paths in the table, followed by `PATH`. Mergen and NoVmp expect x64 PE inputs, even when the analysis host uses Apple Silicon.

### Windows x64 setup

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\install-windows.ps1
py -3 .\peelback.py .\unpacked.exe -o .\recovery\lift
```

The installer downloads and checks hashes for Mergen v0.7 and NoVmp v1.0.6. To run vmpunpack, set up the engine in the vendored v0.2.0 checkout and verify it before the first run. [vmpunpack installation](tools/vmpunpack/README.md#install)

```powershell
.\tools\vmpunpack\setup.cmd
.\tools\vmpunpack\setup.cmd --check
py -3 .\peelback.py .\packed.exe -o .\recovery\vmprotect
```

To use another configured checkout, pass `--vmpunpack C:\path\to\vmpunpack`.

### macOS setup

Run `python3 peelback.py` for the portable core. To lift functions, put native builds at the tool paths in the table or pass their paths explicitly. The local Apple Silicon Mergen build uses LLVM 23 from Homebrew. The local macOS x86-64 NoVmp build uses Rosetta on Apple Silicon. These native executables are local dependencies, so a fresh Git checkout needs copies of the tools you want to use.

```sh
python3 peelback.py unpacked.exe -o recovery/lift
python3 peelback.py packed.exe -o recovery/vmprotect
```

For automatic import in the second command, copy the Windows run's `backends/vmpunpack` directory next to `packed.exe` and name it `packed_unpacked`. Use `--vmpunpack-output` for an output directory elsewhere. The importer checks that the report SHA-256 matches the original input and that the rebuilt image and dump match its PE layout. When selected together, vmpunpack runs first and passes the rebuilt PE to the other backends. Backend artifacts and logs are under `backends/`. A failed backend on a top-level PE exits with code 1 and still writes the report.

## Repository contents and checks

When Unicorn runs, it records the WinHTTP, WinINet, URLMon and Winsock calls reached during emulation in `backends/unicorn/network.json`. The report and summary link to this log even when emulation stops without recovering an image. Events include the API, caller address, request handle, destination, HTTP method and headers where available. Send and write events include exact payload bytes as Base64, a UTF-8 preview, length and SHA-256. Streamed writes and scatter/gather sends are recorded as individual events associated with their handles.

The capture describes attempts observed during offline emulation. API return values are simulated, and receive operations provide empty responses. Execution stops at the unpacker's OEP boundary, so later requests and APIs outside the supported set require additional runtime analysis. Capture limits are 2,048 events, 1 MiB per buffer and 16 MiB of payload bytes per run. Truncation, unreadable buffers and dropped events are recorded in the log.

The portable project uses explicit analysis dumps with `--dump`. The original workspace contains the sample-specific emulator scripts and cached evidence. The new repository contains the CLI, tests, and vendored vmpunpack Python source, pinned at `c24b1ca8b9f60f7370e308070a864c0eae3ae7cb`. [Upstream source](https://github.com/milk-analyzer/vmpunpack/tree/c24b1ca8b9f60f7370e308070a864c0eae3ae7cb)

Run the tests with `py -3 -B -m unittest discover -s tests -v` on Windows or `python3 -B -m unittest discover -s tests -v` on macOS. The GitHub Actions workflow defines core and pinned integration jobs on both platforms, plus browser tests. These jobs use generated fixtures. The [real sample gate](tests/REAL_SAMPLES.md) uses a separate local corpus.
