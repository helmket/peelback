# Optional analysis tools

Back to the [README](../README.md).

After unpacking, the worker can hand a Windows program to one of these tools. A tool runs only when the file calls for it, inside the same restricted worker. If it fails or runs out of time, the unpacked files and the status stay as they were, and the report says what happened. What a tool writes is saved under `backends/`, listed in `integrity.json` and counted toward the output limit.

## The tools

| Tool | What it is for |
| --- | --- |
| ILSpy | Turns a .NET program back into C# |
| Mergen | Lifts one x64 function to LLVM IR, a compiler's intermediate language |
| vmpunpack | Unpacks programs protected with VMProtect |
| NoVmp | Analyzes the virtual machine that VMProtect builds into a program |

| Tool | Runs on | What you get | Image |
| --- | --- | --- | --- |
| ILSpy | a .NET program | one C# file, `backends/ilspy/decompiled.cs` | arm64 and amd64 |
| Mergen | an x64 program, see below | LLVM IR of the function at the entry point | arm64 and amd64 |
| vmpunpack | an uploaded x64 program with VMProtect markers | a memory dump, a rebuilt executable and the addresses it found | arm64 and amd64, after [the download](#set-up-vmpunpack) |
| NoVmp | an x64 program with `.vmp0` and `.vmp1` sections | VTIL routine files (VTIL is an intermediate language) | amd64 only, needs Linux 6.2 or later |

Mergen runs when the entry point is in a `.vmp`, `.themida` or `.winlice` section, or jumps or calls into one.

## What to expect

Mergen does not turn virtual machine instructions back into x64 code.

NoVmp is written for VMProtect x64 3.0 to 3.5. It runs the protector's handlers as native code, so the worker confines it further with Landlock (a Linux file access limit) and a system call filter.

No real x64 VMProtect sample was available for testing. Mergen and vmpunpack were checked with small test programs that carry VMProtect section names. NoVmp builds and starts, but has not been run inside the worker on real x86-64 hardware.

The amd64 image builds on an Apple Silicon Mac but does not work there. Where Docker Desktop emulates the processor with QEMU, the worker cannot read the filesystem flags. It then cannot confirm its own isolation and refuses every job. Rosetta emulation was not tested. Use the arm64 image on such a Mac, which `docker compose up` builds by default.

## Downloads during the build

The first build downloads Python packages, UPX and these tools, each pinned to a version, hash or commit. It compiles some of the tools, so it takes several minutes, and on amd64 much longer because of NoVmp.

## Set up vmpunpack

vmpunpack emulates Windows and needs Windows system files. They may not be redistributed, so the image does not contain them. After the first start, download them once:

```sh
docker compose run --rm vmpunpack-root
```

This saves `root.zip` from sogen.dev (410 MB, 1.1 GB unpacked) in the `vmpunpack-root` volume, which the workers mount read-only. The publisher rebuilds that file, so there is no fixed checksum to compare. The command prints the SHA-256 of what it downloaded. `docker compose down -v` removes the volume.

## Build without the tools

Set `WITH_ILSPY`, `WITH_MERGEN`, `WITH_NOVMP` or `WITH_VMPUNPACK` to `0` to leave a tool out. This builds the small image:

```sh
WITH_ILSPY=0 WITH_MERGEN=0 WITH_NOVMP=0 WITH_VMPUNPACK=0 docker compose up -d --build
```

The [README](../README.md#credits) names the authors and licences. [THIRD_PARTY.md](../THIRD_PARTY.md) lists every component.
