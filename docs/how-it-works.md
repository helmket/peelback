# How Peelback works

Back to the [README](../README.md).

## Isolation

Peelback runs as two kinds of containers.

The **web** container serves the page and accepts uploads. It is published on `127.0.0.1:8275` only (or the port in `PEELBACK_PORT`). It runs as an unprivileged user with every Linux capability dropped and a read-only filesystem. It has no Docker socket.

The **worker** containers (two replicas) do the unpacking. A worker has no network interface besides loopback and has a read-only filesystem. It gets 512 MiB of temporary space, one CPU, 1.5 GiB of memory and 32 processes or threads. Before it reads an upload, it checks its user, privileges, system call filter, filesystem flags, network interfaces and that there is no Docker socket. If a check fails, it refuses work.

The two share only a job folder. The web container writes an upload there. A worker claims it, unpacks it and writes back a ZIP of the results. The web container passes that ZIP to your browser without opening it. After each job the worker exits and Docker starts a fresh one. No process or temporary file carries over to the next upload.

The internal unpacker (`unpack.py`) refuses to run outside the worker. Developers can override that for tests, see [Development](development.md#tests).

Containers are strong isolation, but they are not a virtual machine. On macOS and Windows, Docker Desktop adds a Linux virtual machine around the containers. Treat every recovered file as untrusted. Use a disposable virtual machine for samples you believe are dangerous.

## Limits and times

| What | Limit |
| --- | --- |
| Upload | 128 MiB |
| Results | 128 MiB across 1000 files |
| One job | up to two minutes |
| New analysis | none starts after 85 seconds |
| Emulating a file that looks packed | up to 45 seconds |
| Emulating any other file | up to 15 seconds |

When results would grow too large, Peelback leaves out second copies of the same data first. The warnings in the report say what is missing.

The emulator runs in a process of its own. If a sample crashes it or uses up the memory, you still get a report. It includes the programs that the sample had released or started by then.

The web page handles one upload at a time, up to 20 per minute.

## What Peelback unpacks

### Packed programs

A packer compresses or encrypts a program and adds a small piece of code, the stub, that restores it at run time. The original entry point is where the restored program begins.

Peelback decompresses unchanged UPX files with the bundled UPX 5.3.1. It runs every other native program in the Unicorn emulator, without a network, up to the original entry point. Unknown and custom packers are handled the same way, because a small loader can look like any other program. The section layout, entropy (how random the bytes look) and import count only decide how long the emulation runs. The [test results](../tests/REAL_SAMPLES.md) list 24 packer families that were measured against the original files.

### Loaders

A loader decodes another program and starts it. Peelback saves that program whether it runs in the same process, in a new thread, over a system DLL, in another process or from a dropped file. This also works when the loader wipes the file headers. For a DLL, Peelback runs its entry point and then up to six of the functions it exports.

Some loaders start their own file again with an argument, or a copy of it, and unpack only then. Peelback follows up to three such starts. A dropped program runs with the command line, environment and registry values it was given, and finds the files that were dropped with it. [Scripts and launches](#scripts-and-launches) lists what else can start the next step.

### Hidden programs

Peelback finds executables in sections, resources and appended data behind repeating or counting XOR and ADD keys, LZNT1, zlib, gzip, XZ, LZMA, Base64 and hex. It saves them even when it did not see the file start them. It also decodes Base64, hex, data appended to a program (the overlay) and single-byte XOR.

### .NET and scripts in a shell wrapper

Peelback reads .NET programs without running them: metadata, Costura libraries, and compressed or hidden executables in resources. It reports a resource that looks encrypted, since only the program's own code can decrypt it. It extracts members from .NET single-file bundles with manifest versions 1.0, 2.0 and 6.0. It decompresses gzexe files without running the shell wrapper.

### Archives

Peelback opens ZIP, ZIP self-extractors, TAR, gzip, bzip2, XZ, Zstandard, zlib, LZMA, Electron `.asar` and PyInstaller. It opens RAR, 7z, CAB, ar, CPIO and XAR with the bundled libarchive. Programs inside an archive are analyzed like any other layer, and find the files that lie next to them.

Encrypted ZIP files open with the password you give, or with one of the usual sample passwords such as `infected`. When one file holds several ZIP archives, Peelback reads all of them, while many tools show only the first or the last. Data behind the end of an archive, or between two of them, becomes a layer of its own.

### Static triage

Every Windows executable (a PE file) is also examined without running it:

- section entropy, packer fingerprints, Imphash and Rich header
- imports and exports (the functions it uses and offers) and TLS callbacks (code that runs before the entry point)
- crypto constants, resources, stack strings and IOCs (indicators of compromise, such as web addresses)
- the Authenticode signer
- embedded drivers, with a flag for known vulnerable ones (BYOVD)
- .NET metadata and Costura resources
- the built-in YARA rules in `rules/`

## Scripts and launches

A loader often hands the next step to a script, a scheduled task or a Run key (a registry entry that starts a program at sign-in). Peelback follows these without running any of them on your computer.

| Started through | What Peelback follows |
| --- | --- |
| Windows functions | `CreateProcess`, `ShellExecute`, `WinExec` and their native versions |
| Services and autostart | Services (also those inside `svchost`), Run keys and the Startup folder |
| DLL runners | Exports named by `rundll32` or `regsvr32` |
| COM and WMI | `Win32_Process.Create`, the Task Scheduler, `WScript.Shell`, `Shell.Application` and shortcuts |
| .NET from native code | Programs loaded through the CLR hosting interfaces |
| Batch files | Conditions, jumps, functions, loops, delayed variables and substrings, and tools such as `schtasks`, `reg`, `sc`, `certutil` and `robocopy` |
| PowerShell | Encoded commands, strings built from pieces, functions, pipelines, decode loops, WMI, tasks and programs loaded from bytes |
| VBScript, JScript, WSF, HTA | A small interpreter runs the script against the emulated PC. It knows `Execute`, `eval`, `FileSystemObject`, `ADODB.Stream`, `WScript.Shell`, WMI and XML decoding |

A program that is only set to run later is marked as such. That happens only if its task, service or Run value still exists when the loader ends. When Peelback cannot tell whether a line runs or what it starts, the results say so. Scripts get a fixed amount of work, so a long decode loop with several statements per byte can stop early. The results mention that too.

## The emulated PC

Many loaders look around first and stop when they find a sandbox, a machine made for analysis. The emulator therefore shows them an ordinary Windows 10 22H2 PC (build 19045), for x64 and x86 programs. Its parts agree with each other: processor, firmware tables, disks, 16 GB of memory, processes, files, registry and WMI give the same answers whichever way a program asks.

Somebody also uses this PC. The mouse moves, windows come to the front, keys are pressed now and then, and a dialog gets its default button clicked after a moment. A window that has nothing new to show gets closed. Clocks, tick counts and the processor's time stamp counter move together, and a long sleep costs no real time. Debugger checks and the timing of exceptions and system calls look as they do on Windows.

Nothing leaves the emulator. It records network calls (WinHTTP, WinINet, URLMon, Winsock) without making a connection. No model is complete, so a program that asks something unusual can still notice. The report lists the checks it saw and the functions that are missing.

## Layers and results

Peelback analyzes everything it finds inside a file again, up to six levels deep. The results list each layer, where it was found and what came out of it. The innermost program is offered first. A loader can release several programs. Peelback then follows the one the loader started. It says so when it saw none of them start, or when a size limit left the more likely one out.

The results start with the program itself: what it says it is, what it did in the emulator, what its Windows functions let it do, and how much of the file is code, data or compressed content. `summary.md` holds the same description as text. A linked function shows what a program can do. It does not prove that the program does it.

Results that reach an original entry point include a rebuilt executable or DLL where possible. It has a new import table (the list of Windows functions a program needs) and any data that was appended to the packed file. An incomplete run can still offer a partial executable, a memory image or a section map. The report explains which one you got and why. It also says so when the sections are back but the original entry point was not found.

## Verification and evidence score

Each result includes `report.json`, `summary.md` and `integrity.json`, which lists the size and SHA-256 hash of every file. The web app checks downloads against that index.

Command line runs add `session.json` for `--replay`, the emulator logs, and scripts that carry the findings into IDA and Ghidra. `--results-only` leaves those out, as the web app does.

A five-point evidence score shows how much of a rebuild is backed by evidence:

- a matching rebuilt file
- matching sections with none missing
- complete imports
- a relocation test
- a Windows load test

Missing evidence earns zero. The score does not prove that a file runs.

`packer_candidates` lists each packer family match with its markers and confidence. These labels are guesses. `status` and the recovered records describe what was actually extracted.
