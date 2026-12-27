# Development

Back to the [README](../README.md).

## Where to start reading

One upload takes this path. `review/serve.py` accepts it and puts it in the job folder. `review/worker.py` claims it and runs `unpack.py`. `unpack.py` identifies the file and follows its layers (files inside files). For a program it asks `unpack_child.py` to run the emulator, which is `unpack_x86.py` for 32-bit and `unpack_unicorn.py` for 64-bit programs.

Read those files in that order. The tables below group the other modules.

## Folders

| Folder | What is in it |
| --- | --- |
| `review` | The web page, its server, the worker and the MCP server |
| `tests` | Python tests, sample programs they compile, and the test results |
| `tools` | Helper scripts and the optional analysis tools' files |
| `rules` | Built-in YARA rules (patterns that recognize known content) |
| `data` | The table of Windows function names and argument counts, and its generator |
| `docs` | These documents |

## Source map

### Entry point and output

| File | What it does |
| --- | --- |
| [`unpack.py`](../unpack.py) | Unpacks layered files and recovers analysis data offline. |
| [`unpack_triage.py`](../unpack_triage.py) | Examines files without running them, rebuilds programs and writes the summary and disassembler scripts. |
| [`unpack_describe.py`](../unpack_describe.py) | Says in plain words what a program is and what its Windows functions allow. |
| [`unpack_integrity.py`](../unpack_integrity.py) | Writes and checks checksums for saved outputs. |
| [`unpack_session.py`](../unpack_session.py) | Records how a run was made, so that it can be repeated. |
| [`unpack_diff.py`](../unpack_diff.py) | Compares two reports or output folders. |
| [`unpack_backends.py`](../unpack_backends.py) | Connects to the optional analysis programs. |

### Formats and archives

| File | What it does |
| --- | --- |
| [`unpack_formats.py`](../unpack_formats.py) | Detects and decodes archive and encoding formats within fixed bounds. |
| [`unpack_wrappers.py`](../unpack_wrappers.py) | Extracts PyInstaller and Electron ASAR files and inspects data appended to programs. |
| [`unpack_dotnet.py`](../unpack_dotnet.py) | Reads .NET metadata and Costura resources, and can call ILSpy. |

### Static analysis

| File | What it does |
| --- | --- |
| [`unpack_carve.py`](../unpack_carve.py) | Finds programs inside buffers and turns loaded images back into files. |
| [`unpack_decode.py`](../unpack_decode.py) | Finds programs hidden behind simple encodings. |
| [`unpack_iat.py`](../unpack_iat.py) | Rebuilds a program and its import table from a memory image. |
| [`unpack_yara.py`](../unpack_yara.py) | Scans with YARA rules when YARA is available. |

### The emulators

| File | What it does |
| --- | --- |
| [`unpack_child.py`](../unpack_child.py) | Runs the emulator in its own process and follows a sample that starts itself again. |
| [`unpack_unicorn.py`](../unpack_unicorn.py) | The 64-bit emulator, and the entry to both. |
| [`unpack_x86.py`](../unpack_x86.py) | The 32-bit emulator. |
| [`unpack_loader64.py`](../unpack_loader64.py) | Connects the shared loader models to the 64-bit emulator. |
| [`unpack_unicorn_ext.py`](../unpack_unicorn_ext.py) | Helpers that both emulators share. |
| [`unpack_oep.py`](../unpack_oep.py) | Recognizes when a stub hands control to the restored program, at its original entry point. |
| [`unpack_x64seh.py`](../unpack_x64seh.py) | Handles exceptions for 64-bit programs. |
| [`unpack_cpu.py`](../unpack_cpu.py) | Defines what the emulated processor reports about itself. |

### The emulated Windows

| File | What it does |
| --- | --- |
| [`unpack_desktop.py`](../unpack_desktop.py) | The ordinary PC that a sample finds around itself. |
| [`unpack_system.py`](../unpack_system.py) | Small Windows services such as heaps, modules, dates and paths. |
| [`unpack_memory.py`](../unpack_memory.py) | Memory that programs allocate with `VirtualAlloc`. |
| [`unpack_loader.py`](../unpack_loader.py) | The C runtime, decoders and last steps that loaders rely on. |
| [`unpack_guest.py`](../unpack_guest.py) | Threads, callbacks and child processes for the 32-bit emulator. |
| [`unpack_callbacks.py`](../unpack_callbacks.py) | Ways in which Windows runs code later, such as timers and thread pools. |
| [`unpack_waits.py`](../unpack_waits.py) | What threads wait for, and what each thread has for itself. |
| [`unpack_pipes.py`](../unpack_pipes.py) | Named and anonymous pipes. |
| [`unpack_native.py`](../unpack_native.py) | System calls and `ntdll` functions. |
| [`unpack_win32io.py`](../unpack_win32io.py) | Files, text and paths, kept in memory and never on your disk. |
| [`unpack_win32ui.py`](../unpack_win32ui.py) | Windows, keyboard, mouse and the simulated person who uses them. |
| [`unpack_menus.py`](../unpack_menus.py) | Menus, which close without a choice. |
| [`unpack_resources.py`](../unpack_resources.py) | The sample's resources and bitmaps. |
| [`unpack_com.py`](../unpack_com.py) | COM objects (a Windows way to call services) and the services behind them. |
| [`unpack_wincrypt.py`](../unpack_wincrypt.py) | The Windows cryptography functions for hashes, RC4 and AES. |
| [`unpack_network.py`](../unpack_network.py) | Records network calls without making them. |

### Scripts and launches

| File | What it does |
| --- | --- |
| [`unpack_start.py`](../unpack_start.py) | Works out which file a command line runs and what a new process begins with. |
| [`unpack_script.py`](../unpack_script.py) | Reads what a script or command line starts. |
| [`unpack_shell.py`](../unpack_shell.py) | What all script kinds share: files, variables and expressions. |
| [`unpack_batch.py`](../unpack_batch.py) | Reads batch files and `cmd.exe` commands. |
| [`unpack_powershell.py`](../unpack_powershell.py) | Works out what PowerShell statements do and which values they use. |
| [`unpack_powershell_objects.py`](../unpack_powershell_objects.py) | Follows tables, classes, objects and built-up texts, which change in place. |
| [`unpack_powershell_file.py`](../unpack_powershell_file.py) | Reads a PowerShell script that is the input itself: its steps, its layers and a readable version. |
| [`unpack_wsh.py`](../unpack_wsh.py) | Interprets VBScript and JScript without touching anything real. |
| [`unpack_wsh_syntax.py`](../unpack_wsh_syntax.py) | Parses VBScript and JScript and the files that hold them, such as HTA and WSF. |

### Compiled Python and PyArmor

| File | What it does |
| --- | --- |
| [`unpack_pyc.py`](../unpack_pyc.py) | Reads compiled Python 3.8 to 3.14 without running it. |
| [`unpack_pyarmor.py`](../unpack_pyarmor.py) | Recognizes PyArmor scripts and finds the key in their runtime library. |
| [`unpack_pyarmor_code.py`](../unpack_pyarmor_code.py) | Decrypts PyArmor 8 and 9 code, removes the wrapper and writes a `.pyc` file. |

## Tests

Run the Python tests on your computer, outside Docker. They use made-up fixtures and set `PEELBACK_UNSAFE_HOST_CLI=1`, which lets the internal unpacker run outside the worker. The packer benchmark in [REAL_SAMPLES.md](../tests/REAL_SAMPLES.md) does the same with a published set of packed system tools. Do not use that variable on malware.

```sh
python3 -m pip install -r requirements.txt
python3 -B -m unittest discover -s tests -v
docker compose up -d --build && python3 -B -m unittest discover -s tests -p test_review_server.py -v
```

`tests/test_packers.py` compiles small custom packers and loaders with MinGW (a compiler for Windows programs). It unpacks them and compares the result with the original program. It skips when `i686-w64-mingw32-g++` or `x86_64-w64-mingw32-g++` is missing. Install them with `brew install mingw-w64` or `apt install g++-mingw-w64`.

`tests/test_system.py` checks the emulated Windows functions the same way. It compiles `tests/packers/system.c`, a program that asks 325 questions about memory, exceptions, threads, files, pipes, text, bitmaps and other parts of Windows. It expects every answer to be right in both emulators. To check the questions themselves, run the same program on Windows or with Wine.

`tests/test_native.py` does this with `tests/questions_*.c`, which ask what sandbox checks ask. `tests/test_ui.py` does it with `tests/ui.c`, whose windows wait for a person.

`tests/test_pyarmor.py` protects small scripts in PyArmor's format by itself, so it needs no PyArmor. To check Peelback against the real one, install the PyArmor trial in a virtual environment outside the repository and run `tests/rebuild_pyarmor_samples.py` with that environment's Python and a scratch folder. It protects its own samples with each option, opens them and compares every function with what Python compiles from the source.

Browser tests live in `review/`, see the [web guide](../review/README.md#development).

To check the real sample gate through a running deployment:

```sh
python3 tests/validate_real_samples.py SAMPLES_DIR OUTPUT_DIR --endpoint http://localhost:8275
```

GitHub Actions runs the Python and browser tests on Windows and Linux, and the packer and container tests on Linux.
