# Peelback

Peelback is for people who need to look inside a Windows program that someone else built, such as malware analysts and reverse engineers. Many such programs are packed: the real program is compressed or encrypted and only appears when the file runs. Peelback takes the file, unpacks it offline and gives you the program inside with a report. It also opens archives. It is a web app that runs on your own computer in Docker, so you do not need Windows or Python.

![Peelback results page for a Themida-packed copy of 7-Zip. It says "Program unpacked", names Themida / WinLicense as the possible packer, offers the rebuilt file for download, and shows what the program claims to be and which checks it made in the emulator.](docs/results.png)

## What you get for a file

- The unpacked program where Peelback could recover it, often as a rebuilt executable.
- Every layer it found on the way. A layer is a file stored inside another file.
- A description of the program and of what it did in Peelback's emulator, a software copy of a Windows PC.
- A report with warnings, and SHA-256 hashes for the saved files.

## Start

You need Docker with Linux containers, for example Docker Desktop. Start Docker, then run:

```sh
git clone https://github.com/helmket/peelback.git
cd peelback
docker compose up -d --build
```

Open [http://localhost:8275/](http://localhost:8275/). The first build takes several minutes, and much longer on amd64. Run the last command again after you update the source.

To use another port, set `PEELBACK_PORT`, for example `PEELBACK_PORT=9000 docker compose up -d --build`.

```sh
docker compose down        # stop Peelback
docker compose logs web    # check the web container
```

## How to use it

Drop a file onto the page and choose **Unpack** beside its name. Peelback opens **Results** when it is done. There you can save the program or download everything as a ZIP. The [web guide](review/README.md) explains the results screen, previews, comparisons and saved sessions.

## What it unpacks

| Input | What Peelback does |
| --- | --- |
| Standard UPX | Decompresses it with UPX |
| Other packers, including unknown ones | Runs them in the emulator |
| Loaders, which decode and start another program | Saves what they decode |
| Programs hidden with simple encodings | Finds and saves them |
| .NET programs and single-file bundles | Reads them without running them |
| ZIP, TAR, RAR, 7z, CAB and other archives | Extracts them and analyzes the programs inside |
| PyInstaller, Electron `.asar`, gzexe | Extracts them |
| Base64, hex, data appended to a program, XOR | Decodes it |
| PowerShell scripts (`.ps1`, `.psm1`) | Removes the disguise, says what the script does and saves the code and files that it hides |
| Python protected with PyArmor 8 or 9 | Opens it with the key from its runtime library, when both are in one ZIP or program |

[How it works](docs/how-it-works.md#what-peelback-unpacks) has the full list. The [test results](tests/REAL_SAMPLES.md) show how 24 packer families compared with the original programs.

## Safety

The containers that open your files have no network and only limited rights. The web container is reachable from your own computer only. Containers are not a virtual machine. Treat every result as untrusted. For samples you believe are dangerous, use a disposable virtual machine. [How it works](docs/how-it-works.md#isolation) has the details.

## Known limits

- A rebuilt program may not run. Some results are only partial.
- A program can still notice the emulator and hide what it does.
- The test results are no forecast for other packers or other versions.
- Each upload has size and [time limits](docs/how-it-works.md#limits-and-times), so large or slow files can be cut short.
- Of encrypted archives, Peelback can open only ZIP files, with the right password.
- [PowerShell](docs/how-it-works.md#powershell-scripts) and [PyArmor](docs/how-it-works.md#python-protected-with-pyarmor) have limits of their own.
- Some [optional analysis tools](docs/analysis-tools.md) have had little testing.
- The amd64 image does not work on Apple Silicon Macs. The default arm64 image does.

## Use from an AI agent

Peelback includes an MCP server, a small program that lets an AI agent send a local file to Peelback and read the report. It needs Python 3.9 or later and running containers. For Claude Code:

```sh
claude mcp add peelback -- python3 /path/to/peelback/review/mcp_server.py
```

See [MCP server](docs/mcp.md) for other clients.

## Read more

- [How it works](docs/how-it-works.md): isolation, limits, scripts, the emulator and the reports.
- [Web guide](review/README.md): using the page in your browser.
- [Analysis tools](docs/analysis-tools.md): what else can look at a result.
- [MCP server](docs/mcp.md): use from an AI agent.
- [Development](docs/development.md): tests and a map of the source code.
- [Test results](tests/REAL_SAMPLES.md) and [third party components](THIRD_PARTY.md).

## Credits

The optional analysis tools are the work of others:

| Tool | Authors | Version | Licence |
| --- | --- | --- | --- |
| [ILSpy](https://github.com/icsharpcode/ILSpy) | AlphaSierraPapa for the ILSpy team | 9.1.0.7988 | MIT |
| [Mergen](https://github.com/NaC-L/Mergen) | NaC-L | commit `1998057` | GPL-3.0 |
| [NoVmp](https://github.com/can1357/NoVmp) | Can Bölük, built on [VTIL](https://github.com/vtil-project/VTIL-Core) | commit `6c23c9a` | GPL-3.0 |
| [vmpunpack](https://github.com/milk-analyzer/vmpunpack) | milk-analyzer | copy in `tools/vmpunpack` | MIT |
| [sogen](https://github.com/momo5502/sogen), the emulator under vmpunpack | momo5502, fork by milk-analyzer | commit `d3b0a45` | GPL-2.0 |

Licence texts are in the image under `/usr/share/licenses`. [THIRD_PARTY.md](THIRD_PARTY.md) lists every component, its source and the changes made to build it. The GPL tools run as separate programs.

## Licence

Peelback's own code is under the [MIT + NO CLAUDE License](LICENSE) (MITNC-1.0). You can use, change, share and sell it as you could under MIT, unless you are Anthropic or act for it. That exception means the licence does not count as open source by the OSI definition.

The components Peelback uses keep their own licences. Some of them, such as UPX and Unicorn, are under the GPL, which allows no extra restrictions like this one. Build the image yourself from this repository, and read [THIRD_PARTY.md](THIRD_PARTY.md) before you pass on a built one.
