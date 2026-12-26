# Peelback web guide

Start Peelback from the repository root with `docker compose up -d --build`, then open [Peelback](http://localhost:8275/). This guide explains the page you see there. The [main README](../README.md) covers setup, and [how it works](../docs/how-it-works.md#isolation) covers isolation.

Some words come up often. A packed program is compressed or encrypted and restores itself when it runs. A layer is a file found inside another file.

## Unpack a file

Drop an executable or archive onto the page, then choose **Unpack** beside its name in **Files**. Only that file goes to the local server. Peelback sends the file to a fresh worker, checks the output and opens **Results**. If a ZIP file is encrypted, Peelback tries the usual sample passwords, such as `infected`, and otherwise asks for the password in **Results**.

The panels below the result describe the program that came out:

- **About** says what kind of program it is, who claims to have made it, and which web addresses its text contains. A file can claim any name.
- **What it did in the emulator** lists programs it started, files and registry values it wrote or deleted, services it changed, other processes it changed or ended, and text it printed. **Ran again as** means that Peelback ran the file once more with that command line, because it started itself or because the loader starts it in more than one way.
- **What it can do** counts the Windows functions the program links to, by purpose. Open a row to see their names. Many harmless programs link to the same functions.
- **What the file is made of** compares the file you gave with the program inside. A packed file is mostly compressed or encrypted data.

**Checks and details** has the rebuild checks, the file hashes, the warnings and the raw report. Use the **File** menu in the preview to read text files or inspect binary files in hex. You can also choose **Preview** beside a file in **Files**.

**Save unpacked program** appears when Peelback found a program inside another layer, such as a loader or a second packer. It saves the innermost program. **Layers** lists every step on the way there, with the file, its own report and the place it was found. A file that is missing or no longer matches the report has no save button there.

**Possibly still packed** means that Peelback saw signs of packing but could not get past them. The message names the sign, and **Technical details** shows where the emulator stopped.

**No packing found** means that the file looks ordinary and unpacked nothing when Peelback ran it in the emulator. The message says so when the file could not be run, as with .NET programs, and when the program crashed, ended with an error or was still running at the time limit. **Program found inside** means that the file stores another program, and that Peelback did not see it start.

**Save rebuilt file** downloads a reconstruction that matches the report. If the rebuild is incomplete, **Save partial executable** saves it with `.partial` in its name. It may lack code or library links.

When there’s no rebuild, **Save memory image** saves a captured image if one exists. Otherwise, a single executable with missing sections can offer **Save section map**. The map stores available bytes at each section’s relative address, with zeros in the gaps. **Preview sections** shows which bytes came from the input and which Peelback recovered. The map cannot run. Older reports without a map need a new run with the original input.

**Download all (.zip)** saves the recovered files with the report, a readable summary and the integrity index. **Files** also lets you save individual outputs. It hides the report files until you choose **Show report files**. A matching hash confirms that the download matches the report.

## What the worker can access

Each upload goes to a fresh worker container with no network interface besides loopback. It has no host folders or Docker socket. It runs as an unprivileged user with all Linux capabilities dropped, a read-only root filesystem and 512 MiB of temporary space. The worker checks those restrictions before it reads the upload, and exits after one job.

Peelback handles one upload at a time, up to 20 per minute. Each job allows 128 MiB of input, 128 MiB of output across 1000 files, 1 CPU, 1.5 GiB of memory and 32 processes or threads. A job can run for up to two minutes. An executable that looks packed is emulated for up to 45 seconds and any other for up to 15. Layers found after 85 seconds are saved without analysis. The browser saves the original and the results in the session.

Treat every downloaded file as untrusted. For samples you believe are dangerous, run Peelback inside a disposable VM.

A .NET or protected program may also go through one of the [optional analysis tools](../docs/analysis-tools.md). Their output is listed with the other files, under `backends/`.

## Review a run

Choose or drop the whole output folder to preserve relative paths. A name that isn’t a safe path, in your files or in an archive, is changed instead of refused: `..` and `:` become `_`, and a repeated name gets a number. Selecting files individually works for comparisons and standalone logs. Use **Add folder** to bring in a second run with a different folder name. Adding the same path updates its record.

- **Files** groups identical SHA-256 hashes and shows all original paths. Grouping leaves files on disk intact.
- **Results** checks sizes and hashes, including individual slices of consolidated files. The integrity index covers every file recorded at the end of a run. Older reports may lack hashes for logs or external inputs. A count check only compares the number of recorded events.
- **Compare** checks bytes at the same position in two files, shows the first and last differing offsets, counts trailing bytes and can save the comparison and both file hashes as JSON.
- **Network** searches saved events by API, method or destination. Expand an event to see all stored fields, including headers and payloads. Simulated events describe offline API calls. **Export counts only** omits all event content.
- **Session** shows recorded versions and compares library versions across runs. For a run from the command line, open its `session.json` to see the inputs, settings, external requirements and command template.

## Evidence score

A rebuild earns one point for each of these:

- a matching rebuilt file
- all recorded recovered sections matching, with no known missing sections
- reported complete imports
- a reported relocation test
- a reported Windows loading test

The browser performs the first two checks. The others require explicit positive evidence in the report. Missing evidence earns zero. The score does not establish that a binary runs correctly.

## Save and reopen

Peelback saves each workspace automatically in this browser, including copies of imported files, extracted files, reports, logs and comparisons. Choose **All sessions** to start another workspace. Select a name under **Recent sessions** to resume it. **Delete** removes that session after confirmation. It leaves the original files alone.

Use the same browser profile and address each time. Changing the host or port opens a different history. Private browsing, clearing site data or browser storage limits can remove saved sessions. If a save fails, Peelback shows a warning. Keep the original files and export a copy of important results.

Use **Import session** for either a run manifest or a saved browser review. To repeat an analysis, unpack the original file again. Reviews saved under the original Unpacker name still open.

**Export session** downloads JSON containing the review engine source, file identities, settings, comparison, checks, and one copy per hash of each recognized report and full log. Other files are represented by their names, sizes and hashes. Importing this JSON displays historical results. Reattach the original files under the same paths for new checks. The viewer never executes saved source.

Limits are 10,000 files per workspace, 512 MiB per hashed file and 128 MiB per JSON file or saved session. The browser reads one whole file at a time to hash it. Cancellation takes effect between files or comparison blocks.

## Development

Other tests and a map of the source are in [Development](../docs/development.md). With Peelback running (`docker compose up -d --build`), run `python3 -B -m unittest discover -s tests -p test_review_server.py -v` from the repository root. Set `PEELBACK_REQUIRE_WORKER=1` to fail the run when the containers are not up. Otherwise the container tests skip.

The browser app uses built-in browser APIs. For regression tests, use Node.js 22 or later in this folder. Playwright is pinned in the lockfile.

```sh
npm ci --ignore-scripts
npm test
npx playwright install chromium
npm run test:browser
```
