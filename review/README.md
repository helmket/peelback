# Unpacker Review

Open [index.html](index.html) directly in a recent browser. There is no server, package install or network connection required. **Explore sample session** loads a small set of synthetic records. Adding real files replaces the example.

## Review a run

For **.NET single-file bundles** and **gzexe** inputs, drop the file and choose **Unpack** in Files. The viewer recognizes the wrapper by content and extracts members in memory. It supports stored and Deflate .NET entries, up to 256 members and 128 MiB of total output. UPX requires the native CLI. The browser can review the resulting output folder.

For ordinary `.zip`, `.gz` or `.tgz` files, choose **Unpack** in Files. Extracted files appear under a virtual `.contents/` folder. Use **Save file** to keep a member. The browser checks ZIP sizes and CRCs, supports Store and Deflate with UTF-8 names, and accepts up to 256 entries and 128 MiB of extracted content per archive. A gzip file yields one decompressed file. Use the CLI for other archive formats.

Choose or drop the whole output folder to preserve relative paths. Selecting files individually works for comparisons and standalone logs. Use **Add folder** to bring in a second run with a different folder name. Adding the same path updates its record.

- **Files** groups identical SHA-256 hashes and shows all original paths. Grouping leaves files on disk intact.
- **Reports** checks sizes and hashes, including individual slices of consolidated files. The integrity index covers every file recorded at the end of a run. Older reports may lack hashes for logs or external inputs. A count check only compares the number of recorded events.
- **Compare** checks bytes at the same position in two files, reports any additional trailing bytes and can save the comparison as JSON.
- **Network** searches saved events by API, method or destination. Expand an event to see all stored fields, including headers and payloads. Simulated events describe offline API calls. **Export counts only** omits all event content.
- **Session** shows recorded versions, compares library versions across runs, and lists script fingerprints when indexes are present.

## Evidence score

A rebuild earns one point each for a matching rebuilt file, all recorded recovered sections matching with no known missing sections, reported complete imports, a reported relocation test, and a reported Windows loading test. The browser performs the first two checks. The others require explicit positive evidence in the report. Missing evidence earns zero. The score does not establish that a binary runs correctly.

## Save and reopen

**Save session** downloads JSON containing the review engine source, file identities, settings, comparison, checks, and one copy per hash of each recognized report and full log. Other files are represented by their names, sizes and hashes. Reopening displays historical results. Reattach the original files under the same paths for new checks. The viewer never executes saved source.

Limits are 10,000 files per workspace, 512 MiB per hashed file and 128 MiB per JSON file or saved session. The browser reads one whole file at a time to hash it. Use the CLI for streaming verification of larger files. Cancellation takes effect between files or comparison blocks.

## Development

The browser app uses built-in browser APIs. For regression tests, use Node.js 22 or later in this folder. Playwright is pinned in the lockfile.

```sh
npm ci --ignore-scripts
npm test
npx playwright install chromium
npm run test:browser
```
