// Pure review logic. Files are supplied by the user, never opened by a path from a report.
function reviewEngine() {
  'use strict';
  const version = '1.0.0';
  const maxBytes = 512 * 1024 * 1024;
  const digestPattern = /^[a-f0-9]{64}$/i;
  const list = value => Array.isArray(value) ? value : [];
  const validSize = value => Number.isSafeInteger(value) && value >= 0;
  const isLog = doc => Array.isArray(doc?.events) && ('mode' in doc || 'event_count' in doc);
  const isReport = doc => typeof doc?.format === 'string' && !!doc.input;
  const isSession = doc => ['peelback-review/1','unpacker-review/1'].includes(doc?.schema);
  const isRun = doc => doc?.schema === 'peelback-session/1' && Array.isArray(doc.inputs);

  async function sha256(blob, inspectBytes) {
    if (blob.size > maxBytes) throw Error('Exceeds the 512 MiB hashing limit');
    const bytes = await blob.arrayBuffer();
    if (inspectBytes) inspectBytes(new Uint8Array(bytes));
    const hash = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(hash), n => n.toString(16).padStart(2, '0')).join('');
  }

  function localPath(value) {
    if (typeof value !== 'string') return null;
    const parts = value.replaceAll('\\', '/').split('/');
    if (parts.some(p => !p || p === '.' || p === '..' || /[:\0]/.test(p))) return null;
    return parts.join('/');
  }

  async function inspect(file, path) {
    const row = {path, size: file.size, file};
    try {
      row.sha256 = await sha256(file, bytes => { row.archive = identify(bytes); });
      if (/\.json$/i.test(path)) {
        if (file.size > 128 * 1024 * 1024) throw Error('JSON exceeds 128 MiB');
        const doc = JSON.parse((await file.text()).replace(/^\uFEFF/, ''));
        if (isLog(doc) || isReport(doc) || isSession(doc) || isRun(doc)) row.doc = doc;
      }
    } catch (e) {
      row.error = e.message;
    }
    return row;
  }

  function group(rows) {
    const byHash = new Map();
    for (const row of rows) {
      const id = row.sha256 || 'error:' + row.path;
      if (!byHash.has(id)) byHash.set(id, []);
      byHash.get(id).push(row);
    }
    return [...byHash.values()];
  }

  function references(report) {
    const refs = [];
    const add = (kind, obj, path = obj?.path) => {
      if (obj && obj.retained !== false) refs.push({kind, path, obj});
    };
    // Standard output folders contain the results only. A name alone is not a file reference.
    if (report.input?.path && report.input.sha256) add('Input', report.input);
    if (report.rebuilt_pe) add('Rebuilt file', report.rebuilt_pe);
    if (report.analysis_image?.path) add('Analysis image', report.analysis_image);
    for (const section of list(report.recovered_sections)) {
      add('Section ' + (section?.section ?? '?'), section || {});
    }
    for (const key of ['layers', 'embedded_pe', 'gzip_resources', 'qml', 'drivers', 'annotations', 'artifacts']) {
      for (const item of list(report[key])) if (item?.path) add(key, item);
    }
    for (const item of list(report.resources?.rcdata)) if (item?.path) add('Resource', item);
    for (const child of list(report.layers)) {
      if (child?.pe_report) refs.push({kind: 'Child report', path: child.pe_report, child: true, obj: child});
    }
    for (const item of list(report.items)) {
      if (item?.report) refs.push({kind: 'Child report', path: item.report, child: true, obj: item});
    }
    if (report.network?.path) refs.push({kind: 'Network log', path: report.network.path, log: true, obj: report.network});
    return refs;
  }

  async function check(ref, parent, rows, cache) {
    const {obj, kind} = ref;
    const path = localPath(ref.path);
    const out = {kind, path: String(ref.path ?? 'Unknown')};
    const result = state => ({...out, state});
    if (!path) return result('Invalid path');
    const row = rows.get(parent + path);
    if (!row) return result('Missing');
    if (row.error || !row.sha256) return result('Unreadable');
    if (ref.child) {
      if (!isReport(row.doc) || row.doc.status === 'failed') return result('Invalid report');
      return result(obj.sha256 && obj.sha256 === row.doc.input?.sha256 ? 'Match' : 'Check input');
    }
    if (ref.log) {
      if (!isLog(row.doc)) return result('Invalid log');
      if (obj.event_count !== row.doc.events.length) return result('Count mismatch');
      if (!obj.sha256) return result('Count only');
    }
    if (!digestPattern.test(obj.sha256)) return result('No valid hash');
    const slice = Object.hasOwn(obj, 'file_offset');
    const offset = slice ? obj.file_offset : 0;
    const size = obj.size ?? (slice ? null : row.size);
    if (!validSize(offset) || !validSize(size) || offset > row.size - size ||
        (!slice && row.size !== size)) return result('Size mismatch');
    if (slice) out.range = [offset, size];
    let actual = row.sha256;
    if (slice && size !== row.size) {
      const key = [row.sha256, offset, size].join(':');
      if (!cache.has(key)) cache.set(key, sha256(row.file.slice(offset, offset + size)));
      try { actual = await cache.get(key); } catch { return result('Unreadable'); }
    }
    return result(actual === obj.sha256.toLowerCase() ? 'Match' : 'Hash mismatch');
  }

  async function assess(row, rows, cache = new Map(), tick = () => {}) {
    const report = row.doc;
    const parent = row.path.slice(0, row.path.lastIndexOf('/') + 1);
    const checks = [];
    const refs = references(report);
    for (const ref of refs) {
      checks.push(await check(ref, parent, rows, cache));
      tick(checks.length, refs.length);
    }
    const q = report.reconstruction_quality || {};
    const missing = list(report.sections_without_file_data).length;
    const sections = list(report.recovered_sections).length;
    const limitations = list(q.remaining_limitations).map(String);
    if (missing) limitations.push(missing + ' sections still lack data');
    if (q.imports?.complete === false) limitations.push('Imports marked incomplete');
    if (q.normal_windows_loading_verified === false) limitations.push('Windows loading unverified');
    if (q.image_base?.relocation_round_trip_verified === false) limitations.push('Relocation unverified');
    const scored = checks.filter(c => c.kind !== 'Child report' &&
      (c.kind !== 'Network log' || report.network?.sha256));
    const matched = scored.filter(c => c.state === 'Match').length;
    // This measures documented evidence, never a probability of successful execution.
    const criteria = [
      ['Rebuilt file matches', checks.some(c => c.kind === 'Rebuilt file' && c.state === 'Match')],
      ['All recorded sections match', sections > 0 && !missing &&
        checks.filter(c => c.kind.startsWith('Section ') && c.state === 'Match').length === sections],
      ['Complete imports reported', q.imports?.complete === true],
      ['Relocation test reported', q.image_base?.relocation_round_trip_verified === true],
      ['Windows load test reported', q.normal_windows_loading_verified === true],
    ];
    const score = report.rebuilt_pe || sections ? criteria.filter(([, ok]) => ok).length : null;
    const failed = checks.some(c => !['Match', 'Count only'].includes(c.state));
    const status = report.status === 'failed' || report.error ? 'Failed' :
      failed ? 'Check files' :
      score !== null && (score < criteria.length || limitations.length) ? 'Partial' :
      report.status === 'partial' || missing ? 'Partial' :
      scored.length ? 'Hashes match' : 'Inspected';
    return {path: row.path, checks, matched, total: scored.length, score, criteria, limitations, status};
  }

  async function compare(a, b, tick = () => {}) {
    const n = Math.min(a.size, b.size);
    const extra = Math.abs(a.size - b.size);
    const block = 1024 * 1024;
    let different = 0, first = null, last = null;
    for (let i = 0; i < n; i += block) {
      const end = Math.min(n, i + block);
      const [left, right] = await Promise.all([a, b].map(async file =>
        new Uint8Array(await file.slice(i, end).arrayBuffer())));
      for (let j = 0; j < left.length; j++) {
        if (left[j] === right[j]) continue;
        different++;
        first ??= i + j;
        last = i + j;
      }
      tick(end, n);
    }
    if (extra) {
      first ??= n;
      last = n + extra - 1;
    }
    return {lengths: [a.size, b.size], compared: n, different, extra, identical: first === null,
      first_difference: first, last_difference: last};
  }

  function session(rows, assessments, settings, comparison, runtime) {
    const documents = Object.create(null);
    const files = [...rows.values()].map(({path, size, sha256, doc, error}) => {
      if (doc && sha256) documents[sha256] = doc;
      return {path, size, sha256, error, document: !!doc};
    });
    return {schema: 'peelback-review/1', version, saved: new Date().toISOString(),
      runtime, settings, files, documents, assessments, comparison,
      reviewSource: reviewEngine.toString()};
  }

  function restore(data) {
    if (!isSession(data) || !Array.isArray(data.files) || data.files.length > 10000 ||
        !data.documents || typeof data.documents !== 'object') throw Error('Invalid review session');
    const rows = new Map();
    for (const f of data.files) {
      const path = localPath(f?.path);
      if (!path || rows.has(path) || !validSize(f.size) ||
          !(digestPattern.test(f.sha256) || (f.error && !f.sha256))) throw Error('Invalid session file');
      const doc = f.document ? data.documents[f.sha256] : undefined;
      if (f.document && !(isReport(doc) || isLog(doc) || isRun(doc))) throw Error('Invalid saved document');
      rows.set(path, {path, size: f.size, sha256: f.sha256, doc, error: f.error});
    }
    return rows;
  }

  function logSummary(logs) {
    const summary = {logs: logs.length, events: 0, dropped: 0, capturedBytes: 0, truncated: 0};
    for (const {doc} of logs) {
      summary.events += doc.events.length;
      if (validSize(doc.dropped_events)) summary.dropped += doc.dropped_events;
      for (const event of doc.events) {
        for (const body of [event?.payload, ...list(event?.payloads)]) {
          if (validSize(body?.captured_bytes)) summary.capturedBytes += body.captured_bytes;
          if (body?.truncated) summary.truncated++;
        }
      }
    }
    return summary;
  }

  // Recognize bundles from their bytes. A stock apphost template has a zero manifest offset.
  const bundleMarker = Uint8Array.from([
    139,18,2,185,106,97,32,56,114,123,147,2,20,215,160,50,
    19,245,185,230,239,174,51,24,238,59,45,206,36,179,106,174
  ]);
  function identify(bytes) {
    if (bytes.length < 4) return null;
    const data = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const magic = data.getUint32(0);
    if ([0x504b0304,0x504b0506].includes(magic)) return {kind:'ZIP'};
    if (magic >>> 8 === 0x1f8b08) return {kind:'gzip',offset:0};
    if (magic >>> 16 === 0x2321) {
      const prefix = bytes.subarray(0,65536);
      const offset = prefix.indexOf(31);
      if (offset > 0 && prefix[offset-1] === 10 && prefix[offset+1] === 139 && prefix[offset+2] === 8) {
        const header = new TextDecoder().decode(prefix.subarray(0,offset));
        if (header.includes('# compressed by gzexe') ||
            (header.includes('tail ') && header.includes('gzip') && /^skip=\d+/m.test(header))) {
          return {kind:'gzexe',offset};
        }
      }
    }
    if (magic >>> 16 !== 0x4d5a && ![0x7f454c46,0xcffaedfe,0xcefaedfe,0xfeedfacf,0xfeedface,
                                      0xcafebabe,0xbebafeca,0xcafebabf,0xbfbafeca].includes(magic)) return null;
    for (let i = bytes.indexOf(139,8); i >= 0; i = bytes.indexOf(139,i+1)) {
      if (bytes[i+1] !== 18 || !bundleMarker.every((b,n) => bytes[i+n] === b)) continue;
      const offset = Number(data.getBigUint64(i-8,true));
      if (offset >= i + bundleMarker.length && offset <= bytes.length - 13) return {kind:'.NET bundle',offset};
    }
    return null;
  }

  async function extractBundle(file, offset, tick) {
    const bytes = await file.slice(offset,offset+2*1024*1024).arrayBuffer();
    const view = new DataView(bytes);
    let at = 0, total = 0;
    const read64 = () => {
      const n = Number(view.getBigUint64(at,true));
      at += 8;
      return n;
    };
    function string() {
      let length = view.getUint8(at++);
      if (length & 128) length = (length & 127) + 128 * view.getUint8(at++);
      if (!length || length > 4096 || at + length > bytes.byteLength) throw Error('Invalid bundle string');
      const name = new TextDecoder('utf-8',{fatal:true}).decode(new Uint8Array(bytes,at,length));
      at += length;
      return name;
    }
    const major = view.getUint32(0,true), count = view.getUint32(8,true);
    if (![1,2,6].includes(major) || view.getUint32(4,true)) throw Error('Unsupported .NET bundle version');
    if (!count || count > 256) throw Error('Expected 1 to 256 bundle members');
    at = 12;
    string();
    if (major >= 2) at += 40;
    const files = [], seen = new Set();
    for (let i = 0; i < count; i++) {
      const start = read64(), size = read64(), packed = major >= 6 ? read64() : 0;
      at++; // member type
      const path = localPath(string());
      if (!path || seen.has(path)) throw Error('Invalid or repeated member path');
      seen.add(path);
      if (start + (packed || size) > offset || size > extractLimit - total) {
        throw Error('Invalid .NET member range or output limit');
      }
      const raw = file.slice(start,start+(packed || size));
      const blob = packed ? await inflate(raw,'deflate-raw',size,n => tick(total+n)) : raw;
      if (blob.size !== size) throw Error('Size mismatch for ' + path);
      files.push({path,file:new File([blob],path.split('/').pop())});
      total += size;
      tick(total);
    }
    return files;
  }

  const extractLimit = 128 * 1024 * 1024;
  const crcTable = Uint32Array.from({length:256}, (_, n) => {
    for (let i = 0; i < 8; i++) n = n & 1 ? (n >>> 1) ^ 0xedb88320 : n >>> 1;
    return n;
  });

  async function inflate(blob, format, limit, tick) {
    const reader = blob.stream().pipeThrough(new DecompressionStream(format)).getReader();
    const chunks = [];
    let length = 0;
    try {
      while (true) {
        const {done, value} = await reader.read();
        if (done) return new Blob(chunks);
        length += value.length;
        if (length > limit) throw Error('Archive exceeds 128 MiB of output');
        chunks.push(value);
        tick(length);
      }
    } finally {
      await reader.cancel().catch(() => {});
    }
  }

  async function extract(file, tick = () => {}, archive) {
    if (file.size > maxBytes) throw Error('Exceeds the 512 MiB input limit');
    archive ??= identify(new Uint8Array(await file.arrayBuffer()));
    if (archive?.kind === '.NET bundle') return extractBundle(file,archive.offset,tick);
    if (archive?.kind === 'gzexe' || archive?.kind === 'gzip') {
      const name = archive.kind === 'gzexe' ? 'unpacked.bin' :
        file.name.replace(/\.tgz$/i,'.tar').replace(/\.gz$/i,'') || 'content';
      return [{path:name, file:new File([await inflate(file.slice(archive.offset),'gzip',extractLimit,tick)],name)}];
    }
    const endStart = Math.max(0, file.size - 65557);
    const end = new DataView(await file.slice(endStart).arrayBuffer());
    let at = end.byteLength - 22;
    while (at >= 0 && (end.getUint32(at,true) !== 0x06054b50 ||
           at + 22 + end.getUint16(at+20,true) !== end.byteLength)) at--;
    if (at < 0) throw Error('ZIP directory missing or incomplete');
    const count = end.getUint16(at+10,true);
    const length = end.getUint32(at+12,true);
    const start = end.getUint32(at+16,true);
    if (count > 256 || length > 8*1024*1024 || start + length !== endStart + at ||
        end.getUint32(at+4,true) || end.getUint16(at+8,true) !== count) {
      throw Error('Choose a single ZIP with up to 256 entries and no ZIP64 extensions');
    }
    const directory = new DataView(await file.slice(start,start+length).arrayBuffer());
    const entries = [], paths = new Set();
    let total = 0, pos = 0;
    for (let i = 0; i < count; i++) {
      if (pos + 46 > length || directory.getUint32(pos,true) !== 0x02014b50) throw Error('Invalid ZIP directory');
      const u16 = n => directory.getUint16(pos+n,true);
      const u32 = n => directory.getUint32(pos+n,true);
      const method = u16(10), crc = u32(16), packed = u32(20), expected = u32(24), offset = u32(42);
      const nameEnd = pos + 46 + u16(28);
      const next = nameEnd + u16(30) + u16(32);
      if (next > length || offset + 30 > start) throw Error('Invalid ZIP entry bounds');
      if (u16(8) & 1 || ![0,8].includes(method)) throw Error('Choose a ZIP using Store or Deflate without encryption');
      const bytes = new Uint8Array(directory.buffer,pos+46,u16(28));
      const name = new TextDecoder('utf-8',{fatal:true}).decode(bytes);
      pos = next;
      if (name.endsWith('/')) continue;
      const path = localPath(name);
      if (!path || paths.has(path)) throw Error('Invalid or duplicate ZIP member path');
      paths.add(path);
      if (expected > extractLimit - total) throw Error('Archive exceeds 128 MiB of output');
      const local = new DataView(await file.slice(offset,offset+30).arrayBuffer());
      const from = offset + 30 + local.getUint16(26,true) + local.getUint16(28,true);
      if (local.getUint32(0,true) !== 0x04034b50 || from + packed > start ||
          local.getUint16(8,true) !== method || (method === 0 && packed !== expected)) {
        throw Error('Invalid ZIP local header');
      }
      const input = file.slice(from,from+packed);
      const blob = method === 0 ? input : await inflate(input,'deflate-raw',expected,n => tick(total+n));
      if (blob.size !== expected) throw Error('Size mismatch for ' + path);
      let checksum = 0xffffffff;
      for (const byte of new Uint8Array(await blob.arrayBuffer())) {
        checksum = crcTable[(checksum ^ byte) & 255] ^ (checksum >>> 8);
      }
      if ((checksum ^ 0xffffffff) >>> 0 !== crc) throw Error('CRC mismatch for ' + path);
      entries.push({path,file:new File([blob],path.split('/').pop())});
      total += expected;
      tick(total);
    }
    if (!entries.length) throw Error('This archive contains no files');
    return entries;
  }

  return {version, sha256, isReport, isLog, isSession, isRun, inspect, group, assess, extract,
    compare, session, restore, logSummary, localPath, list, references};
}
if (typeof module !== 'undefined') module.exports = reviewEngine();
