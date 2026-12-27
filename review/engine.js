// Pure review logic. Files are supplied by the user, never opened by a path from a report.
function reviewEngine() {
  'use strict';
  const version = '1.0.0';
  const maxBytes = 512 * 1024 * 1024;
  const digestPattern = /^[a-f0-9]{64}$/i;
  const list = value => Array.isArray(value) ? value : [];
  const validSize = value => Number.isSafeInteger(value) && value >= 0;
  const isLog = doc => Array.isArray(doc?.events) && ('mode' in doc || 'event_count' in doc);
  const isReport = doc => typeof doc?.format === 'string' && typeof doc.input === 'object' && !!doc.input;
  const isSession = doc => ['peelback-review/1','unpacker-review/1'].includes(doc?.schema);
  const isRun = doc => doc?.schema === 'peelback-session/1' && Array.isArray(doc.inputs);
  // Formats that are code themselves. Peelback reads them instead of running them in the emulator.
  // The scripts of these formats are made of commands rather than of calls into libraries.
  const isCommands = format => ['batch','powershell','vbscript','shell'].includes(format);
  const isCode = format => isCommands(format) || ['python','python-bytecode','javascript','java','java-class'].includes(format);
  const levels = {low:'low', some:'some', high:'high', 'very-high':'very high', unknown:'unknown'};

  // How suspicious the program looks, or nothing when the report does not say it in full.
  function suspicion(doc) {
    const score = doc?.score;
    if (!Number.isInteger(score?.value) || score.value < 0 || score.value > 100 || !Object.hasOwn(levels,score.level) ||
        typeof score.text !== 'string' || !score.text || !(score.limit === undefined || typeof score.limit === 'string') ||
        !Array.isArray(score.reasons) || !score.reasons.every(reason => Number.isInteger(reason?.points) &&
          typeof reason.what === 'string' && typeof reason.detail === 'string')) return null;
    return {value:score.value, level:levels[score.level], text:score.text, reasons:score.reasons, limit:score.limit};
  }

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

  // A name never makes a file unreadable. It becomes a relative path that no other member of the set has.
  function safePath(value, used) {
    const parts = String(value).split(/[\\/]/).filter(p => p && p !== '.');
    const path = parts.map(p => p === '..' ? '_' : p.replace(/[:\0]/g,'_')).join('/') || 'unnamed';
    let unique = path;
    for (let n = 2; used.has(unique); n++) unique = path.replace(/(\.[^./]*)?$/, '-' + n + '$1');
    used.add(unique);
    return unique;
  }

  // The name under which the server takes a file. A program from an archive can have one that Windows does not allow.
  function uploadName(value) {
    let name = value.replace(/[\\/:*?"<>|\x00-\x1f]/g,'_');
    if (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i.test(name)) name = '_' + name;
    const end = /\.[^. ]{1,12}$/.exec(name)?.[0] ?? '';
    const letters = [...name.slice(0,name.length - end.length)];
    while (new Blob([...letters,end]).size > 240) letters.pop();
    return (letters.join('') + end).replace(/[ .]+$/,'') || 'file';
  }

  // Whether the bytes are a Windows program, whatever its name says.
  function isProgram(bytes) {
    const data = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const at = data.byteLength >= 64 && data.getUint16(0) === 0x4d5a ? data.getUint32(60,true) : Infinity;
    return at + 4 <= data.byteLength && data.getUint32(at) === 0x50450000;
  }

  async function inspect(file, path) {
    const row = {path, size: file.size, file};
    try {
      row.sha256 = await sha256(file, bytes => { row.archive = identify(bytes); row.program = isProgram(bytes); });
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

  // Keep only the documents that Peelback wrote. A JSON file from inside a sample can look like any of them, so below
  // the top of an output folder only what the reports there name counts, and in an archive only an output folder.
  // A row marked `output` is the report of a run that was started from the page, wherever its input lies.
  function dropForeign(rows) {
    const named = new Set(), outputs = [];
    const read = folder => {
      const doc = rows.get(folder + 'report.json').doc;
      named.add(folder + 'report.json').add(folder + localPath(doc.network?.path));
      for (const name of ['integrity.json','session.json']) named.add(folder + name);
      for (const child of [...list(doc.layers).map(layer => layer?.pe_report),...list(doc.items).map(item => item?.report)]) {
        const path = folder + localPath(child);
        if (path.endsWith('/report.json') && !named.has(path) && isReport(rows.get(path)?.doc)) read(path.slice(0,-'report.json'.length));
      }
    };
    // Where a file is in the innermost output folder around it.
    const place = path => {
      const folder = outputs.filter(output => path.startsWith(output)).pop();
      return folder === undefined ? undefined : path.slice(folder.length);
    };
    const folders = [...rows.values()].filter(row => /(^|\/)report\.json$/.test(row.path) && isReport(row.doc))
      .map(row => row.path.slice(0,-'report.json'.length)).sort((a,b) => a.length - b.length);
    for (const folder of folders) {
      // Another output folder may lie beside the files of this one. Peelback itself nests what it finds deeper.
      if (named.has(folder + 'report.json') ||
          !rows.get(folder + 'report.json').output && place(folder)?.split('/').length > 2) continue;
      outputs.push(folder);
      read(folder);
    }
    for (const [path,row] of rows) {
      if (row.doc && !named.has(path) && (place(path)?.includes('/') ?? row.extracted)) rows.set(path,{...row,doc:undefined});
    }
    return rows;
  }

  // The reports, the outermost first: a folder can list its files in any order.
  function reports(rows) {
    const depth = row => row.path.split('/').length;
    return [...rows.values()].filter(row => isReport(row.doc)).sort((a,b) => depth(a) - depth(b));
  }

  // Whether the first bytes of a file are text, whatever its name says.
  function isText(bytes) {
    if (bytes[0] === 255 && bytes[1] === 254 || bytes[0] === 254 && bytes[1] === 255) return true;
    if (bytes.some(b => b < 32 && ![9,10,12,13,27].includes(b))) return false;
    try { new TextDecoder('utf-8',{fatal:true}).decode(bytes,{stream:true}); }
    catch { return false; }
    return true;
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
    if (report.final_result) add('Innermost program', report.final_result);
    if (report.analysis_image?.path) add('Analysis image', report.analysis_image);
    if (report.code_result?.path) add('Readable code', report.code_result);
    if (report.section_map?.path) add('Section map', report.section_map);
    for (const section of list(report.recovered_sections)) {
      if (section?.retained !== false) refs.push({kind:'Section ' + (section?.section ?? '?'),
        path:section?.path, obj:section || {}, section:true});
    }
    for (const key of ['layers', 'embedded_pe', 'gzip_resources', 'qml', 'drivers', 'annotations', 'artifacts']) {
      for (const item of list(report[key])) if (item?.path) add(key, item);
    }
    for (const item of list(report.resources?.rcdata)) if (item?.path) add('Resource', item);
    if (report.resources?.manifest?.sha256 && report.resources.manifest.path) add('Resource', report.resources.manifest);
    if (report.wrappers?.overlay?.path) add('Overlay', report.wrappers.overlay);
    for (const key of ['costura_extracted','inflated','embedded_images']) {
      for (const item of list(report.dotnet?.[key])) if (item?.path) add('Resource', item);
    }
    for (const backend of list(report.backends)) {
      for (const item of list(backend?.artifacts)) if (item?.path) add('artifacts', item);
    }
    for (const child of list(report.layers)) {
      if (child?.result) add('Unpacked layer', child.result);
      if (child?.pe_report) refs.push({kind: 'Child report', path: child.pe_report, child: child.pe_report_sha256 ?? true, obj: child});
    }
    for (const item of list(report.items)) {
      // Without a hash of its own, the report of a file that could not be unpacked has nothing to match it with.
      if (item?.report && (item.status !== 'failed' || item.report_sha256)) refs.push({kind: 'Child report', path: item.report, child: item.report_sha256 ?? true, obj: item});
    }
    const log = report.network;
    if (log?.path && log.retained !== false) refs.push({kind: 'Network log', path: log.path, log: true, obj: log});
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
    // A file that is not valid JSON still has its bytes and its hash.
    if (!row.sha256) return result('Unreadable');
    if (ref.child) {
      if (ref.child !== true) return result(ref.child === row.sha256 ? 'Match' : 'Hash mismatch');
      if (!isReport(row.doc) || row.doc.status === 'failed') return result('Invalid report');
      // An older report does not say what the report inside held, only which file it was about.
      return result(obj.sha256 && obj.sha256 === row.doc.input?.sha256 ? 'Input only' : 'Check input');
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

  // Checks that found nothing wrong.
  const fine = check => ['Match','Count only','Input only'].includes(check.state);

  // A report that differs from the hash another one recorded for it is no evidence, for its rebuild neither.
  function distrust(items) {
    const changed = new Set();
    for (const {path,checks} of items) {
      const folder = path.slice(0,path.lastIndexOf('/') + 1);
      for (const check of list(checks)) {
        if (['Hash mismatch','Size mismatch'].includes(check.state) && !check.range) changed.add(folder + localPath(check.path));
      }
    }
    for (const item of items) if (changed.has(item.path)) Object.assign(item,{altered:true,score:null,status:'Check files'});
    return items;
  }

  // The report on a layer that has its own. One that changed after the run says nothing about the program.
  function layerReport(row, layer, rows) {
    const path = localPath(layer?.pe_report);
    const inner = path && rows.get(row.path.slice(0,row.path.lastIndexOf('/') + 1) + path);
    return isReport(inner?.doc) && (layer.pe_report_sha256 ?? inner.sha256) === inner.sha256 ? inner : undefined;
  }

  // An internal error ended the emulator, so the run shows only what happened before it.
  const stoppedEarly = doc => doc?.emulator_stopped === true || list(doc?.backends).some(b => b?.backend === 'unicorn' &&
    (b.emulator_error || (b.status === 'failed' && b.error)));

  // Programs further inside have their own reports, with warnings and errors the main report does not repeat.
  function findings(row, rows) {
    const stopped = [], nested = [];
    for (const layer of list(row.doc.layers)) {
      const inner = layerReport(row,layer,rows)?.doc;
      if (!inner) continue;
      if (stoppedEarly(inner)) stopped.push(layer.id);
      for (const warning of list(inner.warnings)) nested.push((layer.name ?? 'Unnamed') + ': ' + warning);
    }
    return {stopped, warnings:[...list(row.doc.warnings).map(String),...nested]};
  }

  // A restored report has no files to check. What the saved run found wrong with it still holds.
  const archived = (row, rows, saved) => ({path:row.path, status:'Archived', ...findings(row,rows),
    altered:list(saved).some(item => item?.path === row.path && item.altered) || undefined});

  // Whether a program inside has a report that is missing here or differs from the one Peelback wrote.
  const unreadLayers = (row, rows) => list(row.doc.layers).some(layer => layer?.pe_report_omitted ||
    layer?.pe_report && !layerReport(row,layer,rows));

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
    if (missing) limitations.push(missing + (missing === 1 ? ' section still lacks data' : ' sections still lack data'));
    if (q.imports?.complete === false) limitations.push('Imports marked incomplete');
    if (q.normal_windows_loading_verified === false) limitations.push('Windows loading unverified');
    if (q.image_base?.relocation_round_trip_verified === false) limitations.push('Relocation unverified');
    const scored = checks.filter((c,i) => refs[i].child !== true &&
      (c.kind !== 'Network log' || report.network?.sha256));
    const matched = scored.filter(c => c.state === 'Match').length;
    // This measures documented evidence, never a probability of successful execution.
    const criteria = [
      ['Rebuilt file matches', checks.some(c => c.kind === 'Rebuilt file' && c.state === 'Match')],
      ['All recorded sections match', sections > 0 && !missing &&
        checks.filter((c,i) => refs[i].section && c.state === 'Match').length === sections],
      ['Complete imports reported', q.imports?.complete === true],
      ['Relocation test reported', q.image_base?.relocation_round_trip_verified === true],
      ['Windows load test reported', q.normal_windows_loading_verified === true],
    ];
    const score = report.rebuilt_pe || sections ? criteria.filter(([, ok]) => ok).length : null;
    const failed = !checks.every(fine);
    const status = report.status === 'failed' || report.error ? 'Failed' :
      failed ? 'Check files' :
      score !== null && (score < criteria.length || limitations.length) ? 'Partial' :
      report.status === 'partial' || missing ? 'Partial' :
      scored.length ? 'Hashes match' : 'Inspected';
    return {path: row.path, checks, matched, total: scored.length, score, criteria, limitations, status,
      ...findings(row,rows)};
  }

  // Layers that came out of the input itself or out of an archive in it, but not out of another program.
  function directLayers(doc) {
    const layers = list(doc.layers);
    const direct = layer => {
      for (let up = layers[layer?.parent], steps = 0; up && steps < layers.length; up = layers[up.parent], steps++) {
        if (up.id === 0) return true;
        if (up.executable) return false;
      }
      return false;
    };
    return layers.filter(direct);
  }

  // How the program ended in the emulator, unless it simply finished.
  function endOfRun(doc, emulation) {
    const said = [];
    const code = emulation?.exit_code;
    if (emulation?.ended === 'time') said.push('The program was still running at the time limit, so its later steps are unknown.');
    if (emulation?.ended === 'settled') said.push('Peelback stopped the program a few seconds after it released a payload or seemed to reach its ' +
      'original code, so its later steps are unknown.');
    if (emulation?.ended === 'crash') said.push('The program crashed there, so its later steps are unknown.');
    if (emulation?.ended === 'waiting') said.push('The program ended up waiting for input or for another program.');
    if (emulation?.ended === 'exit' && code) {
      said.push('The program ended itself with exit code ' + (code > 0xffff ? '0x' + code.toString(16).toUpperCase() : code) +
        ', which often means an error.');
    }
    if (emulation?.exports_run) {
      said.push('Peelback called ' + emulation.exports_run + (emulation.exports_total ?
        ' of the ' + emulation.exports_total + ' functions this library exports.' :
        ' exported function' + (emulation.exports_run === 1 ? '.' : 's.')));
    }
    return said;
  }

  // What the loader had to choose between, when the report names the layer. No uncertain_run means they were released.
  function rivals(doc, final) {
    const at = final.uncertain_layer;
    if (!Number.isInteger(at)) return null;
    const name = String(list(doc.layers)[at]?.name ?? 'A program inside');
    // A sentence stays readable with a long name. The layer list shows it in full.
    const who = at === 0 ? isCode(doc.format) ? 'The code' : 'The loader' : name.length > 60 ? name.slice(0,57) + '...' : name;
    return {run: final.uncertain_run ?? 'released', who};
  }

  // The sign in the loader scan that is about what the program can do, not about packing.
  const injectionSign = 'Imports the calls that start code in another process';
  const reopened = 'unpacked executable, opened again';
  const rebuildLimit = 'The unpacked program did not fit in the output limit';

  function describeResult(doc, item) {
    if (item.altered) return {heading:'Report changed after the run', verifiedPath:null,
      messages:['This report differs from the one Peelback wrote, so nothing in it is certain. Unpack the file again.']};
    const gaps = list(doc.sections_without_file_data);
    const missing = gaps.length;
    const partial = missing > 0 || doc.status === 'partial' || doc.extraction?.status === 'partial';
    const final = doc.final_result;
    const own = list(doc.layers)[final?.layer];
    const analyzed = list(doc.layers)[final?.analysis_layer ?? final?.layer];
    // Only a rebuild can be incomplete. Without one, the file on offer is the program as Peelback found it.
    const rebuiltPart = !!final?.appended_omitted || final?.status === 'partial' && !final.not_emulated && !!analyzed?.result;
    // A program that only lay in archives, or that another program carries without unpacking it, was never packed.
    const above = [];
    for (let up = list(doc.layers)[own?.parent]; up && !above.includes(up); up = list(doc.layers)[up.parent]) above.push(up);
    const unpacked = !!analyzed?.result || !!analyzed?.unpacked || own?.origin === reopened || doc.status === 'payload-extracted' ||
      above.some(up => ['upx','gzexe'].includes(up.format) || up.status === 'payload-extracted');
    const plain = !!own && !unpacked && !above.some(up => up.format === 'pe');
    const candidates = [
      ['Innermost program', final, rebuiltPart ? 'Save partial executable' :
        !unpacked || final?.not_emulated || final?.depth_limit || final?.still_packed || ['extracted','partial'].includes(final?.status) ?
          'Save inner program' : final?.entry_unknown ? 'Save rebuilt file' : 'Save unpacked program'],
      ['Rebuilt file', doc.rebuilt_pe, partial ? 'Save partial executable' : 'Save rebuilt file'],
      ['layers', doc.extraction, 'Save unpacked file'],
      ['Analysis image', doc.analysis_image, doc.analysis_image?.layout === 'file' ? 'Save analysis image' : 'Save memory image'],
      ['Section map', doc.section_map, 'Save section map']
    ].filter(([,ref]) => ref?.path && ref.retained !== false);
    const output = candidates.find(([kind,ref]) => item.checks?.some(c =>
      c.kind === kind && c.path === ref.path && c.state === 'Match' && !c.range));
    const gapNames = gaps.map(g => g?.section || 'unnamed').join(', ');
    const stopped = stoppedEarly(doc);
    const reason = doc.error || doc.extraction?.reason || doc.layers?.[0]?.reason;
    const problems = list(item.checks).filter(c => !fine(c));
    const locked = list(doc.layers).some(layer => layer?.locked === 'password');
    const unreadable = list(doc.layers).some(layer => layer?.locked === 'unsupported');
    const messages = [];
    const packedStart = 'Peelback did not find where the original program starts, so the file still begins in the code of the packer.';
    // An archive that only a password stands in the way of is not a run that broke.
    const shut = (locked || unreadable) && !candidates.length && doc.format !== 'pe';
    const failed = !shut && (doc.status === 'failed' || doc.error || doc.status === 'blocked' || doc.extraction?.status === 'blocked');
    const full = list(item.warnings ?? doc.warnings).some(w => /output limit|payloads than Peelback keeps/.test(w));
    let extracted = 0;
    let heading;
    if (!item.checks) {
      heading = 'Saved report';
      messages.push('This snapshot contains the earlier results. Add the original output folder to check the files again.');
    } else if (doc.status === 'invalid') {
      heading = 'Damaged executable';
      messages.push('This file starts like a Windows program, but Peelback can’t read it: ' + (reason || 'unknown reason') + '.',
        'If you downloaded it, the download may be incomplete.');
    } else if (failed) {
      heading = 'Unpacking stopped';
      messages.push(reason || 'Peelback could not finish this file. See the technical details below.');
    } else if (candidates.length && !output) {
      heading = 'Could not verify the output file';
      messages.push('The file is missing or differs from the report. Add the original output folder to check it again.');
    } else if (doc.format === 'integrity-v1') {
      heading = problems.length ? 'Some files need attention' : item.total ? 'All recorded files match' : 'No files to check';
      messages.push('This index checks the files saved during the run. Select the main report for unpacking results.');
    } else if (output?.[0] === 'Innermost program') {
      const script = isCode(doc.format);
      const count = own?.depth ?? 1;
      const run = own?.origin === reopened ? undefined : own?.run;
      if (final.not_emulated) {
        heading = 'Time limit reached';
        messages.push('Peelback reached a program inside this file, then ran out of time before it could run it in the emulator. ' +
          'It may still be packed. Save it and unpack it on its own.');
      } else if (rebuiltPart) {
        heading = 'Incomplete program';
        messages.push('Peelback reached the program inside this file but could not recover all of it.');
      } else if ((final.reason ?? analyzed?.reason) === rebuildLimit) {
        heading = 'Rebuild exceeded the output limit';
        messages.push('Peelback unpacked the inner program, but the rebuild did not fit within the output limit. ' +
          'You can save the inner file as it was found.');
      } else if ((final.reason ?? analyzed?.reason) === 'The emulator did not finish rebuilding the program') {
        heading = 'Rebuild did not finish';
        messages.push('The emulator did not finish rebuilding the inner program. You can save the inner file as it was found.');
      } else if (final.status === 'extracted') {
        heading = 'Inner program not analyzed';
        messages.push('Peelback saved a program inside this file but did not analyze it. Save it and unpack it on its own.');
      } else if (final.depth_limit) {
        heading = 'Nesting limit reached';
        messages.push('Peelback reached its limit for programs inside programs, and there is more inside this one. ' +
          'Save it and unpack it on its own.');
      } else if (final.still_packed) {
        heading = 'Program possibly still packed';
        messages.push('Peelback reached the program inside this file. It shows signs of packing that Peelback could not remove.');
      } else if (final.status === 'partial') {
        heading = 'Inner program not fully analyzed';
        messages.push('Peelback saved a program inside this file but could not finish analyzing it. It may be packed. ' +
          'Save it and unpack it on its own.');
      } else if (final.entry_unknown) {
        heading = 'Sections recovered';
        messages.push('Peelback reached the program inside this file and recovered its sections.');
      } else if (script) {
        heading = 'Program found inside';
        messages.push('This code carries a Windows program, and Peelback saved it.' + (run === 'started' ? ' The code starts it.' : '') +
          (unpacked ? ' The program was packed, and Peelback unpacked it.' : ''));
      } else {
        heading = plain ? 'Program extracted' : unpacked ? 'Program unpacked' : 'Inner program found';
        messages.push(count > 1 && final.analysis_layer === undefined ? 'Peelback followed the program through ' + count + ' layers.' :
          doc.status !== 'payload-extracted' && run === 'started' ? 'Peelback saved the program that was started.' :
          doc.status !== 'payload-extracted' ? 'Peelback saved the program inside this file.' +
            (plain && analyzed?.status === 'inspected' ? ' It found no packing in it.' : '') :
          final.uncertain ? 'This file is a loader.' :
          run === 'started' ? 'This file is a loader. Peelback saved the program it starts.' :
          run === 'scheduled' || stopped || own?.launch_uncertain ? 'This file is a loader. Peelback saved the program inside it.' :
          'This file is a loader. Peelback saved the program inside it, but did not see the loader start it.');
      }
      const choice = final.uncertain ? rivals(doc,final) : null;
      if (final.uncertain) {
        messages.push(choice?.run === 'started' ? choice.who + ' starts more than one program. ' +
          'Peelback followed the one it started first. The layers below list the programs Peelback saved.' :
          choice?.run === 'scheduled' ? choice.who + ' sets more than one program to run later, and nothing shows which one ' +
          'runs first. Check the layers below.' :
          choice ? choice.who + ' released more than one program, and nothing shows which one it runs. Check the layers below.' :
          'There was more than one program to choose from on the way to this one. Check the layers below.');
      }
      if (run === 'scheduled' && choice?.run !== 'scheduled') {
        messages.push('This program is set to run later. Peelback did not see it run.');
      }
      if (own?.launch_uncertain) {
        messages.push('The ' + (script ? 'code' : 'loader') + ' may start this program, but Peelback could not tell whether it does.');
      }
      if (final.entry_unknown) messages.push(packedStart);
      messages.push(final.dll ? 'It is a DLL, so it runs inside another program and does not start by itself.' :
        'Whether it runs on Windows is still unknown.');
    } else if (final?.retained === false) {
      heading = 'Output limit exceeded';
      messages.push('Peelback reached a program inside this file, but it did not fit in the output limit.');
    } else if (doc.rebuild_omitted) {
      heading = 'Rebuild exceeded the output limit';
      messages.push('Peelback analyzed the program, but the rebuild did not fit within the output limit.');
      if (output?.[0] === 'Analysis image') messages.push('You can save the analysis image for inspection.');
    } else if (isCode(doc.format) && !doc.items) {  // A run over a folder is also called batch.
      const pieces = list(doc.layers)
        .filter(layer => isCode(layer?.format) && layer.parent !== null && layer.status !== 'duplicate').length;
      if (doc.status === 'partial') {
        const why = String(doc.layers?.[0]?.reason ?? list(doc.warnings)[0] ?? 'Some of it uses something Peelback does not read')
          .replace(/\.$/,'');
        heading = doc.code_result || pieces ? 'Code not fully read' : 'Code could not be read';
        messages.push(why + '.', 'Something may be hidden in the part that was not read.');
      } else if (doc.status === 'decoded') {
        heading = 'Hidden code opened';
        messages.push(pieces ? 'Peelback opened ' + pieces + (pieces === 1 ? ' piece' : ' pieces') + ' of hidden code.' :
          'Peelback opened something that was hidden in this code.');
      } else {
        heading = 'No hidden code';
        messages.push('Peelback read this ' + (doc.about?.kind ?? 'code') + ' and found no code hidden in it.');
        if (list(doc.actions).length) messages.push('What it does is listed below.');
      }
    } else if (doc.status === 'payload-extracted') {
      heading = 'Payload extracted';
      messages.push('This file is a loader. Peelback saved the data it released while it ran in the emulator.');
    } else if (output?.[0] === 'Rebuilt file') {
      heading = partial ? 'Incomplete rebuild' : doc.rebuilt_pe.entry_unknown ? 'Sections recovered' : 'Program unpacked';
      messages.push(missing ? 'Peelback could not recover ' + missing + (missing === 1 ? ' section.' : ' sections.') :
        partial ? 'Peelback saved a rebuilt file but could not recover all the data.' :
        doc.rebuilt_pe.entry_unknown ? 'The saved file matches the report.' :
        'Peelback unpacked this file and saved a copy of the program.');
      if (doc.rebuilt_pe.entry_unknown) messages.push(packedStart);
      const quality = doc.reconstruction_quality;
      if (quality?.imports?.complete === false) messages.push('Some links to Windows libraries are missing.');
      if (doc.rebuilt_pe.appended_size) {
        messages.push('The data appended to the packed file (' + doc.rebuilt_pe.appended_size + ' bytes) was kept at the end.');
      }
      if (quality?.normal_windows_loading_verified !== true) messages.push('Whether it runs on Windows is still unknown.');
    } else if (doc.format === 'pe') {
      const recovered = list(doc.recovered_sections).filter(section => section?.retained !== false).length;
      const inside = directLayers(doc);
      const found = inside.filter(layer => layer.executable && layer.retained !== false && layer.status !== 'invalid' &&
        list(doc.layers)[layer.duplicate_of]?.status !== 'invalid' && layer.duplicate_of !== 0);
      const programs = new Set(found.map(layer => layer.duplicate_of ?? layer.id)).size;
      const signs = list(doc.packing_signs?.reasons);
      const written = inside.filter(layer => ['released','scheduled'].includes(layer.run)).length;
      const later = inside.filter(layer => layer.run === 'scheduled').length;
      const setLater = later ? ' It sets ' + (later === 1 ? 'one' : later) + ' to run later.' : '';
      const bundled = Object.values(doc.wrappers ?? {}).reduce((count,wrapper) => count + list(wrapper?.items).length,0) +
        inside.filter(layer => layer.parent !== 0 && layer.path).length;
      const emulation = list(doc.backends).find(backend => backend?.backend === 'unicorn');
      const managed = Boolean(doc.image?.cli_rva);
      const ending = endOfRun(doc,emulation);
      const copied = emulation?.copies_itself && !emulation.dumped_payloads && !written &&
        'In the emulator, the program only released copies of itself.';
      heading = doc.still_packed ? 'Possibly still packed' : 'No rebuilt executable';
      // With missing sections, the sentences about what could not be recovered come first.
      const saved = !missing && (programs || bundled);
      if (programs && !missing) {
        heading = programs === 1 ? 'Program found inside' : 'Programs found inside';
        messages.push((programs === 1 ? 'This file stores another program.' : 'This file stores ' + programs + ' other programs.') +
          ' Peelback saved ' + (programs === 1 ? 'it' : 'them') + (stopped || found.some(layer => layer.run === 'started') ? '.' :
            ' but did not see this file start ' + (programs === 1 ? 'it.' : 'one.')) + setLater);
        if (doc.still_packed) messages.push('The file also shows signs of packing that Peelback could not remove.');
      } else if (doc.still_packed) {
        const sign = [...list(doc.loader_signs).filter(s => s !== injectionSign),...signs].find(s => typeof s === 'string');
        messages.push('Peelback saw signs of packing but could not unpack this file' + (sign ? ': ' + sign + '.' : '.'));
      }
      if (gapNames) messages.push('Peelback couldn’t recover the ' + gapNames + (missing === 1 ? ' section.' : ' sections.'));
      if (output?.[0] === 'Section map') {
        const count = list(doc.section_map.ranges).length;
        messages.push('The section map contains ' + count + (count === 1 ? ' section' : ' sections') +
          (recovered ? '.' : ' from the original file.') +
          ' Missing bytes are filled with zeros. This file can’t run.');
      } else if (output?.[0] === 'Analysis image') {
        messages.push(doc.analysis_image.layout === 'file' ? 'You can save the supplied analysis image.' :
          'You can save the memory image for inspection. It can’t run as a Windows program.');
      } else if (recovered) {
        messages.push('Peelback recovered individual sections. Open Files to inspect them.');
      } else if (partial && !saved) {
        messages.push('This run saved no recovered sections or memory image.');
      } else if (programs) {
        if (managed) messages.push('It is a .NET program, and Peelback does not run .NET code.');
        if (!doc.still_packed && !signs.length) messages.push('The file itself shows no signs of packing.');
      } else if (doc.still_packed) {
        messages.push(managed ? 'This is a .NET program, and Peelback does not run .NET code.' : copied ||
          [...(ending.length ? ending : ['The hidden part may need something the emulator does not offer.']),
            'The technical details list what the emulator ran into.'].join(' '));
      } else if (bundled) {
        heading = 'Files found inside';
        messages.push('This file bundles ' + (bundled === 1 ? 'one file' : bundled + ' files') + '. Open Files to preview or save ' +
          (bundled === 1 ? 'it.' : 'them.'));
      } else if (!list(doc.packer_candidates).length && !list(doc.packer_section_indicators).length) {
        heading = stopped ? 'Check not finished' : 'No packing found';
        messages.push('No section is marked as missing file data, and no packer signature matched.');
        messages.push(copied ||
          (written ? ['In the emulator, the program wrote ' + (written === 1 ? 'one file' : written + ' files') +
            (stopped ? '.' : ' and did not start ' + (written === 1 ? 'it.' : 'them.')) + setLater +
            ' Open Files to preview or save ' + (written === 1 ? 'it.' : 'them.'), ...ending].join(' ') :
          emulation?.status === 'no-results' && list(emulation.dumped_payloads).some(payload => payload.retained === false) ?
            'The emulator found payloads that did not fit within the output limit.' :
          emulation?.status === 'no-results' && emulation.arch ?
            ['Peelback also ran the program in its emulator and saw it unpack nothing.',...ending,
              'The emulator covers only part of Windows, so something well hidden could be missed.'].join(' ') :
          stopped ? 'This result rests mostly on the file itself.' :
          emulation?.status === 'completed' ? ['Peelback also ran the program in its emulator and found no further program in it.',
            ...ending].join(' ') :
          emulation?.status === 'no-results' ? 'Peelback could not run this file in its emulator: ' +
            (emulation.reason ?? 'unknown reason') + '. Something small or well hidden could be missed.' :
          emulation?.status === 'skipped' && emulation.reason ? 'Peelback skipped emulation. ' + emulation.reason + '.' :
          managed ? 'This is a .NET program. Peelback does not run .NET code, so anything that code decrypts could be missed.' :
          'Peelback did not emulate this file, so something small or well hidden could be missed.'));
      } else {
        messages.push('Peelback inspected the executable but could not produce a separate unpacked copy.');
      }
      if (partial && saved) messages.push('Not everything could be recovered. Open Files to see what was saved.');
    } else if (doc.format === 'batch') {
      heading = 'Batch results';
      const lost = list(doc.items).filter(entry => entry?.status === 'failed').length;
      if (lost) messages.push(lost + ' of ' + list(doc.items).length + (list(doc.items).length === 1 ? ' file' : ' files') + ' could not be unpacked.');
      messages.push(item.alone ? 'Add the whole output folder to see what happened to each file.' :
        'Select a report below to see what happened to each file.');
    } else if (doc.format === 'unknown' && doc.status === 'unsupported') {
      heading = 'File type not supported';
      messages.push('Peelback opens Windows programs, archives and scripts (Python, JavaScript, Java, batch, PowerShell, VBScript and shell). It does not read this kind of file, ' +
        'so nothing in it was checked.');
    } else {
      // Count the files themselves, not the archive levels around them or what Peelback made from them.
      const inside = directLayers(doc);
      const parents = new Set(inside.map(layer => layer.parent));
      const files = inside.filter(layer => layer.retained !== false && (layer.executable || !parents.has(layer.id)));
      extracted = files.filter(layer => layer.path).length || (output ? 1 : 0);
      heading = !extracted ? locked || unreadable ? 'Protected by a password' : 'No files extracted' :
        extracted === 1 ? 'Peelback extracted one file' : 'Peelback extracted ' + extracted + ' files';
      if (!(locked || unreadable || extracted && full)) messages.push(!extracted ? reason ||
        (partial ? 'Peelback could not open the contents. See Warnings for the reason.' :
          'Peelback found no supported content to extract.') :
        partial ? 'Some contents could not be recovered. Open Files to see what was saved.' :
        'Open Files to preview or save individual files.');
      const packed = files.filter(layer => layer.executable && ['decoded','sections-recovered'].includes(layer.status));
      if (packed.length) {
        messages.unshift(packed.length === 1 ? packed[0].name + ' was packed, and Peelback unpacked it.' :
          packed.length + ' programs in it were packed, and Peelback unpacked them.');
      }
    }
    if (locked || unreadable) {
      messages.push((heading === 'Protected by a password' ? 'The contents are' : 'Some of the contents are') +
        ' protected by a password. Peelback did not open them, so nothing in them was checked.' +
        (locked ? '' : ' It reads encrypted ZIP files only. Extract this archive yourself and add the files.'));
    }
    if (full) messages.push('Some files or data did not fit. See Warnings for what was left out.');
    if (extracted && (locked || unreadable || full)) messages.push('Open Files to see what was saved.');
    if (!['pe','batch','unknown'].includes(doc.format)) {
      const scripts = list(doc.layers).filter(layer => layer?.status === 'unsupported' &&
        /\.(bat|cmd|ps1|psm1|vbs|vbe|jse|wsf|hta|lnk|sh|reg)$/i.test(layer.name));
      if (scripts.length) {
        messages.push((scripts.length === 1 ? scripts[0].name + ' was' : scripts.length + ' scripts, such as ' + scripts[0].name + ', were') +
          ' not checked, because Peelback could not read ' + (scripts.length === 1 ? 'it.' : 'them.'));
      }
    }
    // A password already says why something is missing, and so does a full output where no program is on offer.
    if (typeof doc.final_result_note === 'string' &&
        !((locked || unreadable || full && !final) && doc.final_result_note.startsWith('Part of the contents was left out'))) {
      messages.push(doc.final_result_note);
    }
    // Layers that were not opened elsewhere on the way to the program on offer.
    if (heading !== 'Nesting limit reached' && list(doc.layers).some(layer => layer?.depth_limit)) {
      messages.push('Some programs have more inside that was not opened because of the nesting limit. ' +
        'Save them and unpack them on their own.');
    }
    if (!failed && (stopped || list(item.stopped).length)) {
      const released = list(doc.layers).length > 1 || output;
      messages.push(released ? 'The emulator stopped early with an error, so more may be hidden.' :
        'The emulator stopped early with an error, so the check could not be finished. Something may be hidden in this file.');
      if (stopped && list(doc.actions).length) messages.push('What the program did before that is listed below.');
    }
    if (doc.rebuild_incomplete) messages.push('The emulator did not finish rebuilding the program.');
    const omittedOverlay = (output?.[0] === 'Innermost program' ? final : doc.rebuilt_pe)?.appended_omitted;
    if (omittedOverlay) messages.push('The rebuilt file is missing ' + omittedOverlay + ' appended bytes because of the output limit.');
    messages.push(...list(doc.resources?.left_out).filter(note => typeof note === 'string'));
    if (doc.transport_limited) messages.push('The full results exceeded the output limit. This report lists the results that fit.');
    if (problems.length) messages.push('Some file checks failed. See the file checks below for details.');
    const code = doc.code_result?.retained === false ? null : doc.code_result?.path;
    const readable = code && item.checks?.some(c => c.kind === 'Readable code' && c.path === code && c.state === 'Match') ?
      localPath(code) : null;
    return {heading, messages, partial:output?.[0] === 'Innermost program' ? rebuiltPart : partial,
      extension:output?.[0] === 'Innermost program' && (final.dll || own?.dll || own?.mapped_dll) ? '.dll' : undefined,
      verifiedPath:output && !failed ? localPath(output[1].path) : null,
      outputKind:output?.[0], saveLabel:output?.[2], locked, readable};
  }

  // How another program started a file, and with which command line.
  function launchLines(launches) {
    const verbs = {started:['Started','Possibly started'],scheduled:['Set to run later','Possibly set to run later']};
    // A start that may not happen has no run of its own.
    const runs = list(launches).map(way => way?.uncertain && !way.run ? {...way,run:'started'} : way);
    const lines = runs.filter(way => way && Object.hasOwn(verbs,way.run)).map(way => {
      const path = String(way.path ?? ''), line = String(way.command ?? '');
      const command = !line || !path || line.toLowerCase().includes(path.toLowerCase()) ? line || path : path + ' with the command line ' + line;
      return verbs[way.run][way.uncertain ? 1 : 0] + (way.method ? ' by ' + way.method : '') + (command ? ': ' + (command.length > 300 ? command.slice(0,300) + '...' : command) : '');
    });
    const ways = [...new Set(lines)];
    return ways.length > 4 ? [...ways.slice(0,4),`And in ${ways.length - 4} more ways, all in the report`] : ways;
  }

  // The layers below the input, each one followed by what came out of it.
  function layerOrder(layers) {
    const below = new Map(), order = new Set(), waiting = [0];
    layers.forEach((layer,index) => below.set(layer?.parent,[index,...(below.get(layer?.parent) ?? [])]));
    while (waiting.length) {
      const index = waiting.pop();
      if (order.has(index)) continue;
      order.add(index);
      for (const child of below.get(index) ?? []) waiting.push(child);
    }
    layers.forEach((layer,index) => order.add(index));  // A damaged report can have layers without a way to the input.
    return [...order].map(index => layers[index]).filter(layer => layer && layer.parent !== null && layer.parent !== undefined);
  }

  // One line per layer below the input.
  function layerRows(doc, checks, stopped) {
    const layers = list(doc.layers);
    // Offer no download for a file that is missing or differs from what the report describes.
    const changed = new Set(list(checks).filter(c => !fine(c)).map(c => c.path));
    const file = path => !checks || changed.has(path) ? null : localPath(path);
    const parents = new Set(layers.map(layer => layer?.parent));
    const states = {duplicate:'Same as an earlier layer',extracted:'Saved, not analyzed',decoded:'Unpacked',
      'sections-recovered':'Unpacked','payload-extracted':'Loader, payload saved',partial:'Partly unpacked',
      blocked:'Could not unpack',invalid:'Damaged',unsupported:'Format not recognized'};
    return layerOrder(layers).map(layer => {
      const analyzed = layers[layer.duplicate_of] ?? layer;
      const result = analyzed.result;
      const endedEarly = list(stopped).includes(analyzed.id);
      // Code that a script makes is read along with that script, so it has no result of its own.
      const along = isCode(layer.format) && layers[layer.parent]?.format === layer.format && !layer.reason;
      const launches = launchLines(layer.launches);
      const starter = isCode(layers[layer.parent]?.format) ? 'code' : 'loader';
      return {
        name:String(layer.name ?? 'Unnamed'), depth:Math.min(validSize(layer.depth) ? layer.depth : 1,8),
        inside:String(layers[layer.parent]?.name ?? ''),
        origin:[layer.origin,...(launches.length ? [] : [
          layer.run === 'started' && layer.origin !== reopened && 'started by the ' + starter,
          layer.run === 'scheduled' && 'set to run later',layer.launch_uncertain && 'may be started by the ' + starter])]
          .filter(Boolean).map(String).join(', '),
        launches,
        state:changed.has(layer.path) || changed.has(result?.path) ? 'Could not verify the file' :
          layer.reason === 'The file did not fit in the output limit' ? 'File exceeded the output limit' :
          analyzed.reason === rebuildLimit ? 'Rebuild exceeded the output limit' :
          analyzed.depth_limit ? 'More inside, nesting limit reached' :
          analyzed.not_emulated ? 'Not run, time limit reached' :
          result?.entry_unknown && analyzed.status !== 'partial' ? 'Sections recovered' :
          endedEarly && !result && !parents.has(analyzed.id) ? 'Check not finished' :
          analyzed.status === 'partial' && layer.executable && !result && !parents.has(analyzed.id) ?
            (analyzed.still_packed ? 'Possibly still packed' : 'Not fully analyzed') :
          analyzed.status === 'partial' && !layer.executable && !isCode(analyzed.format) && !parents.has(analyzed.id) ? 'Could not unpack' :
          analyzed.status === 'payload-extracted' && !parents.has(analyzed.id) ? 'Loader' :
          analyzed.still_packed && layer.status === 'duplicate' ? 'Same as an earlier layer, possibly still packed' :
          along && layer.status === 'extracted' ? 'Read with the code around it' :
          isCode(analyzed.format) && analyzed.status === 'inspected' ? 'Nothing hidden' :
          isCode(analyzed.format) && analyzed.status === 'decoded' ? 'Hidden code opened' :
          isCode(analyzed.format) && analyzed.status === 'partial' ? 'Not fully read' :
          states[layer.status] ?? (analyzed.still_packed ? 'Possibly still packed' :
            parents.has(analyzed.id) ? 'Contains other files' : 'No packing found'),
        size:layer.size, path:layer.retained === false ? null : file(layer.path), result:file(result?.path),
        resultLabel:result?.entry_unknown ? 'Save rebuilt file' : 'Save unpacked',
        report:changed.has(analyzed.pe_report) ? null : localPath(analyzed.pe_report)
      };
    });
  }

  // The report on the program that a result is about: the innermost one where Peelback analyzed it.
  function programReport(row, rows) {
    const doc = row.doc, final = doc?.final_result;
    const layer = list(doc?.layers)[final?.analysis_layer ?? final?.layer];
    // What the outer file is does not describe a program inside that has no report here.
    return Number.isInteger(layer?.parent) || layer?.pe_report ? layerReport(row,layer,rows) ?? {doc:{}} : row;
  }

  // What each program did in the emulator, grouped by kind: the input first, then the programs inside it.
  function actionLists(row, rows) {
    const layers = list(row.doc.layers);
    const docs = new Map([[row.doc,undefined]]);
    for (const layer of layers) {
      const doc = layerReport(row,layer,rows)?.doc;
      if (doc && !docs.has(doc)) docs.set(doc,layer);
    }
    // The file of an archive that a layer came from.
    const branch = layer => {
      for (let steps = 0; layers[layer?.parent]?.parent !== null && layers[layer?.parent] && steps < layers.length; steps++) {
        layer = layers[layer.parent];
      }
      return layer?.id;
    };
    const seen = new Set();
    const found = [...docs].map(([doc,layer]) => {
      const groups = new Map();
      for (const action of list(doc?.actions)) {
        if (typeof action?.what !== 'string') continue;
        if (!groups.has(action.what)) groups.set(action.what,[]);
        groups.get(action.what).push(String(action.detail ?? ''));
      }
      return {name:String(doc?.input?.name ?? 'Unnamed'), groups:[...groups], layer, code:isCode(doc?.format)};
    }).filter(({name,groups,layer}) => {
      const key = JSON.stringify([name,groups,branch(layer)]);  // An unpacked program that was opened again repeats itself.
      return groups.length && !seen.has(key) && seen.add(key);
    });
    return found.map(({name,groups,layer,code}) => {
      const from = layers[layer?.parent]?.name;
      return {name:from && found.filter(item => item.name === name).length > 1 ? name + ' in ' + from : name, groups, ...code && {code}};
    });
  }

  // The areas of Windows that a program links to, apart from the basics that every program needs.
  function abilityRows(doc) {
    const areas = list(doc?.capabilities).filter(a => typeof a?.area === 'string' && validSize(a.count) && a.count > 0);
    const shown = areas.filter(a => a.area !== 'Program basics');
    const most = Math.max(1,...shown.map(a => a.count));
    return {basics:areas.find(a => a.area === 'Program basics')?.count ?? 0, rows:shown.map(a => ({area:a.area, count:a.count,
      share:a.count / most, can:list(a.abilities).map(item => String(item?.can)), functions:list(a.functions).map(String)}))};
  }

  // What the packed file and the unpacked program are made of, side by side.
  function makeup(row, program) {
    const inner = program.doc.rebuilt_pe;
    const files = [[row.doc,row.doc.contents,'File as given'],
      inner?.contents ? [inner,inner.contents,'Unpacked program'] :
        [program.doc,program !== row && program.doc.contents,'Program inside']];
    return files.map(([doc,parts,label]) => {
      const kinds = list(parts).filter(part => typeof part?.kind === 'string' && validSize(part.size) && part.size > 0);
      return {label, size:doc?.input?.size ?? doc?.size, total:kinds.reduce((n,part) => n + part.size,0), kinds};
    }).filter(file => file.total);
  }

  // Reports, records and working copies of the run, next to the files that Peelback found.
  // What a bundle held keeps its own names, which can be the same.
  const workingFile = path => !/(^|\/)wrappers\//.test(path) &&
    /(^|\/)((report|integrity|network|session)\.json|summary\.md|scripts\.zip|backend\.log|unpacked\.(meta|bin)|(annotations|sections|scripts\/\d{4})\/.*)$/.test(path);

  function hexLines(bytes, offset = 0, columns = 8) {
    const lines = [];
    for (let i = 0; i < bytes.length; i += columns) {
      const chunk = bytes.subarray(i,i+columns);
      const hex = Array.from(chunk, b => b.toString(16).padStart(2,'0')).join(' ');
      const chars = Array.from(chunk, b => b >= 32 && b < 127 ? String.fromCharCode(b) : '.').join('');
      lines.push((offset+i).toString(16).padStart(8,'0') + '  ' + hex.padEnd(columns * 3 - 1) + '  ' + chars);
    }
    return lines.join('\n');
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
    const files = [...rows.values()].map(({path, size, sha256, doc, error, output}) => {
      if (doc && sha256) documents[sha256] = doc;
      return {path, size, sha256, error, document: !!doc, output: !!output};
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
      // Older sessions do not say which reports came from the page. Their folders were named like this.
      const output = f.output ?? /\.unpacked(-\d+)?\/report\.json$/.test(path);
      rows.set(path, {path, size: f.size, sha256: f.sha256, doc, error: f.error, output});
    }
    return dropForeign(rows);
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
      const name = new TextDecoder().decode(new Uint8Array(bytes,at,length));
      at += length;
      return name;
    }
    const major = view.getUint32(0,true), count = view.getUint32(8,true);
    if (![1,2,6].includes(major) || view.getUint32(4,true)) throw Error('Unsupported .NET bundle version');
    if (!count || count > 1000) throw Error('Expected 1 to 1000 bundle members');
    at = 12;
    string();
    if (major >= 2) at += 40;
    const files = [], seen = new Set();
    for (let i = 0; i < count; i++) {
      const start = read64(), size = read64(), packed = major >= 6 ? read64() : 0;
      at++; // member type
      const path = safePath(string(),seen);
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

  function crc32(bytes) {
    let checksum = 0xffffffff;
    for (const byte of bytes) checksum = crcTable[(checksum ^ byte) & 255] ^ (checksum >>> 8);
    return (checksum ^ 0xffffffff) >>> 0;
  }

  const cp437 = 'ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀' +
    'αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0';

  // Flag bit 11 marks UTF-8. Without it a Unicode path field can give the name, and otherwise the bytes are CP437.
  function zipName(raw, flags, extra) {
    if (flags & 0x800) return new TextDecoder().decode(raw);
    const view = new DataView(extra.buffer,extra.byteOffset,extra.byteLength);
    for (let at = 0; at + 4 <= extra.length; at += 4 + view.getUint16(at+2,true)) {
      const size = view.getUint16(at+2,true);
      if (view.getUint16(at,true) === 0x7075 && size > 5 && at + 4 + size <= extra.length &&
          extra[at+4] === 1 && view.getUint32(at+5,true) === crc32(raw)) {
        return new TextDecoder().decode(extra.subarray(at+9,at+4+size));
      }
    }
    return Array.from(raw, byte => byte < 128 ? String.fromCharCode(byte) : cp437[byte - 128]).join('');
  }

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
        safePath(file.name.replace(/\.tgz$/i,'.tar').replace(/\.gz$/i,'') || 'content',new Set());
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
    if (count > 1000 || length > 8*1024*1024 || start + length !== endStart + at ||
        end.getUint32(at+4,true) || end.getUint16(at+8,true) !== count) {
      throw Error('Choose a single ZIP with up to 1000 entries and no ZIP64 extensions');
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
      const name = zipName(new Uint8Array(directory.buffer,pos+46,u16(28)), u16(8),
        new Uint8Array(directory.buffer,nameEnd,u16(30)));
      pos = next;
      if (/[\\/]$/.test(name) && !expected) continue;
      const path = safePath(name,paths);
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
      if (crc32(new Uint8Array(await blob.arrayBuffer())) !== crc) throw Error('CRC mismatch for ' + path);
      entries.push({path,file:new File([blob],path.split('/').pop())});
      total += expected;
      tick(total);
    }
    if (!entries.length) throw Error('This archive contains no files');
    return entries;
  }

  return {version, sha256, isReport, isLog, isSession, isRun, uploadName, inspect, dropForeign, reports, isText, group, assess, extract,
    compare, session, restore, fine, distrust, archived, unreadLayers, describeResult, layerRows, programReport, actionLists, abilityRows, makeup,
    workingFile, hexLines, logSummary, localPath, safePath, list, references, isCode, isCommands, suspicion};
}
if (typeof module !== 'undefined') module.exports = reviewEngine();
