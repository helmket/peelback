'use strict';
const engine = reviewEngine();
const $ = id => document.getElementById(id);
const fmt = n => n.toLocaleString('en-US');
function size(n) {
  const i = Math.min(3, Math.floor(Math.log2(Math.max(n, 1)) / 10));
  return i ? (n / 1024 ** i).toFixed(1) + [' B',' KiB',' MiB',' GiB'][i] : n + ' B';
}
function el(tag, cls, ...children) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  for (const child of children) node.append(child instanceof Node ? child : String(child ?? ''));
  return node;
}
const panel = (...children) => el('div', 'panel', ...children);
const text = value => el('p', '', value);
const title = value => el('h2', '', value);
const empty = (name, detail) => el('div', 'panel empty', title(name), text(detail));
const line = (...nodes) => el('div', 'line', ...nodes);
function button(name, click, cls = '') {
  const node = el('button', cls, name);
  node.onclick = click;
  return node;
}
function tag(label) {
  const tone = ['Match','Hashes match','Verified'].includes(label) ? 'ok' :
    ['Partial','Count only','Inspected','Archived'].includes(label) ? 'warn' : 'bad';
  return el('span', 'tag ' + tone, label);
}
function details(label, obj) {
  const node = el('details', '', el('summary', '', label));
  node.ontoggle = () => {
    if (node.open && node.childElementCount === 1) node.append(el('pre','',JSON.stringify(obj,null,2)));
  };
  return node;
}
function table(headings, entries, cells) {
  const body = el('tbody');
  let count = 0;
  const more = button('Show more', append);
  function append() {
    for (const row of entries.slice(count, count + 150)) {
      body.append(el('tr', '', ...cells(row, count++).map((value, i) => {
        const cell = el('td', '', value);
        cell.dataset.heading = headings[i];
        return cell;
      })));
    }
    more.hidden = count >= entries.length;
  }
  append();
  return el('div', 'scroll', el('table', '',
    el('thead', '', el('tr', '', ...headings.map(v => el('th', '', v)))), body), more);
}
function dropdown(label, options, selected, change) {
  const box = el('select');
  for (const value of options) box.add(new Option(value, value));
  if (options.includes(selected)) box.value = selected;
  box.onchange = () => change(box.value);
  return el('label', '', label, box);
}
function download(name, obj) {
  const url = URL.createObjectURL(obj instanceof Blob ? obj : new Blob([JSON.stringify(obj)], {type:'application/json'}));
  const anchor = el('a');
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}
const defaults = () => ({tab:'Files', filesFilter:'', eventFilter:'', grouped:true});
let rows = new Map(), results = [], settings = defaults(), comparison, archive, demo = false;
let busy = false, cancelled = false;
function notice(message = '') {
  $('notice').textContent = message;
  $('notice').hidden = !message;
}
function progress(name, value, total, start) {
  if (cancelled) throw Error('Cancelled. Previous results retained.');
  $('task').textContent = name;
  $('meter').value = total ? value / total : 0;
  const seconds = value ? Math.ceil((performance.now() - start) * (total - value) / value / 1000) : 0;
  $('eta').textContent = seconds ? 'About ' + seconds + 's left' : '';
}
async function work(name, fn) {
  if (busy) return;
  busy = true;
  cancelled = false;
  notice();
  $('progress').hidden = false;
  $('workspace').inert = $('welcome').inert = true;
  $('save').disabled = $('open').disabled = true;
  progress(name, 0, 1, 0);
  try { await fn(); }
  catch (error) { notice(error.message); }
  finally {
    $('progress').hidden = true;
    $('workspace').inert = $('welcome').inert = false;
    $('open').disabled = false;
    $('save').disabled = !rows.size || !!archive;
    busy = false;
  }
}
$('cancel').onclick = () => { cancelled = true; };
const all = () => [...rows.values()];
const logs = () => all().filter(r => engine.isLog(r.doc));
function openSession(data) {
  const next = engine.restore(data);
  if (!next.size) throw Error('Session has no files');
  const prefs = defaults();
  for (const key of [...Object.keys(prefs), 'report', 'left', 'right']) {
    const value = data.settings?.[key];
    if (typeof value === (key === 'grouped' ? 'boolean' : 'string')) prefs[key] = value;
  }
  archive = data;
  settings = prefs;
  rows = next;
  demo = false;
  comparison = null;
  results = all().filter(r => engine.isReport(r.doc)).map(r => ({path:r.path, status:'Archived'}));
  render();
}
async function add(items, sample = false) {
  if (!items.length) throw Error('No files selected');
  if (items.length > 10000) throw Error('Choose up to 10,000 files');
  const next = new Map(sample || demo ? [] : rows);
  const incoming = new Set();
  let bytes = 0, changed = 0;
  const total = items.reduce((n,item) => n + item.file.size + 1, 0);
  const start = performance.now();
  for (const {file, path, extracted} of items) {
    if (!engine.localPath(path) || incoming.has(path)) throw Error('Invalid or repeated path: ' + path);
    incoming.add(path);
    progress('Reading ' + incoming.size + ' / ' + items.length + ' · ' + path, bytes, total, start);
    const row = await engine.inspect(file, path);
    row.extracted = !!extracted;
    if (engine.isSession(row.doc)) {
      if (items.length === 1) return openSession(row.doc);
      continue;
    }
    const expected = next.get(path)?.sha256;
    if (expected && row.sha256 !== expected) changed++;
    next.set(path, row);
    bytes += file.size + 1;
  }
  if (next.size > 10000) throw Error('The workspace is limited to 10,000 files');
  // Archived documents have no live File objects. Never treat archived hashes as fresh checks.
  const live = new Map([...next].filter(([,r]) => r.file));
  const reports = [...next.values()].filter(r => engine.isReport(r.doc));
  const cache = new Map(), checks = [];
  const clock = performance.now();
  for (const report of reports) {
    const done = checks.length;
    progress('Checking ' + report.path, done, reports.length, clock);
    checks.push(report.file ? await engine.assess(report, live, cache, (n, count) =>
      progress('Checking ' + report.path + ' · ' + n + ' / ' + count, done + n/count, reports.length, clock))
      : {path:report.path, status:'Archived'});
  }
  if (cancelled) throw Error('Cancelled. Previous results retained.');
  const fresh = !rows.size || sample || demo;
  rows = next;
  results = checks;
  demo = sample;
  comparison = null;
  if (rows.size === live.size) archive = null;
  if (fresh) {
    settings = defaults();
    settings.tab = results.length ? 'Reports' : logs().length ? 'Network' :
      all().some(r => engine.isRun(r.doc)) ? 'Session' : 'Files';
  }
  const messages = [];
  if (changed) messages.push(changed + ' paths changed since the previous snapshot.');
  const errors = all().filter(r => r.error);
  if (errors.length) messages.push(errors.length + ' unreadable files. See Files for details.');
  notice(messages.join(' '));
  render();
}

function searchable(key, name, fill) {
  const input = el('input');
  input.type = 'search';
  input.placeholder = name;
  input.setAttribute('aria-label', name);
  input.value = settings[key];
  const content = el('div');
  input.oninput = () => {
    settings[key] = input.value;
    content.replaceChildren(fill(input.value.toLowerCase()));
  };
  input.oninput();
  return {input, content};
}
function extractArchive(row) {
  work('Reading archive', async () => {
    const entries = await engine.extract(row.file, n => {
      if (cancelled) throw Error('Extraction cancelled');
      $('task').textContent = 'Extracting · ' + size(n);
    }, row.archive);
    const items = entries.map(e => ({...e, extracted:true, path:row.path + '.contents/' + e.path}));
    if (items.some(i => rows.has(i.path))) throw Error('This output path is already in the workspace.');
    await add(items);
    settings.filesFilter = '';
    settings.grouped = false;
    render();
    notice('Extracted ' + items.length + ' files in memory. Use Save file to keep individual entries.');
  });
}
function filesView() {
  const groups = settings.grouped ? engine.group(all()) : all().map(f => [f]);
  const {input, content} = searchable('filesFilter','Search names or SHA-256', query => {
    const filtered = groups.filter(group =>
      group.some(r => r.path.toLowerCase().includes(query) || r.sha256?.includes(query)));
    if (!filtered.length) return text('No matching files');
    return table(['File','Size','Copies','SHA-256'], filtered, group => {
      const r = group[0];
      const name = el('div','',r.path);
      if (r.error) name.append(text(r.error));
      if (r.file && r.sha256 && (r.archive || /\.(zip|gz|tgz)$/i.test(r.path))) {
        if (r.archive) name.append(text(r.archive.kind));
        name.append(el('div','',button('Unpack', () => extractArchive(r),'link')));
      }
      if (r.extracted) name.append(el('div','',button('Save file', () => download(r.file.name,r.file),'link')));
      if (!r.file) name.append(tag('Archived'));
      if (group.length > 1) name.append(details('All paths', group.map(f => f.path)));
      return [name, size(r.size), group.length, el('code','',r.sha256 || 'Unavailable')];
    });
  });
  return panel(line(title('Files'), input, button(settings.grouped ? 'Show all paths' : 'Group duplicates',
    () => { settings.grouped = !settings.grouped; render(); })), content);
}
function reportsView() {
  if (!results.length) return empty('No reports', 'Select an output folder with a report.json or integrity.json file.');
  const item = results.find(r => r.path === settings.report) ||
    results.find(r => rows.get(r.path).doc.format !== 'integrity-v1') || results[0];
  settings.report = item.path;
  const doc = rows.get(item.path).doc;
  const header = panel(line(title('Report details'), tag(item.status)),
    dropdown('Report', results.map(r => r.path), item.path, p => {settings.report = p; render();}),
    text([doc.format, doc.input?.name, doc.status].filter(Boolean).map(String).join(' · ')));
  const candidates = engine.list(doc.packer_candidates);
  for (const candidate of candidates) {
    header.append(text([candidate?.family, candidate?.confidence, ...engine.list(candidate?.sections),
      ...engine.list(candidate?.markers)].map(String).join(' · ')));
  }
  if (doc.versions) header.append(details('Recorded versions', doc.versions));
  if (doc.extraction) {
    const x = doc.extraction;
    header.append(text([x.format,x.status,String(x.members) + ' members',x.path,x.reason].filter(Boolean).join(' · ')));
  }
  if (doc.settings) header.append(details('Recorded settings', doc.settings));
  if (doc.script_sha256) header.append(details('Script fingerprints', doc.script_sha256));
  if (doc.error) header.append(text(doc.error));
  if (doc.warnings?.length) header.append(details('Warnings', doc.warnings));
  if (!item.checks) {
    header.append(text('Select the original files to run fresh checks.'),
      details('Saved checks', engine.list(archive?.assessments).find(a => a?.path === item.path) ?? []));
    return header;
  }
  if (item.score !== null) {
    const evidence = el('div','',el('h3','', 'Reconstruction evidence · ' + item.score + ' / 5'),
      text('File and section hashes are checked here. The last three tests come from the report.'));
    for (const [criterion, passed] of item.criteria) evidence.append(el('p','', criterion, passed ? ' · Passed' : ' · Unverified'));
    const notes = el('div','',el('h3','','Limitations'));
    for (const note of item.limitations) notes.append(text(note));
    if (!item.limitations.length) notes.append(text('No explicit limitations recorded.'));
    header.append(el('div','grid', evidence, notes));
  }
  const summary = item.total ? item.matched + ' of ' + item.total + ' hashes match' : 'No direct file hashes';
  const verification = panel(title(summary));
  if (item.checks.length) verification.append(table(['Record','Path','Result'],item.checks,c => [
    c.kind, el('div','', c.path, c.range ? text('Slice · ' + size(c.range[1])) : ''), tag(c.state)]));
  const others = panel(title('Batch results'),table(['Report','State','Hashes'],results,r => [
    button(r.path, () => {settings.report = r.path; render(); window.scrollTo(0,0);},'link'),
    tag(r.status), r.total ? r.matched + ' / ' + r.total : 'No hashes']));
  const output = el('div','', header,verification);
  if (results.length > 1) output.append(others);
  return output;
}
function compareView() {
  const paths = all().filter(r => r.file && r.sha256).map(r => r.path);
  if (paths.length < 2) return empty('Select two local files', 'Add both files to compare their contents byte by byte.');
  if (!paths.includes(settings.left)) settings.left = paths[0];
  if (!paths.includes(settings.right)) settings.right = paths.find(p => p !== settings.left);
  function side(key) {
    const r = rows.get(settings[key]);
    const box = panel(dropdown(key === 'left' ? 'First file' : 'Second file',paths,r.path,
      p => {settings[key] = p; comparison = null; render();}), title(size(r.size)), el('code','',r.sha256));
    const other = rows.get(settings[key === 'left' ? 'right' : 'left']);
    if (engine.isReport(r.doc) || engine.isReport(other.doc)) {
      const doc = r.doc;
      box.append(text('Format · ' + (doc?.format || 'Unknown')), text('Status · ' + (doc?.status || 'Unknown')),
        text('Recovered sections · ' + engine.list(doc?.recovered_sections).length),
        text('Warnings · ' + engine.list(doc?.warnings).length));
    }
    return box;
  }
  const run = button('Compare files', () => work('Comparing files', async () => {
    const {left,right} = settings;
    const start = performance.now();
    const summary = await engine.compare(rows.get(left).file,rows.get(right).file,
      (n,total) => progress('Comparing ' + size(n) + ' of ' + size(total), n,total,start));
    comparison = {left, right, ...summary, files:[left,right].map(path => {
      const {file, size, sha256} = rows.get(path);
      return {name:file.name, size, sha256};
    })};
    render();
  }), 'primary');
  run.disabled = settings.left === settings.right;
  const out = panel(line(title('Binary comparison'), run), text('Compares bytes at the same position in each file.'));
  if (comparison) {
    const c = comparison;
    out.append(el('h3','',c.identical ? 'Identical files' : 'Files differ'),
      text(fmt(c.different) + ' differing bytes in ' + fmt(c.compared) + ' compared · ' + fmt(c.extra) + ' extra bytes'),
      c.identical ? '' : text('First difference at 0x' + c.first_difference.toString(16) +
        ', last at 0x' + c.last_difference.toString(16)),
      button('Download comparison', () => download('comparison.json', c), 'link'));
  }
  return el('div','', el('div','grid',side('left'),side('right')),out);
}

function networkView() {
  const sources = logs();
  if (!sources.length) return empty('No saved network events', 'Add a network.json file or a folder containing one.');
  const summary = engine.logSummary(sources);
  const events = sources.flatMap(r => r.doc.events.map(e => ({e, path:r.path, mode:r.doc.mode})));
  const {input,content} = searchable('eventFilter','Search hosts, URLs or APIs', q => {
    const filtered = events.filter(({e}) => [e?.api, e?.method, e?.host, e?.url].join(' ').toLowerCase().includes(q));
    if (!filtered.length) return text('No matching events');
    return table(['Event','Method','Destination','Recorded data'], filtered, ({e,path,mode}) => [
      el('div','',e?.api, text(path), el('small','',mode || 'Mode unknown')),
      e?.method || 'Unknown', e?.url || e?.host || 'Unknown', details('View event ' + (e?.sequence ?? ''),e)]);
  });
  return panel(line(title('Recorded events'),input),
    text(fmt(summary.events) + ' events · ' + size(summary.capturedBytes) + ' captured · ' +
      summary.dropped + ' dropped · ' + summary.truncated + ' truncated buffers'),
    button('Export counts only', () => download('network-counts.json',summary),'link'), content);
}
function sessionView() {
  const recovered = archive ? panel(title('Saved session'),text('Saved ' + archive.saved),
    text('Version ' + archive.version),details('Saved environment',archive.runtime),
    details('Saved comparison', archive.comparison),
    text('Reattach the original folder with the same name to verify its files.')) : '';
  const env = panel(title('Review environment'),text('Peelback Review ' + engine.version),
    text(navigator.userAgent),text('SHA-256 · ' + (crypto.subtle ? 'Available' : 'Unavailable')),
    text('Folder selection · ' + ('webkitdirectory' in $('folder') ? 'Available' : 'Unavailable')),
    text('This viewer has no runtime packages. Saved reviews include the review engine source, file fingerprints, reports, full logs and view settings.'));
  const indexes = all().filter(r => r.doc?.format === 'integrity-v1');
  const versions = panel(title('Dependencies and versions'));
  if (!indexes.length) versions.append(text('Add an integrity.json index to view the recorded environment.'));
  for (const row of indexes) {
    versions.append(el('h3','',row.path), table(['Component','Version'],Object.entries(row.doc.versions || {}),
      ([name,version]) => [name,version ?? 'Not installed']), details('Script fingerprints',row.doc.script_sha256));
  }
  if (indexes.length > 1) {
    const names = new Set(indexes.flatMap(r => Object.keys(r.doc.versions || {})));
    const changed = [...names].filter(n => new Set(indexes.map(r => r.doc.versions?.[n])).size > 1);
    versions.append(text(changed.length ? 'Version differences · ' + changed.join(', ') : 'All recorded versions agree.'));
  }
  const runs = all().filter(r => engine.isRun(r.doc)).map(({path,doc}) =>
    panel(title('CLI session · ' + path), text(doc.mode + ' · ' + doc.inputs.length + ' inputs'),
      details('Inputs',doc.inputs), details('Analysis settings',doc.options),
      details('Command template',doc.command_template),
      details('External requirements',doc.external), details('Recorded environment',doc.versions),
      text('Use --replay with the original inputs and a new output folder. The source archive is scripts.zip.')));
  return el('div','',recovered,...runs,el('div','grid',env,versions));
}

function render() {
  $('welcome').hidden = rows.size > 0;
  $('workspace').hidden = $('save').hidden = !rows.size;
  $('save').disabled = !rows.size || !!archive;
  if (!rows.size) return;
  const groups = engine.group(all());
  const duplicates = rows.size - groups.length;
  const uniqueSize = size(groups.reduce((n,g) => n + g[0].size,0));
  $('mode').textContent = archive ? 'Saved snapshot · ' + all().filter(r => !r.file).length + ' files detached' :
    demo ? 'Sample session' : 'Local workspace';
  $('stats').textContent = fmt(rows.size) + (rows.size === 1 ? ' file' : ' files') +
    ', ' + fmt(groups.length) + ' unique (' + uniqueSize + '), ' +
    fmt(duplicates) + (duplicates === 1 ? ' duplicate path' : ' duplicate paths');
  const views = new Map([['Files', filesView],['Reports',reportsView],['Compare',compareView],
    ['Network',networkView],['Session',sessionView]]);
  if (!views.has(settings.tab)) settings.tab = 'Files';
  const counts = {Files:rows.size, Reports:results.length, Network:logs().reduce((n,r)=>n+r.doc.events.length,0)};
  $('nav').replaceChildren(...[...views.keys()].map(name => {
    const b = button(name, () => {
      settings.tab = name;
      render();
      $('nav').querySelector('[aria-current]').focus({preventScroll:true});
    });
    if (name in counts) b.append(el('small','',counts[name]));
    if (name === settings.tab) b.setAttribute('aria-current','page');
    return b;
  }));
  $('view').replaceChildren(views.get(settings.tab)());
}

for (const [id,input] of Object.entries({open:'session',pickFolder:'folder',addFolder:'folder',
  pickFiles:'files',addFiles:'files'})) $(id).onclick = () => $(input).click();
for (const id of ['files','folder','session']) {
  $(id).onchange = event => {
    const items = Array.from(event.target.files, file => ({file, path:file.webkitRelativePath || file.name}));
    event.target.value = '';
    work('Opening files',async () => {
      if (id !== 'session') return add(items);
      if (items[0].file.size > 128 * 1024 * 1024) throw Error('Session exceeds 128 MiB');
      const data = JSON.parse(await items[0].file.text());
      if (engine.isRun(data)) {
        await add(items);
        settings.tab = 'Session';
        render();
      } else openSession(data);
    });
  };
}

$('save').onclick = () => work('Saving review', async () => {
  const obj = engine.session(rows, results, settings, comparison, navigator.userAgent);
  if (new Blob([JSON.stringify(obj)]).size > 128 * 1024 * 1024) throw Error('Session exceeds 128 MiB. Save a smaller selection.');
  download('review-session.json',obj);
});
$('reset').onclick = () => {
  rows.clear();
  results = [];
  settings = defaults();
  archive = comparison = null;
  demo = false;
  notice();
  $('view').replaceChildren();
  render();
};

async function collect(entry, items, prefix = '') {
  if (cancelled || items.length >= 10000) throw Error(cancelled ? 'Cancelled' : 'Maximum 10,000 files');
  const path = prefix + entry.name;
  if (entry.isFile) {
    const file = await new Promise((resolve,reject) => entry.file(resolve,reject));
    items.push({path, file});
  } else if (entry.isDirectory) {
    const reader = entry.createReader();
    while (true) {
      const batch = await new Promise((resolve,reject) => reader.readEntries(resolve,reject));
      if (!batch.length) break;
      for (const child of batch) await collect(child,items,path + '/');
    }
  }
}
window.ondragover = event => {
  event.preventDefault();
  if (!busy) $('overlay').hidden = false;
};
window.ondragleave = event => { if (!event.relatedTarget) $('overlay').hidden = true; };
window.ondrop = event => {
  event.preventDefault();
  $('overlay').hidden = true;
  const entries = Array.from(event.dataTransfer.items,item => item.webkitGetAsEntry?.());
  const files = Array.from(event.dataTransfer.files);
  work('Reading selection', async () => {
    if (!entries.length || entries.some(e => !e)) return add(files.map(file => ({file,path:file.name})));
    const items = [];
    for (const entry of entries) await collect(entry,items);
    await add(items);
  });
};

$('demo').onclick = () => work('Building example', async () => {
  const content = 'SAMPLE: local review';
  const sample = new File([content],'recovered.bin');
  const section = sample.slice(8);
  const log = {mode:'offline-simulated',event_count:1,dropped_events:0,events:[
    {api:'Example',sequence:1,method:'POST',url:'https://example.invalid/',payload:{text_utf8:'demo',captured_bytes:4}}]};
  const report = {format:'pe',input:{name:'example.exe'},status:'partial',
    rebuilt_pe:{path:sample.name,size:sample.size,sha256:await engine.sha256(sample)},
    recovered_sections:[{path:sample.name,section:'Example',file_offset:8,size:section.size,sha256:await engine.sha256(section)}],
    network:{path:'network.json',event_count:1},reconstruction_quality:{imports:{complete:false}}};
  const files = [sample,new File([content],'copy.bin'),new File([content + '!'],'alternate.bin'),
    new File([JSON.stringify(log)],'network.json'),new File([JSON.stringify(report)],'report.json')];
  await add(files.map(file => ({file,path:file.name})),true);
});
if (!window.crypto?.subtle) notice('SHA-256 is unavailable in this browser. Open this local page in a current browser.');
