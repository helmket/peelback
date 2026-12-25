'use strict';
const engine = reviewEngine();
const $ = id => document.getElementById(id);
const unpackEndpoint = document.documentElement.dataset.unpack;
if (unpackEndpoint) {
  $('intro').textContent = 'Select a packed executable or archive, then choose Unpack. Open an output folder to check a previous run.';
} else {
  // Peelback only runs from its containers. A copy opened from disk shows how to start it.
  document.querySelector('#welcome h1').textContent = 'Start Peelback with Docker';
  $('intro').textContent = 'Peelback runs only from its containers. In the repository folder, run docker compose up -d, then open http://localhost:8275/.';
  document.querySelector('#welcome .drop .actions').hidden = true;
  document.querySelector('header .actions').hidden = true;
}
const fmt = n => n.toLocaleString('en-US');
function size(n) {
  const i = Math.min(3, Math.floor(Math.log2(Math.max(n, 1)) / 10));
  return i ? (n / 1024 ** i).toFixed(1) + [' B',' KiB',' MiB',' GiB'][i] : n + ' B';
}
// Direction overrides and control characters from a sample would make a name read as another one. Show them instead.
const visible = value => value.replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,
  c => '\\u' + c.charCodeAt(0).toString(16).padStart(4,'0'));
function el(tag, cls, ...children) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  for (const child of children) node.append(child instanceof Node ? child : visible(String(child ?? '')));
  return node;
}
const panel = (...children) => el('div', 'panel', ...children);
const text = value => el('p', '', value);
const title = value => el('h2', '', value);
// What the file checks call the entries of a report's lists.
const CHECKED = {layers:'Layer', embedded_pe:'Embedded program', gzip_resources:'Compressed resource', qml:'QML file',
  drivers:'Driver', annotations:'Disassembler script', artifacts:'Tool output'};
// The endings a program can have, so that an unpacked library is saved as a library.
const programName = /\.(exe|dll|sys|scr|ocx|cpl|com)$/i;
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
// Long paths wrap after each slash instead of inside a name.
function breakable(path) {
  return path.split(/(?<=\/)/).flatMap((part, i) => i ? [el('wbr'), part] : [part]);
}
// Show both ends of a hash; the full value stays selectable and is copied on click.
function hash(value) {
  if (!value) return el('code','','Unavailable');
  const node = el('code','hash',el('span','head',value.slice(0,12)),el('span','middle',value.slice(12,-8)),
    el('span','tail',value.slice(-8)));
  node.title = value;
  return node;
}
function details(label, obj) {
  const node = el('details', '', el('summary', '', label));
  node.ontoggle = () => {
    if (node.open && node.childElementCount === 1) node.append(el('pre','',JSON.stringify(obj,null,2)));
  };
  return node;
}
function table(headings, entries, cells, cls = '') {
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
  return el('div', 'scroll', el('table', cls,
    el('thead', '', el('tr', '', ...headings.map(v => el('th', '', v)))), body), more);
}
function dropdown(label, options, selected, change, display = value => value) {
  const box = el('select');
  for (const value of options) box.add(new Option(visible(display(value)), value));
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
let rows = new Map(), results = [], settings = defaults(), comparison, archive, sessionId;
let busy = false, cancelled = false, activeRequest;

// Keep the list and view preferences separate so switching tabs never rewrites file data.
let database;
function openDatabase() {
  if (!database) database = new Promise((resolve, reject) => {
    const request = indexedDB.open('peelback', 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore('sessions', {keyPath:'id'});
      request.result.createObjectStore('contents');
    };
    request.onerror = () => { database = undefined; reject(request.error); };
    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => { db.close(); database = undefined; };
      resolve(db);
    };
  });
  return database;
}

async function transact(mode, action) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(['sessions','contents'], mode);
    tx.onabort = () => reject(tx.error || Error('Storage unavailable'));
    try {
      const requests = action(tx.objectStore('sessions'), tx.objectStore('contents'));
      tx.oncomplete = () => resolve(requests.map(request => request.result));
    } catch (error) {
      tx.abort();
      reject(error);
    }
  });
}

let saveNumber = 0;
let needsFiles = false;
async function saveLocal(filesChanged = false) {
  const number = ++saveNumber;
  const status = $('saved');
  status.className = '';
  $('reset').disabled = true;
  status.textContent = 'Saving session…';
  needsFiles ||= filesChanged;
  try {
    sessionId ??= crypto.randomUUID();
    const record = {id:sessionId, name:$('sessionName').textContent, count:rows.size,
      updated:Date.now(), settings:{...settings}, comparison};
    const data = needsFiles ? {rows,results,archive} : null;
    await transact('readwrite', (sessions, contents) => {
      if (data) contents.put(data, record.id);
      return [sessions.put(record)];
    });
    if (number !== saveNumber) return;
    needsFiles = false;
    status.textContent = 'Session saved';
  } catch (error) {
    if (number !== saveNumber) return;
    status.className = 'bad';
    status.textContent = error.name === 'QuotaExceededError'
      ? 'Session not saved. Browser storage is full. Free space and try again.'
      : 'Session not saved. Check browser storage permissions.';
    status.append(button('Retry save', () => saveLocal(true),'link'));
  } finally {
    if (number === saveNumber) $('reset').disabled = false;
  }
}

async function refreshSessions() {
  try {
    const [list] = await transact('readonly', sessions => [sessions.getAll()]);
    list.sort((a,b) => b.updated - a.updated);
    $('sessions').replaceChildren(...list.map(sessionItem));
    $('recent').hidden = !list.length;
  } catch {
    notice('Session history is unavailable. You can still import and export sessions.');
  }
}

function sessionItem({id, name, updated, count}) {
  const resume = button('', () => work('Opening session', async () => {
    const [record, data] = await transact('readonly', (sessions, contents) =>
      [sessions.get(id), contents.get(id)]);
    if (!record || !data) {
      await refreshSessions();
      throw Error('This session is no longer available.');
    }
    sessionId = id;
    needsFiles = false;
    ({rows, results, archive} = data);
    ({settings, comparison} = record);
    render();
  }), 'resume');
  const date = new Date(updated).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'});
  resume.append(el('strong','',name), el('small','',date + ', ' + fmt(count) + (count === 1 ? ' file' : ' files')));
  const remove = button('Delete', () => {
    const confirm = button('Confirm delete', () => work('Deleting session', async () => {
      await transact('readwrite', (sessions, contents) => [sessions.delete(id), contents.delete(id)]);
      await refreshSessions();
    }), 'remove');
    const cancel = button('Cancel', () => { actions.replaceChildren(remove); remove.focus(); });
    actions.replaceChildren(cancel,confirm);
    cancel.focus();
  });
  remove.setAttribute('aria-label','Delete ' + name);
  const actions = el('div','actions',remove);
  return el('li','',resume,actions);
}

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
  const origin = document.activeElement;
  notice();
  $('progress').hidden = false;
  $('workspace').inert = $('welcome').inert = true;
  $('save').disabled = $('open').disabled = true;
  progress(name, 0, 1, 0);
  $('cancel').focus({preventScroll:true});
  try { await fn(); }
  catch (error) { notice(cancelled ? 'Cancelled. Previous results retained.' : error.message); }
  finally {
    $('progress').hidden = true;
    $('workspace').inert = $('welcome').inert = false;
    $('open').disabled = false;
    $('save').disabled = !rows.size || !!archive;
    busy = false;
    // Hiding the progress bar and redrawing the view would leave keyboard users at the top of the page.
    if (!$('preview').open && (document.activeElement === document.body || $('progress').contains(document.activeElement))) {
      const back = origin?.isConnected && origin !== document.body && origin.offsetParent ? origin :
        $('workspace').hidden ? $('pickFiles') : $('nav').querySelector('[aria-current]');
      back?.focus({preventScroll:true});
    }
  }
}
$('cancel').onclick = () => { cancelled = true; activeRequest?.abort(); };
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
  sessionId = undefined;
  comparison = null;
  results = all().filter(r => engine.isReport(r.doc)).map(r => ({path:r.path, status:'Archived'}));
  render(true);
}
async function add(items, run) {
  if (!items.length) throw Error('No files selected');
  if (items.length > 10000) throw Error('Choose up to 10,000 files');
  const next = new Map(rows);
  const incoming = new Set();
  let bytes = 0, changed = 0;
  const total = items.reduce((n,item) => n + item.file.size + 1, 0);
  const start = performance.now();
  items = items.map(item => ({...item, path:engine.safePath(item.path,incoming)}));
  let read = 0;
  for (const {file, path, extracted} of items) {
    progress('Reading ' + ++read + ' of ' + items.length + ': ' + path, bytes, total, start);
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
      progress('Checking ' + report.path + ': ' + n + ' of ' + count, done + n/count, reports.length, clock))
      : {path:report.path, status:'Archived'});
  }
  if (cancelled) throw Error('Cancelled. Previous results retained.');
  if (run) {
    const main = next.get(run.report);
    if (!engine.isReport(main?.doc) || main.doc.input.sha256 !== run.sha256) {
      throw Error('The returned report does not match the selected file.');
    }
    main.bundle = run.bundle;
    settings.report = run.report;
    settings.tab = 'Reports';
    settings.filesFilter = '';
    settings.grouped = false;
  }
  const fresh = !rows.size;
  rows = next;
  results = checks;
  comparison = null;
  if (rows.size === live.size) archive = null;
  if (fresh) {
    settings = defaults();
    settings.tab = results.length ? 'Reports' : logs().length ? 'Network' :
      all().some(r => engine.isRun(r.doc)) ? 'Session' : 'Files';
  }
  if (!run && items.length === 1 && !next.get(items[0].path)?.doc) {
    settings.tab = 'Files';
    settings.filesFilter = '';
  }
  const messages = [];
  if (changed) messages.push(changed + ' paths changed since the previous snapshot.');
  // A sample can hold any number of .json files that are not JSON. Only Peelback's own are worth a notice.
  const errors = all().filter(r => r.error && (!r.sha256 || /(^|\/)(report|integrity|network|session)\.json$/i.test(r.path)));
  if (errors.length) messages.push(errors.length === 1 ? 'One file was unreadable. See Files for details.' :
    errors.length + ' unreadable files. See Files for details.');
  notice(messages.join(' '));
  render(true);
}

function searchable(key, name, fill) {
  const input = el('input');
  input.type = 'search';
  input.placeholder = name;
  input.setAttribute('aria-label', name);
  input.value = settings[key];
  const content = el('div');
  input.oninput = event => {
    settings[key] = input.value;
    content.replaceChildren(fill(input.value.toLowerCase()));
    if (event) saveLocal();
  };
  input.oninput();
  return {input, content};
}
function extractArchive(row) {
  work('Reading archive', async () => {
    const entries = await engine.extract(row.file, n => {
      if (cancelled) throw Error('Extraction cancelled');
      $('task').textContent = 'Extracted ' + size(n);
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
function unpackLocal(row) {
  work('Unpacking ' + row.file.name, async () => {
    if (row.size > 128 * 1024 * 1024) throw Error('Use the CLI for inputs over 128 MiB.');
    $('meter').removeAttribute('value');
    activeRequest = new AbortController();
    let bundle;
    try {
      const response = await fetch(unpackEndpoint, {
        method:'POST', mode:'same-origin', redirect:'error', signal:activeRequest.signal,
        headers:{'Content-Type':'application/octet-stream','X-Peelback-File':encodeURIComponent(row.file.name)},
        body:row.file
      });
      if (!response.ok) throw Error((await response.text()).slice(0,1024) || 'Could not unpack the file.');
      if (response.headers.get('Content-Type') !== 'application/zip') throw Error('Unexpected unpacker response.');
      bundle = await response.blob();
    } catch (error) {
      if (error instanceof TypeError) throw Error('Cannot reach Peelback. Restart the local server and try again.');
      throw error;
    } finally {
      activeRequest = null;
    }
    $('task').textContent = 'Reading unpacker output';
    const entries = await engine.extract(bundle, () => {
      if (cancelled) throw Error('Cancelled');
    }, {kind:'ZIP'});
    const base = row.path + '.unpacked';
    let prefix = base;
    const used = new Set(all().map(r => r.path.slice(0,r.path.lastIndexOf('/'))));
    for (let i = 2; used.has(prefix) || entries.some(e => rows.has(prefix + '/' + e.path)); i++) {
      prefix = base + '-' + i;
    }
    await add(entries.map(e => ({...e, extracted:true, path:prefix + '/' + e.path})),
      {report:prefix + '/report.json',sha256:row.sha256,bundle});
    window.scrollTo(0,0);
  });
}

function filesView() {
  const groups = settings.grouped ? engine.group(all()) : all().map(f => [f]);
  const {input, content} = searchable('filesFilter','Search names or SHA-256', query => {
    const filtered = groups.filter(group =>
      group.some(r => r.path.toLowerCase().includes(query) || r.sha256?.includes(query)));
    if (!filtered.length) return text('No matching files');
    const folderOf = path => path.slice(0, path.lastIndexOf('/') + 1);
    return table(['File','Size','Copies','SHA-256'], filtered, (group, i) => {
      const r = group[0];
      const cut = r.path.lastIndexOf('/') + 1;
      const name = el('div','file-name');
      // Name the folder only where it changes, so sorted output reads like a tree.
      if (cut && (i === 0 || folderOf(filtered[i - 1][0].path) !== folderOf(r.path))) {
        name.append(el('small','folder',...breakable(r.path.slice(0,cut))));
      }
      name.append(el('strong','',...breakable(r.path.slice(cut))));
      if (r.error) name.append(text(r.error));
      const actions = el('div','actions file-actions');
      if (unpackEndpoint && r.file && !r.doc && r.sha256 &&
          (!r.extracted || /\.(exe|dll|sys)$/i.test(r.path))) {
        actions.append(button('Unpack', () => unpackLocal(r), 'primary unpack'));
      } else if (r.file && r.sha256 && (r.archive || /\.(zip|gz|tgz)$/i.test(r.path))) {
        if (r.archive) name.append(text(r.archive.kind));
        actions.append(button('Unpack', () => extractArchive(r),'link'));
      } else if (r.file && !r.error && !r.doc && !r.extracted && rows.size === 1) {
        name.append(text('Peelback cannot unpack this file type.'));
      }
      if (r.file || r.doc) {
        actions.append(button('Preview', () => previewFile(r),'link'));
        if (r.extracted && r.file) actions.append(button('Save file', () => download(r.file.name,r.file),'link'));
      }
      if (actions.childElementCount) name.append(actions);
      if (!r.file) name.append(tag('Archived'));
      if (group.length > 1) name.append(details('All paths', group.map(f => f.path)));
      const copies = group.length > 1 ? el('span','',group.length,el('span','unit',' copies')) : el('span','single','1');
      return [name, size(r.size), copies, hash(r.sha256)];
    }, 'files');
  });
  return panel(line(title('Files'), input, button(settings.grouped ? 'Show all paths' : 'Group duplicates',
    () => { settings.grouped = !settings.grouped; render(); })), content);
}
// Compilers, frameworks and packers. The other fingerprints describe section sizes.
const builtWith = doc => engine.list(doc.fingerprints).filter(f => !/entropy|raw-size|overlay|protect|themida/i.test(f));
function reportOverview(row, item) {
  const doc = row.doc;
  const {heading, messages} = engine.describeResult(doc,item);
  const report = el('div','',el('h3','',heading),text(messages.join(' ')));
  const facts = el('dl');
  function fact(label, value) {
    if (value != null && value !== '') facts.append(el('dt','',label),el('dd','',String(value)));
  }
  fact('Original file',doc.input?.name);
  fact('Format',doc.format === 'pe' ? 'Windows executable or library' : doc.format);
  fact('Input size',Number.isFinite(doc.input?.size) ? size(doc.input.size) : null);
  fact('Possible packer',engine.list(doc.packer_candidates).map(c => c?.family).filter(Boolean).join(', '));
  fact('Rebuilt file',doc.rebuilt_pe?.path);
  fact('Section map',doc.section_map?.path);
  fact('Recovered sections',engine.list(doc.recovered_sections).map(s => s?.section).filter(Boolean).join(', '));
  fact('Missing sections',engine.list(doc.sections_without_file_data).map(s => s?.section || 'Unnamed').join(', '));
  fact('Sections still zero at the original entry',engine.list(doc.zero_filled_sections)
    .map(s => s?.section || 'Unnamed').join(', '));
  if (doc.network) fact('Recorded network events', doc.network.event_count);
  fact('Built with',builtWith(doc).join(', '));
  if (doc.exports?.dll_name && doc.exports.dll_name !== doc.input?.name) fact('Internal name',doc.exports.dll_name);
  if (doc.exports?.exports?.length) fact('Exported functions',fmt(doc.exports.exports.length));
  if (doc.imports && typeof doc.imports === 'object') {
    const dlls = Object.keys(doc.imports);
    if (dlls.length) fact('Imported libraries',fmt(dlls.length));
  }
  report.append(facts);
  const behavior = engine.behaviorFacts(doc);
  if (behavior.length) {
    const seen = el('dl');
    for (const [label,value] of behavior) seen.append(el('dt','',label),el('dd','',value));
    report.append(el('h3','','What it did in the emulator'),
      text('Peelback ran the unpacking code without Windows or a network. Nothing here happened on your computer.'),seen);
  }
  const capabilities = engine.list(doc.capabilities).filter(c => c?.tag);
  if (capabilities.length) {
    report.append(el('h3','','What the imports allow'),
      text('Imported functions show what the program can call. They don’t prove it uses them.'));
    const capabilityFacts = el('dl');
    for (const c of capabilities) {
      capabilityFacts.append(el('dt','',c.tag),el('dd','',engine.list(c.apis).map(a => String(a).split('!').pop()).join(', ')));
    }
    report.append(capabilityFacts);
  }
  const hosts = [...new Set(engine.list(doc.iocs?.urls).map(u => {
    try { return new URL(u).host; } catch { return null; }
  }).filter(Boolean))];
  if (hosts.length) {
    report.append(el('h3','','Web addresses in the file'),
      text(hosts.slice(0,24).join(', ') + (hosts.length > 24 ? ' and ' + (hosts.length - 24) + ' more.' : '.')),
      text('The full list is under iocs in the JSON.'));
  }
  if (item.score != null) {
    const quality = doc.reconstruction_quality || {};
    report.append(el('h3','','Will the file run?'));
    report.append(text(quality.normal_windows_loading_verified === true ?
      'The report confirms that Windows loaded this file. That test does not check every feature.' :
      'There’s no record of Windows loading this file. The file checks only compare its contents with the report.'));
    if (quality.imports?.complete == null) report.append(text('The report doesn’t say whether the file has all the Windows library links it needs.'));
    if (quality.image_base?.relocation_round_trip_verified !== true) report.append(text('The report doesn’t show whether the file can load at a different memory address.'));
  }
  if (item.total) {
    report.append(el('h3','','File checks'),text(item.matched + ' of ' + item.total +
      (item.total === 1 ? ' hash matched.' : ' hashes matched.') + ' Expand the file checks in Results to see each file.'));
  }
  const warnings = engine.list(item.warnings ?? doc.warnings);
  if (warnings.length) {
    report.append(el('h3','','Warnings'));
    for (const warning of warnings) report.append(text(String(warning)));
  }
  return report;
}

function previewFile(row, folder = '') {
  const dialog = $('preview');
  const body = $('previewBody');
  const reader = $('reportReader');
  const format = $('previewFormat');
  const options = all().filter(r => (r.file || r.doc) && r.path.startsWith(folder));
  const picker = dropdown('File', options.map(r => r.path), row.path,
    path => show(rows.get(path)), path => path.slice(folder.length));
  $('previewPicker').replaceChildren(picker);
  const narrow = matchMedia('(max-width: 400px)');
  let revision = 0;
  async function show(current, selected = '0') {
    narrow.onchange = null;
    const token = ++revision;
    let file = current.file || new Blob([JSON.stringify(current.doc)]);
    let base = 0;
    const owner = results.find(r => r.checks?.some(c => c.kind === 'Section map' &&
      c.state === 'Match' && r.path.slice(0,r.path.lastIndexOf('/')+1) + c.path === current.path));
    const ranges = engine.list(rows.get(owner?.path)?.doc?.section_map?.ranges).filter(r =>
      Number.isSafeInteger(r?.rva) && r.rva >= 0 && Number.isSafeInteger(r.size) &&
      r.size > 0 && r.rva + r.size <= file.size);
    const restoreFocus = picker.nextElementSibling?.contains(document.activeElement);
    picker.nextElementSibling?.remove();
    if (ranges.length) {
      const range = ranges[Number(selected)];
      const choices = ranges.map((_,i) => String(i)).concat('all');
      const selector = dropdown('Section', choices, selected, value => show(current,value), value => {
        const r = ranges[Number(value)];
        return r ? (r.section || 'Unnamed') + ', ' + size(r.size) + ', ' +
          (r.source === 'recovered' ? 'recovered' : 'original') : 'Entire section map';
      });
      $('previewPicker').append(selector);
      if (restoreFocus) selector.querySelector('select').focus({preventScroll:true});
      if (range) {
        base = range.rva;
        file = file.slice(base,base + range.size);
      }
    }
    const json = !!current.doc || /\.json$/i.test(current.path);
    const binary = !json && !/\.(txt|md|csv|log|ini|py|js|xml|html?|yara?|asm|yaml|yml|toml|jsonl|css|c|h)$/i.test(current.path);
    const pageSize = binary ? 4096 : 128 * 1024;
    const pages = Math.max(1,Math.ceil(file.size / pageSize));
    const mode = binary ? 'Hex view' : json ? 'JSON' : 'Text';
    const item = results.find(r => r.path === current.path);
    $('previewTitle').textContent = item ? 'Report preview' : 'File preview';
    format.hidden = !item;
    reader.replaceChildren();
    if (item) reader.append(reportOverview(current,item));
    reader.scrollTop = 0;
    body.classList.toggle('hex',binary);
    function display(overview) {
      reader.hidden = !overview;
      body.hidden = overview;
      $('previewInfo').textContent = (overview ? 'Overview' : mode) + ', ' + size(file.size);
      $('paging').hidden = overview || pages < 2;
      format.textContent = overview ? 'View JSON' : 'Back to overview';
    }
    display(!!item);
    format.onclick = () => display(reader.hidden);
    async function read(page) {
      const start = page * pageSize;
      if ($('paging').contains(document.activeElement)) body.focus({preventScroll:true});
      $('previous').disabled = $('next').disabled = true;
      $('position').textContent = fmt(page+1) + ' of ' + fmt(pages);
      body.textContent = 'Reading file…';
      try {
        // Align text pages to UTF-8 character boundaries without reading the whole file.
        const bytes = new Uint8Array(await file.slice(start,start+pageSize+(binary ? 0 : 3)).arrayBuffer());
        if (token !== revision) return;
        let output;
        if (binary) {
          const hex = () => engine.hexLines(bytes,base+start,narrow.matches ? 4 : 8);
          output = hex();
          narrow.onchange = () => {
            const progress = body.scrollTop / body.scrollHeight;
            body.textContent = hex();
            body.scrollTop = progress * body.scrollHeight;
          };
        } else {
          const boundary = i => {
            while (i < bytes.length && (bytes[i] & 192) === 128) i++;
            return i;
          };
          output = new TextDecoder().decode(bytes.subarray(start ? boundary(0) : 0,boundary(pageSize)));
          if (json && pages === 1) {
            try { output = JSON.stringify(JSON.parse(output),null,2); }
            catch { /* Keep malformed JSON readable as text. */ }
          }
        }
        body.textContent = output || 'This file is empty.';
        body.scrollTop = 0;
        body.scrollLeft = 0;
      } catch {
        if (token === revision) body.textContent = 'Could not read this file. Try adding it again.';
      }
      if (token !== revision) return;
      $('previous').disabled = page === 0;
      $('next').disabled = page + 1 >= pages;
      $('previous').onclick = () => read(page-1);
      $('next').onclick = () => read(page+1);
    }
    await read(0);
  }
  $('closePreview').onclick = () => dialog.close();
  dialog.onclose = () => {
    revision++;
    narrow.onchange = null;
    body.replaceChildren();
    reader.replaceChildren();
    format.onclick = null;
    $('previewPicker').replaceChildren();
    $('previous').onclick = $('next').onclick = dialog.onclose = null;
  };
  show(row);
  dialog.showModal();
}

function reportsView() {
  if (!results.length) return empty('No results yet', 'Choose Unpack beside a file, or open a folder that contains a Peelback report.');
  const item = results.find(r => r.path === settings.report) ||
    results.find(r => rows.get(r.path).doc.format !== 'integrity-v1') || results[0];
  settings.report = item.path;
  const row = rows.get(item.path);
  const doc = row.doc;
  const folder = item.path.slice(0, item.path.lastIndexOf('/') + 1);
  const {heading, messages, verifiedPath, outputKind, saveLabel, partial, extension} = engine.describeResult(doc,item);
  const header = panel(title(heading),text(messages.join(' ')));
  header.classList.add('outcome');
  if (results.length > 1 && doc.input?.name && doc.input.name !== rows.keys().next().value.split('/')[0]) {
    header.prepend(text('Results for ' + doc.input.name));
  }
  const names = [...new Set(engine.list(doc.packer_candidates).map(c => c?.family).filter(Boolean))];
  if (names.length) header.append(text('Possible packer' + (names.length > 1 ? 's' : '') + ': ' + names.join(', ')));
  const built = builtWith(doc);
  if (built.length && doc.format === 'pe') header.append(text('Built with ' + built.join(', ')));
  const result = verifiedPath && rows.get(folder + verifiedPath);
  const name = String(doc.input?.name || 'output');
  const actions = el('div','actions output',button('View report', () => previewFile(row,folder),'primary'));
  if (result?.file) {
    const stem = name.replace(programName,'');
    const suffix = extension ?? programName.exec(result.file.name)?.[0] ?? '.exe';
    let filename = result.file.name;
    if (outputKind === 'Section map') filename = stem + '.sections.bin';
    if (outputKind === 'Innermost program') {
      const state = partial ? '.partial' : saveLabel === 'Save inner program' ? '.inner' :
        saveLabel === 'Save rebuilt file' ? '.rebuilt' : '.unpacked';
      filename = stem + state + suffix;
    }
    if (outputKind === 'Analysis image' && doc.analysis_image?.layout !== 'file') filename = stem + '.memory.bin';
    if (outputKind === 'Rebuilt file' && (row.bundle || partial)) {
      filename = stem + (partial ? '.partial' : '.rebuilt') + suffix;
    }
    header.append(el('div','result-file',el('strong','',filename),el('span','',size(result.size))));
    actions.append(button(saveLabel, () => download(filename,result.file)));
    if (outputKind === 'Section map') {
      actions.append(button('Preview sections', () => previewFile(result,folder),'link'));
    }
  }
  if (row.bundle) actions.append(button('Download all (.zip)', () => download(name+'.results.zip',row.bundle),'link'));
  header.append(actions);
  const output = el('div','',header);
  const layers = engine.layerRows(doc,item.checks,item.stopped);
  if (layers.length) output.append(layersPanel(layers,folder));
  if (item.checks) {
    // The rebuild checks must describe the file on offer, which can be a program further inside.
    const own = outputKind === 'Innermost program' && engine.list(doc.layers)[doc.final_result.analysis_layer ?? doc.final_result.layer];
    const inner = own && (own.result ? own.pe_report : undefined);
    const rebuild = outputKind !== 'Innermost program' ? item : results.find(r => r.path === folder + inner);
    if (Number.isInteger(rebuild?.score)) {
      const labels = ['Rebuilt file matches the report','All recovered sections match','Required library links are complete',
        'The file can load at a different memory address','Windows loaded the rebuilt file'];
      const checks = el('ul','checks');
      rebuild.criteria.forEach(([,passed],i) => {
        checks.append(el('li','',labels[i],el('strong',passed ? 'ok' : 'warn',passed ? 'Confirmed' : 'Unconfirmed')));
      });
      const evidence = el('details','breakdown',
        el('summary','',rebuild.score + ' of 5 rebuild checks confirmed'),
        text('This counts checks with supporting evidence. It does not measure how much code was recovered.'),checks);
      for (const note of rebuild.limitations) evidence.append(text(note));
      header.append(evidence);
    }
    if (item.checks.length) {
      const failed = item.checks.filter(c => !['Match','Count only'].includes(c.state)).length;
      const label = failed ? 'File checks need attention (' + failed + ')' :
        item.total ? item.matched + ' of ' + item.total + (item.total === 1 ? ' hash matched' : ' hashes matched') : 'File checks';
      const verification = el('details','breakdown',el('summary','',label),
        text('A matching hash means the file or section has the same contents the report recorded.'),
        table(['What was checked','File','Result'], item.checks, c => {
          const file = rows.get(folder + c.path);
          const path = file?.file ? button(c.path, () => previewFile(file,folder),'link') : c.path;
          return [CHECKED[c.kind] ?? c.kind, el('div','',path,c.range ? text('Checked ' + size(c.range[1])) : ''),tag(c.state)];
        }));
      verification.open = failed > 0;
      header.append(verification);
    }
  } else {
    header.append(details('Saved checks',engine.list(archive?.assessments).find(a => a?.path === item.path) ?? []));
  }
  const technical = el('details','breakdown',el('summary','','Technical details'),
    text('Format: ' + (doc.format ?? 'unknown') + '. Status: ' + (doc.status ?? 'unknown') + '.'));
  for (const backend of engine.list(doc.backends)) {
    const reason = backend?.error || backend?.reason;
    technical.append(text((backend?.backend ?? 'Tool') + ': ' + (backend?.status ?? 'unknown') + (reason ? '. ' + reason : '')));
    if (backend?.oep_reason) technical.append(text('Entry point found by: ' + backend.oep_reason));
    if (backend?.import_source) technical.append(text('Imports taken from: ' + backend.import_source));
    const faults = Object.keys(backend?.model_errors ?? {});
    if (faults.length) technical.append(text('Windows functions the emulator failed on: ' + faults.join(', ')));
    const printed = engine.list(backend?.behavior?.printed);
    if (printed.length) technical.append(details('What the program printed',printed));
  }
  for (const [key,label] of [['packer_candidates','Packer signatures'],['extraction','Extraction'],
    ['versions','Recorded versions'],['settings','Recorded settings'],['script_sha256','Script fingerprints'],
    ['sections_without_file_data','Missing sections'],['zero_filled_sections','Zero-filled sections']]) {
    if (doc[key] && (!Array.isArray(doc[key]) || doc[key].length)) technical.append(details(label,doc[key]));
  }
  const warnings = engine.list(item.warnings ?? doc.warnings);
  if (warnings.length) header.append(details('Warnings (' + warnings.length + ')',warnings));
  header.append(technical);
  if (results.length > 1) {
    const common = results.every(r => r.path.startsWith(folder)) ? folder : '';
    const selector = dropdown('Open another report',results.map(r => r.path),item.path,
      path => { settings.report = path; render(); window.scrollTo(0,0); },path => {
        const label = path.slice(common.length);
        if (label === 'integrity.json') return 'File integrity checks';
        if (label === 'report.json') return 'Unpacking results';
        return label;
      });
    output.append(selector);
  }
  return output;
}

function layersPanel(layers, folder) {
  const file = path => path && rows.get(folder + path);
  return panel(title('Layers'),text('What Peelback found inside this file, in the order it was opened.'),
    table(['Layer','Found in','Result','Size'],layers,layer => {
      const name = el('div','layer-name',el('strong','',layer.name));
      name.style.setProperty('--depth',layer.depth - 1);
      const actions = el('div','actions file-actions');
      const unpacked = file(layer.result), saved = file(layer.path), report = file(layer.report);
      if (unpacked?.file) actions.append(button(layer.resultLabel,() => download(
        layer.name.split(/[\\/]/).pop().replace(/\.\w{1,4}$/,'') + (layer.resultLabel === 'Save unpacked' ? '.unpacked' : '.rebuilt') +
        (programName.exec(layer.result)?.[0] ?? '.exe'),unpacked.file),'link'));
      if (saved?.file) actions.append(button('Save file',() => download(layer.name.split(/[\\/]/).pop(),saved.file),'link'));
      if (report?.doc) actions.append(button('Open report',() => {
        settings.report = report.path; render(); window.scrollTo(0,0);
      },'link'));
      if (actions.childElementCount) name.append(actions);
      return [name,el('div','',layer.inside,el('small','found',layer.origin)),layer.state,
        Number.isFinite(layer.size) ? size(layer.size) : 'Unknown'];
    },'layers'));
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
      box.append(text('Format: ' + (doc?.format || 'Unknown')), text('Status: ' + (doc?.status || 'Unknown')),
        text('Recovered sections: ' + engine.list(doc?.recovered_sections).length),
        text('Warnings: ' + engine.list(doc?.warnings).length));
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
      text(fmt(c.different) + ' differing bytes in ' + fmt(c.compared) + ' compared, ' + fmt(c.extra) + ' extra bytes'),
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
    text(fmt(summary.events) + (summary.events === 1 ? ' event, ' : ' events, ') + size(summary.capturedBytes) + ' captured, ' +
      summary.dropped + ' dropped, ' + summary.truncated + ' truncated buffers'),
    button('Export counts only', () => download('network-counts.json',summary),'link'), content);
}
function sessionView() {
  const recovered = archive ? panel(title('Saved session'),text('Saved ' + archive.saved),
    text('Version ' + archive.version),details('Saved environment',archive.runtime),
    details('Saved comparison', archive.comparison),
    text('Reattach the original folder with the same name to verify its files.')) : '';
  const env = panel(title('Review environment'),text('Peelback ' + engine.version),
    text(navigator.userAgent),text('SHA-256: ' + (crypto.subtle ? 'Available' : 'Unavailable')),
    text('Folder selection: ' + ('webkitdirectory' in $('folder') ? 'Available' : 'Unavailable')),
    text('Peelback saves a copy of your files and results in this browser. Exported JSON includes reports, logs and file hashes. Keep the original files for fresh checks.'));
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
    versions.append(text(changed.length ? 'Version differences: ' + changed.join(', ') : 'All recorded versions agree.'));
  }
  const runs = all().filter(r => engine.isRun(r.doc)).map(({path,doc}) =>
    panel(title('CLI session: ' + path), text('Mode: ' + doc.mode + ', ' + doc.inputs.length + (doc.inputs.length === 1 ? ' input' : ' inputs')),
      details('Inputs',doc.inputs), details('Analysis settings',doc.options),
      details('Command template',doc.command_template),
      details('External requirements',doc.external), details('Recorded environment',doc.versions),
      text('Use --replay with the original inputs and a new output folder. The source archive is scripts.zip.')));
  return el('div','',recovered,...runs,el('div','grid',env,versions));
}

function render(filesChanged = false) {
  $('welcome').hidden = rows.size > 0;
  $('workspace').hidden = $('save').hidden = !rows.size;
  $('save').disabled = !rows.size || !!archive;
  if (!rows.size) return;
  const groups = engine.group(all());
  const duplicates = rows.size - groups.length;
  const uniqueSize = size(groups.reduce((n,g) => n + g[0].size,0));
  $('mode').textContent = archive ? 'Saved snapshot, ' + all().filter(r => !r.file).length + ' files detached' :
    '';
  $('mode').parentElement.hidden = !archive && settings.tab !== 'Files';
  $('stats').textContent = fmt(rows.size) + (rows.size === 1 ? ' file' : ' files') + ', ' + uniqueSize +
    (duplicates ? ' excluding ' + fmt(duplicates) + (duplicates === 1 ? ' duplicate' : ' duplicates') : '');
  const views = new Map([['Files', filesView],['Reports',reportsView],['Compare',compareView],
    ['Network',networkView],['Session',sessionView]]);
  if (!views.has(settings.tab)) settings.tab = 'Files';
  const counts = {Files:rows.size, Network:logs().reduce((n,r)=>n+r.doc.events.length,0)};
  $('nav').replaceChildren(...[...views.keys()].map(name => {
    const b = button(name === 'Reports' ? 'Results' : name, () => {
      settings.tab = name;
      render();
      $('nav').querySelector('[aria-current]').focus({preventScroll:true});
    });
    if (counts[name]) b.append(el('small','',counts[name]));
    if (name === settings.tab) b.setAttribute('aria-current','page');
    return b;
  }));
  $('view').replaceChildren(views.get(settings.tab)());
  $('sessionName').textContent = rows.keys().next().value.split('/')[0];
  saveLocal(filesChanged);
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
  if ($('saved').classList.contains('bad') && !window.confirm('Leave without saving the latest changes?')) return;
  rows.clear();
  results = [];
  settings = defaults();
  archive = comparison = null;
  sessionId = undefined;
  notice();
  $('view').replaceChildren();
  $('nav').replaceChildren();
  render();
  refreshSessions();
  $('pickFiles').focus();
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
  if (!busy && unpackEndpoint) $('overlay').hidden = false;
};
window.ondragleave = event => { if (!event.relatedTarget) $('overlay').hidden = true; };
window.ondrop = event => {
  event.preventDefault();
  $('overlay').hidden = true;
  if (!unpackEndpoint) return;
  const entries = Array.from(event.dataTransfer.items || [],item => item.webkitGetAsEntry?.());
  const files = Array.from(event.dataTransfer.files);
  work('Reading selection', async () => {
    if (!entries.some(entry => entry?.isDirectory) && files.length) {
      return add(files.map(file => ({file,path:file.name})));
    }
    if (!entries.length || entries.some(entry => !entry)) throw Error('Could not read the drop. Use Choose folder or Select files.');
    const items = [];
    for (const entry of entries) await collect(entry,items);
    await add(items);
  });
};

if (unpackEndpoint) refreshSessions();
window.addEventListener('pageshow', event => {
  if (event.persisted && !rows.size) refreshSessions();
});
if (!window.crypto?.subtle) notice('SHA-256 is unavailable in this browser. Open this local page in a current browser.');
