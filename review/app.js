'use strict';
const engine = reviewEngine();
const $ = id => document.getElementById(id);
const unpackEndpoint = document.documentElement.dataset.unpack;
if (unpackEndpoint) {
  $('intro').textContent = 'Select a suspicious program, archive or script, then choose Unpack. Peelback reads Java programs and scripts in Python, JavaScript, batch, PowerShell, VBScript and shell. ' +
    'Open an output folder to check a previous run.';
  $('paste').hidden = false;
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
const visible = value => value.replaceAll('\r\n','\n').replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,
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
const TOOL_FILES = {ilspy:'C# source from ILSpy', mergen:'Code at the entry point as LLVM IR, from Mergen',
  novmp:'Routine as VTIL, from NoVmp', vmpunpack:'Unpacked by vmpunpack'};
// The endings a program can have, so that an unpacked library is saved as a library.
const programName = /\.(exe|dll|sys|scr|ocx|cpl|com)$/i;
const archiveName = /\.(zip|7z|rar|cab|tar|gz|tgz|bz2|xz|zst)$/i;
// The report whose password was just refused, only while the page is open.
let refused;
const empty = (name, detail) => el('div', 'panel empty', title(name), text(detail));
const line = (...nodes) => el('div', 'line', ...nodes);
function button(name, click, cls = '') {
  const node = el('button', cls, name);
  node.onclick = click;
  return node;
}
function tag(label) {
  const tone = ['Match','Hashes match','Verified'].includes(label) ? 'ok' :
    ['Partial','Count only','Input only','Inspected','Archived'].includes(label) ? 'warn' : 'bad';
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
  const more = button('Show more', () => {
    const first = count;
    append();
    // The button moves below the new rows, or is hidden. Keyboard users go on where the new rows begin.
    body.rows[first].tabIndex = -1;
    body.rows[first].focus();
  });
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
const defaults = () => ({tab:'Files', filesFilter:'', eventFilter:'', grouped:true, working:false});
let rows = new Map(), results = [], settings = defaults(), comparison, archive;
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
let stored = {};  // The id of the open session, and the mark of its last save, to notice when another tab changes it.
let saving = Promise.resolve();
async function saveLocal(filesChanged = false) {
  const number = ++saveNumber;
  const status = $('saved');
  status.className = '';
  $('reset').disabled = true;
  status.textContent = 'Saving session…';
  needsFiles ||= filesChanged;
  try {
    const session = stored, withFiles = needsFiles, data = {rows,results,archive};
    const record = {name:$('sessionName').textContent, count:rows.size,
      updated:Date.now(), settings:{...settings}, comparison};
    const done = saving.then(async () => {
      let id = session.id ?? crypto.randomUUID(), apart = false;
      const mark = crypto.randomUUID();
      await transact('readwrite', (sessions, contents) => {
        const last = sessions.get(id);
        last.onsuccess = () => {
          apart = !!session.id && (!last.result || last.result.mark !== session.mark);
          if (apart) id = crypto.randomUUID();
          if (withFiles || apart) contents.put(data, id);
          sessions.put({...record,id,mark});
        };
        return [];
      });
      Object.assign(session,{id,mark});
      if (apart) notice('Another tab changed or deleted this session, so this version was saved as a session of its own.');
    });
    saving = done.catch(() => {});
    await done;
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
    stored = {id, mark:record.mark};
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
  $('notice').textContent = visible(message);
  $('notice').hidden = !message;
}
function progress(name, value, total, start) {
  if (cancelled) throw Error('Cancelled. Previous results retained.');
  $('task').textContent = visible(name);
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
  if (cancelled) throw Error('Cancelled. Previous results retained.');
  const next = engine.restore(data);
  if (!next.size) throw Error('Session has no files');
  const prefs = defaults();
  for (const key of [...Object.keys(prefs), 'report', 'left', 'right']) {
    const value = data.settings?.[key];
    if (typeof value === (['grouped','working'].includes(key) ? 'boolean' : 'string')) prefs[key] = value;
  }
  archive = data;
  settings = prefs;
  rows = next;
  stored = {};
  comparison = null;
  results = engine.reports(rows).map(r => engine.archived(r,rows,data.assessments));
  render(true);
}
async function add(items, run) {
  if (!items.length) throw Error('No files selected');
  if (items.length > 10000) throw Error('Choose up to 10,000 files');
  const next = new Map([...rows].filter(([path]) => !run?.replace || !path.startsWith(run.replace)));
  const incoming = new Set();
  let bytes = 0, changed = 0;
  const total = items.reduce((n,item) => n + item.file.size + 1, 0);
  const start = performance.now();
  items = items.map(item => ({...item, path:engine.safePath(item.path,incoming)}));
  // An output folder that is added again replaces what it held before. A file that is gone from it is missing.
  for (const {path, extracted} of items) {
    if (extracted || !path.endsWith('/report.json') || !next.has(path)) continue;
    const folder = path.slice(0,-'report.json'.length);
    for (const old of next.values()) if (!old.extracted && old.path.startsWith(folder) && !incoming.has(old.path)) next.delete(old.path);
  }
  let read = 0;
  for (const {file, path, extracted} of items) {
    progress('Reading ' + ++read + ' of ' + items.length + ': ' + path, bytes, total, start);
    const row = await engine.inspect(file, path);
    row.extracted = !!extracted;
    if (engine.isSession(row.doc)) {
      if (items.length === 1 && !extracted) return openSession(row.doc);
      row.doc = undefined;
    }
    const old = next.get(path);
    if (old?.sha256 && row.sha256 !== old.sha256) changed++;
    row.output = path === run?.report || !!old?.output && row.sha256 === old.sha256;
    if (old?.bundle && row.sha256 === old.sha256) row.bundle = old.bundle;
    next.set(path, row);
    bytes += file.size + 1;
  }
  if (next.size > 10000) throw Error('The workspace is limited to 10,000 files');
  engine.dropForeign(next);
  // Archived documents have no live File objects. Never treat archived hashes as fresh checks.
  const live = new Map([...next].filter(([,r]) => r.file));
  const reports = engine.reports(next);
  const cache = new Map(), checks = [];
  const clock = performance.now();
  for (const report of reports) {
    const done = checks.length;
    progress('Checking ' + report.path, done, reports.length, clock);
    try {
      checks.push(report.file ? await engine.assess(report, live, cache, (n, count) =>
        progress('Checking ' + report.path + ': ' + n + ' of ' + count, done + n/count, reports.length, clock))
        : engine.archived(report,next,archive?.assessments));
    } catch (error) {
      if (cancelled) throw error;
      next.set(report.path,{...report,doc:undefined,error:'This report is damaged: ' + error.message});
    }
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
    settings.grouped = true;
  }
  const fresh = !rows.size;
  rows = next;
  results = engine.distrust(checks);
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
  if (changed) messages.push(changed + (changed === 1 ? ' path' : ' paths') + ' changed since the previous snapshot.');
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
    notice('Extracted ' + items.length + (items.length === 1 ? ' file' : ' files') + ' in memory. Use Save file to keep individual entries.');
  });
}
// `spent` is the folder of an earlier try that opened nothing, which the new one takes the place of.
function unpackLocal(row, password = '', spent) {
  work('Unpacking ' + row.file.name, async () => {
    if (row.size > 128 * 1024 * 1024) throw Error('Use the CLI for inputs over 128 MiB.');
    $('meter').removeAttribute('value');
    activeRequest = new AbortController();
    let bundle;
    try {
      const response = await fetch(unpackEndpoint, {
        method:'POST', mode:'same-origin', redirect:'error', signal:activeRequest.signal,
        headers:{'Content-Type':'application/octet-stream','X-Peelback-File':encodeURIComponent(engine.uploadName(row.file.name)),
          'X-Peelback-Password':encodeURIComponent(password)},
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
    const kept = all().filter(r => !spent || !r.path.startsWith(spent + '/'));
    const used = new Set(kept.map(r => r.path.slice(0,r.path.lastIndexOf('/'))));
    const taken = new Set(kept.map(r => r.path));
    for (let i = 2; used.has(prefix) || entries.some(e => taken.has(prefix + '/' + e.path)); i++) {
      prefix = base + '-' + i;
    }
    await add(entries.map(e => ({...e, extracted:true, path:prefix + '/' + e.path})),
      {report:prefix + '/report.json',sha256:row.sha256,bundle,replace:spent && spent + '/'});
    const item = results.find(r => r.path === prefix + '/report.json');
    if (password && item && engine.describeResult(rows.get(item.path).doc,item).locked) {
      refused = rows.get(item.path);
      render();
    }
    window.scrollTo(0,0);
  });
}

// Pasted code becomes a file like a chosen one, and is unpacked at once.
$('paste').onsubmit = async event => {
  event.preventDefault();
  const value = $('code').value;
  const problem = !value.trim() ? 'Paste some code first.' : new Blob([value]).size > 4 * 1024 * 1024 ?
    'This is more than 4 MiB of text. Save it as a file and choose Select files.' : '';
  codeProblem(problem);
  if (problem) return $('code').focus();
  const name = 'pasted.' + $('language').value;
  await work('Opening files', () => add([{file:new File([value],name),path:name}]));
  const row = rows.get(name);
  if (row?.sha256) unpackLocal(row);
};
function codeProblem(message) {
  $('codeError').textContent = message;
  $('codeError').hidden = !message;
  $('code').setAttribute('aria-invalid',String(!!message));
}
$('code').oninput = () => codeProblem('');

// What a report calls each file, by path.
function fileLabels() {
  const labels = new Map();
  for (const {path,altered} of results) {
    const folder = path.slice(0,path.lastIndexOf('/') + 1), doc = rows.get(path).doc;
    if (altered || doc.format === 'integrity-v1') continue;
    for (const {kind,path:file} of engine.references(doc)) labels.set(folder + file,CHECKED[kind] ?? kind);
    for (const run of engine.list(doc.backends)) {
      if (Object.hasOwn(TOOL_FILES,run?.backend)) {
        for (const file of engine.list(run.artifacts)) labels.set(folder + file?.path,TOOL_FILES[run.backend]);
      }
      for (const found of engine.list(run?.dumped_payloads)) {
        if (found?.path && found.origin) labels.set(folder + 'backends/' + run.backend + '/' + found.path,found.origin);
      }
    }
    for (const layer of engine.list(doc.layers)) {
      if (typeof layer?.path !== 'string' || !layer.origin) continue;
      labels.set(folder + layer.path,layer.path.endsWith('/' + layer.name) ? layer.origin : layer.name + ', ' + layer.origin);
    }
  }
  return labels;
}
const isFound = row => !results.length || !engine.workingFile(row.path);
function shownFiles() {
  const found = all().filter(isFound);
  return settings.working || !found.length ? all() : found;
}
function filesView() {
  const listed = shownFiles(), working = rows.size - all().filter(isFound).length;
  const groups = settings.grouped ? engine.group(listed) : listed.map(f => [f]);
  const labels = fileLabels();
  const shownCopy = group => group.find(r => labels.has(r.path)) ?? group[0];
  const {input, content} = searchable('filesFilter','Search names or SHA-256', query => {
    const filtered = groups.filter(group =>
      group.some(r => r.path.toLowerCase().includes(query) || r.sha256?.includes(query)));
    if (!filtered.length) return text('No matching files');
    const folderOf = path => path.slice(0, path.lastIndexOf('/') + 1);
    const names = new Map();
    for (const group of filtered) {
      const path = shownCopy(group).path, base = path.slice(folderOf(path).length);
      names.set(base,(names.get(base) ?? 0) + 1);
    }
    return table(['File','Size','Copies','SHA-256'], filtered, (group, i) => {
      const r = shownCopy(group);
      const cut = r.path.lastIndexOf('/') + 1;
      const name = el('div','file-name');
      // Name the folder only where it changes, so sorted output reads like a tree, and always between files of one name.
      if (cut && (names.get(r.path.slice(cut)) > 1 || !(labels.has(r.path) && !settings.working) &&
          (i === 0 || folderOf(shownCopy(filtered[i - 1]).path) !== folderOf(r.path)))) {
        name.append(el('small','folder',...breakable(r.path.slice(0,cut))));
      }
      name.append(el('strong','',...breakable(r.path.slice(cut))));
      if (labels.has(r.path)) name.append(el('small','found',labels.get(r.path)));
      if (r.error) name.append(text(r.error));
      const actions = el('div','actions file-actions');
      if (unpackEndpoint && r.file && !r.doc && r.sha256 && (!r.extracted || programName.test(r.path) ||
          (r.program || r.archive || archiveName.test(r.path)) && !engine.workingFile(r.path))) {
        actions.append(button('Unpack', () => unpackLocal(r), r.extracted ? 'unpack' : 'primary unpack'));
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
  const toggle = (key, on, off) => button(settings[key] ? on : off,() => { settings[key] = !settings[key]; render(); });
  return panel(line(title('Files'), input, el('div','actions',toggle('grouped','Show all paths','Group duplicates'),
    working && working < rows.size ? toggle('working','Hide report files','Show report files (' + working + ')') : '')), content);
}
// Compilers, frameworks and packers. The other fingerprints describe section sizes.
const builtWith = doc => engine.list(doc.fingerprints).filter(f => !/entropy|no file bytes|section names|raw-size|overlay|protect|themida/i.test(f));
function previewFile(row, folder = '') {
  const dialog = $('preview');
  const body = $('previewBody');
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
    const owner = results.find(r => !r.altered && r.checks?.some(c => c.kind === 'Section map' &&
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
    const head = new Uint8Array(await file.slice(0,4096).arrayBuffer());
    if (token !== revision) return;
    const binary = !json && (ranges.length > 0 || !engine.isText(head)) && !/\.(txt|md|csv|log|ini|py|js|mjs|cjs|pyw|py3)$/i.test(current.path) &&
      !/\.(xml|html?|yara?|asm|yaml|yml|toml|jsonl|css|c|h|bat|cmd|ps1|psm1|vbs|vbe|jse|wsf|hta|sct|reg|inf|url|sh|bash|zsh|command)$/i.test(current.path);
    const pageSize = binary ? 4096 : 128 * 1024;
    const pages = Math.max(1,Math.ceil(file.size / pageSize));
    body.classList.toggle('hex',binary);
    $('previewInfo').textContent = (binary ? 'Hex view' : json ? 'JSON' : 'Text') + ', ' + size(file.size);
    $('paging').hidden = pages < 2;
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
          // PowerShell and task files are often UTF-16, which only the first bytes of the file say.
          const mark = new Uint8Array(await file.slice(0,2).arrayBuffer());
          if (token !== revision) return;
          const order = mark[0] === 255 && mark[1] === 254 ? 'le' : mark[0] === 254 && mark[1] === 255 ? 'be' : '';
          // A character of two UTF-16 units belongs to the page where it begins.
          const low = i => i + 1 < bytes.length && (bytes[i + (order === 'le' ? 1 : 0)] & 252) === 220 ? 2 : 0;
          output = order ? new TextDecoder('utf-16' + order).decode(bytes.subarray(start ? low(0) : 0,pageSize + low(pageSize))) :
            new TextDecoder().decode(bytes.subarray(start ? boundary(0) : 0,boundary(pageSize)));
          if (json && pages === 1) {
            try { output = JSON.stringify(JSON.parse(output),null,2); }
            catch { /* Keep malformed JSON readable as text. */ }
          }
          output = visible(output);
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
    $('previewPicker').replaceChildren();
    $('previous').onclick = $('next').onclick = dialog.onclose = null;
  };
  show(row);
  dialog.showModal();
}

function passwordForm(row, spent, wrong) {
  const input = el('input');
  Object.assign(input,{type:'password',autocomplete:'off',required:true,maxLength:256});
  const send = el('button','primary','Unpack with password');
  const form = el('form','password',el('label','','Archive password',input),send);
  form.onsubmit = event => {
    event.preventDefault();
    refused = undefined;
    unpackLocal(row,input.value,spent);
  };
  if (wrong) {
    const note = el('p','','That password did not open everything that is locked. Check it and try again.');
    note.setAttribute('role','alert');
    form.prepend(note);
  }
  return form;
}

function openReport(path) {
  settings.report = path;
  render();
  window.scrollTo(0,0);
  const heading = $('view').querySelector('h2');
  heading.tabIndex = -1;
  heading.focus({preventScroll:true});
}

function reportsView() {
  if (!results.length) return empty('No results yet', 'Choose Unpack beside a file, or open a folder that contains a Peelback report.');
  const item = results.find(r => r.path === settings.report) ||
    results.find(r => rows.get(r.path).doc.format !== 'integrity-v1') || results[0];
  settings.report = item.path;
  const row = rows.get(item.path);
  // What a changed report says is left to its raw view.
  const doc = item.altered ? {input:row.doc.input} : row.doc;
  const folder = item.path.slice(0, item.path.lastIndexOf('/') + 1);
  const {heading, messages, verifiedPath, outputKind, saveLabel, partial, extension, locked, readable} =
    engine.describeResult(doc,{...item,alone:results.length < 2});
  const header = panel(title(heading),text(messages.join(' ')));
  header.classList.add('outcome');
  if (results.length > 1 && doc.input?.name && doc.input.name !== rows.keys().next().value.split('/')[0]) {
    header.prepend(text('Results for ' + doc.input.name));
  }
  const names = [...new Set(engine.list(doc.packer_candidates).map(c => c?.family).filter(Boolean))];
  if (names.length) header.append(text('Possible packer' + (names.length > 1 ? 's' : '') + ': ' + names.join(', ')));
  const result = verifiedPath && rows.get(folder + verifiedPath);
  const name = String(doc.input?.name || 'output');
  const actions = el('div','actions output');
  if (result?.file) {
    const stem = engine.isCode(doc.format) ? name.replace(/\.\w{1,7}$/,'') :
      name.replace(programName,'').replace(/\.(zip|7z|gz|tgz|rar)$/i,'');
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
    actions.append(button(saveLabel, () => download(filename,result.file),'primary'));
    if (outputKind === 'Section map') {
      actions.append(button('Preview sections', () => previewFile(result,folder),'link'));
    }
  }
  const code = readable && rows.get(folder + readable);
  if (code?.file) {
    // A program that was found inside comes first, and the readable code after it.
    const filename = name.replace(/\.\w{1,7}$/,'') + '.readable' + (/\.\w+$/.exec(readable)?.[0] ?? '.txt');
    if (!result?.file) header.append(el('div','result-file',el('strong','',filename),el('span','',size(code.size))));
    actions.append(button('Save readable code', () => download(filename,code.file),result?.file ? '' : 'primary'),
      button('Preview code', () => previewFile(code,folder),'link'));
  }
  if (row.bundle) actions.append(button('Download all (.zip)', () => download(name+'.results.zip',row.bundle),'link'));
  if (actions.childElementCount) header.append(actions);
  const source = locked && unpackEndpoint && all().find(r => r.file && r.sha256 === doc.input?.sha256);
  if (source) {
    const empty = heading === 'Protected by a password' && row.bundle && folder;
    header.append(passwordForm(source, empty ? folder.slice(0,-1) : undefined, refused === row));
  } else if (locked && unpackEndpoint) {
    header.append(text('To enter the password, add the archive again and choose Unpack.'));
  }
  const checked = panel(title('Checks and details'));
  const score = engine.suspicion(doc);
  const output = el('div','',header,score ? scorePanel(score) : '',...item.altered ? [] : programPanels(row));
  const made = engine.list(doc.backends).flatMap(run => Object.hasOwn(TOOL_FILES,run?.backend) ?
    engine.list(run.artifacts).map(file => [rows.get(folder + file?.path),TOOL_FILES[run.backend]]).filter(([file]) => file) : []);
  if (made.length) {
    output.append(panel(title('Written by other tools'),table(['File','What it is','Size'],made,([file,what]) =>
      [button(file.path.slice(file.path.lastIndexOf('/') + 1), () => previewFile(file,folder),'link'),what,size(file.size)])));
  }
  const layers = engine.layerRows(doc,item.checks,item.stopped);
  if (layers.length) output.append(layersPanel(layers,folder));
  output.append(checked);
  if (item.altered) {
    checked.append(text('What the report says about the program is left out here. The raw report still has it.'));
  } else if (item.checks) {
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
      checked.append(evidence);
    }
    if (item.checks.length) {
      const failed = item.checks.filter(c => !engine.fine(c)).length;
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
      checked.append(verification);
    }
  } else {
    checked.append(details('Saved checks',engine.list(archive?.assessments).find(a => a?.path === item.path) ?? []));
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
  }
  for (const [key,label] of [['packer_candidates','Packer signatures'],['extraction','Extraction'],
    ['versions','Recorded versions'],['settings','Recorded settings'],
    ['sections_without_file_data','Missing sections'],['zero_filled_sections','Zero-filled sections']]) {
    if (doc[key] && (!Array.isArray(doc[key]) || doc[key].length)) technical.append(details(label,doc[key]));
  }
  const warnings = engine.list(item.warnings ?? doc.warnings);
  if (!item.altered) {
    if (warnings.length) checked.append(details('Warnings (' + warnings.length + ')',warnings));
    checked.append(technical);
  }
  checked.append(button('View raw report', () => previewFile(row,folder),'link'));
  if (results.length > 1) {
    const common = results.every(r => r.path.startsWith(folder)) ? folder : '';
    const selector = dropdown('Open another report',results.map(r => r.path),item.path,
      openReport,path => {
        const label = path.slice(common.length);
        if (label === 'integrity.json') return 'File integrity checks';
        if (label === 'report.json') return 'Unpacking results';
        return label;
      });
    output.append(selector);
  }
  return output;
}

function scorePanel({value,level,text:sentence,reasons,limit}) {
  const bar = el('div','scale',el('span'));
  bar.firstChild.style.width = value + '%';
  bar.setAttribute('aria-hidden','true');
  const out = panel(title('How suspicious this looks'),
    level === 'unknown' ? el('p','score',el('strong','','Not known')) :
      el('p','score',el('strong','',value + ' of 100'),', ' + level + ' suspicion'),level === 'unknown' ? '' : bar,text(sentence));
  if (reasons.length) out.append(el('ul','reasons',...reasons.map(({points,what,detail}) =>
    el('li','',el('span','points',points + (Math.abs(points) === 1 ? ' point' : ' points')),
      el('div','',el('strong','',what),detail ? el('span','detail',detail) : '')))));
  if (limit) out.append(text(limit));
  out.append(text('This is an indicator, not a verdict.'));
  out.classList.add('suspicion');
  return out;
}

function aboutPanel(doc) {
  if (!Array.isArray(doc.about?.text)) return '';
  const name = doc.input?.name;
  const about = panel(title('About ' + (!name || /^(rebuilt|unpacked)\.\w+$/.test(name) ? 'the unpacked program' : name)),
    text(doc.about.text.join(' ')));
  const facts = el('dl','facts');
  const fact = (label, value) => { if (value) facts.append(el('dt','',label),el('dd','',value)); };
  const hosts = [...new Set(engine.list(doc.iocs?.urls).map(url => {
    try { return new URL(url).host; } catch { return null; }
  }).filter(Boolean))];
  const some = (items, count, kind) => {
    const more = items.length - count;
    const partial = engine.list(doc.iocs?.incomplete).includes(kind);
    if (!items.length) return partial ? 'None found, but only a part of the file was searched' : '';
    return items.slice(0,count).join(', ') +
      (more > 0 ? ' and ' + (partial ? 'at least ' : '') + more + ' more' : partial ? ' and possibly more' : '');
  };
  fact('Date in the file',doc.about.built);
  fact('Copyright',doc.about.version_info?.LegalCopyright);
  fact('Built with',builtWith(doc).join(', '));
  fact('Functions it offers by name',doc.exports?.exports?.length ? fmt(doc.exports.exports.length) : '');
  fact('Web addresses in its text',some(hosts,12,'urls'));
  fact('Registry paths in its text',some(engine.list(doc.iocs?.registry),6,'registry'));
  if (facts.childElementCount) about.append(facts);
  return about;
}

// What the program on offer is, did and can do, in the words of its own report. Code that carries a program
// has both: what the code itself is and names, and then the program.
function programPanels(row) {
  const program = engine.programReport(row,rows);
  const doc = program.doc;
  const docs = engine.isCode(row.doc.format) && program !== row ? [row.doc,doc] : [doc];
  const panels = docs.map(aboutPanel).filter(Boolean);
  const all = engine.actionLists(row,rows);
  const unread = engine.unreadLayers(row,rows);
  const emulated = !doc.emulator_stopped && engine.list(doc.backends).some(b => b?.backend === 'unicorn' && b.arch && !b.emulator_error);
  const code = all.filter(item => item.code), lists = all.filter(item => !item.code);
  if (code.length) {
    panels.push(actionPanel('What the code does','Peelback read the code without giving it your files, the network or other programs, ' +
      'so nothing here happened on your computer. "May" means it depends on something unknown or nothing in the code leads there.',
      code,row.doc));
  }
  if (lists.length || unread || (emulated && doc.about)) {
    const did = actionPanel('What it did in the emulator',lists.length ?
      'Peelback ran the code without Windows and without a network. Nothing here happened on your computer.' : unread ? '' :
      'Peelback ran the code without Windows and without a network. Until the run ended, it saw no written files, no changes ' +
        'to the registry or to services, no started programs and no network contacts.',lists,doc,unread);
    panels.push(did);
  }
  for (const each of docs) {
    const {rows:areas, basics} = engine.abilityRows(each);
    if (areas.length) panels.push(abilitiesPanel(areas,basics,each));
  }
  const files = doc.about ? engine.makeup(row,program) : [];
  if (files.length) panels.push(makeupPanel(files));
  return panels;
}

function actionPanel(heading, intro, lists, doc, unread) {
  const did = panel(title(heading),intro ? text(intro) : '');
  if (unread) did.append(text('Reports on some programs inside are missing or changed, so what those are and did is not shown here.'));
  for (const {name,groups} of lists.slice(0,12)) {
    if (lists.length > 1 || name !== doc.input?.name) did.append(el('h3','',name));
    const facts = el('dl','facts');
    for (const [what,items] of groups) {
      facts.append(el('dt','',what),...items.slice(0,40).map(item => what === 'Printed text' || what === 'Prints text' ?
        el('dd','printed',item.replace(/^\s*\n|\s+$/g,'')) : el('dd','',item)));
      if (items.length > 40) facts.append(el('dd','',fmt(items.length - 40) + ' more in the raw report'));
    }
    did.append(facts);
  }
  if (lists.length > 12) did.append(text(fmt(lists.length - 12) + ' more programs have actions in their own reports.'));
  return did;
}

function abilitiesPanel(areas, basics, doc) {
  const code = engine.isCode(doc.format);
  const unit = code ? ['name','names'] : ['function','functions'];
  const named = engine.isCommands(doc.format) ? 'commands, objects and functions that the script names' :
    code ? 'libraries and functions that the code names' : 'Windows functions the program links to';
  const chart = el('div','abilities');
  for (const {area,count,share,can,functions} of areas) {
    const bar = el('span','fill');
    bar.style.width = 100 * share + '%';
    const words = can.join(', ');
    const row = el('details','ability',el('summary','',el('span','area',area),el('span','track',bar),
      el('span','count',fmt(count)),words ? el('span','can',words[0].toUpperCase() + words.slice(1)) : ''),
      text(functions.join(', ') + (count > functions.length ? ' and ' + fmt(count - functions.length) + ' more' : '')));
    row.title = area + ': ' + fmt(count) + ' ' + unit[count === 1 ? 0 : 1];
    chart.append(row);
  }
  return panel(title(code ? 'What the code can use' : 'What it can do'),text('The bars count the ' +
    named + ', by purpose. ' +
    'That shows what it is able to do, and does not prove that it does it. Open a row to see the ' + unit[1] + '.' +
    (doc.still_packed ? ' This file still looks packed, so the list may cover only the code of the packer.' : '')),chart,
    basics ? text(fmt(basics) + ' more functions do basic jobs such as memory, text and timing.') : '');
}

const PARTS = ['Program code','Compressed or encrypted','Data','Icons, texts and other resources','Appended after the program'];
const percent = share => share > 0 && share < .01 ? 'under 1%' : Math.round(100 * share) + '%';
function makeupPanel(files) {
  const chart = el('div','makeup');
  for (const file of files) {
    const bar = el('div','stack');
    for (const {kind,size:bytes} of file.kinds) {
      const part = el('span','part-' + PARTS.indexOf(kind));
      part.style.flexGrow = bytes;
      part.title = kind + ': ' + size(bytes) + ', ' + percent(bytes / file.total);
      bar.append(part);
    }
    chart.append(el('p','',el('strong','',file.label),Number.isFinite(file.size) ? ' ' + size(file.size) : ''),bar);
  }
  const used = PARTS.filter(kind => files.some(file => file.kinds.some(part => part.kind === kind)));
  const share = kind => (files[0].kinds.find(part => part.kind === kind)?.size ?? 0) / files[0].total;
  return panel(title('What the file is made of'),text(share(PARTS[1]) > .5 ?
    'Most of this file is compressed or encrypted, which is how packed programs look from outside.' :
    share(PARTS[4]) > .5 ? 'Most of this file is data stored after the program itself.' :
    used.includes(PARTS[1]) ? 'Compressed or encrypted parts can hide code. Pictures and archives look the same.' :
    'No large part of this file is compressed or encrypted.'),chart,
    table(['Part',...files.map(file => file.label)],used,kind => [
      el('span','key',el('span','swatch part-' + PARTS.indexOf(kind)),kind),
      ...files.map(file => {
        const part = file.kinds.find(item => item.kind === kind);
        return part ? size(part.size) + ' (' + percent(part.size / file.total) + ')' : 'None';
      })],'parts'));
}

function layersPanel(layers, folder) {
  const file = path => path && rows.get(folder + path);
  return panel(title('Layers'),text('What Peelback found inside this file. Indented files came out of the file above them.'),
    table(['Layer','Found in','Result','Size'],layers,layer => {
      const name = el('div','layer-name',el('strong','',layer.name));
      name.style.setProperty('--depth',layer.depth - 1);
      const actions = el('div','actions file-actions');
      const unpacked = file(layer.result), saved = file(layer.path), report = file(layer.report);
      if (unpacked?.file) actions.append(button(layer.resultLabel,() => download(
        layer.name.split(/[\\/]/).pop().replace(/\.\w{1,4}$/,'') + (layer.resultLabel === 'Save unpacked' ? '.unpacked' : '.rebuilt') +
        (programName.exec(layer.result)?.[0] ?? '.exe'),unpacked.file),'link'));
      if (saved?.file) actions.append(button('Save file',() => download(layer.name.split(/[\\/]/).pop(),saved.file),'link'));
      if (report?.doc) actions.append(button('Open report',() => openReport(report.path),'link'));
      if (actions.childElementCount) name.append(actions);
      return [name,el('div','',layer.inside,el('small','found',layer.origin),
        ...layer.launches.map(way => el('small','found',way))),layer.state,
        Number.isFinite(layer.size) ? size(layer.size) : 'Unknown'];
    },'layers'));
}

function compareView() {
  const paths = all().filter(r => r.file && r.sha256).map(r => r.path);
  if (paths.length < 2) return empty('Select two local files', 'Add both files to compare their contents byte by byte.');
  if (!paths.includes(settings.left)) settings.left = paths[0];
  if (!paths.includes(settings.right)) {
    // Peelback's own report files are rarely what a person wants to compare.
    const others = paths.filter(p => p !== settings.left);
    settings.right = others.find(p => !engine.workingFile(p)) ?? others[0];
  }
  function side(key) {
    const r = rows.get(settings[key]);
    const box = panel(dropdown(key === 'left' ? 'First file' : 'Second file',paths,r.path,
      p => {settings[key] = p; comparison = null; render();}), title(size(r.size)), el('code','',r.sha256));
    if (engine.isReport(r.doc) && !results.find(item => item.path === r.path)?.altered) {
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

// The files that differ from what a report or an index recorded for them.
const savedChecks = path => engine.list(archive?.assessments).find(a => a?.path === path)?.checks;
const changedFiles = () => new Set(results.flatMap(({path,checks = savedChecks(path)}) => engine.list(checks)
  .filter(c => c?.path && !engine.fine(c) && !c.range).map(c => path.slice(0,path.lastIndexOf('/') + 1) + c.path)));

function networkView() {
  const sources = logs();
  if (!sources.length) return empty('No network activity saved',
    'This list fills when a program tries to connect while Peelback unpacks it, or when you add a network.json file.');
  const summary = engine.logSummary(sources);
  const differs = changedFiles();
  const events = sources.flatMap(r => r.doc.events.map(e => ({e, path:r.path, mode:r.doc.mode})));
  const {input,content} = searchable('eventFilter','Search hosts, URLs or APIs', q => {
    const filtered = events.filter(({e}) => [e?.api, e?.method, e?.host, e?.url].join(' ').toLowerCase().includes(q));
    if (!filtered.length) return text('No matching events');
    return table(['Event','Method','Destination','Recorded data'], filtered, ({e,path,mode}) => [
      el('div','',e?.api, text(path), differs.has(path) ? text('This log differs from what its report recorded.') : '',
        el('small','',mode || 'Mode unknown')),
      e?.method || 'Unknown', e?.url || e?.host || 'Unknown', details('View event ' + (e?.sequence ?? ''),e)]);
  });
  return panel(line(title('Recorded events'),input),
    text(fmt(summary.events) + (summary.events === 1 ? ' event, ' : ' events, ') + size(summary.capturedBytes) + ' captured, ' +
      summary.dropped + ' dropped, ' + summary.truncated + (summary.truncated === 1 ? ' truncated buffer' : ' truncated buffers')),
    ...sources.filter(r => differs.has(r.path) && !r.doc.events.length).map(r => text(r.path + ' differs from what its report recorded.')),
    button('Export counts only', () => download('network-counts.json',{...summary,
      changed_after_the_run:sources.filter(r => differs.has(r.path)).map(r => r.path)}),'link'), content);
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
      ([name,version]) => [name,version ?? 'Not installed']));
  }
  if (indexes.length > 1) {
    const names = new Set(indexes.flatMap(r => Object.keys(r.doc.versions || {})));
    const changed = [...names].filter(n => new Set(indexes.map(r => r.doc.versions?.[n])).size > 1);
    versions.append(text(changed.length ? 'Version differences: ' + changed.join(', ') : 'All recorded versions agree.'));
  }
  const differs = changedFiles();
  const runs = all().filter(r => engine.isRun(r.doc)).map(({path,doc}) =>
    panel(title('CLI session: ' + path), differs.has(path) ? text('This file changed after the run, so its contents are not certain.') : '',
      text('Mode: ' + doc.mode + ', ' + doc.inputs.length + (doc.inputs.length === 1 ? ' input' : ' inputs')),
      details('Inputs',doc.inputs), details('Analysis settings',doc.options),
      details('Command template',doc.command_template),
      details('External requirements',doc.external), details('Recorded environment',doc.versions),
      text('Use --replay with the original inputs and a new output folder.')));
  return el('div','',recovered,...runs,el('div','grid',env,versions));
}

function render(filesChanged = false) {
  $('welcome').hidden = rows.size > 0;
  $('workspace').hidden = $('save').hidden = !rows.size;
  $('save').disabled = !rows.size || !!archive;
  if (!rows.size) return;
  const listed = shownFiles(), groups = engine.group(listed);
  const duplicates = listed.length - groups.length;
  const uniqueSize = size(groups.reduce((n,g) => n + g[0].size,0));
  const detached = all().filter(r => !r.file).length;
  $('mode').textContent = archive ? 'Saved snapshot, ' + detached + (detached === 1 ? ' file detached' : ' files detached') :
    '';
  $('mode').parentElement.hidden = !archive && settings.tab !== 'Files';
  $('stats').textContent = fmt(listed.length) + (listed.length === 1 ? ' file' : ' files') + ', ' + uniqueSize +
    (duplicates ? ' excluding ' + fmt(duplicates) + (duplicates === 1 ? ' duplicate' : ' duplicates') : '');
  const views = new Map([['Files', filesView],['Reports',reportsView],['Compare',compareView],
    ['Network',networkView],['Session',sessionView]]);
  if (!views.has(settings.tab)) settings.tab = 'Files';
  const counts = {Files:listed.length, Network:logs().reduce((n,r)=>n+r.doc.events.length,0)};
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
  // A redraw replaces the control that was used. Give its successor the focus.
  const used = document.activeElement, kind = used?.tagName;
  const at = $('view').contains(used) ? [...$('view').querySelectorAll(kind)].indexOf(used) : -1;
  $('view').replaceChildren(views.get(settings.tab)());
  if (at >= 0) $('view').querySelectorAll(kind)[at]?.focus({preventScroll:true});
  $('sessionName').textContent = visible(rows.keys().next().value.split('/')[0]);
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
  stored = {};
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
// Text that is dragged into the paste box stays the browser's business.
const textDrag = event => event.target === $('code') && !event.dataTransfer.types.includes('Files');
window.ondragover = event => {
  if (!busy && textDrag(event)) return;
  event.preventDefault();
  // A drop during other work would be ignored without a word, so refuse it where the pointer shows that.
  if (busy) event.dataTransfer.dropEffect = 'none';
  else if (unpackEndpoint) $('overlay').hidden = false;
};
window.ondragleave = event => { if (!event.relatedTarget) $('overlay').hidden = true; };
window.ondrop = event => {
  if (textDrag(event)) return;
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
