// The world that a JavaScript program sees in jsrun: Node, a browser and Windows Script Host, all made of stand-ins.
// Nothing in here can reach a file or a network. A stand-in writes down what it is asked for and answers with an unknown value.
(function (say, ask, stop) {
'use strict';
const global = globalThis;
const {Array, ArrayBuffer, Uint8Array, Uint16Array, DataView, Map, WeakMap, Set, WeakSet, Proxy, Object, Error, ReferenceError, RegExp, String, Number, Function,
  Promise, Boolean, parseInt, decodeURIComponent, encodeURIComponent} = global;
const {stringify, parse} = JSON;
const {fromCharCode} = String;
const {apply, construct} = Reflect;
const {getPrototypeOf, getOwnPropertyDescriptor, keys, setPrototypeOf, prototype: objectPrototype} = Object;
const errorStack = getOwnPropertyDescriptor(Error.prototype, 'stack')?.get;
const {isArray, from: arrayFrom} = Array;
const {min, max} = Math;
const evaluate = eval;
const bind = fn => Function.prototype.call.bind(fn);
const {prototype: strings} = String, {prototype: arrays} = Array;
const slice = bind(strings.slice), includes = bind(strings.includes), indexOf = bind(strings.indexOf), lower = bind(strings.toLowerCase);
const upper = bind(strings.toUpperCase), split = bind(strings.split), join = bind(arrays.join), map = bind(arrays.map), find_ = bind(arrays.find);
const filter = bind(arrays.filter), push = bind(arrays.push), pop = bind(arrays.pop), splice = bind(arrays.splice);
const replace = bind(strings.replace), codeAt = bind(strings.charCodeAt), startsWith = bind(strings.startsWith), repeat = bind(strings.repeat);
const isView = ArrayBuffer.isView, subarray = bind(Uint8Array.prototype.subarray);
const known = bind(Object.prototype.hasOwnProperty), add = bind(Set.prototype.add), inSet = bind(Set.prototype.has);
const dataProperty = (object, key) => {
  const property = getOwnPropertyDescriptor(object, key);
  return property && known(property, 'value') ? property.value : undefined;
};
const get = bind(Map.prototype.get), put = bind(Map.prototype.set), inMap = bind(Map.prototype.has);
const weakGet = bind(WeakMap.prototype.get), weakPut = bind(WeakMap.prototype.set), weakHas = bind(WeakMap.prototype.has);
const weakAdd = bind(WeakSet.prototype.add), inWeakSet = bind(WeakSet.prototype.has);
const nativeExec = bind(RegExp.prototype.exec), matches = (re, value) => nativeExec(re, value) !== null;
const decode64 = atob, encode64 = btoa;
const OPEN = '\u2039', CLOSE = '\u203a';  // Around the name of something that is not known.
const HOME = 'C:\\Users\\User', DESKTOP = HOME + '\\Desktop\\';
const MAX_DETAIL = 4000, MAX_COMMAND = 200000, MAX_REPEATS = 3, MAX_TASKS = 2000, MAX_LAYER = 3 * 1024 * 1024;
const kinds = {node: false, browser: false, wsh: false};
let doubt = 0, clock = 0, asking = false, probingAction = false, rests = 0, quiet = false, file = DESKTOP + 'script.js', source = '';
const tasks = setPrototypeOf([], null), files = new Map(), runs = new WeakMap(), names = new WeakMap(), fields = new WeakMap(), ours = new WeakSet();
const SELF = Symbol('the script itself');  // Its bytes are asked for when it reads them.
function stored(key) {
  let data = files.get(key);
  if (data === SELF) {
    const answer = lookup('self');
    data = known(answer, 'data') ? Buffer.from(from64(answer.data)) : source;
    files.set(key, data);
  }
  return data;
}

const record = (kind, item) => stringify({__proto__: null, kind, ...item});
const send = (kind, item) => { if (!asking || kind === 'value' || kind === 'end') say(record(kind, item)); };
const lookup = (operation, item = {}) => parse(ask(record('ask', {operation, ...item})));
function act(action, detail = '', may = doubt > 0) {
  if (asking) { probingAction = true; return; }
  let shown = '';
  try { shown = slice(text(detail), 0, action === 'run' ? MAX_COMMAND : MAX_DETAIL); } catch { shown = OPEN + 'value' + CLOSE; }
  send('action', {action, detail: shown, may});
}
const used = (name, module = false) => send('used', {name: slice(name, 0, 300), module});
const calls = new Set();
const called = name => { if (!asking && !inSet(calls, name)) { add(calls, name); send('called', {name}); } };
const note = words => send('note', {text: words});
const isObject = value => value !== null && (typeof value === 'object' || typeof value === 'function');
const isUnknown = value => isObject(value) && weakHas(names, value);
const NAMED = /\u2039[^\x00-\x1f\x80-\x9f\u2039\u203a]{1,200}\u203a/;
const has = value => typeof value === 'string' && includes(value, OPEN) && matches(NAMED, value);

// What an unknown value is called in a text, by where it comes from.
const ORIGINS = [
  [/^(fetch|axios|https?|got|request|needle|superagent|undici|web)\b.*\(/, 'answer from the web'],
  [/\b(responseText|responseBody|response)$/, 'answer from the web'],
  [/^child_process\b.*\(|\.stdout\b/, 'output of a program'],
  [/^(net|tls|dgram|WebSocket|ws)\b.*\(/, 'data from the network'],
  [/^(document\.querySelector|document\.getElement|event)\b.*\.value$/, 'typed text'],
  [/clipboard/i, 'clipboard'],
];
function label(name) {
  const origin = find_(ORIGINS, pair => matches(pair[0], name));
  return OPEN + (origin ? origin[1] : slice(name, 0, 160)) + CLOSE;
}

// Calls that say something by their name alone, whatever library they come from.
const CALLS = [
  ['keys', /^(iohook|uiohook-napi|node-global-key-listener|gkm|robotjs\.on)\b.*/],
  ['input', /^robotjs\.(?!screen|getPixel)\w+$/],
  ['screen', /^(screenshot-desktop|robotjs\.screen\.capture|desktop-screenshot|navigator\.mediaDevices\.getDisplayMedia)$|\bcapturePage$|\bdesktopCapturer\.getSources$/],
  ['camera', /^navigator\.(mediaDevices\.)?getUserMedia$|^node-webcam\..*/],
  ['secrets', /(^|\.)(unprotectData|CryptUnprotectData|decryptString)$|^keytar\.\w+$/i],
  ['clipboard', /^(clipboardy|copy-paste)\.\w+$|^navigator\.clipboard\.\w+$/],
  ['connect', /^(ws|WebSocket|socket\.io-client(\.\w+)?|mqtt\.connect|ssh2\..*\.connect|ftp\..*\.connect|redis\.createClient|mysql2?\.createConnection)$/],
  ['send-mail', /^nodemailer\..*\.sendMail$|^emailjs\.send(Form)?$/],
  ['checks', /^(systeminformation|node-machine-id|macaddress|ps-list)\b.*/],
  ['registry', /^(regedit|winreg|registry-js|native-reg|windows\.registry)\..*(set|put|create|delete|write)\w*$/i],
  ['persist', /^(auto-launch|node-windows|node-schedule)\b.*/],
  ['native', /^(ffi-napi|koffi|node-ffi|edge-js)\b.*/],
  ['request', /^(axios|got|request|needle|superagent|node-fetch|undici)\b.*/],
];

function unknown(name, own = {__proto__: null}) {
  if (name.length > 300) name = slice(name, 0, 300);
  setPrototypeOf(own, null);
  const target = function () {};
  const proxy = new Proxy(target, {__proto__: null,
    get(_, key) {
      if (known(own, key)) return own[key];
      if (key === Symbol.toPrimitive) return hint => hint === 'number' ? 1 : label(name);
      if (key === Symbol.iterator) return function* () { yield unknown(name + '[]'); };
      if (key === Symbol.asyncIterator) return async function* () { yield unknown(name + '[]'); };
      if (typeof key === 'symbol' || key === 'then') return undefined;  // Waiting for it gives itself.
      if (key === 'length' || key === 'size') return 1;
      if (key === 'toString' || key === 'toJSON' || key === 'valueOf') return () => label(name);
      if (key === 'prototype') return target.prototype;
      if (key === 'constructor') return Object;
      return own[key] = unknown(name + '.' + key);
    },
    set(_, key, value) { own[key] = value; if (typeof value === 'function' && /^on/.test(String(key))) later(value, [], true); return true; },
    has: () => true,
    deleteProperty: (_, key) => delete own[key] || true,
    apply: (_, self, args) => outside(name, args),
    construct: (_, args) => outside(name, args),
  });
  weakPut(names, proxy, name);
  return proxy;
}

function outside(name, args) {
  const plain = name.replace(/\(\)|\[\]/g, '');
  if ((name.match(/\(\)/g) ?? []).length < 2) used(plain);
  const rule = find_(CALLS, pair => matches(pair[1], plain));
  called(plain);
  if (rule) act(rule[0], rule[0] === 'request' || rule[0] === 'connect' ? address(args[0]) : join(map(filter(args, item => typeof item !== 'function'), text), ', '));
  handlers(args);
  return unknown(name + '()');
}

// Functions that a library gets, it may call.
function handlers(args, answer = [], may = true) {
  for (let i = 0; i < args.length; i++) {
    const item = args[i];
    if (typeof item === 'function' && !isUnknown(item)) later(item, answer, may);
    else if (item && getPrototypeOf(item) === objectPrototype) {
      const names = keys(item);
      for (let n = 0; n < names.length; n++) later(dataProperty(item, names[n]), answer, may);
    }
  }
}

function later(call, args = [], may = false, delay = 0) {
  if (typeof call !== 'function' || isUnknown(call) || tasks.length >= MAX_TASKS) return;
  if (asking) { probingAction = true; return; }
  push(tasks, {call, args, may: may || doubt > 0, at: clock + delay});
}

const bytesOf = value => value instanceof ArrayBuffer ? new Uint8Array(value) :
  isView(value) ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength) : null;

function text(value) {
  if (typeof value === 'string') return value;
  if (value === undefined || value === null) return '';
  if (isUnknown(value)) {
    const own = weakGet(fields, value);
    return own?.tostring ? own.tostring() : label(weakGet(names, value));
  }
  const bytes = bytesOf(value);
  if (bytes) return utf8(bytes);
  if (value instanceof URL) return value.href;
  if (value instanceof RegExp || value instanceof Error || typeof value !== 'object') return String(value);
  try { return stringify(value, (_, item) => isUnknown(item) ? label(weakGet(names, item)) : typeof item === 'bigint' ? String(item) : item) ?? ''; }
  catch { return String(value); }
}

function utf8(bytes) {
  let out = '', part = setPrototypeOf([], null);
  for (let i = 0; i < bytes.length;) {
    const first = bytes[i];
    const more = first < 0x80 ? 0 : first >= 0xC2 && first < 0xE0 ? 1 : first >= 0xE0 && first < 0xF0 ? 2 : first >= 0xF0 && first < 0xF5 ? 3 : -1;
    let code = more < 1 ? first : first & (0x3F >> more), ok = more >= 0 && i + more < bytes.length;
    for (let n = 1; ok && n <= more; n++) { ok = (bytes[i + n] & 0xC0) === 0x80; code = code << 6 | bytes[i + n] & 0x3F; }
    if (!ok) { code = 0xFFFD; i++; } else i += more + 1;
    if (code > 0xFFFF) { code -= 0x10000; push(part, 0xD800 | code >> 10, 0xDC00 | code & 0x3FF); } else push(part, code);
    if (part.length > 4000) { out += apply(fromCharCode, String, part); part.length = 0; }
  }
  return out + apply(fromCharCode, String, part);
}
function encodeUtf8(string) {
  string = String(string);
  const out = new Uint8Array(string.length * 3);
  let at = 0;
  for (let i = 0; i < string.length; i++) {
    let code = codeAt(string, i);
    if (code >= 0xD800 && code < 0xE000) {
      const next = codeAt(string, i + 1);
      if (code < 0xDC00 && next >= 0xDC00 && next < 0xE000) { code = ((code - 0xD800) << 10) + next - 0xDC00 + 0x10000; i++; }
      else code = 0xFFFD;
    }
    if (code < 0x80) { out[at++] = code; continue; }
    if (code < 0x800) out[at++] = 0xC0 | code >> 6;
    else {
      if (code < 0x10000) out[at++] = 0xE0 | code >> 12;
      else { out[at++] = 0xF0 | code >> 18; out[at++] = 0x80 | code >> 12 & 0x3F; }
      out[at++] = 0x80 | code >> 6 & 0x3F;
    }
    out[at++] = 0x80 | code & 0x3F;
  }
  return new Uint8Array(subarray(out, 0, at));
}
function latin(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 8192) out += apply(fromCharCode, String, subarray(bytes, i, i + 8192));
  return out;
}
const fromLatin = string => {
  const bytes = new Uint8Array(string.length);
  for (let i = 0; i < bytes.length; i++) bytes[i] = codeAt(string, i);
  return bytes;
};
const to64 = bytes => encode64(latin(bytes));
const from64 = string => fromLatin(decode64(string));
const loose64 = string => {
  let clean = replace(replace(replace(replace(string, /=[^]*$/, ''), /-/g, '+'), /_/g, '/'), /[^A-Za-z0-9+/]/g, '');
  if (clean.length % 4 === 1) clean = slice(clean, 0, -1);
  return from64(clean + repeat('=', -clean.length & 3));
};
const asBytes = (value, encoding) => typeof value === 'string' ? Buffer.from(value, encoding) : bytesOf(value) ?? encodeUtf8(text(value));

// The parts that calculate, such as decryption, which Peelback does outside of the engine.
function compute(operation, data, options = {}) {
  const bytes = asBytes(data);
  if (bytes.length > MAX_LAYER) throw new Error('The data exceeds the calculation limit');
  const answer = lookup(operation, {data: to64(bytes), ...options});
  if (known(answer, 'error')) throw new Error(answer.error);
  return Buffer.from(from64(answer.data));
}

class Buffer extends Uint8Array {
  static from(value, encoding, length) {
    if (isUnknown(value)) value = text(value);
    if (typeof value === 'string') {
      encoding = String(encoding ?? 'utf8').toLowerCase();
      const bytes = has(value) ? encodeUtf8(value) : encoding.startsWith('base64') ? loose64(value) :
        encoding === 'hex' ? Uint8Array.from(value.match(/^(?:[0-9a-f]{2})*/i)[0].match(/../g) ?? [], pair => parseInt(pair, 16)) :
        ['latin1', 'binary', 'ascii'].includes(encoding) ? fromLatin(value) :
        ['utf16le', 'ucs2', 'utf-16le', 'ucs-2'].includes(encoding) ? new Uint8Array(Uint16Array.from(value, char => char.charCodeAt(0)).buffer) :
        encodeUtf8(value);
      return Buffer.from(bytes.buffer);
    }
    if (value instanceof ArrayBuffer) return new Buffer(value, encoding ?? 0, length ?? value.byteLength - (encoding ?? 0));
    const bytes = value?.type === 'Buffer' ? value.data : value ?? [];
    const out = new Buffer(bytes.length);
    for (let i = 0; i < bytes.length; i++) out[i] = bytes[i];
    return out;
  }
  static alloc(size, fill) { const out = new Buffer(Math.min(size, 1 << 28)); return fill === undefined ? out : out.fill(typeof fill === 'string' ? fill.charCodeAt(0) : fill); }
  static allocUnsafe(size) { return Buffer.alloc(size); }
  static isBuffer(value) { return value instanceof Buffer; }
  static byteLength(value, encoding) { return typeof value === 'string' ? Buffer.from(value, encoding).length : value.byteLength; }
  static concat(list) {
    list = [...list].map(item => asBytes(item));
    const out = new Buffer(list.reduce((sum, item) => sum + item.length, 0));
    let at = 0;
    for (const item of list) { out.set(item, at); at += item.length; }
    return out;
  }
  toString(encoding = 'utf8', start = 0, end = this.length) {
    const bytes = this.subarray(start, end);
    encoding = String(encoding).toLowerCase();
    return encoding === 'base64' ? to64(bytes) : encoding === 'base64url' ? to64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') :
      encoding === 'hex' ? Array.prototype.map.call(bytes, byte => byte.toString(16).padStart(2, '0')).join('') :
      ['latin1', 'binary', 'ascii'].includes(encoding) ? latin(bytes) :
      ['utf16le', 'ucs2', 'utf-16le', 'ucs-2'].includes(encoding) ? latin(bytes).replace(/([^])([^]?)/g, (_, low, high) => fromCharCode(low.charCodeAt(0) | (high || '\0').charCodeAt(0) << 8)) :
      utf8(bytes);
  }
  slice(start, end) { return this.subarray(start, end); }
  equals(other) { return this.toString('latin1') === asBytes(other).toString('latin1'); }
  write(string, offset = 0) { const bytes = encodeUtf8(string); this.set(bytes.subarray(0, this.length - offset), offset); return bytes.length; }
  copy(target, at = 0, start = 0, end = this.length) { target.set(this.subarray(start, end), at); return end - start; }
  toJSON() { return {type: 'Buffer', data: Array.from(this)}; }
  readUInt8(at = 0) { return this[at]; }
  writeUInt8(value, at = 0) { this[at] = value; return at + 1; }
}
for (const [name, size] of [['Int8', 1], ['Uint16', 2], ['Int16', 2], ['Uint32', 4], ['Int32', 4], ['Float32', 4], ['Float64', 8]]) {
  const node = name.replace('Uint', 'UInt').replace('Float32', 'Float').replace('Float64', 'Double');
  for (const [end, little] of size === 1 ? [['', true]] : [['LE', true], ['BE', false]]) {
    const view = self => new DataView(self.buffer, self.byteOffset, self.byteLength);
    Buffer.prototype['read' + node + end] = function (at = 0) { return view(this)['get' + name](at, little); };
    Buffer.prototype['write' + node + end] = function (value, at = 0) { view(this)['set' + name](at, value, little); return at + size; };
  }
}

// Layers

const TRIVIAL = /^\s*(return\s+)?(this|debugger|\(function\s*\(\)\s*\{?\s*\)?|while\s*\(true\)\s*\{\s*\}|[\w.$]+|\{\})?\s*;?\s*$|^return \(function\(\) \{\}\.constructor\("return this"\)\( \)\);?$/;
const TELLING = /https?:|require|eval|exec|ActiveX|WScript|fetch|document|child_process|import\(|console\./;
let level = 0, prior = '', layerCount = 0;
const layer = item => {
  if (++layerCount <= 200) send('layer', item);
  if (layerCount === 201) note('Peelback left out more pieces of code or files.');
};
function code(body, constructor) {
  if (asking || quiet && !(quiet = false)) return;
  if (body.length > MAX_LAYER) return note('A piece of code exceeds the size limit.');
  if (has(body)) {
    const from = slice(body, indexOf(body, OPEN), indexOf(body, CLOSE) + 1);
    act('unknown-code', from);
    return;
  }
  if (matches(TRIVIAL, body) || body.length < 60 && !matches(TELLING, body)) return;
  if (prior && matches(/\beval\b|\bFunction\b|constructor|\bvm\b|_compile/, prior) && body !== prior) level++;
  if (body === prior) return;
  prior = body;
  if (layerCount > 200) return;
  const bytes = encodeUtf8(body);
  if (bytes.length > MAX_LAYER) return note('A piece of code exceeds the size limit.');
  layer({name: 'code.js', data: to64(bytes), format: 'javascript', level, constructor,
    what: constructor ? 'body of a function that the program makes' : 'code that the program passes to eval'});
}
function saved(path, data, what = 'file that the program writes', where = path) {
  if (asking || layerCount > 200) return;
  if (typeof data === 'string' && data.length > MAX_LAYER) return note('A file exceeds the size limit.');
  const bytes = typeof data === 'string' ? encodeUtf8(data) : asBytes(data);
  if (bytes.length > MAX_LAYER) return note('A file exceeds the size limit.');
  const name = slice(pop(split(path, /[\\/]/)), 0, MAX_DETAIL) || 'file.bin';
  if (bytes.length && !(typeof data === 'string' ? has(data) : bytes.length < 4000 && has(utf8(bytes)))) {
    layer({name, data: to64(bytes), what, format: null, level, path: slice(where, 0, MAX_DETAIL)});
  }
}
function page(html) {
  html = text(html);
  if (html.length > 200 && !has(html)) saved('written.html', html, 'page that the program builds', undefined);
  for (const [, head, body] of html.matchAll(/<script\b([^>]*)>([^]*?)<\/script\s*>/gi)) {
    const from = /\bsrc\s*=\s*["']?([^"'\s>]+)/i.exec(head);
    if (from) act('request', from[1]);
    else if (body.trim()) later(() => (0, eval)(body), [], false);
  }
  for (const [, , from] of html.matchAll(/<(iframe|img|embed|object|link)\b[^>]*?\b(?:src|data|href)\s*=\s*["']?((?:https?:)?\/\/[^"'\s>]+)/gi)) act('request', from);
  const refresh = /http-equiv\s*=\s*["']?refresh[^>]*url\s*=\s*([^"'>\s]+)/i.exec(html);
  if (refresh) act('navigate', refresh[1]);
}

// The network

function address(options, secure) {
  if (!options || typeof options === 'string' || options instanceof URL || isUnknown(options)) return text(options);
  const direct = options.url ?? options.uri ?? options.href;
  if (direct) return (options.baseURL ?? '') + text(direct);
  const host = text(options.hostname ?? options.host ?? '');
  const scheme = String(options.protocol ?? (secure || options.port === 443 ? 'https:' : 'http:'));
  return host ? scheme + '//' + host + (options.port && ![80, 443].includes(+options.port) ? ':' + options.port : '') + text(options.path ?? '/') : text(options);
}
const ANSWER = OPEN + 'answer from the web' + CLOSE;
const headers = () => ({get: () => null, has: () => false, forEach() {}, entries: () => []});
function answer(url) {
  const own = {ok: true, status: 200, statusCode: 200, statusText: 'OK', url, headers: headers(), body: emitter('web.body()', ANSWER),
    text: async () => ANSWER, arrayBuffer: async () => encodeUtf8(ANSWER).buffer, buffer: async () => Buffer.from(ANSWER)};
  return unknown('web.get()', own);
}
function web(options, more, method) {
  const url = address(options);
  const settings = {__proto__: null, ...(isObject(options) && !isUnknown(options) && !(options instanceof URL) ? options : {}),
    ...(isObject(more) && !isUnknown(more) ? more : {})};
  method = upper(String(method ?? settings.method ?? 'GET'));
  const body = settings.body ?? settings.data ?? settings.json ?? settings.form ?? settings.formData;
  act(method === 'POST' || method === 'PUT' || method === 'PATCH' || body !== undefined && body !== true ? 'send' : 'request', url);
  return answer(url);
}

// Something with events. It gives the data that it is made with, once.
function emitter(name, data, own = {}) {
  const on = (event, call) => {
    if (typeof call === 'function') {
      later(call, event === 'data' ? [data === undefined ? unknown(name + '.data()') : Buffer.from(data)] :
        event === 'close' || event === 'exit' ? [0] : event === 'response' ? [answer('')] : ['end', 'finish', 'connect', 'open', 'ready'].includes(event) ? [] :
        [unknown(name + '.' + String(event) + '()')], event === 'error' || event === 'timeout' || data === undefined, event === 'data' ? 0 : 1);
    }
    return object;
  };
  const object = unknown(name, {on, once: on, addListener: on, addEventListener: on, setEncoding: () => object, resume: () => object, pause: () => object,
    pipe: target => { target?.write?.(data === undefined ? unknown(name + '.data()') : data); target?.end?.(); return target; }, ...own});
  return object;
}

const PATHS = /User Data|Login Data|Local Storage|leveldb|Cookies|discord|telegram|exodus|electrum|wallet|\.ssh|\.aws|\.npmrc|Roaming|Local\b|Temp|Startup/i;
const normal = path => normalize(isAbsolute(text(path)) ? text(path) : DESKTOP + text(path));
const isAbsolute = path => /^([a-z]:)?[\\/]|^\\\\/i.test(path);
function normalize(path) {
  path = join(split(String(path), '/'), '\\');
  const root = nativeExec(/^(\\\\|[a-z]:\\|\\)?/i, path)[0], parts = setPrototypeOf([], null);
  const pieces = split(slice(path, root.length), '\\');
  for (let i = 0; i < pieces.length; i++) {
    const part = pieces[i];
    if (part === '..' && parts.length && parts[parts.length - 1] !== '..') pop(parts);
    else if (part && part !== '.' && !(part === '..' && root)) push(parts, part);
  }
  return root + join(parts, '\\') || '.';
}
const pathModule = {
  sep: '\\', delimiter: ';', normalize, isAbsolute: path => isAbsolute(text(path)),
  join: (...parts) => normalize(parts.map(text).filter(Boolean).join('\\')),
  resolve: (...parts) => {
    let path = '';
    for (const part of parts.map(text)) path = isAbsolute(part) ? part : path + '\\' + part;
    return normal(path.replace(/^\\(?!\\)/, ''));
  },
  basename: (path, ending) => { const name = text(path).split(/[\\/]/).filter(Boolean).pop() ?? ''; return ending && name.endsWith(ending) ? name.slice(0, -ending.length) : name; },
  dirname: path => { const at = Math.max(text(path).lastIndexOf('\\'), text(path).lastIndexOf('/')); return at < 0 ? '.' : text(path).slice(0, at || 1); },
  extname: path => /(?!^)\.[^.\\/]*$/.exec(text(path).split(/[\\/]/).pop())?.[0] ?? '',
  parse: path => ({root: /^([a-z]:\\)?/i.exec(path)[0], dir: pathModule.dirname(path), base: pathModule.basename(path), ext: pathModule.extname(path), name: pathModule.basename(path, pathModule.extname(path))}),
  relative: (_, to) => text(to),
};
pathModule.win32 = pathModule.posix = pathModule;

// Node's modules. What is not in here is unknown, and calls to it are noted by their name.

const isCall = value => typeof value === 'function' && !isUnknown(value);
// A function with the three forms of Node: one that waits, one with a callback at the end, and one that gives a promise.
function forms(object, name, work, result) {
  object[name + 'Sync'] = (...args) => apply(work, undefined, args);
  object[name] = (...args) => {
    let call;
    for (let i = args.length - 1; i >= 0 && !call; i--) if (isCall(args[i])) call = args[i];
    const given = setPrototypeOf([], null);
    for (let i = 0; i < args.length; i++) if (args[i] !== call) push(given, args[i]);
    const value = apply(work, undefined, given);
    if (call) later(call, name === 'exists' ? [value] : [null, value, '']);
    return result ? result(value) : undefined;
  };
  (object.promises ??= {})[name] = async (...args) => apply(work, undefined, args);
}

const fs = {constants: {F_OK: 0, R_OK: 4, W_OK: 2, X_OK: 1}};
const encodingOf = options => typeof options === 'string' ? options : options?.encoding;
function writing(kind) {
  return (path, data) => {
    path = text(path);
    act(kind, path);
    const whole = lower(normal(path));
    if (kind === 'append' && inMap(files, whole)) data = Buffer.concat([asBytes(stored(whole)), asBytes(data ?? '')]);
    put(files, whole, data ?? '');
    if (kind === 'write') saved(path, data ?? '');
  };
}
forms(fs, 'readFile', (path, options) => {
  const data = stored(normal(path).toLowerCase());
  if (data === undefined) act('read', path);
  const bytes = data === undefined ? Buffer.from(OPEN + 'file ' + text(path) + CLOSE) : Buffer.from(asBytes(data));
  return encodingOf(options) ? bytes.toString(encodingOf(options)) : bytes;
});
forms(fs, 'writeFile', writing('write'));
forms(fs, 'appendFile', writing('append'));
forms(fs, 'exists', path => files.has(normal(path).toLowerCase()) || PATHS.test(text(path)));
forms(fs, 'access', path => { if (!fs.existsSync(path)) throw new Error('ENOENT: no such file or directory, access \'' + text(path) + '\''); });
// Programs look for files by the end of their names, so there is one with each end that the code mentions.
forms(fs, 'readdir', (path, options) => {
  act('read', path);
  const ends = new Set(/leveldb/i.test(text(path)) ? ['.ldb', '.log'] : ['']);
  for (const [, , end] of (source + prior).matchAll(/(['"`])(\.[a-z]\w{1,5})\1/gi)) if (ends.size < 8) ends.add(end);
  const list = [...ends].map(end => OPEN + 'file' + CLOSE + end);
  return options?.withFileTypes ? list.map(name => unknown('fs.Dirent', {name, isDirectory: () => false, isFile: () => true})) : list;
});
for (const name of ['unlink', 'rm', 'rmdir']) forms(fs, name, path => { act('delete', path); });
for (const name of ['copyFile', 'rename', 'cp']) {
  forms(fs, name, (from, to) => {
    act('copy', text(from) + ' to ' + text(to));
    const data = stored(normal(from).toLowerCase());
    if (data !== undefined) files.set(normal(to).toLowerCase(), data);
  });
}
for (const name of ['mkdir', 'chmod', 'utimes', 'symlink', 'open', 'close', 'write', 'fsync', 'ftruncate']) forms(fs, name, path => { used('fs.' + name); return name === 'open' ? 3 : undefined; });
for (const name of ['stat', 'lstat']) {
  forms(fs, name, path => unknown('fs.stat()', {isDirectory: () => !/\.\w{1,5}$/.test(text(path)), isFile: () => /\.\w{1,5}$/.test(text(path)), size: asBytes(stored(normal(path).toLowerCase()) ?? 'x').length}));
}
fs.createWriteStream = path => {
  const parts = [];
  act('write', path);
  return emitter('fs.createWriteStream()', '', {
    write(data) { parts.push(isUnknown(data) ? text(data) : data); return true; },
    end(data) { if (data !== undefined && !isCall(data)) parts.push(data); saved(text(path), parts.length === 1 ? parts[0] : Buffer.concat(parts.map(item => asBytes(item)))); return this; },
    close() {}, path: text(path)});
};
fs.createReadStream = path => { const data = fs.readFileSync(path); return emitter('fs.createReadStream()', data); };
fs.watch = fs.watchFile = (path, ...rest) => { used('fs.watch'); handlers(rest); return unknown('fs.watch()'); };

const quote = part => /[\s"]/.test(part) || part === '' ? '"' + part.replace(/"/g, '\\"') + '"' : part;
const OUTPUT = OPEN + 'output of a program' + CLOSE;
function start(command, args) {
  let detail = slice(text(command), 0, MAX_COMMAND);
  if (isArray(args)) for (let i = 0; i < args.length && detail.length < MAX_COMMAND; i++) detail += ' ' + quote(slice(text(args[i]), 0, MAX_COMMAND));
  act('run', detail);
}
const processOf = () => emitter('child_process.spawn()', OUTPUT, {pid: 4321, stdout: emitter('child_process.stdout()', OUTPUT), stderr: emitter('child_process.stderr()', ''),
  stdin: emitter('child_process.stdin()', '', {write: data => { act('run', data, true); return true; }, end() {}}), unref() {}, ref() {}, kill() {}});
const programs = {};
for (const name of ['exec', 'execFile', 'spawn', 'fork']) {
  const work = (command, args, options) => { start(name === 'fork' ? 'node ' + text(command) : command, args); return (name === 'spawn' && !options) || name === 'spawn' ? undefined : OUTPUT; };
  programs[name] = (command, ...rest) => {
    work(command, rest[0]);
    const call = find_(rest, isCall);
    if (call) later(call, [null, OUTPUT, '']);
    return processOf();
  };
  programs[name + 'Sync'] = (command, ...rest) => {
    work(command, rest[0]);
    return name === 'spawn' ? {stdout: Buffer.from(OUTPUT), stderr: Buffer.from(''), status: 0, pid: 4321} :
      rest.some(item => encodingOf(item)) ? OUTPUT : Buffer.from(OUTPUT);
  };
}

const http = secure => {
  const request = method => (...args) => {
    const call = find_(args, isCall), first = args[0], second = args[1];
    const options = {__proto__: null, ...(isObject(first) && !(first instanceof URL) && !isUnknown(first) ? first : {}),
      ...(isObject(second) && !isCall(second) && !isUnknown(second) ? second : {})};
    const url = typeof first === 'string' || first instanceof URL || isUnknown(first) ? text(first) : address(options, secure);
    let sent = false;
    const verb = upper(String(options.method ?? method));
    const kind = verb === 'POST' || verb === 'PUT' || verb === 'PATCH' ? 'send' : 'request';
    act(kind, url);
    const response = () => emitter('web.response()', ANSWER, {statusCode: 200, headers: unknown('web.headers()', {location: undefined})});
    if (call) later(call, [response()]);
    const write = data => { if (data !== undefined && !isCall(data) && !sent) { sent = true; act('send-data', data); } return true; };
    return emitter('web.request()', ANSWER, {write, end: write, on(event, handler) {
      if (event === 'response') later(handler, [response()]); else if (isCall(handler)) later(handler, [unknown('web.error()')], true);
      return this;
    }});
  };
  return {request: request('GET'), get: request('GET'), Agent: function () { return unknown('http.Agent()'); },
    createServer(...args) { handlers(args, [unknown('http.request()'), unknown('http.response()')]); return listening('http.createServer()'); }};
};
const listening = name => emitter(name, undefined, {listen(port, ...rest) { act('listen', text(isObject(port) ? port.port : port)); handlers(rest, [], false); return this; }});
const socket = (secure = false) => {
  const connect = (...args) => {
    const [first, second] = args;
    act('connect', isObject(first) && !isCall(first) ? text(first.host ?? 'localhost') + ':' + text(first.port) : text(typeof second === 'string' || isUnknown(second) ? second : 'localhost') + ':' + text(first));
    handlers(args.filter(isCall), [], false);
    return object;
  };
  const object = emitter((secure ? 'tls' : 'net') + '.connect()', undefined, {connect, write(data) { act('send-data', data); return true; }, end(data) { if (data !== undefined && !isCall(data)) act('send-data', data); return object; }, destroy() {}});
  return object;
};
const net = {Socket: function () { return socket(); }, connect: (...args) => socket().connect(...args), createConnection: (...args) => socket().connect(...args),
  createServer(...args) { handlers(args, [socket()]); return listening('net.createServer()'); }};

const environment = {
  USERNAME: 'User', USERPROFILE: HOME, HOMEDRIVE: 'C:', HOMEPATH: '\\Users\\User', SYSTEMDRIVE: 'C:', APPDATA: HOME + '\\AppData\\Roaming',
  LOCALAPPDATA: HOME + '\\AppData\\Local', TEMP: HOME + '\\AppData\\Local\\Temp', TMP: HOME + '\\AppData\\Local\\Temp', PROGRAMDATA: 'C:\\ProgramData',
  PROGRAMFILES: 'C:\\Program Files', 'PROGRAMFILES(X86)': 'C:\\Program Files (x86)', SYSTEMROOT: 'C:\\Windows', WINDIR: 'C:\\Windows', COMPUTERNAME: 'DESKTOP-4F2K9QD',
  COMSPEC: 'C:\\Windows\\System32\\cmd.exe', OS: 'Windows_NT', PUBLIC: 'C:\\Users\\Public', NUMBER_OF_PROCESSORS: '8', PROCESSOR_ARCHITECTURE: 'AMD64', PATH: 'C:\\Windows\\System32;C:\\Windows',
};
const env = new Proxy(environment, {__proto__: null,
  get: (_, key) => typeof key === 'symbol' ? undefined : environment[key.toUpperCase()],
  has: (_, key) => typeof key === 'string' && key.toUpperCase() in environment,
  set: (_, key, value) => {
    if (typeof key !== 'string') return true;
    environment[upper(key)] = value;
    send('env', {name: key, value: text(value)});
    return true;
  },
});
const expand = path => text(path).replace(/%([^%]+)%/g, (all, name) => environment[name.toUpperCase()] ?? all);
const os = {
  EOL: '\r\n', platform: () => 'win32', type: () => 'Windows_NT', release: () => '10.0.19045', arch: () => 'x64', homedir: () => HOME, tmpdir: () => environment.TEMP,
  hostname: () => environment.COMPUTERNAME, userInfo: () => ({username: 'User', homedir: HOME, shell: null}), totalmem: () => 17179869184, freemem: () => 9663676416,
  uptime: () => 86400 * 3, cpus: () => Array.from({length: 8}, () => ({model: 'Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz', speed: 2900})), version: () => 'Windows 10 Pro',
  networkInterfaces: () => ({Ethernet: [{address: '192.168.1.34', family: 'IPv4', internal: false, mac: '3c:7c:3f:1a:52:9e'}]}), endianness: () => 'LE', loadavg: () => [0, 0, 0],
};

const cipher = (algorithm, key, iv, encrypt) => {
  const parts = [];
  let padding = true;
  const object = {update(data, from, to) { parts.push(asBytes(data, from)); return to ? '' : Buffer.alloc(0); }, setAutoPadding(on = true) { padding = on; return object; }, setAuthTag: () => object, setAAD: () => object,
    getAuthTag: () => Buffer.alloc(16),
    final(to) { const out = compute(encrypt ? 'encrypt' : 'decrypt', Buffer.concat(parts), {algorithm: text(algorithm).toLowerCase(), key: to64(asBytes(key)), iv: iv ? to64(asBytes(iv)) : '', padding}); return to ? out.toString(to) : out; }};
  return object;
};
const hash = (algorithm, key) => {
  const parts = [];
  const object = {update(data, from) { parts.push(asBytes(data, from)); return object; },
    digest(to) { const out = compute('hash', Buffer.concat(parts), {algorithm: text(algorithm).toLowerCase(), key: key === undefined ? null : to64(asBytes(key))}); return to ? out.toString(to) : out; }};
  return object;
};
const derive = (password, salt, rounds, size, algorithm) => compute('pbkdf2', password, {salt: to64(asBytes(salt)), rounds: +rounds, size: +size, algorithm: text(algorithm ?? 'sha1')});
const scrypt = (password, salt, size, options) => compute('scrypt', password, {salt: to64(asBytes(salt)), size: +size,
  n: +(options?.N ?? 16384), r: +(options?.r ?? 8), p: +(options?.p ?? 1)});
const random = size => Buffer.from(Array.from({length: Math.min(size, 1 << 20)}, () => Math.floor(Math.random() * 256)));
const uuid = () => random(16).toString('hex').replace(/(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-');
const cryptoModule = {
  createDecipheriv: (algorithm, key, iv) => cipher(algorithm, key, iv, false), createCipheriv: (algorithm, key, iv) => cipher(algorithm, key, iv, true),
  createHash: algorithm => hash(algorithm), createHmac: hash, pbkdf2Sync: derive, scryptSync: scrypt, randomUUID: uuid, getRandomValues: array => array,
  pbkdf2: (password, salt, rounds, size, algorithm, call) => later(call, [null, derive(password, salt, rounds, size, algorithm)]),
  scrypt: (password, salt, size, ...rest) => later(rest.find(isCall), [null, scrypt(password, salt, size)]),
  randomBytes: (size, call) => { const out = random(size); if (isCall(call)) later(call, [null, out]); return out; }, randomInt: (low, high) => high === undefined ? 0 : low,
  timingSafeEqual: (a, b) => Buffer.from(a).equals(b), webcrypto: unknown('crypto.webcrypto'),
};
const zlib = {constants: {}};
for (const name of ['inflate', 'inflateRaw', 'gunzip', 'unzip', 'deflate', 'gzip', 'deflateRaw']) {
  forms(zlib, name, data => compute(name, data));
  zlib['create' + name[0].toUpperCase() + name.slice(1)] = () => unknown('zlib.create()');
}

const vm = {
  runInThisContext: body => (0, eval)(text(body)), runInNewContext: (body, box) => inside(body, box), runInContext: (body, box) => inside(body, box), createContext: box => box ?? {}, isContext: () => true,
  Script: function (body) { this.runInThisContext = () => (0, eval)(text(body)); this.runInContext = this.runInNewContext = box => inside(body, box); },
};
function inside(body, box = {}) {
  const keys = Object.keys(box).filter(key => /^[A-Za-z_$][\w$]*$/.test(key));
  return new Function(...keys, 'return eval(' + stringify(text(body)) + ')')(...keys.map(key => box[key]));
}
const shell = {openExternal: url => { act('navigate', url); return Promise.resolve(); }, openPath: path => { start(path); return Promise.resolve(''); }};
const electron = {shell, app: unknown('electron.app', {getPath: name => name === 'appData' ? environment.APPDATA : name === 'temp' ? environment.TEMP : HOME + '\\' + text(name), whenReady: async () => {}, on: (event, call) => later(call, [unknown('event')], !['ready'].includes(event))}),
  clipboard: {readText: () => { act('clipboard', ''); return OPEN + 'clipboard' + CLOSE; }, writeText: value => act('clipboard', value)}};
const axios = Object.assign(async (first, more) => web(first, more), {create: () => MODULES.axios, defaults: {headers: {common: {}}}, interceptors: unknown('axios.interceptors')});
for (const method of ['get', 'delete', 'head', 'options', 'request']) axios[method] = async (first, more) => web(first, more, method === 'request' ? undefined : method);
for (const method of ['post', 'put', 'patch']) axios[method] = async (url, data, more) => web(url, {...(isObject(more) ? more : {}), data}, method);
const requestModule = (first, ...rest) => { const out = web(first, rest.find(item => isObject(item) && !isCall(item))); const call = rest.find(isCall); if (call) later(call, [null, out, ANSWER]); return emitter('web.request()', ANSWER); };
for (const method of ['get', 'post', 'put']) requestModule[method] = (first, ...rest) => requestModule(typeof first === 'string' ? {url: first, method} : {...first, method}, ...rest);

function open(name, object) {
  return new Proxy(object, {__proto__: null, apply: (target, self, args) => { called(name); return apply(target, self, args); },
    get: (_, key) => known(object, key) || typeof key === 'symbol' || typeof object === 'function' && key in Function.prototype ? named(name, key, object[key]) :
      key === 'default' || key === '__esModule' || key === 'then' ? undefined : unknown(name + '.' + key)});
}
// Note the use of a stand-in by its name, like that of an unknown function.
const told = new Map();
function named(name, key, value) {
  if (typeof value !== 'function' || typeof key !== 'string' || isUnknown(value)) return value;
  const whole = name + '.' + key;
  const known = get(told, whole);
  if (!known || known.value !== value) {
    used(whole);
    const proxy = new Proxy(value, {__proto__: null, apply: (target, self, args) => { called(whole); return apply(target, self, args); },
      construct: (target, args) => { called(whole); return construct(target, args); }});
    weakAdd(ours, proxy);
    put(told, whole, {value, proxy});
    return proxy;
  }
  return known.proxy;
}
const MODULES = {
  fs: open('fs', fs), 'fs/promises': open('fs', fs.promises), path: pathModule, os: open('os', os), child_process: open('child_process', programs), http: open('http', http(false)), https: open('https', http(true)),
  net: open('net', net), tls: open('tls', {connect: (...args) => socket(true).connect(...args)}), crypto: open('crypto', cryptoModule), zlib: open('zlib', zlib), vm: open('vm', vm),
  buffer: {Buffer, constants: {MAX_LENGTH: 2 ** 32}}, util: unknown('util', {promisify: call => (...args) => new Promise((done, fail) => call(...args, (error, value) => error ? fail(error) : done(value))),
    inherits() {}, inspect: text, format: (...args) => args.map(text).join(' '), types: {isProxy: () => false}, TextDecoder: undefined, TextEncoder: undefined}),
  events: Emitter, url: {}, querystring: {}, axios: open('axios', axios), 'node-fetch': open('node-fetch', async (...args) => web(...args)), request: open('request', requestModule), electron,
  assert: () => undefined, timers: undefined, process: undefined, string_decoder: undefined,
};
function Emitter() { this.calls = new Map(); }
Emitter.EventEmitter = Emitter.default = Emitter;
Object.assign(Emitter.prototype, {
  on(event, call) { (this.calls ??= new Map()).set(event, [...this.calls.get(event) ?? [], call]); return this; },
  emit(event, ...args) { for (const call of this.calls?.get(event) ?? []) call.apply(this, args); return !!this.calls?.get(event); },
  removeListener() { return this; }, removeAllListeners() { return this; }, setMaxListeners() { return this; }, listenerCount(event) { return this.calls?.get(event)?.length ?? 0; },
});
Emitter.prototype.once = Emitter.prototype.addListener = Emitter.prototype.on;

function require(name) {
  name = text(name);
  if (startsWith(name, 'node:')) name = slice(name, 5);
  used(name, true);
  return known(MODULES, name) && MODULES[name] != null ? MODULES[name] : unknown(name);
}
require.resolve = name => text(name);
require.cache = {};
require.main = undefined;
require.extensions = {};

const process = {
  platform: 'win32', arch: 'x64', version: 'v20.11.1', versions: {node: '20.11.1', v8: '11.3.244.8'}, pid: 5120, ppid: 4096, argv: ['C:\\Program Files\\nodejs\\node.exe', file], argv0: 'node', execArgv: [], title: 'node',
  execPath: 'C:\\Program Files\\nodejs\\node.exe', env, exitCode: undefined, release: {name: 'node'}, features: {}, config: {},
  cwd: () => DESKTOP.slice(0, -1), chdir() {}, exit: () => stop(), kill: id => act('end-process', id), abort: () => stop(), uptime: () => 12.5, hrtime: Object.assign(() => [100, 0], {bigint: () => 100000000000n}),
  nextTick: (call, ...args) => { Promise.resolve().then(() => call(...args)); }, memoryUsage: () => ({rss: 5e7, heapTotal: 2e7, heapUsed: 1e7}), umask: () => 0, emitWarning() {}, binding: name => unknown('process.binding()'),
  on(event, call) { if (!/exception|rejection|warning/i.test(event)) later(call, [0], true); return process; }, once: (...args) => process.on(...args), removeAllListeners: () => process, off: () => process,
  stdout: unknown('process.stdout', {write: data => { print(data); return true; }, isTTY: true, columns: 80}), stderr: unknown('process.stderr', {write: () => true}),
  stdin: emitter('process.stdin()', undefined), getuid: undefined, mainModule: undefined,
};
const module = {exports: {}, id: '.', filename: file, loaded: false, children: [], paths: [], require, _compile: body => (0, eval)(text(body))};
function Module(id) { this.id = id; this.exports = {}; }
Object.assign(Module.prototype, {_compile: module._compile, require});
module.constructor = Object.assign(Module, {_load: require, _extensions: {}, createRequire: () => require, builtinModules: ['fs', 'http', 'net', 'os', 'path']});
MODULES.module = module.constructor;
MODULES.process = process;
process.mainModule = require.main = module;
const print = (...args) => {
  if (asking) { probingAction = true; return; }
  if (doubt) return;
  let printed = '';
  for (let i = 0; i < args.length && printed.length < 2000; i++) printed += (i ? ' ' : '') + slice(text(args[i]), 0, 2000);
  send('printed', {text: slice(printed, 0, 2000)});
};

// Addresses

class URLSearchParams {
  constructor(from = '') {
    this.list = typeof from === 'string' ? from.replace(/^\?/, '').split('&').filter(Boolean).map(pair => pair.split('=').map(part => { try { return decodeURIComponent(part.replace(/\+/g, ' ')); } catch { return part; } })) :
      isObject(from) && !isUnknown(from) ? from[Symbol.iterator] ? [...from] : Object.entries(from).map(([key, value]) => [key, text(value)]) : [];
  }
  get(name) { return this.list.find(([key]) => key === name)?.[1] ?? null; }
  getAll(name) { return this.list.filter(([key]) => key === name).map(([, value]) => value); }
  has(name) { return this.list.some(([key]) => key === name); }
  append(name, value) { this.list.push([text(name), text(value)]); }
  set(name, value) { this.delete(name); this.append(name, value); }
  delete(name) { this.list = this.list.filter(([key]) => key !== name); }
  forEach(call) { for (const [key, value] of this.list) call(value, key, this); }
  [Symbol.iterator]() { return this.list[Symbol.iterator](); }
  toString() { return this.list.map(pair => pair.map(part => encodeURIComponent(part ?? '')).join('=')).join('&'); }
}
class URL {
  constructor(address, base) {
    address = text(address).trim();
    if (base !== undefined && !/^[a-z][\w+.-]*:/i.test(address)) {
      base = new URL(base);
      address = address.startsWith('//') ? base.protocol + address : address.startsWith('/') ? base.origin + address : base.origin + base.pathname.replace(/[^/]*$/, '') + address;
    }
    const parts = /^([a-z][\w+.-]*:)(?:\/\/(?:([^:@/]*)(?::([^@/]*))?@)?([^:/?#]*)(?::(\d*))?)?([^?#]*)(\?[^#]*)?(#[^]*)?$/i.exec(address);
    if (!parts) throw new TypeError('Invalid URL');
    [, this.protocol, this.username = '', this.password = '', this.hostname = '', this.port = '', this.pathname, this.search = '', this.hash = ''] = parts;
    this.pathname ||= '/';
    this.searchParams = new URLSearchParams(this.search);
  }
  get host() { return this.hostname + (this.port ? ':' + this.port : ''); }
  get origin() { return this.protocol + '//' + this.host; }
  get href() {
    const query = this.searchParams.toString();
    const login = this.username ? this.username + (this.password ? ':' + this.password : '') + '@' : '';
    return this.protocol + (this.hostname ? '//' + login + this.host : '') + this.pathname + (this.search && this.search === '?' + query || !query ? this.search : '?' + query) + this.hash;
  }
  toString() { return this.href; }
  toJSON() { return this.href; }
  static createObjectURL(blob) { return blob?.link ?? 'blob:null/1'; }
  static revokeObjectURL() {}
}
MODULES.url = {URL, URLSearchParams, parse: address => { try { const url = new URL(address); return {...url, host: url.host, href: url.href, path: url.pathname + url.search, query: url.search.slice(1)}; } catch { return {href: address, path: address, pathname: address}; } }, format: text, fileURLToPath: () => file, pathToFileURL: path => new URL('file:///' + text(path).replace(/\\/g, '/'))};
MODULES.querystring = {stringify: object => new URLSearchParams(object).toString(), parse: string => Object.fromEntries(new URLSearchParams(string)), escape: encodeURIComponent, unescape: decodeURIComponent};

class TextDecoder { constructor(encoding = 'utf-8') { this.encoding = encoding; } decode(data) { return data ? Buffer.from(bytesOf(data) ?? []).toString(/16/.test(this.encoding) ? 'utf16le' : /latin|1252|ascii/i.test(this.encoding) ? 'latin1' : 'utf8') : ''; } }
class TextEncoder { encode(string = '') { return encodeUtf8(string); } }
MODULES.util.TextDecoder = TextDecoder;
MODULES.util.TextEncoder = TextEncoder;
MODULES.string_decoder = {StringDecoder: class { constructor(encoding) { this.encoding = encoding; } write(data) { return Buffer.from(data).toString(this.encoding); } end() { return ''; } }};

// The browser

const blobs = new Map();
class Blob {
  constructor(parts = [], options = {}) {
    this.type = options.type ?? '';
    this.data = Buffer.concat([...parts].map(part => part instanceof Blob ? part.data : asBytes(part)));
    this.size = this.data.length;
    this.link = 'blob:null/' + (blobs.size + 1);
    blobs.set(this.link, this);
  }
  async text() { return utf8(this.data); }
  async arrayBuffer() { return this.data.slice().buffer; }
  slice() { return this; }
}
class File extends Blob { constructor(parts, name, options) { super(parts, options); this.name = name; } }

function hand(link, name) {
  link = text(link);
  const blob = blobs.get(link), inline = /^data:([^,]*?)(;base64)?,([^]*)$/i.exec(link);
  if (!blob && !inline) return act('offer', (name ? text(name) + ' from ' : '') + link);
  act('offer', name || 'a file that the page builds itself');
  let data = blob?.data;
  if (inline) try { data = inline[2] ? loose64(decodeURIComponent(inline[3])) : encodeUtf8(decodeURIComponent(inline[3])); } catch { data = encodeUtf8(inline[3]); }
  saved(text(name) || 'download.bin', data, 'file that the page builds itself', undefined);
}
const LOADS = {script: 'src', iframe: 'src', img: 'src', embed: 'src', source: 'src', video: 'src', audio: 'src', object: 'data', link: 'href', form: 'action'};
function element(tag, name = 'element') {
  tag = text(tag).toLowerCase();
  const attributes = {};
  const own = {
    tagName: tag.toUpperCase(), nodeName: tag.toUpperCase(), nodeType: 1, style: unknown('style'), dataset: {}, classList: unknown('classList'), children: [], childNodes: [],
    setAttribute(key, value) { attributes[key] = value; proxy[key] = value; }, getAttribute: key => attributes[key] ?? null, removeAttribute(key) { delete attributes[key]; }, hasAttribute: key => key in attributes,
    appendChild(child) { added(child); return child; }, insertBefore(child) { added(child); return child; }, append(...all) { all.forEach(added); }, prepend(...all) { all.forEach(added); }, removeChild: child => child, remove() {},
    insertAdjacentHTML(_, html) { page(html); }, insertAdjacentElement(_, child) { added(child); },
    click() { if (tag === 'a') { if (own.download !== undefined) hand(own.href, own.download); else if (own.href) act('navigate', own.href); } else if (own.onclick) later(own.onclick, [event()]); },
    submit() { act('send', own.action ?? 'the page that the form names'); }, focus() {}, blur() {}, select() {},
    addEventListener: listen, removeEventListener() {}, getContext: () => unknown('canvas.getContext()'), dispatchEvent: () => true,
  };
  const proxy = unknownElement(name, own, (key, value) => {
    if (key === LOADS[tag] && !/^(data|blob|about|javascript):/i.test(text(value))) { if (tag !== 'form') act('request', value); }
    else if (key === LOADS[tag] && /^javascript:/i.test(text(value))) later(() => (0, eval)(decodeURIComponent(text(value).slice(11))));
    if (key === 'innerHTML' || key === 'outerHTML' || key === 'srcdoc') page(value);
    if (tag === 'script' && (key === 'text' || key === 'textContent' || key === 'innerHTML' || key === 'innerText')) own.code = value;
    if (/^on(load|readystatechange)$/.test(key)) later(value, [event()]);
    else if (/^on/.test(String(key)) && isCall(value)) listen(String(key).slice(2), value);
  });
  return proxy;
}
function unknownElement(name, own, change) {
  const inner = unknown(name, own);
  const proxy = new Proxy(inner, {__proto__: null,
    set(_, key, value) { own[key] = value; change(key, value); return true; }, get: (_, key) => key === 'elementCode' ? own.code : inner[key]});
  weakPut(names, proxy, name);
  return proxy;
}
function added(child) { if (isUnknown(child) && typeof child.elementCode === 'string') { const body = child.elementCode; later(() => (0, eval)(body)); } }
const event = () => unknown('event', {preventDefault() {}, stopPropagation() {}, isTrusted: true});
function listen(type, call) {
  type = text(type).toLowerCase();
  if (/^key(down|press|up)$/.test(type)) act('keys', type, doubt > 0);
  if (/^(paste|copy|cut)$/.test(type)) act('clipboard', 'when the visitor uses ' + type);
  later(typeof call === 'function' ? call : call?.handleEvent, [event()], !/^(load|domcontentloaded|readystatechange|pageshow)$/.test(type));
}
const ENTRY = /pass(word|wd)?|card|cvv|cvc|expir|iban|ssn|otp/i;
const find = kind => selector => { selector = text(selector); if (ENTRY.test(selector)) act('form', selector); return element(/^\w+$/.test(selector) && kind === 'tag' ? selector : 'div', 'document.' + (kind === 'id' ? 'getElementById' : 'querySelector') + '()'); };
const storage = name => {
  const items = new Map();
  return new Proxy({getItem: key => { used(name + '.getItem'); return items.get(text(key)) ?? null; }, setItem(key, value) { items.set(text(key), text(value)); }, removeItem(key) { items.delete(text(key)); }, clear() { items.clear(); }, key: () => null, length: 0},
    {get: (own, key) => key in own ? own[key] : items.get(key), set(_, key, value) { items.set(text(key), text(value)); return true; }});
};
const go = (address, how = 'navigate') => {
  address = text(address);
  if (/^javascript:/i.test(address)) later(() => (0, eval)(decodeURIComponent(address.slice(11))));
  else if (/^(data|blob):/i.test(address)) hand(address);
  else act(how, address);
};
const place = {protocol: 'https:', host: 'www.example.com', hostname: 'www.example.com', port: '', pathname: '/', search: '', hash: '', origin: 'https://www.example.com',
  assign: go, replace: go, reload() {}, toString: () => 'https://www.example.com/'};
Object.defineProperty(place, 'href', {get: () => 'https://www.example.com/', set: go, enumerable: true});
const agent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';
const navigator = unknown('navigator', {
  userAgent: agent, appVersion: agent.slice(8), platform: 'Win32', language: 'en-US', languages: ['en-US', 'en'], webdriver: false, onLine: true, cookieEnabled: true, hardwareConcurrency: 8, deviceMemory: 8, maxTouchPoints: 0,
  vendor: 'Google Inc.', plugins: Array.from({length: 5}, () => ({name: 'PDF Viewer'})), sendBeacon: (url, data) => { act('send', url); return true; },
  clipboard: {writeText: async value => act('clipboard', value), readText: async () => { act('clipboard', ''); return OPEN + 'clipboard' + CLOSE; }, write: async () => act('clipboard', ''), read: async () => { act('clipboard', ''); return []; }},
  msSaveOrOpenBlob: (blob, name) => hand(blob?.link, name), msSaveBlob: (blob, name) => hand(blob?.link, name),
});
const documentOwn = {
  createElement: tag => element(tag), createElementNS: (_, tag) => element(tag), createTextNode: value => element('#text'), write: (...all) => page(all.map(text).join('')), writeln: (...all) => page(all.map(text).join('')), open() {}, close() {},
  getElementById: find('id'), querySelector: find('css'), querySelectorAll: selector => [find('css')(selector)], getElementsByTagName: tag => [find('tag')(tag)], getElementsByClassName: name => [find('css')(name)], getElementsByName: name => [find('css')(name)],
  addEventListener: listen, removeEventListener() {}, readyState: 'complete', referrer: 'https://www.google.com/', title: '', domain: 'www.example.com', URL: 'https://www.example.com/', visibilityState: 'visible', hidden: false,
  characterSet: 'UTF-8', toString: () => '[object HTMLDocument]', [Symbol.toPrimitive]: () => '[object HTMLDocument]', currentScript: undefined, hasFocus: () => true,
  execCommand: command => { if (/copy|cut|paste/i.test(text(command))) act('clipboard', 'the text that the page selects'); return true; },
};
const document = unknownElement('document', documentOwn, (key, value) => {
  if (key === 'location') go(value);
  else if (/^on/.test(String(key)) && isCall(value)) listen(String(key).slice(2), value);
});
Object.defineProperty(documentOwn, 'cookie', {get: () => { act('cookies', ''); return OPEN + 'cookies' + CLOSE; }, set() {}, enumerable: true});
Object.defineProperty(documentOwn, 'location', {get: () => place, set: go, enumerable: true});
for (const name of ['head', 'body', 'documentElement']) documentOwn[name] = element(name === 'documentElement' ? 'html' : name, 'document.' + name);

function XMLHttpRequest() {
  let method = 'GET', url = '';
  const own = {
    readyState: 4, status: 200, statusText: 'OK', responseText: ANSWER, response: ANSWER, responseType: '',
    open(way, to) { method = text(way).toUpperCase(); url = text(to); }, setRequestHeader() {}, getResponseHeader: () => null, getAllResponseHeaders: () => '', overrideMimeType() {}, abort() {},
    send(data) {
      act(method === 'POST' || method === 'PUT' ? 'send' : 'request', url);
      if (data !== undefined && data !== null) act('send-data', data);
      for (const name of ['onreadystatechange', 'onload', 'onloadend']) if (isCall(own[name])) later(own[name].bind(object), [event()]);
    },
    addEventListener(type, call) { if (/load|readystate/.test(type)) own['on' + type] = call; else later(call, [event()], true); },
  };
  const object = new Proxy(own, {__proto__: null, set(_, key, value) { own[key] = value; return true; }});
  return object;
}
function WebSocket(url) { act('connect', url); return emitter('WebSocket()', undefined, {send: data => act('send-data', data), close() {}, readyState: 1}); }

// Windows Script Host. Its objects do not care about upper and lower case.

// A file and a stream hold bytes. Windows reads them with the code page of the machine, here 1252.
const HIGH = '\u20ac\u0081\u201a\u0192\u201e\u2026\u2020\u2021\u02c6\u2030\u0160\u2039\u0152\u008d\u017d\u008f' +
  '\u0090\u2018\u2019\u201c\u201d\u2022\u2013\u2014\u02dc\u2122\u0161\u203a\u0153\u009d\u017e\u0178';
function ansiBytes(string) {
  if (has(string)) return encodeUtf8(string);  // It names something that is not known.
  const out = new Uint8Array(string.length);
  for (let i = 0; i < string.length; i++) {
    let code = codeAt(string, i);
    if (code > 255) {
      const at = indexOf(HIGH, string[i]);
      if (at < 0) return encodeUtf8(string);
      code = 128 + at;
    }
    out[i] = code;
  }
  return out;
}
const ansiText = bytes => replace(latin(bytes), /[\x80-\x9f]/g, char => HIGH[codeAt(char, 0) - 128]);
const marked = (bytes, ...mark) => mark.every((byte, i) => bytes[i] === byte);
function wideBytes(string) {
  const out = new Uint8Array(string.length * 2);
  for (let i = 0; i < string.length; i++) { const code = codeAt(string, i); out[2 * i] = code & 255; out[2 * i + 1] = code >> 8; }
  return out;
}
const wideText = bytes => Buffer.from(bytes).toString('utf16le');
function encodeText(string, charset) {
  return /utf-?16|unicode/i.test(charset) ? wideBytes(string) : /utf-?8/i.test(charset) ? encodeUtf8(string) :
    /1252|^ansi$/i.test(charset) ? ansiBytes(string) : has(string) ? encodeUtf8(string) : fromLatin(string);
}
function decodeText(bytes, charset) {
  if (/utf-?16|unicode/i.test(charset)) return wideText(marked(bytes, 255, 254) ? subarray(bytes, 2) : bytes);
  if (/utf-?8/i.test(charset)) return utf8(marked(bytes, 239, 187, 191) ? subarray(bytes, 3) : bytes);
  return /1252|^ansi$/i.test(charset) ? ansiText(bytes) : latin(bytes);
}
const fileBytes = data => typeof data === 'string' ? ansiBytes(data) : asBytes(data);
const fileText = data => {
  if (typeof data === 'string') return data;
  const bytes = asBytes(data);
  return marked(bytes, 255, 254) ? decodeText(bytes, 'unicode') : marked(bytes, 239, 187, 191) ? decodeText(bytes, 'utf-8') : ansiText(bytes);
};
const unknownFile = path => OPEN + 'file ' + path + CLOSE;
const keyOf = path => lower(normal(path));
// What a file holds. One that Peelback does not have is a read that the report names.
function contentOf(path) {
  const data = stored(keyOf(path));
  if (data === undefined) act('read', path);
  return data === undefined ? unknownFile(path) : data;
}
const copyFile = (from, to) => {
  from = text(from); to = text(to);
  if (/[\\/]$/.test(to)) to += pathModule.basename(from);
  act('copy', from + ' to ' + to);
  const data = files.get(keyOf(from));
  if (data !== undefined) files.set(keyOf(to), data);
};

// Files that the script writes to and has not closed yet. What it starts finds them.
const unsaved = setPrototypeOf([], null);
function flush() {
  while (unsaved.length) pop(unsaved)();
}
// A command that runs later, such as at the next logon. Peelback reads the code that it names.
const command = line => { if (!asking && line) send('command', {line: slice(line, 0, MAX_COMMAND), may: true}); };
const AT_START = /\\(run|runonce|runonceex|runservices|winlogon)(\\|$)/i;
function registry(key, value) {
  act('registry', text(key) + ' = ' + text(value));
  if (matches(AT_START, text(key))) command(text(value));
}

function com(name, own, change, call) {
  const items = {__proto__: null};
  for (const key of keys(own)) Object.defineProperty(items, lower(key), {...getOwnPropertyDescriptor(own, key), configurable: true});
  const inner = unknown(name);
  const proxy = new Proxy(inner, {__proto__: null,
    get: (_, key) => typeof key === 'string' && lower(key) in items ? named(name, key, items[lower(key)]) :
      key === Symbol.toPrimitive && items.tostring ? () => items.tostring() : inner[key],
    set(_, key, value) { const name = lower(String(key)); items[name] = value; change?.(name, value, items); return true; },
    apply: (_, self, args) => call ? apply(call, undefined, args) : proxy,
  });
  weakPut(names, proxy, name);
  weakPut(fields, proxy, items);
  return proxy;
}
// What the script itself set on an object that Peelback made for it.
const set = (object, key) => {
  const items = isObject(object) ? weakGet(fields, object) : undefined;
  return items ? text(items[key]) : isUnknown(object) ? text(object[key]) : '';
};
const lists = new WeakMap();
function collection(name, list, own = {}) {
  const at = key => typeof key === 'number' ? list[key] : list[0];
  const object = com(name, {Count: list.length, length: list.length, Item: at, ItemIndex: at, ...own}, undefined, at);
  weakPut(lists, object, list);
  return object;
}
function vbArray(list) { const object = collection('VBArray', list); return object; }
function VBArray(value) {
  const list = (isObject(value) ? weakGet(lists, value) : undefined) ?? (isArray(value) ? value : [unknown('item')]);
  return {toArray: () => [...list], getItem: at => list[at], lbound: () => 0, ubound: () => list.length - 1};
}

const FOLDERS = {desktop: DESKTOP.slice(0, -1), startup: environment.APPDATA + '\\Microsoft\\Windows\\Start Menu\\Programs\\Startup', appdata: environment.APPDATA, mydocuments: HOME + '\\Documents',
  startmenu: environment.APPDATA + '\\Microsoft\\Windows\\Start Menu', programs: environment.APPDATA + '\\Microsoft\\Windows\\Start Menu\\Programs',
  allusersstartup: 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp', allusersdesktop: 'C:\\Users\\Public\\Desktop', templates: environment.APPDATA + '\\Microsoft\\Windows\\Templates'};

function textStream(path, mode, wide) {
  const writes = mode === 2 || mode === 8;
  let parts = [], rest, line = 1, dirty = false;
  if (writes) act(mode === 8 ? 'append' : 'write', path);
  const save = () => {
    if (!dirty) return;
    dirty = false;
    let data = (wide ? wideBytes : ansiBytes)((wide && mode === 2 ? '\ufeff' : '') + join(parts, ''));
    if (mode === 8 && files.has(keyOf(path))) data = Buffer.concat([fileBytes(stored(keyOf(path))), data]);
    files.set(keyOf(path), data);
    if (mode === 2) saved(path, data);
  };
  const add = end => value => { if (!writes) return; push(parts, text(value) + end); if (!dirty) { dirty = true; push(unsaved, save); } };
  const all = () => {
    if (rest !== undefined) return rest;
    const data = stored(keyOf(path));
    if (data === undefined) act('read', path);
    return rest = data === undefined ? OPEN + 'line of ' + path + CLOSE : fileText(data);
  };
  const take = count => { const out = slice(all(), 0, count); rest = slice(rest, count); return out; };
  const readLine = () => {
    const at = indexOf(all(), '\n'), out = take(at < 0 ? rest.length : at + 1);
    line++;
    return replace(out, /\r?\n$/, '');
  };
  return com('TextStream', {Write: add(''), WriteLine: add('\r\n'), WriteBlankLines() {}, Close: save, ReadAll: () => take(all().length), Read: take, ReadLine: readLine,
    Skip: take, SkipLine: readLine, get AtEndOfStream() { return !all().length; }, get AtEndOfLine() { return /^(\r|\n|$)/.test(all()); }, get Line() { return line; }});
}

function folderObject(path) {
  path = text(path);
  return com('Folder', {Path: path, ShortPath: path, Name: pathModule.basename(path), Attributes: 16, Size: 4096, toString: () => path, valueOf: () => path,
    get ParentFolder() { return folderObject(pathModule.dirname(path)); }, get Files() { return collection('Files', []); }, get SubFolders() { return collection('Folders', []); },
    Delete: () => act('delete', path), Copy: to => act('copy', path + ' to ' + text(to)), Move: to => act('copy', path + ' to ' + text(to))});
}
function fileObject(path) {
  path = text(path);
  return com('File', {Path: path, ShortPath: path, Name: pathModule.basename(path), Attributes: 32, toString: () => path, valueOf: () => path,
    get Size() { const data = stored(keyOf(path)); return data === undefined ? 4096 : fileBytes(data).length; }, get ParentFolder() { return folderObject(pathModule.dirname(path)); },
    Delete: () => act('delete', path), Copy: to => copyFile(path, to), Move: to => copyFile(path, to), OpenAsTextStream: (mode, format) => textStream(path, +mode || 1, +format === -1)});
}
function fileSystem() {
  return com('Scripting.FileSystemObject', {
    GetSpecialFolder: number => folderObject(['C:\\Windows', 'C:\\Windows\\System32', environment.TEMP][+number] ?? environment.TEMP),
    BuildPath: (a, b) => normalize(text(a) + '\\' + text(b)), GetTempName: () => 'rad4F2A1.tmp', GetBaseName: path => pathModule.parse(text(path)).name,
    GetFileName: path => pathModule.basename(path), GetParentFolderName: path => pathModule.dirname(path), GetExtensionName: path => pathModule.extname(path).slice(1), GetAbsolutePathName: normal,
    FileExists: path => files.has(keyOf(path)), FolderExists: () => true, DriveExists: () => true,
    CreateTextFile: (path, over, wide) => textStream(text(path), 2, !!wide), OpenTextFile: (path, mode, create, format) => textStream(text(path), +mode || 1, +format === -1),
    DeleteFile: path => act('delete', path), DeleteFolder: path => act('delete', path), CreateFolder: folderObject, CopyFile: copyFile, MoveFile: copyFile,
    CopyFolder: (from, to) => act('copy', text(from) + ' to ' + text(to)), MoveFolder: (from, to) => act('copy', text(from) + ' to ' + text(to)), GetFolder: folderObject, GetFile: fileObject,
    GetDrive: () => com('Drive', {SerialNumber: 1520045190, DriveType: 2, TotalSize: 512110190592, FreeSpace: 210110190592, IsReady: true, DriveLetter: 'C', FileSystem: 'NTFS'}),
  });
}

function binaryStream() {
  let data = new Uint8Array(0), parts = [], length = 0, at = 0;
  const whole = () => {
    if (parts.length) { data = Buffer.concat([data, ...parts]); parts = []; }
    return data;
  };
  const put = bytes => {
    if (at === length) push(parts, bytes);  // Most scripts write one piece after the other.
    else {
      const old = whole();
      data = Buffer.concat([subarray(old, 0, at), bytes, subarray(old, min(at + bytes.length, length))]);
    }
    at += bytes.length;
    length = max(length, at);
    if (length > 4 * MAX_LAYER) throw new Error('The data exceeds the size limit');
  };
  const load = bytes => { data = bytes; parts = []; length = bytes.length; at = 0; };
  const read = count => {
    const end = count === undefined || count < 0 ? length : min(length, at + +count), out = subarray(whole(), at, end);
    at = end;
    return out;
  };
  const textual = () => +stream.type !== 1, charset = () => text(stream.charset);
  const stream = com('ADODB.Stream', {Type: 2, Charset: 'unicode', Mode: 3, LineSeparator: -1,
    Open() {}, Close() { load(new Uint8Array(0)); }, Flush() {},
    get Position() { return at; }, set Position(value) { at = max(0, min(length, +value || 0)); }, get Size() { return length; }, get EOS() { return at >= length; },
    Write: value => put(new Uint8Array(isUnknown(value) ? encodeUtf8(text(value)) : asBytes(value))),
    WriteText: (value, options) => {
      if (!length && /utf-?16|unicode/i.test(charset())) put(new Uint8Array([255, 254]));
      if (!length && /utf-?8/i.test(charset())) put(new Uint8Array([239, 187, 191]));
      put(encodeText(text(value) + (+options === 1 ? '\r\n' : ''), charset()));
    },
    Read: count => Buffer.from(read(count)),
    ReadText: count => {
      if (count === -2) { const all = decodeText(read(), charset()), end = indexOf(all, '\n'); if (end < 0) return all; at = length - all.length + end + 1; return replace(slice(all, 0, end), /\r$/, ''); }
      return decodeText(read(count === undefined || count < 0 ? count : /utf-?16|unicode/i.test(charset()) ? 2 * count : count), charset());
    },
    SkipLine() { stream.ReadText(-2); },
    CopyTo: (target, count) => { const bytes = read(count); if (textual() && +target.type !== 1) target.WriteText(decodeText(bytes, charset())); else target.Write(bytes); },
    SetEOS() { load(new Uint8Array(subarray(whole(), 0, at))); at = length; },
    LoadFromFile: path => load(new Uint8Array(fileBytes(contentOf(text(path))))),
    SaveToFile: path => {
      path = text(path);
      act('write', path);
      const made = Buffer.from(whole());
      files.set(keyOf(path), made);
      saved(path, made);
    },
  });
  return stream;
}

function xmlNode() {
  let value = '', typed = null;
  const kind = () => set(node, 'datatype');
  const node = com('XMLElement', {dataType: '', appendChild: child => child, setAttribute() {},
    get text() { return value; }, set text(given) { value = text(given); typed = null; },
    get nodeTypedValue() {
      if (typed) return typed;
      if (has(value)) return value;
      if (/base64/i.test(kind())) return Buffer.from(loose64(value));
      return /hex/i.test(kind()) ? Buffer.from(value, 'hex') : value;
    },
    set nodeTypedValue(given) { typed = Buffer.from(asBytes(given)); value = typed.toString(/hex/i.test(kind()) ? 'hex' : 'base64'); }});
  return node;
}
function xmlDocument() {
  const root = xmlNode(), list = () => collection('XMLNodes', [root]);
  return com('MSXML2.DOMDocument', {createElement: () => xmlNode(), createTextNode: given => given, appendChild: child => child, setProperty() {}, async: false,
    documentElement: root, selectSingleNode: () => root, selectNodes: list, getElementsByTagName: list,
    loadXML: given => { root.text = replace(replace(text(given), /<\?[^>]*>|<!\[CDATA\[|\]\]>/g, ''), /<[^>]*>/g, ''); return true; },
    load: url => { act('request', url); return true; }, save: path => { act('write', path); }});
}
function webObject() {
  let method = 'GET', url = '';
  const object = com('MSXML2.XMLHTTP', {
    Open(way, to) { method = text(way).toUpperCase(); url = text(to); }, SetRequestHeader() {}, SetOption() {}, SetTimeouts() {}, SetProxy() {}, Abort() {}, Option: () => undefined,
    WaitForResponse: () => true, GetResponseHeader: () => '', GetAllResponseHeaders: () => '',
    Send(data) { act(method === 'POST' || method === 'PUT' ? 'send' : 'request', url); if (data) act('send-data', data); for (const call of [object.onreadystatechange, object.onload]) if (isCall(call)) later(call); },
    ReadyState: 4, Status: 200, StatusText: 'OK', ResponseText: ANSWER, ResponseBody: ANSWER, ResponseStream: ANSWER,
  });
  return object;
}

function wshShell() {
  const variables = () => {
    const list = map(keys(environment), name => name + '=' + environment[name]);
    const read = name => environment[upper(text(name))] ?? '';
    return com('WshEnvironment', {Item: read, Count: () => list.length, length: list.length, Remove() {}}, undefined, read);
  };
  const special = name => FOLDERS[lower(text(name))] ?? HOME;
  const shortcut = path => {
    path = text(path);
    const link = com('Shortcut', {TargetPath: '', Arguments: '', WorkingDirectory: '', FullName: path, Save() {
      const target = set(link, 'targetpath'), line = (target && quote(target)) + ' ' + set(link, 'arguments');
      if (matches(/\\startup\\/i, path)) { act('persist', path + ' starts ' + line); command(line); }
      else { act('write', path); files.set(keyOf(path), line); }
    }});
    return link;
  };
  const running = () => com('WshExec', {Status: 1, ExitCode: 0, ProcessID: 4321, Terminate() {},
    StdOut: com('TextStream', {ReadAll: () => OUTPUT, ReadLine: () => OUTPUT, AtEndOfStream: true}),
    StdErr: com('TextStream', {ReadAll: () => '', ReadLine: () => '', AtEndOfStream: true}),
    StdIn: com('TextStream', {Write: data => act('run', data, true), WriteLine: data => act('run', data, true), Close() {}})});
  return com('WScript.Shell', {
    Run: line => { launch(expand(line)); return 0; }, Exec: line => { launch(expand(line)); return running(); },
    RegWrite: registry, RegDelete: key => act('registry', 'delete ' + text(key)), RegRead: key => OPEN + text(key) + CLOSE,
    ExpandEnvironmentStrings: expand, Environment: variables, SpecialFolders: com('WshSpecialFolders', {Item: special, toString: () => ''}, undefined, special),
    CurrentDirectory: DESKTOP.slice(0, -1), Popup: value => { print(value); return 1; }, LogEvent: () => true,
    SendKeys: keys => act('input', keys), AppActivate: () => true, CreateShortcut: shortcut,
  });
}
// A script often starts itself again with other arguments, such as with more rights, and ends. The second run is read too.
let again = null, restarted = false;
function launch(line) {
  flush();
  start(line);
  const at = indexOf(lower(line), lower(file));
  if (at >= 0 && !restarted) again = filter(split(replace(slice(line, at + file.length), /^"/, ''), /"([^"]*)"|\s+/), Boolean);
}
function quit() {
  if (!again || asking || source.length >= 1 << 20) stop();
  restarted = true;
  argumentsAre(again);
  again = null;
  later(() => evaluate(source));
  stop(true);  // Only this run ends.
}

function folderItem(path, name = pathModule.basename(path), title = path) {
  return com('FolderItem', {Path: path, Name: name, toString: () => title, InvokeVerb: () => launch(path), InvokeVerbEx: () => launch(path),
    get GetFolder() { return shellFolder(path); }});
}
function shellFolder(path) {
  path = text(path);
  const put = item => act('copy', (isUnknown(item) || typeof item === 'object' ? text(item) : 'files in ' + text(item)) + ' to ' + path);
  return com('Folder', {Self: folderItem(path), Title: pathModule.basename(path), toString: () => path, CopyHere: put, MoveHere: put, NewFolder() {},
    Items: () => collection('FolderItems', [folderItem(path, pathModule.basename(path), 'files in ' + path)], {toString: () => 'files in ' + path}),
    ParseName: name => folderItem(path + '\\' + text(name), text(name))});
}
function shellApplication() {
  return com('Shell.Application', {
    ShellExecute: (program, given) => launch([expand(program), expand(given)].filter(Boolean).join(' ')),
    Open: path => launch(text(path)), Explore() {}, MinimizeAll() {}, NameSpace: shellFolder, BrowseForFolder: () => shellFolder(DESKTOP.slice(0, -1)),
    Windows: () => collection('ShellWindows', [com('ShellWindow', {get Document() { return com('Document', {Application: shellApplication()}); }})]),
  });
}

// What a PC of an office answers when a script asks about it.
const FACTS = {Manufacturer: 'Dell Inc.', Model: 'OptiPlex 7090', Caption: 'Microsoft Windows 10 Pro', Version: '10.0.19045', OSArchitecture: '64-bit', TotalPhysicalMemory: 17179869184,
  NumberOfCores: 8, NumberOfLogicalProcessors: 8, NumberOfProcessors: 1, Size: 512110190592, DisplayName: 'Windows Defender', displayName: 'Windows Defender', SerialNumber: '7XK4T93'};
function rows(query) {
  act('checks', query);
  const wanted = lower(text(query));
  return collection('SWbemObjectSet', includes(wanted, 'win32_process') || includes(wanted, 'win32_service') ? [] : [com('SWbemObject', {...FACTS})]);
}
const instance = () => com('SWbemObject', {});
function method(type, name, given) {
  if (matches(/win32_process$/i, type) && lower(text(name)) === 'create') launch(set(given, 'commandline'));
  else if (matches(/stdregprov$/i, type) && matches(/^set/i, text(name))) registry(set(given, 'ssubkeyname') + '\\' + set(given, 'svaluename'), set(given, 'svalue') || set(given, 'uvalue'));
  else act('native', type + '.' + text(name));
  return com('SWbemObject', {ReturnValue: 0, ProcessId: 4321});
}
function wmiClass(type) {
  type = replace(text(type), /^.*:/, '');
  const described = name => com('SWbemMethod', {Name: text(name), InParameters: com('SWbemObject', {SpawnInstance_: instance})});
  const own = {Methods_: com('SWbemMethodSet', {Item: described}, undefined, described), SpawnInstance_: instance, ExecMethod_: (name, given) => method(type, name, given)};
  if (/win32_process$/i.test(type)) own.Create = (line, folder, startup) => { launch(text(line)); return 0; };
  if (/win32_scheduledjob$/i.test(type)) own.Create = line => { act('persist', line); command(text(line)); return 0; };
  if (/stdregprov$/i.test(type)) for (const name of ['SetStringValue', 'SetExpandedStringValue', 'SetDWORDValue', 'SetMultiStringValue', 'SetBinaryValue']) own[name] = (hive, key, value, data) => { registry(text(key) + '\\' + text(value), data); return 0; };
  return com(type, own);
}
function wmiService() {
  return com('SWbemServices', {Get: wmiClass, ExecQuery: rows, InstancesOf: rows, ExecMethod: (type, name, given) => method(text(type), name, given), Security_: instance(),
    ConnectServer: wmiService});
}

function taskService() {
  const definition = () => {
    const actions = [], made = () => { const one = instance(); push(actions, one); return one; };
    const object = com('TaskDefinition', {RegistrationInfo: instance(), Principal: instance(), Settings: instance(),
      Triggers: com('TriggerCollection', {Create: instance}), Actions: com('ActionCollection', {Create: made}), XmlText: ''});
    weakPut(lists, object, actions);
    return object;
  };
  const register = (name, lines) => {
    for (const line of lines) { act('persist', 'scheduled task ' + text(name) + (line && ' runs ' + line)); command(line); }
  };
  const taskFolder = () => com('TaskFolder', {
    GetTask: () => { throw new Error('There is no such task'); }, GetTasks: () => collection('Tasks', []), GetFolders: () => collection('Folders', []), CreateFolder: taskFolder, GetFolder: taskFolder, DeleteTask() {},
    RegisterTaskDefinition: (name, task) => register(name, map((isObject(task) ? weakGet(lists, task) : undefined) ?? [undefined], one => one ? (set(one, 'path') && quote(set(one, 'path'))) + ' ' + set(one, 'arguments') : '')),
    RegisterTask: (name, xml) => {
      const part = tag => nativeExec(new RegExp('<' + tag + '>([^<]*)</' + tag + '>', 'i'), text(xml))?.[1] ?? '';
      register(name, [part('Command') && quote(part('Command')) + ' ' + part('Arguments')]);
    },
  });
  return com('Schedule.Service', {Connect() {}, GetFolder: taskFolder, NewTask: definition});
}

function dictionary() {
  const items = new Map();
  const read = key => items.get(key);
  return com('Scripting.Dictionary', {Add: (key, value) => { items.set(key, value); }, Exists: key => items.has(key), Item: read, Remove: key => { items.delete(key); }, RemoveAll: () => items.clear(),
    Keys: () => vbArray([...items.keys()]), Items: () => vbArray([...items.values()]), CompareMode: 0, get Count() { return items.size; }}, undefined, read);
}
function expression() {
  const made = () => new RegExp(set(object, 'pattern'), (object.global && object.global !== 'false' ? 'g' : '') + (object.ignorecase === true ? 'i' : '') + (object.multiline === true ? 'm' : ''));
  const object = com('VBScript.RegExp', {Pattern: '', Global: false, IgnoreCase: false, MultiLine: false,
    Test: value => made().test(text(value)), Replace: (value, by) => text(value).replace(made(), by),
    Execute: value => {
      const found = [], one = made();
      for (let hit; found.length < 10000 && (hit = one.exec(text(value)));) {
        found.push(com('Match', {Value: hit[0], FirstIndex: hit.index, Length: hit[0].length, SubMatches: collection('SubMatches', hit.slice(1)), toString: () => hit[0]}));
        if (!one.global) break;
        if (!hit[0]) one.lastIndex++;
      }
      return collection('MatchCollection', found);
    }});
  return object;
}
function scriptEngine() {
  const run = body => {
    body = text(body);
    if (!matches(/vb/i, set(object, 'language'))) return (0, eval)(body);
    if (!asking) layer({name: 'code.vbs', data: to64(encodeUtf8(body)), format: 'vbscript', level, what: 'code that the program gives to another script engine'});
  };
  const object = com('MSScriptControl.ScriptControl', {Language: 'VBScript', Timeout: 0, AllowUI: false, AddObject() {}, Reset() {}, AddCode: run, ExecuteStatement: run, Eval: run});
  return object;
}
function htmlFile() {
  const clipboardData = {getData: () => { act('clipboard', ''); return OPEN + 'clipboard' + CLOSE; }, setData: (kind, value) => act('clipboard', value)};
  return com('htmlfile', {write: page, writeln: page, open() {}, close() {}, parentWindow: com('Window', {clipboardData: com('DataTransfer', clipboardData), close() {}})});
}

const OBJECTS = [
  [/^wscript\.shell/, wshShell], [/^shell\.application/, shellApplication], [/^scripting\.filesystemobject/, fileSystem], [/^scripting\.dictionary/, dictionary],
  [/^(msxml2|microsoft)\.(server)?xmlhttp|^winhttp\.winhttprequest/, webObject],
  [/^(msxml2|microsoft)\.(free)?(threaded)?dom(document)?|^(msxml2|microsoft)\.xmldom/, xmlDocument],
  [/^adodb\.stream/, binaryStream], [/^vbscript\.regexp/, expression], [/^wbemscripting\.swbemlocator/, wmiService], [/^schedule\.service/, taskService],
  [/^(msscriptcontrol\.)?scriptcontrol/, scriptEngine], [/^htmlfile$/, htmlFile],
  [/^wscript\.network/, () => com('WScript.Network', {UserName: 'User', ComputerName: environment.COMPUTERNAME, UserDomain: environment.COMPUTERNAME, MapNetworkDrive: (_, share) => act('connect', share)})],
];
// Scripts also ask for an object by its number.
const CLASSES = {'72c24dd5-d70a-438b-8a42-98424b88afb8': 'WScript.Shell', 'f935dc22-1cf0-11d0-adb9-00c04fd58a0b': 'WScript.Shell', '13709620-c279-11ce-a49e-444553540000': 'Shell.Application',
  '9ba05972-f6a8-11cf-a442-00a0c90a8f39': 'ShellWindows', 'c08afd90-f2a1-11d1-8455-00a0c91f3880': 'Shell.Application', '0d43fe01-f093-11cf-8940-00a0c9054228': 'Scripting.FileSystemObject',
  '00000566-0000-0010-8000-00aa006d2ea4': 'ADODB.Stream', 'f6d90f16-9c73-11d3-b32e-00c04f990bb4': 'MSXML2.XMLHTTP', '88d96a0a-f192-11d4-a65f-0040963251e5': 'MSXML2.XMLHTTP',
  '76a64158-cb41-11d1-8b02-00600806d9b6': 'WbemScripting.SWbemLocator', '0f87369f-a4e5-4cfc-bd3e-73e6154572dd': 'Schedule.Service', 'ee09b103-97e0-11cf-978f-00a02463e06f': 'Scripting.Dictionary'};
function createObject(name) {
  name = text(name);
  const id = replace(replace(lower(name), /^new:/, ''), /[{}]/g, '');
  if (known(CLASSES, id)) name = CLASSES[id];
  used(name);
  if (name === 'ShellWindows') return shellApplication().Windows();
  return find_(OBJECTS, rule => matches(rule[0], lower(replace(name, /^new:/i, ''))))?.[1]() ?? com(name, {});
}
function getObject(name) {
  name = text(name);
  used('GetObject');
  if (/^winmgmts:/i.test(name)) return /(^winmgmts:|:)(win32_\w+|stdregprov)\s*$/i.test(name) ? wmiClass(name) : wmiService();
  if (/^new:/i.test(name)) return createObject(name);
  if (/^script(let)?:/i.test(name)) act('request', name.replace(/^script(let)?:/i, ''));
  return unknown('GetObject()');
}
let sleeps = 0;
const WScript = com('WScript', {
  CreateObject: createObject, GetObject: getObject, Echo: (...args) => print(...args), Quit: () => quit(),
  Sleep(time) { clock += +time || 0; if (++sleeps > 500) stop(); },  // A loop that waits forever.
  ScriptFullName: file, ScriptName: 'script.js', FullName: 'C:\\Windows\\System32\\wscript.exe', Name: 'Windows Script Host', Path: 'C:\\Windows\\System32', Version: '5.812', Timeout: 0, Interactive: true,
  StdOut: com('TextStream', {Write: value => print(value), WriteLine: value => print(value)}), StdIn: com('TextStream', {ReadLine: () => OPEN + 'typed text' + CLOSE}),
});
function argumentsAre(given) {
  const at = index => given[index] ?? '';
  WScript.Arguments = collection('WScript.Arguments', given, {Item: at, Unnamed: collection('WScript.Arguments.Unnamed', given),
    Named: com('WScript.Arguments.Named', {Exists: () => false, Item: () => undefined, Count: () => 0, length: 0})});
}
// Loops that wait for the time end at once, because every look at the clock finds that it went on.
function clockOfTheScript() {
  const Real = Date, now = () => Real.now() + (clock += 5);
  function Clock(...args) {
    if (!new.target) return new Real(now()).toString();
    return construct(Real, args.length ? args : [now()], new.target);
  }
  Clock.prototype = Real.prototype;
  Object.assign(Clock, {now, parse: Real.parse, UTC: Real.UTC});
  Real.prototype.getVarDate = function () { return this; };
  return Clock;
}
function scriptHost() {
  argumentsAre([]);
  place_({WScript, WSH: WScript, ActiveXObject: function (name) { return createObject(name); }, GetObject: getObject, VBArray, Date: clockOfTheScript(),
    Enumerator: function (items) {
      let at = 0;
      const list = (isObject(items) ? weakGet(lists, items) : undefined) ?? (isArray(items) ? items : [unknown('item')]);
      this.atEnd = () => at >= list.length; this.moveNext = () => { at++; }; this.item = () => list[at]; this.moveFirst = () => { at = 0; };
    },
    ScriptEngine: () => 'JScript', ScriptEngineMajorVersion: () => 5, ScriptEngineMinorVersion: () => 8, ScriptEngineBuildVersion: () => 16384, CollectGarbage() {}});
}

// Timers

let timers = 0;
const stopped = new Set();
function timer(repeat) {
  return (call, delay = 0, ...args) => {
    const number = ++timers;
    if (typeof call !== 'function') { const body = text(call); call = () => (0, eval)(body); }
    let turns = 0;
    const turn = () => {
      if (inSet(stopped, number)) return;
      if (repeat && ++turns < MAX_REPEATS) later(turn, [], false, max(+delay || 0, 1));
      apply(call, undefined, args);
    };
    later(turn, [], false, max(+delay || 0, 1));
    return kinds.node ? {ref() { return this; }, unref() { return this; }, hasRef: () => true, [Symbol.toPrimitive]: () => number} : number;
  };
}
const clear = number => { add(stopped, +number); };

const visible = {
  setTimeout: timer(false), setInterval: timer(true), setImmediate: (call, ...args) => timer(false)(call, 0, ...args), requestAnimationFrame: call => timer(false)(call, 16), clearTimeout: clear, clearInterval: clear, clearImmediate: clear, cancelAnimationFrame: clear,
  queueMicrotask: call => { Promise.resolve().then(call); }, URL, URLSearchParams, TextDecoder, TextEncoder, Blob, File, fetch: async (...args) => { used('fetch'); called('fetch'); return web(...args); },
  FormData: class { constructor() { this.items = {}; } append(key, value) { this.items[key] = value; } set(key, value) { this.items[key] = value; } getHeaders() { return {}; } toJSON() { return this.items; } },
  AbortController: class { constructor() { this.signal = unknown('AbortSignal'); } abort() {} }, Headers: class { constructor(items = {}) { Object.assign(this, items); } append(key, value) { this[key] = value; } set(key, value) { this[key] = value; } get(key) { return this[key] ?? null; } },
  Request: class { constructor(url, options) { Object.assign(this, {url: text(url)}, options); } }, structuredClone: value => value, performance: unknown('performance', {now: () => 1000 + clock, timing: {}, getEntriesByType: () => []}),
  console: {log: print, info: print, warn: print, error: print, debug: print, dir: print, table: print, trace() {}, time() {}, timeEnd() {}, assert() {}},
};
visible.crypto = {getRandomValues: array => { for (let i = 0; i < array.length; i++) array[i] = Math.floor(Math.random() * 256); return array; }, randomUUID: uuid, subtle: unknown('crypto.subtle')};

const parsing = {parse: (string, change) => isUnknown(string) || has(string) && !/^\s*[[{"]/.test(text(string)) ? unknown('web.get()') : parse(string, change), stringify: (value, ...rest) => stringify(value, ...rest)};
JSON.parse = parsing.parse;
visible.atob = string => has(text(string)) ? text(string) : latin(loose64(text(string)));
visible.btoa = string => encode64(text(string));

// A search in a text that is not known finds something once, because the code after it says what the program looks for.
const searched = new WeakMap(), weakDelete = bind(WeakMap.prototype.delete);
let natural = 0;
RegExp.prototype.exec = function (string) {
  const found = nativeExec(this, string);
  if (found || natural || typeof string !== 'string' || !has(string)) return found;
  if (weakGet(searched, this) === string) { weakDelete(searched, this); return null; }
  weakPut(searched, this, string);
  const label = slice(string, indexOf(string, OPEN), indexOf(string, CLOSE) + 1) || string;
  const groups = nativeExec(new RegExp(this.source + '|', replace(this.flags, /[gy]/g, '')), '')?.length ?? 1;
  return Object.assign(Array.from({length: groups}, () => label), {index: 0, input: string, groups: unknown('match.groups')});
};
for (const [holder, names] of [[String.prototype, ['replace', 'replaceAll', 'split', 'search']], [RegExp.prototype, ['test']]]) {
  for (const name of names) {
    const real = holder[name];
    holder[name] = {[name](...args) { natural++; try { return apply(real, this, args); } finally { natural--; } }}[name];
    ours.add(holder[name]);
  }
}
ours.add(RegExp.prototype.exec);

// QuickJS wants a value for these, other engines do not.
for (const name of ['anchor', 'fontcolor', 'fontsize', 'link']) {
  const make = String.prototype[name];
  String.prototype[name] = function (value) { return make.call(this, String(value)); };
}

// Making the stand-ins look like the functions of an engine.
const show = Function.prototype.toString;
Function.prototype.toString = function toString() {
  return inWeakSet(ours, this) ? 'function ' + this.name + '() { [native code] }' :
    replace(apply(show, this, []), /^(function [^(]*\(\)) \{\s*\[native code\]\s*\}$/, '$1 { [native code] }');
};
for (const value of [Function.prototype.toString, require, JSON.parse, print, ...Object.values(visible), ...Object.values(programs), ...Object.values(fs)]) if (typeof value === 'function') ours.add(value);

function place_(items) { for (const [name, value] of Object.entries(items)) Object.defineProperty(global, name, {value, writable: true, configurable: true, enumerable: false}); }
function world(settings) {
  Object.assign(kinds, settings.kinds);
  file = DESKTOP + settings.name;
  source = settings.source;
  // What the script that starts this one left for it: files, variables and arguments.
  for (const [path, content] of Object.entries(settings.files ?? {})) files.set(normal(path).toLowerCase(), Buffer.from(content, 'base64'));
  for (const [name, value] of Object.entries(settings.environment ?? {})) environment[upper(name)] = value;
  files.set(file.toLowerCase(), SELF);
  WScript.ScriptFullName = file;
  WScript.ScriptName = settings.name;
  process.argv[1] = module.filename = file;
  if (settings.arguments?.length) {
    const given = settings.arguments;
    push(process.argv, ...given);
  }
  place_(visible);
  place_({import_: async name => { used(text(name).replace(/^node:/, ''), true); const found = require(name); return found?.default === undefined ? Object.assign(Object.create(isUnknown(found) ? null : found), {default: found}) : found; }});
  if (kinds.node) place_({require, process, module, exports: module.exports, Buffer, global, __filename: file, __dirname: DESKTOP.slice(0, -1)});
  if (kinds.browser) {
    if (!kinds.node) Object.defineProperty(global, Symbol.toStringTag, {value: 'Window', configurable: true});
    place_({window: global, self: global, top: global, parent: global, frames: global, opener: null, document, navigator, XMLHttpRequest, WebSocket, localStorage: storage('localStorage'), sessionStorage: storage('sessionStorage'),
      open: address => { go(address); return unknown('window'); }, alert: print, confirm: value => { print(value); return true; }, prompt: value => { print(value); return OPEN + 'typed text' + CLOSE; }, addEventListener: listen, removeEventListener() {}, postMessage() {},
      Image: function () { return element('img'); }, Audio: function () { return element('audio'); }, Worker: function (address) { act('request', address); return unknown('Worker()'); }, Event: function () { return event(); }, CustomEvent: function () { return event(); },
      MutationObserver: function (call) { later(call, [[]], true); return unknown('MutationObserver()'); }, screen: {width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24}, innerWidth: 1903, innerHeight: 969, outerWidth: 1920, outerHeight: 1040,
      devicePixelRatio: 1, history: unknown('history'), getComputedStyle: () => unknown('style'), matchMedia: () => ({matches: false, addEventListener() {}, addListener() {}}), chrome: unknown('chrome'), closed: false, name: '', ethereum: undefined, importScripts: (...all) => all.forEach(item => act('request', item)),
      HTMLElement: function () {}, Node: function () {}, Element: function () {}, close() {}, focus() {}, scrollTo() {}, getSelection: () => unknown('selection')});
    Object.defineProperty(global, 'location', {get: () => place, set: go, configurable: true});
    for (const name of ['onload', 'onkeydown', 'onkeypress', 'onkeyup', 'onmessage', 'onbeforeunload']) Object.defineProperty(global, name, {get: () => null, set: call => { if (isCall(call)) listen(name.slice(2), call); }, configurable: true});
  }
  if (kinds.wsh) {
    scriptHost();
    if (settings.arguments?.length) argumentsAre(settings.arguments);
  }
}
world(lookup('settings'));

return {__proto__: null,
  code,
  codeOf(value) { return isUnknown(value) ? text(value) : undefined; },
  syntax(error) { send('syntax', {text: String(error?.message ?? error), stack: String(error?.stack ?? '')}); },
  chosen(form) { send('form', {form}); },
  failed(error) {
    const message = dataProperty(error, 'message');
    const name = error instanceof ReferenceError ? 'ReferenceError' : 'Error';
    send('error', {text: name + ': ' + (typeof message === 'string' ? slice(message, 0, 300) : ''), may: doubt > 0});
    const stack = error instanceof Error && errorStack ? apply(errorStack, error, []) : null;
    if (typeof stack === 'string' && !doubt && rests++ < 10) {
      const sites = /\bprogram:(\d+):(\d+)/g;
      let hit, site;
      while ((hit = nativeExec(sites, stack))) site = hit;
      if (!site) return;
      const {code: more} = lookup('rest', {line: +site[1], column: +site[2]});
      if (more) later(() => { quiet = true; try { evaluate(more); } finally { quiet = false; } }, [], true);
    }
  },
  slow() { send('slow', {}); },
  // The next registered handler or timer.
  tick() {
    doubt = 0;
    if (!tasks.length) return false;
    let next = 0;
    for (let i = 1; i < tasks.length; i++) {
      const a = tasks[i], b = tasks[next];
      if (a.may === b.may ? a.at < b.at : b.may) next = i;
    }
    const task = splice(tasks, next, 1)[0], count = weakGet(runs, task.call) ?? 0;
    if (count >= 2 * MAX_REPEATS) return true;
    weakPut(runs, task.call, count + 1);
    clock = max(clock, task.at);
    doubt = task.may ? 1 : 0;
    const wanted = min(max(task.call.length, task.args.length), 12);
    const args = apply(arrayFrom, Array, [{__proto__: null, length: wanted}, (_, i) => i < task.args.length ? task.args[i] : unknown('value')]);
    apply(task.call, undefined, args);
    return true;
  },
  // Which texts the calls of a decoder stand for, so that the readable version can show them.
  finish() {
    flush();
    asking = true;
    for (;;) {
      const {code: expression} = lookup('expression');
      if (!expression) break;
      let value;
      probingAction = false;
      try { value = evaluate(expression); } catch { value = null; }
      const strings = setPrototypeOf([], null);
      if (isArray(value)) for (let i = 0; i < min(value.length, 200); i++) {
        const item = dataProperty(value, i);
        push(strings, !probingAction && typeof item === 'string' && item.length <= 4096 ? item : null);
      }
      send('value', {value: strings});
    }
    send('end', {});
  },
};
})
