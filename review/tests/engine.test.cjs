const test = require('node:test');
const assert = require('node:assert/strict');
const engine = require('../engine.js');

test('extensionless gzexe extraction uses the gzip data only', async () => {
  const file = new File(['#!/bin/sh -\n# compressed by gzexe\nlines=4\n',
    require('node:zlib').gzipSync('example')], 'program');
  const row = await engine.inspect(file,file.name);
  assert.equal(row.archive.kind,'gzexe');
  const [entry] = await engine.extract(file);
  assert.equal(await entry.file.text(),'example');
});

test('single-file .NET bundle checks the length of each inflated member', async () => {
  const payload = require('node:zlib').deflateRawSync('hello');
  const host = Buffer.alloc(104);
  host.write('MZ');
  host.writeBigUInt64LE(BigInt(host.length + payload.length),64);
  host.write('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae',72,'hex');
  const header = Buffer.alloc(55);
  header.writeUInt32LE(6);
  header.writeUInt32LE(1,8);
  header.write('\x02id',12);
  const entry = Buffer.alloc(25);
  entry.writeBigUInt64LE(104n);
  entry.writeBigUInt64LE(5n,8);
  entry.writeBigUInt64LE(BigInt(payload.length),16);
  const sample = () => new File([host,payload,header,entry,'\x05a.txt'],'app.exe');
  const file = sample();
  assert.equal((await engine.inspect(file,file.name)).archive.kind,'.NET bundle');
  const [item] = await engine.extract(file);
  assert.equal(item.path,'a.txt');
  assert.equal(await item.file.text(),'hello');
  entry.writeBigUInt64LE(7n,8);
  await assert.rejects(engine.extract(sample()), /Size mismatch/);
});

test('a consolidated section verifies only against bytes in its own folder', async () => {
  const file = new Blob(['prefix-correct-suffix']);
  const section = {section:'example', path:'file.bin', size:7, file_offset:7,
    sha256:await engine.sha256(new Blob(['correct']))};
  const report = {path:'run/report.json', doc:{format:'pe',input:{name:'original'},
    recovered_sections:[section],rebuilt_pe:{path:section.path,sha256:await engine.sha256(file)},
    reconstruction_quality:{imports:{complete:false},normal_windows_loading_verified:false}}};
  const rows = new Map([['other/file.bin',await engine.inspect(file,'other/file.bin')]]);
  assert.equal((await engine.assess(report, rows)).matched,0);
  rows.set('run/file.bin',await engine.inspect(file,'run/file.bin'));
  const checked = await engine.assess(report, rows);
  assert.equal(checked.matched,2);
  assert.equal(checked.score,2);
  assert.equal(checked.status,'Partial');
  for (const offset of [-1,0,999]) {
    section.file_offset = offset;
    assert.equal((await engine.assess(report, rows)).status,'Check files');
  }
  section.path = '../other/file.bin';
  assert.equal((await engine.assess(report,rows)).checks[1].state,'Invalid path');
});

test('duplicates keep paths, session stores only one copy of each document', async () => {
  const source = new Blob([JSON.stringify({mode:'offline-simulated',events:[
    {headers:'private',payloads:[{captured_bytes:7,text_utf8:'private',truncated:true}]}]})]);
  const rows = new Map();
  for (const p of ['a.json','b.json']) rows.set(p,await engine.inspect(source,p));
  const snapshot = JSON.parse(JSON.stringify(engine.session(rows,[],{},null,'test')));
  assert.equal(Object.keys(snapshot.documents).length,1);
  const archived = engine.restore(snapshot);
  assert.equal(archived.size,2);
  assert.equal(engine.group([...archived.values()]).length,1);
  assert.equal(archived.get('a.json').file,undefined);
  assert.deepEqual(engine.logSummary([archived.get('a.json')]),
    {logs:1,events:1,dropped:0,capturedBytes:7,truncated:1});
});

test('comparison counts differing bytes across block boundaries and extra trailing bytes',async () => {
  const a = new Uint8Array(1048577), b = new Uint8Array(1048580);
  b[1048575] = b[1048576] = 1;
  const result = await engine.compare(new Blob([a]),new Blob([b]));
  assert.equal(result.different,2);
  assert.equal(result.extra,3);
  assert.equal(result.first_difference,1048575);
  assert.equal(result.last_difference,1048579);
  assert.equal(result.identical,false);
});

test('CLI manifests survive review export and older review snapshots still open', async () => {
  const doc = {schema:'peelback-session/1',mode:'single',inputs:[{name:'a',sha256:'a'.repeat(64)}]};
  const file = new File([JSON.stringify(doc)],'session.json');
  const row = await engine.inspect(file,file.name);
  const snapshot = engine.session(new Map([[file.name,row]]),[],{},null,'test');
  assert.deepEqual(engine.restore(snapshot).get(file.name).doc,doc);
  assert.ok(engine.isSession({schema:'unpacker-review/1'}));
});

test('malformed JSON is isolated to its file',async () => {
  const row = await engine.inspect(new Blob(['{']),'invalid.json');
  assert.ok(row.error);
  assert.ok(row.sha256);
  assert.throws(() => engine.restore({schema:'unpacker-review/1',files:[{}],documents:{}}));
});

test('ZIP members use Store and Deflate, with CRC checks on both', async () => {
  // Python zipfile fixture containing nested/hello.txt and other.txt.
  const zip = Buffer.from('UEsDBBQAAAAIAIcMkF2FEUoNDQAAAAsAAAAQAAAAbmVzdGVkL2hlbGxvLnR4dMtIzcnJVyjPL8pJAQBQSwMEFAAAAAAAhwyQXc9iIBkFAAAABQAAAAkAAABvdGhlci50eHRwbGFpblBLAQIUAxQAAAAIAIcMkF2FEUoNDQAAAAsAAAAQAAAAAAAAAAAAAACAAQAAAABuZXN0ZWQvaGVsbG8udHh0UEsBAhQDFAAAAAAAhwyQXc9iIBkFAAAABQAAAAkAAAAAAAAAAAAAAIABOwAAAG90aGVyLnR4dFBLBQYAAAAAAgACAHUAAABnAAAAAAA=', 'base64');
  const entries = await engine.extract(new File([zip],'files.zip'));
  assert.deepEqual(entries.map(e => e.path), ['nested/hello.txt','other.txt']);
  assert.equal(await entries[0].file.text(), 'hello world');
  assert.equal(await entries[1].file.text(), 'plain');
  zip[zip.indexOf('plain')] ^= 1;
  await assert.rejects(engine.extract(new File([zip],'bad.zip')), /CRC mismatch/);
});
