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
  const gap = {path:report.path,doc:{...report.doc,sections_without_file_data:[{}]}};
  assert.ok((await engine.assess(gap,rows)).limitations.includes('1 section still lacks data'));
  for (const offset of [-1,0,999]) {
    section.file_offset = offset;
    assert.equal((await engine.assess(report, rows)).status,'Check files');
  }
  section.path = '../other/file.bin';
  assert.equal((await engine.assess(report,rows)).checks[1].state,'Invalid path');
});

test('a verified section map cannot stand in for a missing section', async () => {
  const file = new Blob(['data']);
  const doc = {recovered_sections:[{retained:false}],section_map:{path:'map',sha256:await engine.sha256(file)}};
  const rows = new Map([['map',await engine.inspect(file,'map')]]);
  assert.equal((await engine.assess({doc,path:'report.json'},rows)).score,0);
});

test('the final program type takes precedence over its storage name', () => {
  const doc = {format:'pe',final_result:{path:'stage.dat',dll:true}};
  const item = {checks:[{kind:'Innermost program',path:'stage.dat',state:'Match'}]};
  assert.equal(engine.describeResult(doc,item).extension,'.dll');
});

test('an analyzed program whose rebuild exceeded the limit is identified accurately', () => {
  const path = 'layers/inner.exe';
  const reason = 'The unpacked program did not fit in the output limit';
  const doc = {format:'zip',final_result:{layer:1,path,status:'extracted',reason},layers:[
    {id:0,parent:null},{id:1,parent:0,path,status:'extracted',reason}]};
  const item = {checks:[{kind:'Innermost program',path,state:'Match'}]};
  const shown = engine.describeResult(doc,item);
  assert.match(shown.messages.join(' '),/unpacked.*output limit/);
  assert.equal(shown.saveLabel,'Save inner program');
  assert.notEqual(engine.layerRows(doc,item.checks)[0].state,'Saved, not analyzed');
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

test('a file from inside a sample never counts as a document of Peelback', () => {
  const report = extra => ({format:'pe',input:{name:'a'},...extra});
  const log = {mode:'offline-simulated',events:[]};
  const kept = (files,extracted) => {
    const rows = new Map(Object.entries(files).map(([path,doc]) => [path,{path,doc,extracted}]));
    return [...engine.dropForeign(rows).values()].filter(row => row.doc).map(row => row.path);
  };
  const output = {
    'report.json':report({network:{path:'backends/unicorn/network.json'},layers:[{pe_report:'pe/0001/report.json'},
      {pe_report:'layers/0002-b.json'},{pe_report:'../../out2/x.json'},{pe_report:5}]}),
    'integrity.json':report(),'session.json':{schema:'peelback-session/1',inputs:[]},'backends/unicorn/network.json':log,
    'pe/0001/report.json':report({network:{path:'network.json'}}),'pe/0001/network.json':log};
  const foreign = {'layers/0002-b.json':report(),'wrappers/asar/report.json':report(),'wrappers/asar/network.json':log,
    'wrappers/asar/app/report.json':report({layers:[{pe_report:'c/report.json'}]}),'wrappers/asar/app/c/report.json':report(),
    'pe/0001/layers/session.json':{schema:'peelback-session/1',inputs:[]},'pe/0009/report.json':report()};
  const at = (folder,files) => Object.fromEntries(Object.entries(files).map(([path,doc]) => [folder + path,doc]));
  for (const folder of ['','a.exe.unpacked/','runs/one/']) {
    for (const extracted of [false,true]) {
      assert.deepEqual(kept(at(folder,{...foreign,...output}),extracted),Object.keys(at(folder,output)));
    }
  }
  // Reports that the user adds next to each other, and a folder that was unpacked at once.
  const many = {'report.json':report(),'older.json':report(),...at('two/',output),'two-2/report.json':report()};
  assert.deepEqual(kept({...many,...at('two/',foreign)}),Object.keys(many));
  const batch = {'out/report.json':report({format:'batch',items:[{report:'items/0000-a/report.json'}]}),'out/items/0000-a/report.json':report()};
  assert.deepEqual(kept({...batch,'out/items/0000-a/layers/x.json':report(),'out/items/0001-b/report.json':report()}),Object.keys(batch));
  assert.deepEqual(kept({'x/a.json':report(),'network.json':log}),['x/a.json','network.json']);
  assert.deepEqual(kept({'x.zip.contents/a.json':report()},true),[]);
  assert.ok(!engine.isReport({format:'x',input:'y'}));
});

test('a file from a result that was unpacked from the page keeps its own result', () => {
  const report = extra => ({format:'pe',input:{name:'a'},...extra});
  const nested = 'a.exe.unpacked/layers/0001-b.exe.unpacked/';
  const docs = {'a.exe.unpacked/report.json':report(),[nested + 'report.json']:report({layers:[{pe_report:'pe/0001/report.json'}]}),
    [nested + 'pe/0001/report.json']:report(),[nested + 'layers/x/report.json']:report(),
    'a.exe.unpacked/layers/0002-c.exe.unpacked/report.json':report()};
  const digits = [...'12345'];
  const rows = () => new Map(Object.entries(docs).map(([path,doc],i) => [path,
    {path,doc,size:1,sha256:digits[i].repeat(64),extracted:true,output:[0,1].includes(i)}]));
  const kept = map => [...map.values()].filter(row => row.doc).map(row => row.path);
  const wanted = Object.keys(docs).slice(0,3);
  assert.deepEqual(kept(engine.dropForeign(rows())),wanted);
  const saved = () => JSON.parse(JSON.stringify(engine.session(engine.dropForeign(rows()),[],{},null,'test')));
  assert.deepEqual(kept(engine.restore(saved())),wanted);
  assert.deepEqual(kept(engine.restore(JSON.parse(JSON.stringify(engine.session(engine.restore(saved()),[],{},null,'test'))))),wanted);
  const older = saved();
  for (const file of older.files) delete file.output;
  assert.deepEqual(kept(engine.restore(older)),wanted);
});

test('the outermost report comes first and text is known by its bytes', () => {
  const doc = {format:'pe',input:{}};
  const rows = new Map(['out/pe/0001/report.json','out/integrity.json','out/a.bin','out/report.json'].map(path =>
    [path,{path,doc:path.endsWith('.json') ? doc : undefined}]));
  assert.deepEqual(engine.reports(rows).map(row => row.path),['out/integrity.json','out/report.json','out/pe/0001/report.json']);
  const bytes = text => new TextEncoder().encode(text);
  for (const text of ['using System;\r\n','; ModuleID = \'x\'\n','é'.repeat(9),'']) assert.ok(engine.isText(bytes(text)));
  assert.ok(engine.isText(bytes('é').subarray(0,1)));
  assert.ok(engine.isText(Uint8Array.of(255,254,65,0)));
  assert.ok(engine.isText(Uint8Array.of(254,255,0,65)));
  for (const data of [Uint8Array.of(77,90,144,0),Uint8Array.of(233,65),bytes('a\0')]) assert.ok(!engine.isText(data));
});

test('a Windows program is known by its bytes', async () => {
  const bytes = new Uint8Array(72);
  bytes.set([77,90]);
  bytes[60] = 68;
  assert.equal((await engine.inspect(new Blob([bytes]),'decoded.bin')).program,false);
  bytes.set([80,69],68);
  assert.equal((await engine.inspect(new Blob([bytes]),'decoded.bin')).program,true);
  for (const cut of [bytes.slice(0,70),bytes.slice(0,63),bytes.slice(1),new Uint8Array(0)]) {
    assert.equal((await engine.inspect(new Blob([cut]),'decoded.bin')).program,false);
  }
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

test('a matching rebuild and a Windows loading test are separate results', () => {
  const doc = {format:'pe', rebuilt_pe:{path:'image.exe'}};
  const item = {checks:[{path:'image.exe',kind:'Rebuilt file',state:'Match'}]};
  const result = engine.describeResult(doc,item);
  assert.equal(result.heading,'Program unpacked');
  assert.equal(result.verifiedPath,'image.exe');
  assert.match(result.messages.join(' '),/Windows is still unknown/);
  assert.match(result.messages[0],/unpacked this file and saved a copy/);
  doc.reconstruction_quality = {normal_windows_loading_verified:true};
  doc.sections_without_file_data = [{section:'missing'}];
  const partial = engine.describeResult(doc,item);
  assert.equal(partial.heading,'Incomplete rebuild');
  assert.match(partial.messages.join(' '),/recover 1 section\./);
  assert.doesNotMatch(partial.messages.join(' '),/unknown/);
  for (const state of ['Missing','Hash mismatch']) {
    item.checks[0].state = state;
    assert.equal(engine.describeResult(doc,item).verifiedPath,null);
    assert.match(engine.describeResult(doc,item).heading,/Could not verify/);
  }
  assert.equal(engine.describeResult(doc,{}).heading,'Saved report');
});

test('only a matching whole output can be saved directly from Results', () => {
  const doc = {format:'gzexe',extraction:{path:'one'},layers:[{path:'one'},{path:'one'},{path:'two',retained:false}]};
  const check = {path:'one',kind:'layers',state:'Match'};
  const item = {checks:[check]};
  assert.equal(engine.describeResult(doc,item).heading,'Peelback extracted one file');
  const twice = {format:'zip',layers:[{id:0,parent:null},{id:1,parent:0,path:'one',status:'inspected'},
    {id:2,parent:0,path:'one',status:'duplicate',duplicate_of:1}]};
  assert.equal(engine.describeResult(twice,item).heading,'Peelback extracted 2 files');
  assert.equal(engine.describeResult(doc,item).verifiedPath,'one');
  assert.equal(engine.describeResult(doc,{checks:[{...check,range:[0,3]}]}).verifiedPath,null);
  assert.equal(engine.describeResult({...doc,status:'blocked'},item).verifiedPath,null);
  assert.equal(engine.describeResult({status:'failed',error:'stop'},item).heading,'Unpacking stopped');
  assert.equal(engine.describeResult({status:'unsupported'},item).heading,'No files extracted');
});

test('a program that only lay in an archive is not called unpacked', () => {
  const doc = {format:'zip',final_result:{layer:2,path:'c.exe',status:'inspected'},layers:[
    {id:0,parent:null,format:'zip'},{id:1,parent:0,format:'gzip',depth:1},{id:2,parent:1,format:'pe',executable:true,status:'inspected',depth:2}]};
  const item = {checks:[{kind:'Innermost program',path:'c.exe',state:'Match'}]};
  const said = () => { const {heading,saveLabel} = engine.describeResult(doc,item); return [heading,saveLabel]; };
  assert.deepEqual(said(),['Program extracted','Save inner program']);
  doc.layers[1].format = 'pe';
  assert.deepEqual(said(),['Inner program found','Save inner program']);
  doc.layers[1].status = 'payload-extracted';
  assert.deepEqual(said(),['Program unpacked','Save unpacked program']);
  delete doc.layers[1].status;
  doc.layers[2].origin = 'unpacked executable, opened again';
  assert.deepEqual(said(),['Program unpacked','Save unpacked program']);
  delete doc.layers[2].origin;
  doc.layers[1].format = 'zip';
  doc.layers[2].unpacked = true;
  assert.deepEqual(said(),['Program unpacked','Save unpacked program']);
  delete doc.layers[2].unpacked;
  doc.layers[1].format = 'upx';
  assert.deepEqual(said(),['Program unpacked','Save unpacked program']);
});

test('a damaged program and an unknown entry point are named', () => {
  const damaged = engine.describeResult({format:'pe',status:'invalid',error:'Truncated or invalid section data'},{checks:[]});
  assert.equal(damaged.heading,'Damaged executable');
  assert.match(damaged.messages[0],/Truncated or invalid section data\.$/);
  const doc = {format:'pe',status:'sections-recovered',rebuilt_pe:{path:'images/rebuilt.exe',entry_unknown:true}};
  const item = {checks:[{kind:'Rebuilt file',path:'images/rebuilt.exe',state:'Match'}]};
  assert.equal(engine.describeResult(doc,item).heading,'Sections recovered');
  assert.match(engine.describeResult(doc,item).messages.join(' '),/still begins in the code of the packer/);
  delete doc.rebuilt_pe.entry_unknown;
  assert.equal(engine.describeResult(doc,item).heading,'Program unpacked');
});

test('hex previews retain absolute offsets and replace nonprinting characters', () => {
  const bytes = Uint8Array.of(77,90,0,255,60,62,65,127,66);
  const lines = engine.hexLines(bytes,4096).split('\n');
  assert.match(lines[0],/^00001000  4d 5a 00 ff 3c 3e 41 7f  MZ\.\.<>A\.$/);
  assert.match(lines[1],/^00001008  42 +B$/);
  assert.equal(engine.hexLines(bytes,0,4).split('\n')[1],'00000004  3c 3e 41 7f  <>A.');
  assert.equal(engine.hexLines(new Uint8Array()),'');
});

test('partial runs offer only verified files and distinguish maps, memory and executable output', async () => {
  const file = new Blob(['section data']);
  const path = 'images/sections.bin';
  const map = {path,sha256:await engine.sha256(file),ranges:[{section:'.data'}]};
  const doc = {format:'pe',input:{},status:'partial',sections_without_file_data:[{section:'.text'}]};
  const report = {doc,path:'run/report.json'};
  const rows = new Map();
  const describe = async () => engine.describeResult(doc,await engine.assess(report,rows));
  assert.equal((await describe()).verifiedPath,null);
  doc.section_map = map;
  assert.equal((await describe()).verifiedPath,null);
  rows.set('run/'+path,await engine.inspect(file,path));
  const result = await describe();
  assert.equal(result.verifiedPath,path);
  assert.equal(result.saveLabel,'Save section map');
  assert.match(result.messages.join(' '),/\.text section/);
  assert.match(result.messages.join(' '),/zeros/);
  rows.set('run/'+path,await engine.inspect(new Blob(['changed']),path));
  assert.equal((await describe()).verifiedPath,null);
  rows.set('run/'+path,await engine.inspect(file,path));
  delete doc.section_map;
  doc.analysis_image = map;
  assert.equal((await describe()).saveLabel,'Save memory image');
  doc.rebuilt_pe = {path:'rebuilt.exe',sha256:map.sha256};
  assert.equal((await describe()).saveLabel,'Save memory image');
  rows.set('run/rebuilt.exe',await engine.inspect(file,'rebuilt.exe'));
  assert.equal((await describe()).saveLabel,'Save partial executable');
  assert.equal((await describe()).verifiedPath,'rebuilt.exe');
});

test('nested layers lead to the innermost program and list every step', async () => {
  const file = new Blob(['inner program']);
  const sha256 = await engine.sha256(file);
  const inner = {path:'pe/0002/images/rebuilt.exe',size:file.size,sha256};
  const doc = {format:'pe',input:{name:'a.exe'},status:'payload-extracted',final_result:{layer:2,...inner},layers:[
    {id:0,parent:null,depth:0,name:'a.exe',status:'payload-extracted'},
    {id:1,parent:0,depth:1,name:'b.exe',status:'payload-extracted',size:4,origin:'written to a.exe'},
    {id:2,parent:1,depth:2,name:'c.exe',status:'sections-recovered',size:5,result:inner,pe_report:'pe/0002/report.json'},
    {id:3,parent:2,depth:3,name:'d.bin',status:'duplicate',path:'../escape'}]};
  const rows = new Map([['run/'+inner.path,await engine.inspect(file,inner.path)]]);
  const describe = async () => engine.describeResult(doc,await engine.assess({doc,path:'run/report.json'},rows));
  const result = await describe();
  assert.equal(result.heading,'Program unpacked');
  assert.equal(result.verifiedPath,inner.path);
  assert.match(result.messages[0],/2 layers/);
  // A saved report has nothing to check a file against that is added later.
  assert.deepEqual(engine.layerRows(doc).map(s => s.result ?? s.path),[null,null,null]);
  const steps = engine.layerRows(doc,[]);
  assert.deepEqual(steps.map(s => [s.name,s.inside,s.depth]),[['b.exe','a.exe',1],['c.exe','b.exe',2],['d.bin','c.exe',3]]);
  assert.equal(steps[1].result,inner.path);
  assert.equal(steps[2].path,null);
  const found = doc.final_result;
  found.status = 'partial';
  assert.deepEqual([(await describe()).heading,(await describe()).saveLabel],['Incomplete program','Save partial executable']);
  Object.assign(found,{status:'inspected',still_packed:true,uncertain:true});
  assert.equal((await describe()).heading,'Program possibly still packed');
  assert.match((await describe()).messages[1],/more than one program/);
  doc.final_result = {layer:2,...inner,status:'extracted'};
  assert.deepEqual([(await describe()).heading,(await describe()).saveLabel],['Inner program not analyzed','Save inner program']);
  rows.clear();
  assert.equal((await describe()).verifiedPath,null);
  delete doc.final_result;
  doc.layers = [];
  assert.equal((await describe()).heading,'Payload extracted');
  assert.deepEqual(engine.layerRows({layers:'bad'}),[]);
});

test('files that failed their check are not offered as layers', () => {
  const doc = {layers:[{parent:null,name:'a.exe'},{parent:0,name:'b.exe',status:'inspected',path:'layers/b.exe',result:{path:'c.exe'}}]};
  const row = state => engine.layerRows(doc,[{path:'layers/b.exe',state:'Match'},{path:'c.exe',state}])[0];
  assert.deepEqual([row('Match').path,row('Match').result,row('Match').state],['layers/b.exe','c.exe','No packing found']);
  assert.deepEqual([row('Hash mismatch').path,row('Hash mismatch').result],['layers/b.exe',null]);
  assert.equal(row('Missing').state,'Could not verify the file');
  const older = state => engine.layerRows({layers:[{parent:null},{parent:0,name:'b.exe',pe_report:'pe/report.json'}]},
    [{path:'pe/report.json',state}])[0].report;
  assert.deepEqual([older('Input only'),older('Check input')],['pe/report.json',null]);
});

test('signs of packing that remain are named', () => {
  const doc = {format:'pe',status:'inspected'};
  assert.equal(engine.describeResult(doc,{checks:[]}).heading,'No packing found');
  Object.assign(doc,{still_packed:true,packing_signs:{reasons:['Entry point is outside the first section']}});
  const {heading, messages} = engine.describeResult(doc,{checks:[]});
  assert.equal(heading,'Possibly still packed');
  assert.match(messages[0],/Entry point is outside the first section\./);
});

test('a program that is only stored inside is reported without calling the file a loader', () => {
  const layer = {parent:0,executable:true,status:'inspected'};
  const doc = {format:'pe',status:'inspected',layers:[{id:0,parent:null},{id:1,...layer}]};
  const describe = () => engine.describeResult(doc,{checks:[]});
  assert.equal(describe().heading,'Program found inside');
  doc.layers.push({id:2,...layer});
  assert.match(describe().messages[0],/2 other programs/);
  doc.layers = [doc.layers[0],{id:1,parent:0,format:'gzip',status:'decoded'},{...layer,id:2,parent:1},{...layer,id:3,parent:2}];
  assert.match(describe().messages[0],/another program/);
  doc.layers = [doc.layers[0],doc.layers[1],{id:2,parent:1,path:'layers/readme.txt'}];
  assert.match(describe().messages[0],/one file/);
  doc.layers = [];
  doc.wrappers = {pyinstaller:{items:[{},{}]},overlay:{size:9}};
  assert.equal(describe().heading,'Files found inside');
});

test('a program counts as started only when it was seen to start', () => {
  const doc = {format:'pe',status:'payload-extracted',final_result:{layer:1,path:'layers/b.exe',status:'inspected'}};
  const say = run => {
    doc.layers = [{id:0,parent:null},{id:1,parent:0,depth:1,executable:true,run}];
    return engine.describeResult(doc,{checks:[{kind:'Innermost program',path:'layers/b.exe',state:'Match'}]}).messages[0];
  };
  assert.match(say('started'),/the program it starts/);
  assert.match(say('released'),/did not see the loader start it/);
  Object.assign(doc.final_result,{uncertain:true,uncertain_layer:0});
  assert.equal(say('started'),'This file is a loader.');
  doc.final_result.uncertain_run = 'started';
  const all = () => engine.describeResult(doc,{checks:[{kind:'Innermost program',path:'layers/b.exe',state:'Match'}]}).messages[1];
  assert.match(all(),/starts more than one program/);
  delete doc.final_result.uncertain_run;
  assert.match(all(),/nothing shows which one it runs/);
  delete doc.final_result;
  Object.assign(doc,{status:'inspected',layers:[{id:0,parent:null},{id:1,parent:0,run:'released',path:'layers/a.ini'}]});
  assert.match(engine.describeResult(doc,{checks:[]}).messages.join(' '),/wrote one file and did not start it\./);
});

test('a clean result says how the file was checked', () => {
  const say = extra => engine.describeResult({format:'pe',status:'inspected',...extra},{checks:[]}).messages.join(' ');
  const ran = (status,more={arch:'x64'}) => say({backends:[{backend:'unicorn',status,...more}]});
  assert.match(ran('no-results'),/saw it unpack nothing/);
  assert.match(ran('no-results',{reason:'Image too large'}),/could not run this file in its emulator: Image too large\./);
  assert.match(ran('completed'),/also ran the program in its emulator and found no further program/);
  assert.match(say({image:{cli_rva:8192}}),/does not run \.NET code/);
  assert.match(say({}),/did not emulate/);
});

test('a run that did not finish says so', () => {
  const say = (run,extra) => engine.describeResult({format:'pe',status:'inspected',...extra,
    backends:[{backend:'unicorn',status:'no-results',arch:'x64',...run}]},{checks:[]}).messages.join(' ');
  for (const packed of [{},{still_packed:true}]) {
    assert.match(say({ended:'time'},packed),/still running at the time limit/);
    assert.match(say({ended:'crash'},packed),/crashed there/);
    assert.match(say({ended:'waiting'},packed),/waiting for input/);
    assert.match(say({ended:'exit',exit_code:3},packed),/exit code 3,/);
    assert.match(say({ended:'exit',exit_code:0xC0000005},packed),/exit code 0xC0000005,/);
    assert.doesNotMatch(say({ended:'exit'},packed),/exit code/);
    assert.match(say({exports_run:6,exports_total:40},packed),/6 of the 40 functions/);
    assert.match(say({exports_run:6},packed),/called 6 exported functions/);
  }
});

test('a nested result that still begins in the packer is not called unpacked', () => {
  const result = {path:'pe/0001/rebuilt.exe',entry_unknown:true};
  const doc = {format:'zip',final_result:{...result,layer:1,status:'sections-recovered'},
    layers:[{id:0,parent:null},{id:1,parent:0,depth:1,status:'sections-recovered',result}]};
  const said = engine.describeResult(doc,{checks:[{kind:'Innermost program',path:result.path,state:'Match'}]});
  assert.deepEqual([said.heading,said.saveLabel],['Sections recovered','Save rebuilt file']);
  const [row] = engine.layerRows(doc);
  assert.deepEqual([row.state,row.resultLabel],['Sections recovered','Save rebuilt file']);
});

test('a reached nesting limit says there is more inside', () => {
  const doc = {format:'zip',final_result:{layer:1,path:'layers/a.exe',status:'payload-extracted',depth_limit:true},
    layers:[{id:0,parent:null},{id:1,parent:0,depth:6,status:'payload-extracted',depth_limit:true}]};
  const said = engine.describeResult(doc,{checks:[{kind:'Innermost program',path:'layers/a.exe',state:'Match'}]});
  assert.deepEqual([said.heading,said.saveLabel],['Nesting limit reached','Save inner program']);
  assert.match(said.messages.join(' '),/more inside this one\. Save it and unpack it on its own\./);
  assert.equal(engine.layerRows(doc)[0].state,'More inside, nesting limit reached');
  delete doc.final_result;
  assert.match(engine.describeResult(doc,{checks:[]}).messages.join(' '),/nesting limit/);
});

test('a program that was not emulated for lack of time is not called incomplete', () => {
  const doc = {format:'zip',final_result:{layer:1,path:'layers/a.exe',status:'partial',not_emulated:true},
    layers:[{id:0,parent:null},{id:1,parent:0,depth:1,status:'partial',not_emulated:true}]};
  const said = engine.describeResult(doc,{checks:[{kind:'Innermost program',path:'layers/a.exe',state:'Match'}]});
  assert.deepEqual([said.heading,said.saveLabel],['Time limit reached','Save inner program']);
  assert.equal(engine.layerRows(doc)[0].state,'Not run, time limit reached');
});

test('a run that an emulator error ended is not reported as clean or complete', async () => {
  const backends = [{backend:'unicorn',status:'failed',error:"KeyError: 'whole'",emulator_error:"KeyError: 'whole'",
    behavior:{files_written:[{path:'C:\\a.exe'}]}}];
  const doc = {format:'pe',status:'inspected',backends,actions:[{what:'Wrote a file',detail:'C:\\a.exe'}]};
  const say = () => engine.describeResult(doc,{checks:[]});
  assert.equal(say().heading,'Check not finished');
  assert.match(say().messages.join(' '),/could not be finished.*What the program did before that is listed below/);
  doc.layers = [{id:0,parent:null},{id:1,parent:0,run:'released',path:'layers/a.exe'}];
  assert.match(say().messages.join(' '),/stopped early with an error, so more may be hidden/);
  delete doc.backends;
  const outer = {format:'zip',layers:[{id:0,parent:null},{id:1,parent:0,name:'in.exe',status:'inspected',pe_report:'pe/1/report.json'}]};
  const rows = new Map([['run/pe/1/report.json',{doc:{format:'pe',input:{},backends,warnings:['cut short']}}]]);
  const item = await engine.assess({doc:outer,path:'run/report.json'},rows);
  assert.deepEqual(item.warnings,['in.exe: cut short']);
  assert.equal(engine.layerRows(outer,[],item.stopped)[0].state,'Check not finished');
  assert.match(engine.describeResult(outer,item).messages.join(' '),/stopped early/);
});

test('a layer says how it was started', () => {
  const way = {method:'CreateProcessW',path:'C:\\a\\b.exe',command:'"C:\\a\\b.exe" /s',cwd:'C:\\a',run:'started'};
  const lines = (...launches) => engine.layerRows({layers:[{id:0,parent:null},{id:1,parent:0,launches}]})[0].launches;
  assert.deepEqual(lines(way,{...way}),['Started by CreateProcessW: "C:\\a\\b.exe" /s']);
  assert.deepEqual(lines({method:'Scheduled task',path:'C:\\a\\b.exe',run:'scheduled',uncertain:true},{run:'released'},null),
    ['Possibly set to run later by Scheduled task: C:\\a\\b.exe']);
  assert.deepEqual(lines(way,{...way,command:'"C:\\a\\b.exe" /x',run:null,uncertain:true}),
    ['Started by CreateProcessW: "C:\\a\\b.exe" /s','Possibly started by CreateProcessW: "C:\\a\\b.exe" /x']);
  assert.deepEqual(lines({...way,command:'b /s'}),['Started by CreateProcessW: C:\\a\\b.exe with the command line b /s']);
  assert.equal(lines(...[1,2,3,4,5,6].map(n => ({...way,command:String(n)}))).at(-1),'And in 2 more ways, all in the report');
  assert.deepEqual(engine.layerRows({layers:[{id:0,parent:null},{id:1,parent:0,launches:'x'}]})[0].launches,[]);
});

test('a program that is only set to run later is not called started', () => {
  const doc = {format:'pe',status:'payload-extracted',final_result:{layer:1,path:'layers/b.exe',status:'inspected'},
    layers:[{id:0,parent:null},{id:1,parent:0,depth:1,executable:true,run:'scheduled'}]};
  const say = () => engine.describeResult(doc,{checks:[{kind:'Innermost program',path:'layers/b.exe',state:'Match'}]}).messages.join(' ');
  assert.match(say(),/set to run later\. Peelback did not see it run\./);
  assert.doesNotMatch(say(),/starts/);
  assert.equal(engine.layerRows(doc)[0].origin,'set to run later');
  Object.assign(doc.layers[1],{run:'released',launch_uncertain:true});
  assert.match(say(),/may start this program, but Peelback could not tell whether it does/);
  assert.match(say(),/Whether it runs on Windows is still unknown/);
  doc.final_result.dll = true;
  assert.match(say(),/It is a DLL, so it runs inside another program/);
  assert.doesNotMatch(say(),/Whether it runs/);
  delete doc.final_result.dll;
  assert.doesNotMatch(say(),/did not see/);
  assert.equal(engine.layerRows(doc)[0].origin,'may be started by the loader');
  doc.layers[1] = {id:1,parent:0,depth:1,executable:true,run:'scheduled'};
  Object.assign(doc.final_result,{uncertain:true,uncertain_layer:0,uncertain_run:'scheduled'});
  assert.match(say(),/The loader sets more than one program to run later/);
  // Two programs started further out, and the one on offer is only scheduled.
  doc.layers = [{id:0,parent:null},{id:1,parent:0,name:'a.exe',executable:true,run:'started'},
    {id:2,parent:1,executable:true,run:'scheduled'},{id:3,parent:0,executable:true,run:'started'}];
  Object.assign(doc.final_result,{layer:2,uncertain_run:'started'});
  assert.match(say(),/The loader starts more than one program\..* set to run later\. Peelback did not see it run\./);
  assert.doesNotMatch(say(),/more than one program to run later/);
  doc.final_result.uncertain_layer = 1;
  assert.match(say(),/a\.exe starts more than one program/);
  delete doc.final_result.uncertain_layer;
  assert.match(say(),/more than one program to choose from.* set to run later\./);
  doc.layers = [doc.layers[0],{id:1,parent:0,depth:1,executable:true,run:'scheduled'}];
  delete doc.final_result;
  doc.status = 'inspected';
  assert.match(engine.describeResult(doc,{checks:[]}).messages.join(' '),/It sets one to run later\./);
});

test('a reservation about the final result is shown with it', () => {
  const final_result_note = 'The program with the strongest evidence was not kept.';
  const doc = {format:'pe',final_result:{layer:1,path:'b.exe',status:'inspected'},final_result_note,
    layers:[{id:0,parent:null},{id:1,parent:0,depth:1,executable:true}]};
  assert.ok(engine.describeResult(doc,{checks:[{kind:'Innermost program',path:'b.exe',state:'Match'}]}).messages.includes(final_result_note));
  assert.ok(engine.describeResult({format:'pe',final_result_note},{checks:[]}).messages.includes(final_result_note));
  assert.deepEqual(engine.describeResult({format:'pe',resources:{left_out:['Too many.',5]}},{checks:[]}).messages.slice(-1),['Too many.']);
  assert.deepEqual(engine.references({network:{path:'network.json',retained:false}}),[]);
});

test('the report of the innermost program describes it, and every program keeps its own actions', async () => {
  const started = {what:'Started a program',detail:'svc.exe'};
  const outer = {format:'pe',input:{name:'loader.exe',size:10},actions:[started,{what:'Started a program',detail:'b.exe'},null,{what:1}],
    contents:[{kind:'Data',size:8},{kind:'Program code',size:0},{kind:3,size:4}],final_result:{layer:1},
    layers:[{id:0,parent:null},{id:1,parent:0,pe_report:'pe/0001/report.json'},{id:2,parent:1,pe_report:'pe/0002/report.json'},
      {id:3,parent:0,pe_report:'pe/0003/report.json'}]};
  const inner = {format:'pe',input:{name:'rebuilt.exe',size:20},actions:[started],contents:[{kind:'Program code',size:20}]};
  const quiet = {format:'pe',input:{name:'quiet.dll',size:5}};
  const rows = new Map([['run/report.json',outer],['run/pe/0001/report.json',inner],['run/pe/0002/report.json',structuredClone(inner)],
    ['run/pe/0003/report.json',quiet]].map(([path,doc]) => [path,{path,doc}]));
  const row = rows.get('run/report.json');
  const program = engine.programReport(row,rows);
  assert.equal(program.doc,inner);
  assert.deepEqual(engine.actionLists(row,rows),[{name:'loader.exe',groups:[['Started a program',['svc.exe','b.exe']]]},
    {name:'rebuilt.exe',groups:[['Started a program',['svc.exe']]]}]);
  assert.deepEqual(engine.makeup(row,program),[{label:'File as given',size:10,total:8,kinds:[{kind:'Data',size:8}]},
    {label:'Program inside',size:20,total:20,kinds:[{kind:'Program code',size:20}]}]);
  // A report that changed after the run says nothing about its program.
  outer.layers[1].pe_report_sha256 = 'a';
  for (const [digest,used,state] of [['a',2,'Match'],['b',1,'Hash mismatch']]) {
    rows.get('run/pe/0001/report.json').sha256 = digest;
    outer.layers.length = 2;
    assert.equal(engine.actionLists(row,rows).length,used);
    assert.deepEqual(engine.programReport(row,rows).doc,used === 2 ? inner : {});
    assert.deepEqual((await engine.assess(row,rows)).checks.filter(check => check.kind === 'Child report').map(check => check.state),[state]);
  }
  // One that did not fit in the output is not here, and the outer program is no stand-in for it.
  for (const [mark,unread] of [[{pe_report_omitted:true},true],[{status:'extracted'},false]]) {
    const left = {path:'run/report.json',doc:{...outer,layers:[outer.layers[0],{id:1,parent:0,...mark}]}};
    assert.deepEqual(engine.programReport(left,rows).doc,{});
    assert.equal(engine.unreadLayers(left,rows),unread);
    left.doc.final_result = {layer:1,analysis_layer:0};
    assert.equal(engine.programReport(left,rows),left);
  }
  inner.rebuilt_pe = {size:30,contents:[{kind:'Data',size:30}]};
  assert.deepEqual(engine.makeup(row,program).map(file => [file.label,file.size]),[['File as given',10],['Unpacked program',30]]);
  for (const bad of [{},{layers:'bad',actions:'bad',contents:7,final_result:{layer:9}}]) {
    const broken = {path:'report.json',doc:{format:'pe',...bad}};
    assert.equal(engine.programReport(broken,new Map()),broken);
    assert.deepEqual(engine.actionLists(broken,new Map()),[]);
    assert.deepEqual(engine.makeup(broken,broken),[]);
  }
});

test('an archive with two packed programs keeps them apart', () => {
  const layer = (id,parent,name,status) => ({id,parent,name,status,depth:parent ? 2 : 1,executable:true,format:'pe',
    path:'layers/' + id,pe_report:'pe/' + id + '/report.json'});
  const doc = {format:'zip',status:'decoded',input:{name:'both.zip'},layers:[{id:0,parent:null,name:'both.zip'},
    layer(1,0,'a.exe','sections-recovered'),layer(2,0,'b.exe','decoded'),layer(3,1,'unpacked.exe','inspected'),layer(4,2,'unpacked.exe','inspected')]};
  const report = {format:'pe',input:{name:'unpacked.exe'},actions:[{what:'Changed the registry',detail:'x'}]};
  const row = {path:'run/report.json',doc};
  const rows = new Map([[row.path,row],...[3,4].map(id => ['run/pe/' + id + '/report.json',{doc:structuredClone(report)}])]);
  assert.deepEqual(engine.actionLists(row,rows).map(item => item.name),['unpacked.exe in a.exe','unpacked.exe in b.exe']);
  assert.deepEqual(engine.layerRows(doc).map(item => [item.name,item.inside]),
    [['a.exe','both.zip'],['unpacked.exe','a.exe'],['b.exe','both.zip'],['unpacked.exe','b.exe']]);
  const {heading,messages} = engine.describeResult(doc,{checks:[]});
  assert.equal(heading,'Peelback extracted 2 files');
  assert.match(messages[0],/^2 programs in it were packed/);
  doc.layers[3].parent = 3;
  assert.equal(engine.layerRows(doc).length,4);
});

test('abilities are sized against the largest area, and basics are only counted', () => {
  const {rows,basics} = engine.abilityRows({capabilities:[{area:'Registry',count:4,abilities:[{can:'read the registry'}],functions:['RegOpenKeyA']},
    {area:'Network',count:1},{area:'Program basics',count:50},{area:'Broken',count:'5'},null]});
  assert.equal(basics,50);
  assert.deepEqual(rows,[{area:'Registry',count:4,share:1,can:['read the registry'],functions:['RegOpenKeyA']},
    {area:'Network',count:1,share:.25,can:[],functions:[]}]);
  assert.deepEqual(engine.abilityRows({capabilities:'bad'}),{rows:[],basics:0});
});

test('files that only document a run are told apart from what was found', () => {
  for (const path of ['a/report.json','a/pe/0001/report.json','a/summary.md','a/backends/unicorn/unpacked.bin','a/sections/x.text','session.json']) {
    assert.ok(engine.workingFile(path),path);
  }
  for (const path of ['a.exe','a/images/rebuilt.exe','a/layers/0001-report.json.exe','a/resources/manifest.xml',
    'a/wrappers/asar/sections/x.js','a/pe/0001/wrappers/pyinstaller/report.json']) {
    assert.ok(!engine.workingFile(path),path);
  }
});

test('a run that the emulator did not finish does not say that nothing was started', () => {
  const backends = [{backend:'unicorn',status:'completed',emulator_error:'KeyError: 1'}];
  const loader = {format:'pe',status:'payload-extracted',backends,final_result:{layer:1,path:'layers/b.exe',status:'inspected'},
    layers:[{id:0,parent:null},{id:1,parent:0,depth:1,executable:true,run:'released'}]};
  const item = {checks:[{kind:'Innermost program',path:'layers/b.exe',state:'Match'}]};
  assert.equal(engine.describeResult(loader,item).messages[0],'This file is a loader. Peelback saved the program inside it.');
  delete loader.final_result;
  loader.status = 'inspected';
  assert.doesNotMatch(engine.describeResult(loader,{checks:[]}).messages.join(' '),/did not see/);
});

test('an inner program that was not rebuilt is not called incomplete', () => {
  const doc = {format:'zip',final_result:{layer:1,path:'layers/a.exe',status:'partial'},
    layers:[{id:0,parent:null},{id:1,parent:0,depth:1,executable:true,status:'partial'}]};
  const item = {checks:[{kind:'Innermost program',path:'layers/a.exe',state:'Match'}]};
  const said = engine.describeResult(doc,item);
  assert.deepEqual([said.heading,said.saveLabel,said.partial],['Inner program not fully analyzed','Save inner program',false]);
  assert.equal(engine.layerRows(doc)[0].state,'Not fully analyzed');
  assert.equal(engine.layerRows(doc,[],[1])[0].state,'Check not finished');
});

test('the sentences about a file with no rebuild agree with the rest of the report', () => {
  const say = extra => engine.describeResult({format:'pe',status:'inspected',...extra},{checks:[]}).messages.join(' ');
  const emulation = {backends:[{backend:'unicorn',status:'completed',copies_itself:true}]};
  const layers = [{id:0,parent:null},{id:1,parent:0,run:'released',path:'layers/a.ini'}];
  assert.match(say(emulation),/only released copies of itself/);
  assert.doesNotMatch(say({...emulation,layers}),/only released copies/);
  assert.doesNotMatch(say({packing_signs:{reasons:['Entry section has high entropy (7.2 bits per byte)']}}),/looks encrypted/);
  const inside = [{id:0,parent:null},{id:1,parent:0,executable:true},{id:2,parent:0,executable:true,duplicate_of:1}];
  assert.match(say({layers:inside,still_packed:true}),/stores another program.*also shows signs of packing/);
  assert.match(say({still_packed:true,loader_signs:['Imports the calls that start code in another process'],
    packing_signs:{reasons:['Entry point is in the last section']}}),/: Entry point is in the last section\./);
});

test('contents behind a password, unread file types and failed batch files are named', async () => {
  const say = doc => engine.describeResult(doc,{checks:[]});
  const locked = say({format:'zip',status:'partial',layers:[{id:0,parent:null,locked:'password'}]});
  assert.deepEqual([locked.heading,locked.messages.length],['Protected by a password',1]);
  assert.match(locked.messages[0],/password\. Peelback did not open them/);
  assert.doesNotMatch(say({format:'zip',warnings:['Skipped ZIP member over output limit: bad password, content is encrypted.txt']}).messages.join(' '),/protected/);
  assert.match(say({format:'zip',status:'partial'}).messages[0],/could not open the contents/);
  const script = say({format:'unknown',status:'unsupported',layers:[{id:0,reason:'No supported format signature'}]});
  assert.equal(script.heading,'File type not supported');
  assert.match(script.messages[0],/nothing in it was checked/);
  const failed = {format:'error',input:{name:'b',sha256:''},status:'failed'};
  const doc = {format:'batch',input:{},items:[{status:'failed',sha256:'',report:'items/1/report.json'}]};
  const item = await engine.assess({doc,path:'report.json'},new Map([['items/1/report.json',{sha256:'x',doc:failed}]]));
  assert.deepEqual(item.checks,[]);
  assert.match(engine.describeResult(doc,item).messages[0],/1 of 1 file could not be unpacked/);
  assert.match(engine.describeResult(doc,{...item,alone:true}).messages[1],/Add the whole output folder/);
  doc.items[0].report_sha256 = 'x';
  for (const [files,state] of [[[['items/1/report.json',{sha256:'x',doc:failed}]],'Match'],
    [[['items/1/report.json',{sha256:'y',doc:failed}]],'Hash mismatch'],[[],'Missing']]) {
    assert.deepEqual((await engine.assess({doc,path:'report.json'},new Map(files))).checks.map(check => check.state),[state]);
  }
});

test('every script language counts as code, and a run over a folder does not', () => {
  for (const format of ['batch','powershell','vbscript','shell']) {
    assert.ok(engine.isCode(format) && engine.isCommands(format));
    const said = engine.describeResult({format,status:'inspected',input:{},about:{kind:'batch file',text:[]},layers:[{id:0,parent:null,format}]},
      {checks:[]});
    assert.equal(said.heading,'No hidden code');
  }
  assert.ok(engine.isCode('java-class') && !engine.isCommands('python'));
  assert.equal(engine.describeResult({format:'batch',input:{},items:[]},{checks:[]}).heading,'Batch results');
});

test('a file goes to the server under a name that it takes', () => {
  for (const [name,sent] of [['a b.exe','a b.exe'],['what?*.exe','what__.exe'],['a\\b/c','a_b_c'],['NUL.txt','_NUL.txt'],['com1','_com1'],
    ['end. .','end'],['..','file'],['\u00e9'.repeat(200) + '.dll','\u00e9'.repeat(118) + '.dll'],['x'.repeat(300),'x'.repeat(240)]]) {
    assert.equal(engine.uploadName(name),sent);
  }
});

test('a report that changed after the run backs no claim', async () => {
  const inner = {format:'pe',input:{name:'b.exe'},rebuilt_pe:{path:'b.exe',size:1,sha256:'b'.repeat(64)},
    reconstruction_quality:{normal_windows_loading_verified:true}};
  const outer = {format:'pe',input:{name:'a.exe'},layers:[{pe_report:'pe/0001/report.json',pe_report_sha256:'a'}]};
  const program = {sha256:'b'.repeat(64),size:1};
  for (const [digest,score,heading] of [['a',2,'Program unpacked'],['c',null,'Report changed after the run']]) {
    const rows = new Map([['x/report.json',{doc:outer}],['x/pe/0001/report.json',{doc:inner,sha256:digest}],['x/pe/0001/b.exe',program]]
      .map(([path,row]) => [path,{path,...row}]));
    const items = engine.distrust([await engine.assess(rows.get('x/report.json'),rows),await engine.assess(rows.get('x/pe/0001/report.json'),rows)]);
    const said = engine.describeResult(inner,items[1]);
    assert.deepEqual([items[1].score,said.heading,said.verifiedPath],[score,heading,score ? 'b.exe' : null]);
    assert.equal(items[0].altered,undefined);
    assert.equal(engine.unreadLayers(rows.get('x/report.json'),rows),digest === 'c');
  }
});

test('a restored report keeps what the saved run found wrong', () => {
  const doc = {format:'zip',input:{},warnings:['own'],layers:[{id:0,parent:null},{id:1,parent:0,name:'b.exe',pe_report:'pe/report.json'}]};
  const inner = {format:'pe',input:{},warnings:['deep'],backends:[{backend:'unicorn',emulator_error:'x'}]};
  const rows = new Map([['report.json',{path:'report.json',doc}],['pe/report.json',{path:'pe/report.json',doc:inner}]]);
  const item = engine.archived(rows.get('report.json'),rows,[{path:'report.json'}]);
  assert.deepEqual([item.stopped,item.warnings,item.altered],[[1],['own','b.exe: deep'],undefined]);
  assert.match(engine.describeResult(doc,item).messages.join(' '),/emulator stopped early/);
  const main = {format:'pe',input:{},emulator_stopped:true,rebuilt_pe:{path:'a.exe',size:1,sha256:'a'}};
  assert.match(engine.describeResult(main,engine.archived({path:'r.json',doc:main},new Map())).messages.join(' '),/emulator stopped early/);
  const altered = engine.archived(rows.get('report.json'),rows,[{path:'report.json',altered:true}]);
  assert.equal(engine.describeResult(doc,altered).heading,'Report changed after the run');
});

test('a partial run still says what was saved', () => {
  const layers = [{id:0,parent:null},{id:1,parent:0,executable:true}];
  const say = extra => engine.describeResult({format:'pe',status:'partial',...extra},{checks:[]});
  assert.equal(say({layers}).heading,'Program found inside');
  assert.match(say({layers}).messages.join(' '),/stores another program.*Not everything could be recovered/);
  assert.equal(say({wrappers:{pyinstaller:{items:[{},{}]}}}).heading,'Files found inside');
  assert.doesNotMatch(say({wrappers:{pyinstaller:{items:[{}]}}}).messages.join(' '),/saved no/);
});

test('an archive that needs a password is not reported as a broken run', () => {
  for (const reason of ['The file content is encrypted, but currently not supported',
    'The archive header is encrypted, but currently not supported']) {
    const locked = engine.describeResult({format:'7z',status:'blocked',layers:[{id:0,parent:null,reason,locked:'unsupported'}],
      final_result_note:'Part of the contents was left out, so the final program may be missing.'},{checks:[]});
    assert.deepEqual([locked.heading,locked.messages.length],['Protected by a password',1]);
    assert.match(locked.messages[0],/^The contents are protected/);
  }
});

test('an archive counts its files, not its levels, and says scripts were not checked', () => {
  const file = (id,parent,name,extra) => ({id,parent,name,path:'layers/' + id,...extra});
  const result = engine.describeResult({format:'gzip',status:'decoded',layers:[{id:0,parent:null,name:'a.tar.gz'},
    file(1,0,'decoded.bin'),file(2,1,'a.exe',{executable:true}),file(3,2,'unpacked.exe',{executable:true}),
    file(4,1,'run.bat',{status:'unsupported'})]},{checks:[]});
  assert.equal(result.heading,'Peelback extracted 2 files');
  assert.match(result.messages.join(' '),/run\.bat was not checked/);
});

test('a full output is said once, and an inner archive that did not open is not partly unpacked', () => {
  const doc = {format:'zip',status:'partial',warnings:['Archive extraction reached the layer-count or output limit.'],
    final_result_note:'Part of the contents was left out, so the final program may be missing.',
    layers:[{id:0,parent:null},{id:1,parent:0,depth:1,name:'inner.zip',status:'partial',path:'layers/1'}]};
  assert.deepEqual(engine.describeResult(doc,{checks:[]}).messages,
    ['Some files or data did not fit. See Warnings for what was left out.','Open Files to see what was saved.']);
  assert.equal(engine.layerRows(doc,[],[])[0].state,'Could not unpack');
  Object.assign(doc,{final_result_note:'Part of the contents was left out, so this may not be the final program.',final_result:{layer:1,path:'layers/1'}});
  assert.ok(engine.describeResult(doc,{checks:[]}).messages.includes(doc.final_result_note));
});

function storedZip(name, extra = Buffer.alloc(0), flags = 0) {
  const local = Buffer.alloc(30), central = Buffer.alloc(46), end = Buffer.alloc(22);
  const crc = require('node:zlib').crc32(Buffer.from('x'));
  local.writeUInt32LE(0x04034b50);
  local.writeUInt16LE(name.length,26);
  central.writeUInt32LE(0x02014b50);
  central.writeUInt16LE(flags,8);
  for (const [buffer, at] of [[local,14],[central,16]]) {
    buffer.writeUInt32LE(crc,at);
    buffer.writeUInt32LE(1,at+4);
    buffer.writeUInt32LE(1,at+8);
  }
  central.writeUInt16LE(name.length,28);
  central.writeUInt16LE(extra.length,30);
  end.writeUInt32LE(0x06054b50);
  end.writeUInt16LE(1,8);
  end.writeUInt16LE(1,10);
  end.writeUInt32LE(46 + name.length + extra.length,12);
  end.writeUInt32LE(31 + name.length,16);
  return new File([local,name,'x',central,name,extra,end],'a.zip');
}

test('ZIP names follow the ZIP rules and no name makes an archive unreadable', async () => {
  const path = async (...args) => (await engine.extract(storedZip(...args)))[0].path;
  const high = Buffer.from(Array.from({length:128},(_,n) => 128 + n));
  const all = await path(high);
  assert.deepEqual([all.length,all.slice(0,7),all.slice(-3)],[128,'ÇüéâäàÅ'.slice(0,6) + 'å','²■\u00a0']);
  assert.equal(await path(Buffer.from([0x82,0x2e,0xe1,0x9b,0xff])),'é.ß¢\u00a0');
  const name = Buffer.from([0x82]), field = Buffer.alloc(9);
  field.writeUInt16LE(0x7075);
  field.writeUInt16LE(7,2);
  field[4] = 1;
  field.writeUInt32LE(require('node:zlib').crc32(name),5);
  assert.equal(await path(name,Buffer.concat([field,Buffer.from('ü')])),'ü');
  assert.equal(await path(Buffer.from('é'),undefined,0x800),'é');
  assert.equal(await path(Buffer.from([0xff,0xfe]),undefined,0x800),'\ufffd\ufffd');
  assert.equal(await path(Buffer.from('..\\C:/x')),'_/C_/x');
  const used = new Set();
  assert.deepEqual(['a.txt','a.txt','/'].map(value => engine.safePath(value,used)),['a.txt','a-2.txt','unnamed']);
});

test('a JSON file that does not parse is still checked by its hash', async () => {
  const file = new Blob(['{ // comment']);
  const doc = {format:'zip',input:{},layers:[{path:'layers/tsconfig.json',size:file.size,sha256:await engine.sha256(file)}]};
  const rows = new Map([['run/layers/tsconfig.json',await engine.inspect(file,'tsconfig.json')]]);
  assert.equal((await engine.assess({doc,path:'run/report.json'},rows)).checks[0].state,'Match');
});

// A run on a script, checked the way the page checks it.
async function scriptRun(doc, files = {'readable.py':'print(1)'}) {
  const rows = new Map();
  for (const [name,content] of Object.entries(files)) rows.set('run/' + name,await engine.inspect(new Blob([content]),'run/' + name));
  const row = {path:'run/report.json',doc:{format:'python',input:{name:'tool.py'},about:{kind:'Python program'},...doc}};
  rows.set(row.path,row);
  const item = await engine.assess(row,rows);
  return {rows,row,item,shown:engine.describeResult(row.doc,item)};
}
const fileAt = async (path, content) => ({path,size:content.length,sha256:await engine.sha256(new Blob([content]))});

test('a script with nothing hidden is described without packer words', async () => {
  const {item,shown} = await scriptRun({status:'inspected'},{});
  assert.equal(shown.heading,'No hidden code');
  assert.match(shown.messages.join(' '),/read this Python program and found no code hidden in it/);
  assert.doesNotMatch(shown.messages.join(' '),/pack/i);
  assert.equal(item.status,'Inspected');
});

test('hidden code is counted, and the readable code is offered only when it matches', async () => {
  const doc = {status:'decoded',code_result:await fileAt('readable.py','print(1)'),layers:[
    {id:0,parent:null,format:'python'},{id:1,parent:0,format:'python',status:'extracted'},
    {id:2,parent:1,format:'python',status:'extracted'},{id:3,parent:2,format:'python',status:'duplicate'}]};
  const {shown,item} = await scriptRun(doc);
  assert.equal(shown.heading,'Hidden code opened');
  assert.match(shown.messages[0],/opened 2 pieces of hidden code/);
  assert.equal(shown.readable,'readable.py');
  assert.equal(item.checks.find(c => c.kind === 'Readable code').state,'Match');
  const changed = await scriptRun(doc,{'readable.py':'print(2)'});
  assert.equal(changed.shown.readable,null);
  assert.match(changed.shown.messages.join(' '),/Some file checks failed/);
  assert.deepEqual(engine.layerRows(doc,item.checks).map(row => row.state),
    ['Read with the code around it','Read with the code around it','Same as an earlier layer']);
  doc.layers.push({id:4,parent:2,depth:3,format:'pe',run:'started'});
  assert.equal(engine.layerRows(doc,item.checks).at(-1).origin,'started by the code');
});

test('code that was not read says why', async () => {
  const stopped = await scriptRun({status:'partial',layers:[{id:0,parent:null,format:'python',reason:'The time limit was reached'}]},{});
  assert.equal(stopped.shown.heading,'Code could not be read');
  assert.equal(stopped.shown.messages[0],'The time limit was reached.');
  const some = await scriptRun({status:'partial',warnings:['tool.py: Some of the code inside was left out'],
    code_result:await fileAt('readable.py','print(1)')});
  assert.equal(some.shown.heading,'Code not fully read');
  assert.equal(some.shown.messages[0],'tool.py: Some of the code inside was left out.');
});

test('a program found inside a script comes with the readable code', async () => {
  const program = await fileAt('rebuilt.exe','MZ');
  const {shown} = await scriptRun({status:'decoded',code_result:await fileAt('readable.py','print(1)'),
    final_result:{layer:1,status:'decoded',...program},layers:[{id:0,parent:null,format:'python'},
      {id:1,parent:0,depth:1,format:'pe',name:'a.exe',run:'started',unpacked:true}]},{'readable.py':'print(1)','rebuilt.exe':'MZ'});
  assert.equal(shown.heading,'Program found inside');
  assert.match(shown.messages[0],/carries a Windows program, and Peelback saved it\. The code starts it\. The program was packed/);
  assert.deepEqual([shown.verifiedPath,shown.saveLabel,shown.readable],['rebuilt.exe','Save unpacked program','readable.py']);
});

test('scripts in an archive have their own words, lists and reports', async () => {
  const doc = {format:'zip',input:{name:'a.zip'},layers:[{id:0,parent:null},
    {id:1,parent:0,depth:1,format:'python',name:'run.py',status:'inspected',pe_report:'scripts/0001/report.json'},
    {id:2,parent:0,depth:1,format:'javascript',name:'a.js',status:'decoded'},
    {id:3,parent:0,depth:1,format:'python',name:'lib.py',status:'extracted',reason:'Part of a library'},
    {id:4,parent:0,depth:1,format:'python',name:'slow.py',status:'partial'}]};
  assert.deepEqual(engine.layerRows(doc).map(row => row.state),
    ['Nothing hidden','Hidden code opened','Saved, not analyzed','Not fully read']);
  const inner = {path:'scripts/0001/report.json',doc:{format:'python',input:{name:'run.py'},
    actions:[{what:'May send data to',detail:'https://example.invalid'}]}};
  const rows = new Map([['run/' + inner.path,{...inner,path:'run/' + inner.path,sha256:'0'.repeat(64)}]]);
  assert.deepEqual(engine.actionLists({path:'run/report.json',doc},rows),
    [{name:'run.py',groups:[['May send data to',['https://example.invalid']]],code:true}]);
  assert.ok(engine.workingFile('run/scripts/0001/readable.py') && engine.workingFile('run/scripts/0001/report.json'));
  assert.ok(!engine.workingFile('run/readable.py'));
});

test('a score is shown only when it is complete', () => {
  const score = {value:72,level:'very-high',text:'It sends data away.',
    reasons:[{points:40,what:'Sends data',detail:'https://example.invalid'}]};
  assert.equal(engine.suspicion({score}).level,'very high');
  assert.equal(engine.suspicion({score:{...score,value:0,level:'unknown',reasons:[]}}).level,'unknown');
  assert.equal(engine.suspicion({score:{...score,value:0,reasons:[],limit:'The program is still packed.'}}).limit,
    'The program is still packed.');
  for (const broken of [undefined,null,'72',{...score,value:101},{...score,value:-1},{...score,value:1.5},{...score,level:'extreme'},
    {...score,level:'toString'},{...score,text:''},{...score,reasons:null},{...score,reasons:[{points:'4',what:'a',detail:''}]},
    {...score,reasons:[{points:4,what:'a'}]},{...score,limit:3}]) assert.equal(engine.suspicion({score:broken}),null);
});
