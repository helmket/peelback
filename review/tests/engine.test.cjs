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

test('a matching rebuild and a Windows loading test are separate results', () => {
  const doc = {format:'pe', rebuilt_pe:{path:'image.exe'}};
  const item = {checks:[{path:'image.exe',kind:'Rebuilt file',state:'Match'}]};
  const result = engine.describeResult(doc,item);
  assert.equal(result.heading,'Executable rebuilt');
  assert.equal(result.verifiedPath,'image.exe');
  assert.match(result.messages.join(' '),/Windows is still unknown/);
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
  assert.equal(engine.describeResult(doc,item).verifiedPath,'one');
  assert.equal(engine.describeResult(doc,{checks:[{...check,range:[0,3]}]}).verifiedPath,null);
  assert.equal(engine.describeResult({...doc,status:'blocked'},item).verifiedPath,null);
  assert.equal(engine.describeResult({status:'failed',error:'stop'},item).heading,'Unpacking stopped');
  assert.equal(engine.describeResult({status:'unsupported'},item).heading,'No files extracted');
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
  assert.equal(engine.describeResult(doc,item).heading,'Executable rebuilt');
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
  const steps = engine.layerRows(doc);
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
  doc.final_result.uncertain = true;
  assert.equal(say('started'),'This file is a loader.');
  const all = () => engine.describeResult(doc,{checks:[{kind:'Innermost program',path:'layers/b.exe',state:'Match'}]}).messages[1];
  assert.match(all(),/starts more than one program/);
  doc.layers[1].run = 'released';
  assert.match(all(),/nothing shows which one it runs/);
  delete doc.final_result;
  Object.assign(doc,{status:'inspected',layers:[{id:0,parent:null},{id:1,parent:0,run:'released',path:'layers/a.ini'}]});
  assert.match(engine.describeResult(doc,{checks:[]}).messages.join(' '),/wrote one file and started nothing/);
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
    assert.match(say({exports_run:6},{...packed,exports:{exports:Array(40).fill({})}}),/6 of the 40 functions/);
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
  const doc = {format:'pe',status:'inspected',backends};
  const say = () => engine.describeResult(doc,{checks:[]});
  assert.equal(say().heading,'Check not finished');
  assert.match(say().messages.join(' '),/could not be finished.*what the program did/);
  doc.layers = [{id:0,parent:null},{id:1,parent:0,run:'released',path:'layers/a.exe'}];
  assert.match(say().messages.join(' '),/stopped early with an error, so more may be hidden/);
  delete doc.backends;
  const outer = {format:'zip',layers:[{id:0,parent:null},{id:1,parent:0,name:'in.exe',status:'inspected',pe_report:'pe/1/report.json'}]};
  const rows = new Map([['run/pe/1/report.json',{doc:{backends,warnings:['cut short']}}]]);
  const item = await engine.assess({doc:outer,path:'run/report.json'},rows);
  assert.deepEqual(item.warnings,['in.exe: cut short']);
  assert.equal(engine.layerRows(outer,[],item.stopped)[0].state,'Check not finished');
  assert.match(engine.describeResult(outer,item).messages.join(' '),/stopped early/);
});

test('a program that is only set to run later is not called started', () => {
  const doc = {format:'pe',status:'payload-extracted',final_result:{layer:1,path:'layers/b.exe',status:'inspected'},
    layers:[{id:0,parent:null},{id:1,parent:0,depth:1,executable:true,run:'scheduled'}]};
  const say = () => engine.describeResult(doc,{checks:[{kind:'Innermost program',path:'layers/b.exe',state:'Match'}]}).messages.join(' ');
  assert.match(say(),/set to run later\. Peelback did not see it run\./);
  assert.doesNotMatch(say(),/starts/);
  assert.equal(engine.layerRows(doc)[0].origin,'set to run later');
  doc.final_result.uncertain = true;
  assert.match(say(),/more than one program to run later/);
  delete doc.final_result;
  doc.status = 'inspected';
  assert.match(engine.describeResult(doc,{checks:[]}).messages.join(' '),/It sets one to run later\./);
});

test('behavior from the emulator is listed and malformed records are ignored', () => {
  const facts = engine.behaviorFacts({backends:[null,{backend:'vmpunpack'},{anti_checks:['IsDebuggerPresent'],restarts:['a.exe -x'],behavior:{
    commands:['cmd /c x'],processes:[{name:'explorer.exe',memory_written:true},{name:'child.exe'}],files_written:[{path:'C:\\a'}],
    registry_written:[{key:'HKCU\\Run',name:'x',value:'a.exe'}]}}]});
  assert.deepEqual(facts,[['Started','cmd /c x'],['Ran again as','a.exe -x'],['Wrote into another process','explorer.exe'],['Wrote a file','C:\\a'],
    ['Set a registry value','HKCU\\Run\\x = a.exe'],
    ['Looked for an analysis environment','IsDebuggerPresent']]);
  assert.deepEqual(engine.behaviorFacts({backends:'bad'}),[]);
});
