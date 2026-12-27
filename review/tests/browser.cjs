const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const {pathToFileURL} = require('node:url');
const path = require('node:path');
const fs = require('node:fs/promises');
const os = require('node:os');
const http = require('node:http');

// Serve the page the way the web container does, with the unpack endpoint advertised.
function serve() {
  const types = {'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'};
  const server = http.createServer(async (req, res) => {
    const name = req.url === '/' ? 'index.html' : req.url.slice(1);
    if (!['index.html','app.js','engine.js','style.css','preview.svg'].includes(name)) {
      res.writeHead(404); return res.end();
    }
    let body = await fs.readFile(path.resolve(__dirname,'..',name),'utf8');
    if (name === 'index.html') body = body.replace('<html lang="en">','<html lang="en" data-unpack="/api/unpack">');
    res.writeHead(200,{'Content-Type':types[path.extname(name)]});
    res.end(body);
  });
  return new Promise(resolve => server.listen(0,'127.0.0.1',() => resolve(server)));
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.REVIEW_BROWSER || undefined});
  const dir = await fs.mkdtemp(path.join(os.tmpdir(),'review-test-'));
  const server = await serve();
  const origin = `http://127.0.0.1:${server.address().port}`;
  try {
    const context = await browser.newContext({viewport:{width:1280,height:820}});
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror',e => errors.push(e.message));
    page.on('request',r => {if (/^https?:/.test(r.url()) && !r.url().startsWith(origin)) errors.push('Unexpected network request');});
    page.setDefaultTimeout(5000);
    await page.goto(pathToFileURL(path.resolve(__dirname,'../index.html')).href);
    await page.getByText('Start Peelback with Docker').waitFor();
    assert.ok(await page.locator('header .actions').isHidden());
    assert.ok(await page.locator('#paste').isHidden());
    await page.goto(origin + '/');
    assert.equal(await page.title(),'Peelback');
    const hash = bytes => require('node:crypto').createHash('sha256').update(bytes).digest('hex');
    const record = Buffer.from('test\0data');
    const json = (name, doc) => ({name, mimeType:'application/json', buffer:Buffer.from(JSON.stringify(doc))});
    await page.setInputFiles('#files',[
      ...['record.bin','copy.bin'].map(name => ({name, mimeType:'application/octet-stream', buffer:record})),
      json('report.json',{format:'pe', input:{name:'source.exe'},
        rebuilt_pe:{path:'record.bin',size:record.length,sha256:hash(record)},
        recovered_sections:[{path:'record.bin',section:'data',file_offset:5,size:4,sha256:hash(record.slice(5))}],
        about:{text:['This is a 32-bit Windows desktop program.'],built:'2020-01-02',version_info:{LegalCopyright:'Example'}},
        actions:[{what:'Wrote a file',detail:'C:\\a.txt (5 bytes)'},{what:'Printed text',detail:'\n  hello\n'}],
        contents:[{kind:'Compressed or encrypted',size:90},{kind:'Data',size:10}],
        capabilities:[{area:'Registry',count:4,abilities:[{can:'read the registry'}],functions:['RegOpenKeyA','RegCloseKey']},
          {area:'Network',count:1,abilities:[],functions:['connect']},{area:'Program basics',count:9,abilities:[],functions:[]}],
        reconstruction_quality:{imports:{complete:false}}}),
      json('network.json',{mode:'offline',events:[{api:'read',sequence:1,payload:{text_utf8:'ok'}}]}),
      {name:'Program.cs',mimeType:'text/plain',buffer:Buffer.from('class Program {}')}
    ]);
    await page.getByText('2 of 5 rebuild checks confirmed').waitFor();
    await page.getByText('2 of 2 hashes matched').waitFor();
    await page.getByRole('heading',{name:'About source.exe'}).waitFor();
    assert.equal(await page.locator('.facts .printed').innerText(),'  hello');
    const width = name => page.locator('.ability').filter({hasText:name}).locator('.fill').evaluate(bar =>
      bar.getBoundingClientRect().width / bar.parentElement.getBoundingClientRect().width);
    assert.ok(Math.abs(await width('Registry') - 1) < .01 && Math.abs(await width('Network') - .25) < .01);
    await page.getByText('9 more functions do basic jobs').waitFor();
    assert.ok(await page.getByText('RegOpenKeyA, RegCloseKey').isHidden());
    await page.locator('.ability summary').first().click();
    await page.getByText('RegOpenKeyA, RegCloseKey').waitFor();
    const [large,small] = await page.locator('.stack span').evaluateAll(parts => parts.map(p => p.getBoundingClientRect().width));
    assert.ok(large > 8.5 * small && large < 9.5 * small);
    await page.getByRole('cell',{name:'90 B (90%)'}).waitFor();
    const viewReport = page.getByRole('button',{name:'View raw report',exact:true});
    await viewReport.click();
    await page.locator('#previewBody').filter({hasText:'rebuilt_pe'}).waitFor();
    await page.locator('#previewPicker select').selectOption('record.bin');
    await page.locator('#previewBody').filter({hasText:'74 65 73 74'}).waitFor();
    await page.locator('#previewPicker select').selectOption('Program.cs');
    await page.locator('#previewBody').filter({hasText:'class Program {}'}).waitFor();
    await page.keyboard.press('Escape');
    await page.locator('#preview').waitFor({state:'hidden'});
    assert.ok(await viewReport.evaluate(button => document.activeElement === button));
    await page.locator('nav button').filter({hasText:'Files'}).click();
    assert.equal(await page.locator('.files').getByText('report.json',{exact:true}).count(),0);
    await page.getByRole('button',{name:'Show report files (2)'}).press('Enter');
    await page.locator('.files').getByText('report.json',{exact:true}).waitFor();
    const focused = () => page.evaluate(() => document.activeElement.textContent);
    assert.equal(await focused(),'Hide report files');
    await page.keyboard.press('Enter');
    await page.locator('nav button').filter({hasText:'Compare'}).click();
    await page.getByText('Compare files',{exact:true}).click();
    await page.getByText('Identical files').waitFor();
    const savedLocally = () => page.locator('#saved').filter({hasText:'Session saved'}).waitFor();
    await savedLocally();
    await page.reload();
    await page.locator('#sessions .resume').click();
    await page.getByText('Identical files').waitFor();
    await page.getByText('Compare files',{exact:true}).click();
    await savedLocally();
    await page.locator('nav button').filter({hasText:'Network'}).click();
    await page.locator('summary').click();
    assert.match(await page.locator('#view pre').innerText(),/text_utf8/);
    const saved = path.join(dir,'saved.json');
    const [download] = await Promise.all([page.waitForEvent('download'), page.click('#save')]);
    await download.saveAs(saved);
    await page.click('#reset');
    await page.setInputFiles('#session',saved);
    await page.getByText(/Saved snapshot, 5 files detached/).waitFor();
    assert.ok(await page.isDisabled('#save'));
    await page.click('#reset');
    // A name cannot reorder the heading, and a script reads as text with Windows line ends.
    await page.setInputFiles('#files',[{name:'a\u202etxt.ps1',mimeType:'text/plain',
      buffer:Buffer.from('\ufeffWrite-Host\r\n1','utf16le')}]);
    await page.getByRole('button',{name:'Preview',exact:true}).click();
    assert.equal(await page.locator('#sessionName').textContent(),'a\\u202etxt.ps1');
    await page.locator('#previewBody').filter({hasText:'Write-Host'}).waitFor();
    assert.equal(await page.locator('#previewBody').textContent(),'Write-Host\n1');
    await page.keyboard.press('Escape');
    await page.click('#reset');
    await page.setInputFiles('#files',{name:'big.ps1',mimeType:'text/plain',buffer:Buffer.from('\ufeffHi','utf16le').swap16()});
    await page.getByRole('button',{name:'Preview',exact:true}).click();
    await page.locator('#previewBody').filter({hasText:/^Hi$/}).waitFor();
    await page.keyboard.press('Escape');
    await page.click('#reset');
    // A character of two units that lies on the page limit is shown once, on the page where it begins.
    await page.setInputFiles('#files',{name:'faces.txt',mimeType:'text/plain',
      buffer:Buffer.from('\ufeff' + 'a'.repeat(64 * 1024 - 2) + '\u{1f600}end','utf16le')});
    await page.getByRole('button',{name:'Preview',exact:true}).click();
    await page.locator('#previewBody').filter({hasText:/a\u{1f600}$/u}).waitFor();
    await page.locator('#next').click();
    await page.locator('#previewBody').filter({hasText:/^end$/}).waitFor();
    await page.keyboard.press('Escape');
    await savedLocally();
    // The same session open in two tabs: the one that saves last does not replace the other one's work.
    const second = await context.newPage();
    await second.goto(page.url());
    await second.locator('#sessions .resume').filter({hasText:'faces.txt'}).click();
    await second.locator('#saved').filter({hasText:'Session saved'}).waitFor();
    await page.locator('nav button').filter({hasText:'Compare'}).click();
    await page.getByText('Another tab changed or deleted this session').waitFor();
    await second.close();
    await savedLocally();
    await page.click('#reset');
    const faces = left => page.waitForFunction(count => [...document.querySelectorAll('#sessions .resume')]
      .filter(item => item.textContent.includes('faces.txt')).length === count,left);
    for (const left of [2,1]) {
      await faces(left);
      await page.getByRole('button',{name:'Delete faces.txt'}).first().click();
      await page.getByText('Confirm delete').click();
    }
    await faces(0);
    await page.setInputFiles('#session',{name:'session.json',mimeType:'application/json',
      buffer:Buffer.from(JSON.stringify({schema:'peelback-session/1',mode:'batch',inputs:[{},{}]}))});
    await page.getByText('Mode: batch, 2 inputs',{exact:true}).waitFor();
    await page.click('#reset');
    await fs.unlink(saved);
    await fs.writeFile(path.join(dir,'record.txt'),'ok');
    const inner = {path:'record.txt',size:2,sha256:hash('ok')};
    const reason = 'The unpacked program did not fit in the output limit';
    await fs.writeFile(path.join(dir,'report.json'),JSON.stringify({
      format:'pe',input:{name:'example.exe'},status:'payload-extracted',
      final_result:{layer:2,analysis_layer:1,status:'extracted',reason,...inner},layers:[
        {id:0,parent:null,name:'loader.exe'},{id:1,parent:0,depth:1,name:'released.exe',status:'extracted',reason,...inner},
        {id:2,parent:0,depth:1,name:'started.exe',status:'duplicate',duplicate_of:1,run:'started',...inner}]}));
    await page.setInputFiles('#folder',dir);
    await page.getByText('3 of 3 hashes matched').waitFor();
    await page.getByRole('heading',{name:'Rebuild exceeded the output limit'}).waitFor();
    await page.getByText('started by the loader',{exact:true}).waitFor();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.setViewportSize({width:375,height:844});
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.click('#reset');
    await page.evaluate(() => {
      const dataTransfer = new DataTransfer();
      dataTransfer.items.add(new File(['test'],'dropped.txt'));
      window.dispatchEvent(new DragEvent('drop',{dataTransfer}));
    });
    await page.getByRole('button',{name:'Unpack',exact:true}).waitFor();
    await savedLocally();
    const zip = files => {
      const parts = [], central = [];
      let at = 0;
      for (const [name,data] of files) {
        const local = Buffer.alloc(30), entry = Buffer.alloc(46), crc = require('node:zlib').crc32(data);
        local.writeUInt32LE(0x04034b50);
        local.writeUInt16LE(name.length,26);
        entry.writeUInt32LE(0x02014b50);
        for (const [buffer,offset] of [[local,14],[entry,16]]) [crc,data.length,data.length].forEach((value,i) =>
          buffer.writeUInt32LE(value,offset + 4*i));
        entry.writeUInt16LE(name.length,28);
        entry.writeUInt32LE(at,42);
        parts.push(local,Buffer.from(name),data);
        central.push(entry,Buffer.from(name));
        at += 30 + name.length + data.length;
      }
      const end = Buffer.alloc(22), size = Buffer.concat(central).length;
      end.writeUInt32LE(0x06054b50);
      end.writeUInt16LE(files.length,8);
      end.writeUInt16LE(files.length,10);
      end.writeUInt32LE(size,12);
      end.writeUInt32LE(at,16);
      return Buffer.concat([...parts,...central,end]);
    };
    // A screen saver is a program, so it can be unpacked again like an .exe.
    await page.route('**/api/unpack',route => route.fulfill({contentType:'application/zip',
      body:Buffer.from('UEsDBBQAAAAAAAAAIQDrak5TjgAAAI4AAAALAAAAcmVwb3J0Lmpzb257ImZvcm1hdCI6InppcCIsImlucHV0Ijp7Im5hbWUiOiJkcm9wcGVkLnR4dCIsInNoYTI1NiI6IjlmODZkMDgxODg0YzdkNjU5YTJmZWFhMGM1NWFkMDE1YTNiZjRmMWIyYjBiODIyY2QxNWQ2YzE1YjBmMDBhMDgifSwic3RhdHVzIjoiZGVjb2RlZCJ9UEsDBBQAAAAAAAAAIQBdm7CPAgAAAAIAAAASAAAAbGF5ZXJzL2ludm9pY2Uuc2NyTVpQSwECFAMUAAAAAAAAACEA62pOU44AAACOAAAACwAAAAAAAAAAAAAAgAEAAAAAcmVwb3J0Lmpzb25QSwECFAMUAAAAAAAAACEAXZuwjwIAAAACAAAAEgAAAAAAAAAAAAAAgAG3AAAAbGF5ZXJzL2ludm9pY2Uuc2NyUEsFBgAAAAACAAIAeQAAAOkAAAAAAA==','base64')}));
    await page.getByRole('button',{name:'Unpack',exact:true}).click();
    await page.locator('nav button').filter({hasText:'Files'}).click();
    const invoice = page.locator('.files tr').filter({hasText:'invoice.scr'});
    await invoice.getByRole('button',{name:'Unpack'}).waitFor();
    // Its own result lies inside the first one, and is still there in the saved session.
    await page.unroute('**/api/unpack');
    await page.route('**/api/unpack',route => route.fulfill({contentType:'application/zip',
      body:zip([['report.json',Buffer.from(JSON.stringify({format:'pe',status:'decoded',
        input:{name:'invoice.scr',sha256:hash(route.request().postDataBuffer())}}))]])}));
    await invoice.getByRole('button',{name:'Unpack'}).click();
    const inside = 'dropped.txt.unpacked/layers/invoice.scr.unpacked/report.json';
    const reportNames = () => page.locator('#view select').first().evaluate(select => [...select.options].map(option => option.value));
    await page.waitForFunction(value => document.querySelector('#view select')?.value === value,inside);
    assert.deepEqual(await reportNames(),['dropped.txt.unpacked/report.json',inside]);
    await savedLocally();
    await page.reload();
    await page.getByRole('button',{name:'Delete dropped.txt'}).click();
    await page.locator('#sessions').getByText('Cancel',{exact:true}).click();
    await page.locator('#sessions .resume').filter({hasText:'dropped.txt'}).click();
    await page.waitForFunction(value => document.querySelector('#view select')?.value === value,inside);
    assert.deepEqual(await reportNames(),['dropped.txt.unpacked/report.json',inside]);
    await savedLocally();
    await page.click('#reset');
    await page.getByRole('button',{name:'Delete dropped.txt'}).click();
    await page.getByText('Confirm delete').click();
    await page.locator('#sessions .resume').filter({hasText:'dropped.txt'}).waitFor({state:'detached'});
    await page.reload();
    await page.locator('#recent').waitFor();
    assert.equal(await page.locator('#sessions .resume').count(),6);
    assert.equal(await page.locator('#sessions').getByText('dropped.txt').count(),0);
    // A refused password is said, a new try replaces the empty one, and the download drops the archive ending.
    const packed = Buffer.from('archive'), program = Buffer.from('program');
    const input = {name:'locked.zip',sha256:hash(packed)};
    const locked = zip([['report.json',Buffer.from(JSON.stringify({format:'zip',input,status:'partial',layers:[{id:0,parent:null,format:'zip',locked:'password'}],
      warnings:["Skipped ZIP member a.exe: Bad password for file 'a.exe'"]}))]]);
    const open = zip([['report.json',Buffer.from(JSON.stringify({format:'zip',input,status:'decoded',
      rebuilt_pe:{path:'a.exe',size:program.length,sha256:hash(program)}}))],['a.exe',program]]);
    await page.unroute('**/api/unpack');
    await page.route('**/api/unpack',route => route.fulfill({contentType:'application/zip',
      body:route.request().headers()['x-peelback-password'] === 'right' ? open : locked}));
    await page.click('#reset').catch(() => {});
    await page.setInputFiles('#files',{name:'locked.zip',mimeType:'application/zip',buffer:packed});
    await page.locator('.files .primary.unpack').click();
    await page.getByRole('heading',{name:'Protected by a password'}).waitFor();
    assert.equal(await page.getByRole('alert').count(),0);
    await page.getByLabel('Archive password').fill('wrong');
    await page.getByRole('button',{name:'Unpack with password'}).click();
    await page.getByRole('alert').filter({hasText:'did not open'}).waitFor();
    assert.equal(await page.locator('#view select').count(),0);
    await page.getByLabel('Archive password').fill('right');
    await page.getByRole('button',{name:'Unpack with password'}).click();
    await page.getByRole('heading',{name:'Program unpacked'}).waitFor();
    await page.getByText('locked.rebuilt.exe',{exact:true}).waitFor();
    await page.locator('nav button').filter({hasText:'Compare'}).click();
    assert.equal(await page.getByLabel('Second file').inputValue(),'locked.zip.unpacked/a.exe');
    assert.doesNotMatch(await page.locator('#view').innerText(),/Unknown/);
    // A report without its archive says how to get the password form.
    await page.click('#reset');
    await page.setInputFiles('#files',json('report.json',{format:'zip',input,status:'partial',layers:[{id:0,parent:null,format:'zip',locked:'password'}],
      warnings:["Skipped ZIP member a.exe: Bad password for file 'a.exe'"]}));
    await page.getByText('add the archive again and choose Unpack').waitFor();
    // A refused password belongs to the run that refused it, not to a later one with the same path.
    await page.click('#reset');
    await page.setInputFiles('#files',{name:'locked.zip',mimeType:'application/zip',buffer:packed});
    await page.locator('.files .primary.unpack').click();
    await page.getByLabel('Archive password').fill('wrong');
    await page.getByRole('button',{name:'Unpack with password'}).click();
    await page.getByRole('alert').waitFor();
    await page.click('#reset');
    await page.setInputFiles('#files',{name:'locked.zip',mimeType:'application/zip',buffer:packed});
    await page.locator('.files .primary.unpack').click();
    await page.getByRole('heading',{name:'Protected by a password'}).waitFor();
    assert.equal(await page.getByRole('alert').count(),0);
    // Every download holds the file its button names, and a layer opens its own report.
    const pages = Buffer.from('line of text\n'.repeat(30000)), rebuilt = Buffer.from('rebuilt');
    const decoded = Buffer.alloc(72);
    decoded.write('MZ');
    decoded[60] = 68;
    decoded.write('PE',68);
    const about = (name,data) => ({path:name,size:data.length,sha256:hash(data)});
    const outcome = zip([['report.json',Buffer.from(JSON.stringify({format:'zip',input,status:'decoded',layers:[
      {id:0,parent:null,format:'zip',name:'locked.zip'},
      {id:1,parent:0,depth:1,format:'pe',name:'tool.exe',status:'decoded',pe_report:'pe/0001/report.json',
        result:about('pe/0001/rebuilt.exe',rebuilt),...about('layers/tool.exe',program)},
      {id:2,parent:0,depth:1,name:'long.txt',status:'unsupported',...about('layers/long.txt',pages)}]}))],
      ['layers/tool.exe',program],['layers/long.txt',pages],['pe/0001/rebuilt.exe',rebuilt],['layers/decoded.bin',decoded],
      ['pe/0001/report.json',Buffer.from(JSON.stringify({format:'pe',input:{name:'tool.exe',sha256:hash(program)},
        status:'decoded',rebuilt_pe:about('rebuilt.exe',rebuilt)}))]]);
    await page.unroute('**/api/unpack');
    await page.route('**/api/unpack',route => route.fulfill({contentType:'application/zip',body:outcome}));
    await page.click('#reset');
    await page.setInputFiles('#files',{name:'locked.zip',mimeType:'application/zip',buffer:packed});
    await page.locator('.files .primary.unpack').click();
    const saves = async (button,name,data) => {
      const [file] = await Promise.all([page.waitForEvent('download'),button.click()]);
      assert.equal(file.suggestedFilename(),name);
      const bytes = await fs.readFile(await file.path());
      if (data) assert.ok(bytes.equals(data),name);
      return bytes;
    };
    const layer = name => page.locator('.layers tr').filter({hasText:name});
    await saves(page.getByRole('button',{name:'Download all (.zip)'}),'locked.zip.results.zip',outcome);
    await saves(layer('tool.exe').getByRole('button',{name:'Save file'}),'tool.exe',program);
    await saves(layer('tool.exe').getByRole('button',{name:'Save unpacked'}),'tool.unpacked.exe',rebuilt);
    await saves(layer('long.txt').getByRole('button',{name:'Save file'}),'long.txt',pages);
    await layer('tool.exe').getByRole('button',{name:'Open report'}).click();
    assert.equal(await page.locator('#view select').first().inputValue(),'locked.zip.unpacked/pe/0001/report.json');
    await page.locator('nav button').filter({hasText:'Files'}).click();
    // The bytes say what can be unpacked again, not the name.
    for (const [file,count] of [['decoded.bin',1],['long.txt',0]]) {
      assert.equal(await page.locator('.files tr').filter({hasText:file}).getByRole('button',{name:'Unpack'}).count(),count);
    }
    await page.locator('.files tr').filter({hasText:'long.txt'}).getByRole('button',{name:'Preview'}).click();
    for (const [button,position] of [['#next','2 of 3'],['#next','3 of 3'],['#previous','2 of 3']]) {
      await page.click(button);
      await page.locator('#position').filter({hasText:position}).waitFor();
    }
    await page.click('#closePreview');
    await page.locator('nav button').filter({hasText:'Compare'}).click();
    await page.getByText('Compare files',{exact:true}).click();
    const compared = await saves(page.getByRole('button',{name:'Download comparison'}),'comparison.json');
    assert.equal(JSON.parse(compared).identical,false);
    // A report that differs from its index backs no claim, neither about the program nor about its files.
    await page.click('#reset');
    const claims = {format:'pe',input:{name:'claims.exe'},about:{text:['A harmless program.']},actions:[{what:'Printed text',detail:'hello'}],
      packer_candidates:[{family:'ASPack'}],capabilities:[{area:'Registry',count:1,abilities:[],functions:['RegOpenKeyA']}],
      warnings:['A warning'],rebuilt_pe:about('a.exe',program),layers:[{path:5,origin:'x',name:'odd'}]};
    const indexed = digest => [json('report.json',claims),{name:'a.exe',mimeType:'application/octet-stream',buffer:program},
      json('integrity.json',{format:'integrity-v1',input:{name:'Output folder'},artifacts:[{path:'report.json',sha256:digest}]})];
    const shown = async () => (await page.locator('#view').innerText()).match(/harmless|What it did|ASPack|RegOpenKeyA|Warnings|Technical/g) ?? [];
    await page.setInputFiles('#files',indexed(hash(Buffer.from(JSON.stringify(claims)))));
    await page.getByRole('heading',{name:'About claims.exe'}).waitFor();
    assert.ok((await shown()).length > 4);
    for (const open of [async () => { await page.click('#reset'); await page.setInputFiles('#files',indexed('0'.repeat(64))); },
      async () => { await savedLocally(); await page.reload(); await page.locator('#sessions .resume').first().click(); }]) {
      await open();
      await page.locator('nav button').filter({hasText:'Results'}).click();
      await page.getByRole('heading',{name:'Report changed after the run'}).waitFor();
      assert.deepEqual(await shown(),[]);
      await page.getByRole('button',{name:'View raw report',exact:true}).waitFor();
      await page.locator('nav button').filter({hasText:'Files'}).click();
      assert.equal(await page.locator('.files .found').count(),0);
      await page.locator('nav button').filter({hasText:'Compare'}).click();
      assert.doesNotMatch(await page.locator('#view').innerText(),/Recovered sections: \d+\s+Warnings: 1/);
    }
    // Two results with files of the same name, long lists and a network log that was changed.
    await page.unroute('**/api/unpack');
    const exe = value => ({path:'images/rebuilt.exe',size:value.length,sha256:hash(value)});
    const out = path.join(dir,'two');
    for (const [name,value] of [['a','first'],['b','second']]) {
      await fs.mkdir(path.join(out,name,'images'),{recursive:true});
      await fs.writeFile(path.join(out,name,'images','rebuilt.exe'),value);
      await fs.writeFile(path.join(out,name,'network.json'),JSON.stringify({mode:'offline',events:[]}));
      await fs.writeFile(path.join(out,name,'report.json'),JSON.stringify({format:'pe',input:{name:name + '.exe'},
        rebuilt_pe:exe(value),network:{path:'network.json',event_count:0,sha256:'0'.repeat(64)},
        about:{text:['A program.']},iocs:{registry:Array.from({length:8},(_,i) => 'HKCU\\Key' + i),incomplete:['registry','urls']}}));
    }
    await fs.writeFile(path.join(out,'a','network.json'),JSON.stringify({mode:'offline',events:[{api:'connect'}]}));
    for (let i = 0; i < 160; i++) await fs.writeFile(path.join(out,'extra' + i),String(i));
    await page.click('#reset');
    await page.setInputFiles('#folder',out);
    await page.getByText('HKCU\\Key5 and at least 2 more').waitFor();
    await page.getByText('None found, but only a part of the file was searched').waitFor();
    await page.locator('nav button').filter({hasText:'Files'}).click();
    await page.getByRole('button',{name:'Show more'}).press('Enter');
    assert.equal(await page.evaluate(() => document.activeElement.tagName),'TR');
    assert.equal(await page.locator('.files .folder').filter({hasText:'images/'}).count(),2);
    await page.locator('nav button').filter({hasText:'Network'}).click();
    await page.getByText('This log differs from what its report recorded.').waitFor();
    await page.getByText(/1 event, .* 0 truncated buffers/).waitFor();
    const emptied = page.getByText('two/b/network.json differs from what its report recorded.');
    await emptied.waitFor();
    // Added again, the folder replaces what it held before.
    await fs.unlink(path.join(out,'b','network.json'));
    await page.setInputFiles('#folder',out);
    await emptied.waitFor({state:'detached'});
    // An exported session still says that the log differs.
    const [exported] = await Promise.all([page.waitForEvent('download'), page.click('#save')]);
    await exported.saveAs(saved);
    await page.click('#reset');
    await page.setInputFiles('#session',saved);
    await page.locator('nav button').filter({hasText:'Network'}).click();
    await page.getByText('This log differs from what its report recorded.').waitFor();
    await fs.unlink(saved);
    // Only so many programs are listed, and the page says how many are not.
    await page.click('#reset');
    const many = Array.from({length:14},(_,i) => ['p' + i + '/report.json',
      {format:'pe',input:{name:i + '.exe'},actions:[{what:'Wrote a file',detail:'a'}]}]);
    await page.setInputFiles('#files',{name:'many.zip',mimeType:'application/zip',buffer:Buffer.from('many')});
    await page.route('**/api/unpack',route => route.fulfill({contentType:'application/zip',body:zip([
      ['report.json',Buffer.from(JSON.stringify({format:'zip',input:{name:'many.zip',sha256:hash('many')},status:'decoded',
        layers:[{id:0,parent:null},...many.map(([file],i) => ({id:i + 1,parent:0,depth:1,name:i + '.exe',pe_report:file}))]}))],
      ...many.map(([file,doc]) => [file,Buffer.from(JSON.stringify(doc))])])}));
    await page.locator('.files .primary.unpack').click();
    await page.getByText('2 more programs have actions in their own reports.').waitFor();
    // A drop during other work is refused where the pointer shows it.
    await page.unroute('**/api/unpack');
    await page.route('**/api/unpack',() => {});
    await page.locator('nav button').filter({hasText:'Files'}).click();
    await page.locator('.files .primary.unpack').first().click();
    await page.locator('#progress').waitFor();
    assert.equal(await page.evaluate(() => {
      const dataTransfer = new DataTransfer();
      dataTransfer.dropEffect = 'copy';
      window.dispatchEvent(new DragEvent('dragover',{dataTransfer,cancelable:true}));
      return dataTransfer.dropEffect;
    }),'none');
    await page.click('#cancel');
    await page.getByText('Cancelled. Previous results retained.').waitFor();
    await page.unroute('**/api/unpack');
    await page.setViewportSize({width:1280,height:820});
    await page.click('#reset');
    // Pasted code is checked at once, and an empty or oversized box says so beside it.
    const sent = [];
    const source = 'print(1)\n';
    const readable = about('readable.py',Buffer.from(source));
    const score = {value:72,level:'high',text:'This code sends data away.',limit:'Some of the code is still hidden.',
      reasons:[{points:40,what:'Sends data',detail:'https://example.invalid/hook'},{points:1,what:'Hides code',detail:''}]};
    let scored = score;
    await page.route('**/api/unpack',route => {
      const request = route.request(), body = request.postDataBuffer();
      sent.push([request.headers()['x-peelback-file'],body.toString()]);
      route.fulfill({contentType:'application/zip',body:zip([['report.json',Buffer.from(JSON.stringify({format:'python',
        input:{name:request.headers()['x-peelback-file'],sha256:hash(body)},status:'decoded',score:scored,code_result:readable,
        about:{kind:'Python program',text:['This is a Python program.']},
        actions:[{what:'May send data to',detail:'https://example.invalid/hook'}],
        capabilities:[{area:'Network',count:1,abilities:[{can:'send web requests'}],functions:['requests.post']}],
        layers:[{id:0,parent:null,format:'python'},{id:1,parent:0,depth:1,format:'python',name:'code.py',status:'extracted',
          origin:'code that the program makes and runs',path:'layers/0001-code.py',size:source.length,sha256:readable.sha256}]}))],
        ['readable.py',Buffer.from(source)],['layers/0001-code.py',Buffer.from(source)]])});
    });
    const check = page.getByRole('button',{name:'Check this code'});
    await check.click();
    await page.getByRole('alert').filter({hasText:'Paste some code first.'}).waitFor();
    assert.ok(await page.locator('#code').evaluate(box => document.activeElement === box && box.getAttribute('aria-invalid') === 'true'));
    await page.locator('#code').evaluate(box => { box.value = 'x'.repeat(4 * 1024 * 1024 + 1); });
    await check.click();
    await page.getByRole('alert').filter({hasText:'more than 4 MiB'}).waitFor();
    assert.equal(sent.length,0);
    // By keyboard: the box, the language, the button.
    await page.locator('#code').fill(source);
    assert.ok(await page.locator('#codeError').isHidden());
    await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(() => document.activeElement.id),'language');
    await page.locator('#language').selectOption('py');
    await page.keyboard.press('Tab');
    await page.keyboard.press('Enter');
    await page.getByRole('heading',{name:'Hidden code opened'}).waitFor();
    assert.deepEqual(sent,[['pasted.py',source]]);
    await page.getByText('Peelback opened 1 piece of hidden code.').waitFor();
    assert.deepEqual(await page.locator('#view .panel h2').evaluateAll(all => all.slice(0,2).map(h => h.textContent)),
      ['Hidden code opened','How suspicious this looks']);
    assert.equal(await page.locator('.score').innerText(),'72 of 100, high suspicion');
    const filled = () => page.locator('.scale span').evaluate(bar => bar.getBoundingClientRect().width / bar.parentElement.clientWidth);
    assert.ok(Math.abs(await filled() - .72) < .005);
    assert.deepEqual(await page.locator('.reasons .points').allTextContents(),['40 points','1 point']);
    for (const words of ['This code sends data away.','Some of the code is still hidden.','This is an indicator, not a verdict.']) {
      await page.getByText(words).waitFor();
    }
    await page.getByRole('heading',{name:'What the code does'}).waitFor();
    assert.equal(await page.getByRole('heading',{name:'What it did in the emulator'}).count(),0);
    await page.getByText('libraries and functions that the code names').waitFor();
    await page.getByText('Read with the code around it').waitFor();
    await saves(page.getByRole('button',{name:'Save readable code'}),'pasted.readable.py',Buffer.from(source));
    await page.getByRole('button',{name:'Preview code'}).click();
    await page.locator('#previewBody').filter({hasText:'print(1)'}).waitFor();
    assert.ok(!await page.locator('#previewBody').evaluate(body => body.classList.contains('hex')));
    await page.keyboard.press('Escape');
    await page.setViewportSize({width:375,height:844});
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.ok(Math.abs(await filled() - .72) < .005);
    // A score that is not complete is not shown, and the box fits a narrow screen.
    await savedLocally();
    await page.click('#reset');
    const fits = () => page.evaluate(() => {
      const box = document.querySelector('#paste').getBoundingClientRect();
      return document.documentElement.scrollWidth <= innerWidth && [...document.querySelectorAll('#paste :is(textarea,select,button)')]
        .every(part => {
          const at = part.getBoundingClientRect();
          return at.left >= box.left && at.right <= box.right && at.height >= 44;
        });
    });
    assert.ok(await fits());
    assert.deepEqual(await page.locator('#language option').evaluateAll(all => all.map(o => [o.value,o.textContent])),
      [['txt','Detect it'],['py','Python'],['js','JavaScript'],['bat','Batch'],['ps1','PowerShell'],['vbs','VBScript'],['sh','Shell']]);
    if (process.env.REVIEW_SHOTS) {
      for (const [width,height] of [[1280,820],[375,844]]) {
        await page.setViewportSize({width,height});
        await page.locator('#language').selectOption('ps1');
        await page.screenshot({path:process.env.REVIEW_SHOTS + '/paste-' + width + '.png'});
        await page.locator('#paste button').scrollIntoViewIfNeeded();
        await page.screenshot({path:process.env.REVIEW_SHOTS + '/button-' + width + '.png'});
        console.log(width,await page.evaluate(() => JSON.stringify(['#paste','#language','#code','#intro'].map(id => {
          const box = document.querySelector(id).getBoundingClientRect();
          return [id,Math.round(box.left),Math.round(box.right),Math.round(box.height)];
        }).concat([['scroll',document.documentElement.scrollWidth]]))));
      }
    }
    scored = {value:'72'};
    await page.locator('#language').selectOption('txt');
    await page.locator('#code').fill(source);
    await check.click();
    await page.getByRole('heading',{name:'Hidden code opened'}).waitFor();
    assert.equal(sent[1][0],'pasted.txt');
    assert.equal(await page.getByRole('heading',{name:'How suspicious this looks'}).count(),0);
    assert.deepEqual(errors,[]);
    console.log('Passed local file, folder, drop, report, comparison, network, session, pasted code, score and mobile checks');
  } finally {
    await browser.close();
    server.close();
    await fs.rm(dir,{recursive:true,force:true});
  }
})().catch(e => {console.error(e); process.exitCode=1;});
