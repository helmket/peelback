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
    const page = await browser.newPage({viewport:{width:1280,height:820}});
    const errors = [];
    page.on('pageerror',e => errors.push(e.message));
    page.on('request',r => {if (/^https?:/.test(r.url()) && !r.url().startsWith(origin)) errors.push('Unexpected network request');});
    page.setDefaultTimeout(5000);
    await page.goto(pathToFileURL(path.resolve(__dirname,'../index.html')).href);
    await page.getByText('Start Peelback with Docker').waitFor();
    assert.ok(await page.locator('header .actions').isHidden());
    await page.goto(origin + '/');
    assert.equal(await page.title(),'Peelback');
    const hash = bytes => require('node:crypto').createHash('sha256').update(bytes).digest('hex');
    const record = Buffer.from('test data');
    const json = (name, doc) => ({name, mimeType:'application/json', buffer:Buffer.from(JSON.stringify(doc))});
    await page.setInputFiles('#files',[
      ...['record.bin','copy.bin'].map(name => ({name, mimeType:'application/octet-stream', buffer:record})),
      json('report.json',{format:'pe', input:{name:'source.exe'},
        rebuilt_pe:{path:'record.bin',size:record.length,sha256:hash(record)},
        recovered_sections:[{path:'record.bin',section:'data',file_offset:5,size:4,sha256:hash(record.slice(5))}],
        reconstruction_quality:{imports:{complete:false}}}),
      json('network.json',{mode:'offline',events:[{api:'read',sequence:1,payload:{text_utf8:'ok'}}]})
    ]);
    await page.getByText('2 of 5 rebuild checks confirmed').waitFor();
    await page.getByText('2 of 2 hashes matched').waitFor();
    const viewReport = page.getByRole('button',{name:'View report',exact:true});
    await viewReport.click();
    await page.locator('#reportReader').getByText('Will the file run?').waitFor();
    await page.getByRole('button',{name:'View JSON'}).click();
    await page.locator('#previewBody').filter({hasText:'rebuilt_pe'}).waitFor();
    await page.getByRole('button',{name:'Back to overview'}).click();
    await page.locator('#reportReader').waitFor();
    await page.locator('#previewPicker select').selectOption('record.bin');
    await page.locator('#previewBody').filter({hasText:'74 65 73 74'}).waitFor();
    await page.keyboard.press('Escape');
    await page.locator('#preview').waitFor({state:'hidden'});
    assert.ok(await viewReport.evaluate(button => document.activeElement === button));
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
    await page.getByText(/Saved snapshot/).waitFor();
    assert.ok(await page.isDisabled('#save'));
    await page.click('#reset');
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
    await page.reload();
    await page.getByRole('button',{name:'Delete dropped.txt'}).click();
    await page.locator('#sessions').getByText('Cancel',{exact:true}).click();
    await page.locator('#sessions .resume').filter({hasText:'dropped.txt'}).click();
    await savedLocally();
    await page.click('#reset');
    await page.getByRole('button',{name:'Delete dropped.txt'}).click();
    await page.getByText('Confirm delete').click();
    await page.locator('#sessions .resume').filter({hasText:'dropped.txt'}).waitFor({state:'detached'});
    await page.reload();
    await page.locator('#recent').waitFor();
    assert.equal(await page.locator('#sessions .resume').count(),4);
    assert.equal(await page.locator('#sessions').getByText('dropped.txt').count(),0);
    assert.deepEqual(errors,[]);
    console.log('Passed local file, folder, drop, report, comparison, network, session and mobile checks');
  } finally {
    await browser.close();
    server.close();
    await fs.rm(dir,{recursive:true,force:true});
  }
})().catch(e => {console.error(e); process.exitCode=1;});
