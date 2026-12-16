const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const {pathToFileURL} = require('node:url');
const path = require('node:path');
const fs = require('node:fs/promises');
const os = require('node:os');

(async () => {
  const browser = await chromium.launch({executablePath:process.env.REVIEW_BROWSER || undefined});
  const dir = await fs.mkdtemp(path.join(os.tmpdir(),'review-test-'));
  try {
    const page = await browser.newPage({viewport:{width:1280,height:820}});
    const errors = [];
    page.on('pageerror',e => errors.push(e.message));
    page.on('request',r => {if (/^https?:/.test(r.url())) errors.push('Unexpected network request');});
    page.setDefaultTimeout(5000);
    await page.goto(pathToFileURL(path.resolve(__dirname,'../index.html')).href);
    await page.click('#demo');
    await page.getByText('Reconstruction evidence · 2 / 5').waitFor();
    await page.getByText('2 of 2 hashes match').waitFor();
    await page.locator('nav button').filter({hasText:'Compare'}).click();
    await page.getByText('Compare files',{exact:true}).click();
    await page.getByText('Identical files').waitFor();
    await page.locator('nav button').filter({hasText:'Network'}).click();
    await page.locator('summary').click();
    assert.match(await page.locator('pre').innerText(),/text_utf8/);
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
    await page.getByText('batch · 2 inputs',{exact:true}).waitFor();
    await page.click('#reset');
    await fs.unlink(saved);
    await fs.writeFile(path.join(dir,'record.txt'),'ok');
    await fs.writeFile(path.join(dir,'report.json'),JSON.stringify({
      format:'zip',input:{name:'example.zip'},layers:[{path:'record.txt',size:2,
        sha256:require('node:crypto').createHash('sha256').update('ok').digest('hex')}]}));
    await page.setInputFiles('#folder',dir);
    await page.getByText('1 of 1 hashes match').waitFor();
    await page.setViewportSize({width:390,height:844});
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.click('#reset');
    await page.evaluate(() => {
      const dataTransfer = new DataTransfer();
      dataTransfer.items.add(new File(['test'],'dropped.txt'));
      window.dispatchEvent(new DragEvent('drop',{dataTransfer}));
    });
    await page.getByText('dropped.txt',{exact:true}).waitFor();
    await page.setInputFiles('#files',{name:'message.txt.gz',mimeType:'application/gzip',
      buffer:require('node:zlib').gzipSync('local message')});
    await page.getByRole('button',{name:'Unpack',exact:true}).click();
    const [member] = await Promise.all([page.waitForEvent('download'),page.getByText('Save file',{exact:true}).click()]);
    assert.equal(await fs.readFile(await member.path(),'utf8'),'local message');
    assert.deepEqual(errors,[]);
    console.log('Passed local file, folder, drop, report, comparison, network, session and mobile checks');
  } finally {
    await browser.close();
    await fs.rm(dir,{recursive:true,force:true});
  }
})().catch(e => {console.error(e); process.exitCode=1;});
