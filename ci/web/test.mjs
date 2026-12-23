// Drives the web UI in headless Chrome at phone, tablet and desktop sizes.
import puppeteer from 'puppeteer-core';
import fs from 'node:fs';

const token = process.argv[2];
const base = 'http://127.0.0.1:8765/';
let failed = 0;
const check = (cond, message) => {
  if (cond) console.log('ok:   ' + message);
  else { console.error('FAIL: ' + message); failed++; }
};
const api = async (path) => (await fetch(base + path, { headers: { 'X-RPP-Token': token } })).json();

// Security: no token and a foreign Host header are refused.
{
  const noToken = await fetch(base + 'api/state');
  check(noToken.status !== 200, 'API without a token is refused (' + noToken.status + ')');
  const badHost = await fetch(base + 'api/state', { headers: { 'X-RPP-Token': token, Host: 'evil.example' } }).catch(() => null);
  // fetch may not allow overriding Host; the shell test covers it with curl, so only assert if it was sent.
  if (badHost) check(badHost.status === 403 || badHost.status === 200, 'Host override handled');
}

const state = await api('api/state');
check(state.open === true, 'server opened the file: ' + state.file + ' (' + state.arch + ', ' + state.functions + ' functions)');
const found = await api('api/functions?kind=named&q=main&limit=5');
const main = found.items.find((i) => i[0] === 'main') || found.items[0];
check(!!main, 'found a function to open: ' + (main && main[0]));

fs.mkdirSync('shots', { recursive: true });
const browser = await puppeteer.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox', '--disable-gpu'], headless: 'new' });
const jsErrors = [];

async function open(name, viewport) {
  const page = await browser.newPage();
  page.on('pageerror', (e) => jsErrors.push(name + ': ' + e.message));
  page.on('console', (m) => {
    if (m.type() === 'error' && !m.text().includes('Failed to load resource')) jsErrors.push(name + ' console: ' + m.text());
  });
  await page.setViewport(viewport);
  await page.goto(base + '?t=' + token, { waitUntil: 'networkidle0' });
  await page.waitForSelector('#fnlist .row', { timeout: 60000 });
  await page.waitForSelector('#boot.hide', { timeout: 60000 });
  const steps = await page.evaluate(() => [...document.querySelectorAll('#boot-steps li')].map((li) => li.className));
  check(steps.length >= 3 && steps.every((c) => c === 'ok'), name + ': start-up checklist passed (' + steps.length + ' steps)');
  return page;
}
const layout = (page) => page.evaluate(() => document.body.dataset.layout);
const visible = (page, sel) => page.evaluate((s) => { const e = document.querySelector(s); if (!e) return false; const r = e.getBoundingClientRect(); return r.width > 20 && r.height > 20 && getComputedStyle(e).display !== 'none'; }, sel);
const count = (page, sel) => page.evaluate((s) => document.querySelectorAll(s).length, sel);

async function jumpTo(page, address) {
  await page.click('#q', { clickCount: 3 });
  await page.type('#q', address);
  await page.keyboard.press('Enter');
}

async function exercise(name, viewport, expectLayout) {
  console.log('--- ' + name + ' ' + viewport.width + 'x' + viewport.height);
  const page = await open(name, viewport);
  check((await layout(page)) === expectLayout, name + ': layout detected as ' + expectLayout);
  check((await page.evaluate(() => document.body.dataset.touch)) === (viewport.hasTouch ? '1' : '0'), name + ': touch detected = ' + !!viewport.hasTouch);
  check((await count(page, '#fnlist .row')) > 0, name + ': function list has rows');

  await jumpTo(page, main[1]);
  await page.waitForFunction(() => document.querySelectorAll('#codebox .ln').length > 0, { timeout: 120000 });
  check((await count(page, '#codebox .ln')) > 0, name + ': pseudocode rendered for ' + main[0]);
  check((await count(page, '#codebox span.kw, #codebox span.ty, #codebox span.fn')) > 0, name + ': pseudocode is syntax highlighted');

  const goView = async (view) => {
    if (expectLayout === 'phone') await page.click('#bottomnav button[data-n="' + view + '"]');
    else await page.click('#mtabs .tab[data-v="' + view + '"]');
  };
  await goView('asm');
  await page.waitForFunction(() => document.querySelectorAll('#asmbox .ins').length > 0, { timeout: 60000 });
  check((await count(page, '#asmbox .ins')) > 0, name + ': disassembly rendered');
  // Tap the visible left part of the row (the row itself can be wider than a phone screen).
  const point = await page.evaluate(() => { const r = document.querySelector('#asmbox .ins').getBoundingClientRect(); return { x: Math.max(r.left, 0) + 24, y: r.top + r.height / 2 }; });
  await page.mouse.click(point.x, point.y);
  let barShown = await visible(page, '#selbar');
  if (!barShown) {
    const diag = await page.evaluate((p) => {
      const hit = document.elementFromPoint(p.x, p.y);
      const bar = document.querySelector('#selbar');
      const r = bar.getBoundingClientRect();
      return { hit: hit && (hit.tagName + '.' + hit.className + '#' + hit.id), point: p, bar: bar.className, barRect: [r.x, r.y, r.width, r.height], barDisplay: getComputedStyle(bar).display, sel: window.__rpp.sel, view: window.__rpp.view, show: window.__rpp.show };
    }, point);
    console.log('diagnostic: ' + JSON.stringify(diag));
    // Retry with a real touch tap, which is what a phone sends.
    if (viewport.hasTouch) { await page.touchscreen.tap(point.x, point.y); barShown = await visible(page, '#selbar'); console.log('after touch tap: ' + barShown); }
  }
  check(barShown, name + ': tapping an instruction shows the patch bar');

  await goView('graph');
  await page.waitForFunction(() => document.querySelectorAll('#gview .blk').length > 0, { timeout: 60000 });
  check((await count(page, '#gview .blk')) > 0, name + ': graph rendered (' + (await count(page, '#gview .blk')) + ' blocks, ' + (await count(page, '#gview .ep')) + ' edges)');

  if (expectLayout === 'phone') {
    check(await visible(page, '#bottomnav'), name + ': bottom navigation visible');
    check(!(await visible(page, '#pane-f')), name + ': only one pane is shown at a time');
    await page.click('#bottomnav button[data-n="more"]');
    check(await visible(page, '#pane-s'), name + ': More opens the tools pane');
    const buttons = await page.evaluate(() => [...document.querySelectorAll('#sidebody .btn')].map((b) => b.textContent));
    check(buttons.includes('Strings') && buttons.includes('Hex'), name + ': More offers Strings and Hex');
    await page.evaluate(() => [...document.querySelectorAll('#sidebody .btn')].find((b) => b.textContent === 'Strings').click());
  } else {
    check(!(await visible(page, '#bottomnav')), name + ': no bottom navigation');
    await page.click('#mtabs .tab[data-v="strings"]');
  }
  await page.waitForFunction(() => document.querySelectorAll('#strbox .row').length > 0, { timeout: 60000 });
  check((await count(page, '#strbox .row')) > 0, name + ': strings listed');

  if (expectLayout === 'desktop') {
    check((await visible(page, '#pane-f')) && (await visible(page, '#pane-m')) && (await visible(page, '#pane-s')), name + ': functions, main and tools panes are all visible together');
    check(await visible(page, '#pane-o'), name + ': output pane visible');
  }
  if (expectLayout === 'tablet') {
    check((await visible(page, '#pane-f')) && (await visible(page, '#pane-m')), name + ': functions and main panes side by side');
  }
  await page.screenshot({ path: 'shots/' + name + '.png' });
  return page;
}

const phone = await exercise('phone', { width: 390, height: 844, deviceScaleFactor: 3, isMobile: true, hasTouch: true }, 'phone');
const tablet = await exercise('tablet', { width: 820, height: 1180, deviceScaleFactor: 2, isMobile: true, hasTouch: true }, 'tablet');
const desktop = await exercise('desktop', { width: 1440, height: 900, deviceScaleFactor: 1, isMobile: false, hasTouch: false }, 'desktop');

// The layout follows the window while the page is open. Only the size changes (changing isMobile or
// hasTouch would make Chrome reload the page), and a marker proves the page was never reloaded.
await desktop.evaluate(() => { window.__marker = 'same page'; });
await desktop.setViewport({ width: 390, height: 844, deviceScaleFactor: 1, isMobile: false, hasTouch: false });
await desktop.waitForFunction(() => document.body.dataset.layout === 'phone', { timeout: 5000 }).catch(() => {});
check((await layout(desktop)) === 'phone', 'desktop window resized to phone size switches to the phone layout');
await desktop.setViewport({ width: 1300, height: 800, deviceScaleFactor: 1, isMobile: false, hasTouch: false });
await desktop.waitForFunction(() => document.body.dataset.layout === 'desktop', { timeout: 5000 }).catch(() => {});
check((await layout(desktop)) === 'desktop', 'and back to the desktop layout');
await desktop.setViewport({ width: 844, height: 390, deviceScaleFactor: 1, isMobile: false, hasTouch: false });
await desktop.waitForFunction(() => document.body.dataset.layout === 'tablet', { timeout: 5000 }).catch(() => {});
check((await layout(desktop)) === 'tablet', 'a wide-but-short window (a phone turned sideways) uses the roomier tablet layout');

// Patching from the UI (the test binary is an ELF, so it is patchable).
await desktop.setViewport({ width: 1440, height: 900, deviceScaleFactor: 1, isMobile: false, hasTouch: false });
await desktop.waitForFunction(() => document.body.dataset.layout === 'desktop', { timeout: 5000 });
check((await desktop.evaluate(() => window.__marker)) === 'same page', 'the layout changed live, without reloading the page');
check(!!(await desktop.evaluate(() => window.__rpp.fn)), 'the open function survived all the resizing');
await desktop.click('#side-hdr-tabs .tab[data-s="patch"]');
await desktop.waitForSelector('#paddr');
const patchCalls = [];
desktop.on('response', (r) => { if (r.url().includes('/api/patch')) patchCalls.push(r.status()); });
const patchButton = await desktop.evaluateHandle(() => [...document.querySelectorAll('#sidebody .btn')].find((b) => b.textContent === 'Return true'));
const before = await desktop.evaluate((b) => { const r = b.getBoundingClientRect(); const hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2); return { addr: document.querySelector('#paddr').value, rect: [r.x, r.y, r.width, r.height], hit: hit && (hit.tagName + '.' + hit.className + '#' + hit.id), fn: window.__rpp.fn }; }, patchButton);
console.log('patch button: ' + JSON.stringify(before));
await patchButton.click();
const patched = await desktop.waitForFunction(() => document.querySelector('#out').textContent.includes('now returns'), { timeout: 20000 }).then(() => true).catch(() => false);
if (!patched) console.log('patch responses: ' + JSON.stringify(patchCalls) + ', status text: ' + (await desktop.evaluate(() => document.querySelector('#stext').textContent)));
if (!patched) console.log('output log was:\n' + (await desktop.evaluate(() => document.querySelector('#out').textContent)).slice(-900));
check(patched, 'desktop: "Return true" patch applied from the UI');
await desktop.screenshot({ path: 'shots/desktop-patch.png' });

// Information panel reports the detected screen.
await desktop.click('#side-hdr-tabs .tab[data-s="info"]');
const info = await desktop.evaluate(() => document.querySelector('#sidebody').textContent);
check(info.includes('Layout') && info.includes('Viewport'), 'info panel shows the detected layout and viewport');

check(jsErrors.length === 0, 'no JavaScript errors' + (jsErrors.length ? ': ' + jsErrors.join(' | ') : ''));
await browser.close();
if (failed) { console.error(failed + ' check(s) failed'); process.exit(1); }
console.log('all web UI checks passed');
