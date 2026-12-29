/**
 * Local, empty-profile UI sample. No host grants, website visits, active operations or customer data.
 * Run from the project root after building. Optionally supply an unpacked Chromium release directory.
 */
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { resolve } from 'node:path';
import { chromium } from 'playwright';

const extension = resolve(process.argv[2] ?? 'dist');
const cycles = Number(process.argv[3] ?? 1);
assert(Number.isSafeInteger(cycles) && cycles > 0 && cycles <= 5, 'Choose 1 to 5 passes');
const started = performance.now();
const context = await chromium.launchPersistentContext('', {
  headless: false,
  reducedMotion: 'reduce',
  args: ['--headless=new', '--disable-background-networking',
    '--disable-extensions-except=' + extension, '--load-extension=' + extension],
});
try {
  const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker', { timeout: 15000 });
  const launchToWorkerMs = Math.round(performance.now() - started);
  const root = 'chrome-extension://' + new URL(worker.url()).host;
  const page = await context.newPage();
  let errors = 0;
  page.on('pageerror', () => { errors++; });
  await page.addInitScript(() => {
    // Count API invocations from this document only. Never inspect the arguments.
    const calls = { reads: 0, writes: 0 };
    window.uiStorageCounts = calls;
    for (const area of [chrome.storage.local, chrome.storage.session]) {
      if (!area) continue;
      for (const method of ['get', 'set', 'remove', 'clear']) {
        const original = area[method].bind(area);
        area[method] = (...args) => {
          calls[method === 'get' ? 'reads' : 'writes']++;
          return original(...args);
        };
      }
    }
  });
  const samples = [];
  // Separate run so forced collection cannot bias the timing sample.
  const memory = process.argv[4] === '--memory' ? await context.newCDPSession(page) : null;
  const widths = [300, 320, 340, 380, 420];
  for (let i = 0; i < widths.length * cycles; i++) {
    const pass = Math.floor(i / widths.length);
    const width = widths[(i + pass) % widths.length];
    await page.setViewportSize({ width, height: 760 });
    await page.goto(root + '/src/sidepanel/sidepanel.html');
    await page.waitForFunction(() => document.querySelector('#view-overview')?.dataset.state === 'unsupported',
      undefined, { timeout: 10000 });
    await page.locator('#start-here summary').focus();
    await page.keyboard.press('Enter');
    await page.locator('#start-monitoring-settings').waitFor({ state: 'visible' });
    await page.waitForFunction(() => performance.getEntriesByName('first-contentful-paint').length > 0,
      undefined, { timeout: 5000 });
    const metrics = await page.evaluate(async () => {
      const view = document.getElementById('view-overview');
      const access = await chrome.permissions.getAll();
      const paint = performance.getEntriesByName('first-contentful-paint')[0];
      return {
        width: innerWidth, overflow: view.scrollWidth > view.clientWidth,
        grants: access.origins?.length ?? 0,
        firstContentfulPaintMs: paint ? Math.round(paint.startTime) : null,
        guideOpenMs: Math.round(performance.now()),
        heapBytesEstimate: performance.memory?.usedJSHeapSize ?? null,
        ...window.uiStorageCounts,
      };
    });
    assert.equal(metrics.grants, 0);
    assert.equal(metrics.overflow, false);
    if (memory) {
      if (i === 0 || i % widths.length === widths.length - 1) {
        await memory.send('HeapProfiler.collectGarbage');
        const { usedSize } = await memory.send('Runtime.getHeapUsage');
        const { documents, nodes, jsEventListeners } = await memory.send('Memory.getDOMCounters');
        samples.push({ document: i + 1, afterCollectionBytes: usedSize, documents, nodes, jsEventListeners });
      }
    } else {
      samples.push({ pass: pass + 1, ...metrics });
    }
  }
  assert.equal(errors, 0);
  console.log(JSON.stringify({
    version: 2, cycles, measurement: memory ? 'after-collection' : 'timing', browser: context.browser()?.version(), launchToWorkerMs, errors, samples,
  }, null, 2));
} finally {
  await context.close();
}
