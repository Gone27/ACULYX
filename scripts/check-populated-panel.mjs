// Local UI regression budget. Synthetic rows only, no page loads or optional host grants.
import { chromium, expect } from '@playwright/test';
import { resolve } from 'node:path';
import assert from 'node:assert/strict';

const budget = { queueMs: 3000, filterMs: 1200, heapMiB: 96, retainedGrowthMiB: 16 };
const dist = resolve('dist');
const context = await chromium.launchPersistentContext('', {
  headless: false, reducedMotion: 'reduce', viewport: { width: 320, height: 760 },
  args: ['--headless=new', '--disable-background-networking', '--disable-extensions-except=' + dist, '--load-extension=' + dist],
});
try {
  const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto('chrome-extension://' + new URL(worker.url()).host + '/src/sidepanel/sidepanel.html');
  await page.locator('#tab-findings').click();
  const cdp = await context.newCDPSession(page);
  const heap = async () => {
    await cdp.send('HeapProfiler.collectGarbage');
    return Math.round((await cdp.send('Runtime.getHeapUsage')).usedSize / 1048576 * 10) / 10;
  };
  const samples = [];
  for (let iteration = 0; iteration < 5; iteration++) {
    const start = await page.evaluate(() => performance.now());
    await worker.evaluate(pass => {
      const now = Date.now();
      const origin = 'https://sample.invalid';
      const row = (index, media) => {
        const url = origin + '/synthetic/' + index;
        return {
          id: [pass, media, index].join('-'), origin, url, timestamp: now,
          title: 'Synthetic row ' + index, sourceSensor: 'S2', tier: 'observed',
          potential: 'info', confidence: 0.7, scopeStatus: 'unknown', tags: [],
          ruleId: media ? 'MEDIA-CLASS-001' : 'END-001', family: media ? 'F8' : 'F2',
          needs: ['Review sample'], doesNotProve: [], evidence: { preview: 'Example', location: url },
          ...(media ? { mediaObservation: {
            mediaSpecVersion: '1.0', resourceClass: 'pdf', subtype: 'media-resource',
            observationKind: 'declared-reference', observedVia: 'dom-attribute', sanitizedUrl: url,
            identity: String(index).padStart(64, '0'), evidenceStage: 'classified', observedAt: now,
            evidenceStates: ['observed-in-page', 'declared-reference', 'access-not-checked'],
            scopeStatus: 'unknown', isBareImage: false,
          } } : {}),
        };
      };
      return chrome.runtime.sendMessage({
        type: 'LEAD_STATE_UPDATE', origin, leads: Array.from({ length: 250 }, (_, i) => row(i, false)),
        mediaLeads: Array.from({ length: 40 }, (_, i) => row(i, true)), activeChains: [],
      }).catch(() => undefined);
    }, iteration);
    await page.waitForFunction(pass => document.getElementById('sp-lead-card-' + pass + '-false-249') !== null, iteration, { timeout: 5000 });
    const times = await page.evaluate(async t => {
      const frame = () => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(performance.now()))));
      const queueMs = Math.round(await frame() - t);
      const search = document.querySelector('#leads-search-input');
      const filter = async text => {
        const before = performance.now();
        search.value = text;
        search.dispatchEvent(new Event('input'));
        return Math.round(await frame() - before);
      };
      const filterMs = await filter('Synthetic row 249');
      const filtered = document.querySelectorAll('#sp-leads-list .lead-card').length;
      const resetMs = await filter('');
      return { queueMs, filterMs, resetMs, filtered };
    }, start);
    assert.equal(times.filtered, 1);
    await expect(page.locator('#sp-leads-list .lead-card')).toHaveCount(250);
    await expect(page.locator('#sp-media-list > *')).toHaveCount(40);
    samples.push({ ...times, heapMiB: await heap() });
  }
  const growth = +(samples.at(-1).heapMiB - samples[0].heapMiB).toFixed(1);
  console.log(JSON.stringify({ browser: context.browser().version(), budget, samples, growth }));
  assert.deepEqual(errors, []);
  assert(samples.every(s => s.queueMs <= budget.queueMs && s.resetMs <= budget.queueMs &&
    s.filterMs <= budget.filterMs && s.heapMiB <= budget.heapMiB));
  assert(growth <= budget.retainedGrowthMiB);
} finally {
  await context.close();
}
