// Measure specific UI controls using computed foreground and solid ancestor backgrounds.
// This is a focused regression test. It does not account for images, gradients or assistive technology.
import { chromium, expect } from '@playwright/test';
import assert from 'node:assert/strict';
import path from 'node:path';

const extension = path.resolve('dist');
const context = await chromium.launchPersistentContext('', {
  headless: false, reducedMotion: 'reduce', viewport: { width: 300, height: 620 },
  args: ['--headless=new', '--disable-background-networking',
    '--disable-extensions-except=' + extension, '--load-extension=' + extension],
});
try {
  const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker', { timeout: 15000 });
  const root = 'chrome-extension://' + new URL(worker.url()).host + '/src/';
  const page = await context.newPage();
  const results = {};
  async function check(theme, selectors) {
    await page.evaluate(value => { document.documentElement.dataset.theme = value; }, theme);
    for (const [label, selector] of Object.entries(selectors)) {
      const target = page.locator(selector);
      await expect(target).toBeVisible();
      const ratio = await target.evaluate(element => {
        const canvas = document.createElement('canvas');
        canvas.width = canvas.height = 1;
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        const pixel = () => Array.from(ctx.getImageData(0, 0, 1, 1).data).slice(0, 3);
        const draw = color => {
          ctx.fillStyle = color;
          ctx.fillRect(0, 0, 1, 1);
        };
        const layers = [];
        for (let current = element; current; current = current.parentElement) {
          layers.unshift(getComputedStyle(current).backgroundColor);
        }
        draw('white');
        layers.forEach(draw);
        const bg = pixel();
        draw(getComputedStyle(element).color);
        const light = channels => channels.reduce((sum, byte, index) => {
          const x = byte / 255;
          const linear = x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
          return sum + linear * [0.2126, 0.7152, 0.0722][index];
        }, 0);
        const a = light(bg), b = light(pixel());
        return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      });
      results[theme + '.' + label] = Number(ratio.toFixed(2));
      assert(ratio >= 4.5, theme + '.' + label + ' below project threshold: ' + ratio.toFixed(2));
    }
  }
  const themes = ['dark', 'light'];
  await page.goto(root + 'sidepanel/sidepanel.html');
  await expect(page.locator('#view-overview')).toHaveAttribute('data-state', 'unsupported');
  for (const theme of themes) await check(theme, { panelTab: '.nav-tab.active' });
  await page.locator('#start-here summary').click();
  await page.locator('#start-history-settings').click();
  const active = page.locator('.sp-cat-btn.active');
  await expect(active).toHaveText('History');
  assert((await active.boundingBox()).height >= 32);
  for (const theme of themes) {
    await check(theme, { category: '.sp-cat-btn.active', title: '#sp-sec-history > summary' });
  }
  await page.goto(root + 'options/options.html');
  await page.locator('#section-home details > summary').click();
  for (const theme of themes) {
    await check(theme, { optionsTab: '.nav-item.active', optionsGuide: '#section-home details > summary' });
  }
  assert.equal(await page.evaluate(async () => (await chrome.permissions.getAll()).origins?.length ?? 0), 0);
  console.log(JSON.stringify(results));
} finally {
  await context.close();
}
