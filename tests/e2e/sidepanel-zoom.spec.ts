/**
 * @file sidepanel-zoom.spec.ts
 * Playwright E2E regression tests for crisp lossless Sidepanel pinch & mouse zoom.
 *
 * Verifies:
 * 1. Two-finger pinch out (WheelEvent ctrlKey=true, deltaY < 0) zooms in cleanly.
 * 2. Two-finger pinch in (WheelEvent ctrlKey=true, deltaY > 0) zooms out cleanly.
 * 3. Regular wheel scroll (ctrlKey=false) does NOT alter zoom level.
 * 4. CSS `zoom` is used cleanly with zero raster `transform: scale(...)` blur,
 *    preserving crisp text/SVG/wordmark rendering and viewport layout height.
 * 5. Header + / - / 100% reset buttons and Ctrl+ +/-/0 keyboard shortcuts work and persist across reload.
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import { test, expect, chromium } from '@playwright/test';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const extensionPath = path.resolve(__dirname, '../../dist');

test.describe('Sidepanel Lossless Pinch & Mouse Zoom E2E', () => {
  const tempDirs: string[] = [];

  test.afterAll(() => {
    for (const dir of tempDirs) {
      if (fs.existsSync(dir)) {
        try {
          fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
        } catch {
          // Safe cleanup
        }
      }
    }
  });

  test('pinch-out zooms in, pinch-in zooms out cleanly without compositor bitmap scaling', async () => {
    const testExtDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-zoom-'));
    tempDirs.push(testExtDir);
    fs.cpSync(extensionPath, testExtDir, { recursive: true });

    let context;
    try {
      context = await chromium.launchPersistentContext('', {
        headless: false,
        args: [
          '--headless=new',
          `--disable-extensions-except=${testExtDir}`,
          `--load-extension=${testExtDir}`,
        ],
      });

      let [background] = context.serviceWorkers();
      if (!background) {
        background = await context.waitForEvent('serviceworker', { timeout: 10_000 });
      }
      expect(background).toBeDefined();
      const extensionId = background.url().split('/')[2];
      expect(extensionId).toBeDefined();

      const sidepanelPage = await context.newPage();
      await sidepanelPage.setViewportSize({ width: 420, height: 720 });
      await sidepanelPage.goto(`chrome-extension://${extensionId}/src/sidepanel/sidepanel.html`);

      const zoomResetBtn = sidepanelPage.locator('#zoom-reset-btn');
      const zoomInBtn = sidepanelPage.locator('#zoom-in-btn');
      const zoomOutBtn = sidepanelPage.locator('#zoom-out-btn');

      await expect(zoomResetBtn).toHaveText('100%');

      // 1. Plain wheel scroll (ctrlKey=false) must NOT change zoom
      await sidepanelPage.evaluate(() => {
        window.dispatchEvent(new WheelEvent('wheel', { deltaY: -120, ctrlKey: false, cancelable: true }));
      });
      await expect(zoomResetBtn).toHaveText('100%');

      // 2. Two-finger pinch out (ctrlKey=true, negative deltaY) -> zooms IN
      await sidepanelPage.evaluate(() => {
        for (let i = 0; i < 6; i++) {
          window.dispatchEvent(new WheelEvent('wheel', { deltaY: -40, ctrlKey: true, cancelable: true }));
        }
      });

      const zoomedInState = await sidepanelPage.evaluate(() => {
        const rootStyle = getComputedStyle(document.documentElement);
        const bodyRect = document.body.getBoundingClientRect();
        const wm = document.querySelector<HTMLImageElement>('.header-wordmark');
        return {
          zoomCss: rootStyle.zoom,
          transformCss: rootStyle.transform,
          label: document.getElementById('zoom-reset-btn')?.textContent ?? '',
          zoomAttr: document.documentElement.getAttribute('data-zoom-state'),
          bodyHeightPx: bodyRect.height,
          bodyWidthPx: bodyRect.width,
          innerHeight: window.innerHeight,
          innerWidth: window.innerWidth,
          wmNaturalW: wm?.naturalWidth ?? 0,
        };
      });

      expect(Number(zoomedInState.zoomCss)).toBeGreaterThan(1.4);
      expect(zoomedInState.transformCss).toBe('none');
      expect(zoomedInState.zoomAttr).toBe('in');
      expect(zoomedInState.wmNaturalW).toBe(1024);
      expect(Math.abs(zoomedInState.bodyHeightPx - zoomedInState.innerHeight)).toBeLessThanOrEqual(4);
      expect(Math.abs(zoomedInState.bodyWidthPx - zoomedInState.innerWidth)).toBeLessThanOrEqual(4);
      expect(zoomedInState.label).not.toBe('100%');

      // 3. Two-finger pinch in (ctrlKey=true, positive deltaY) -> zooms OUT below 100%
      await sidepanelPage.evaluate(() => {
        for (let i = 0; i < 12; i++) {
          window.dispatchEvent(new WheelEvent('wheel', { deltaY: 40, ctrlKey: true, cancelable: true }));
        }
      });

      const zoomedOutVal = await sidepanelPage.evaluate(() => Number(getComputedStyle(document.documentElement).zoom));
      expect(zoomedOutVal).toBeLessThan(1.0);
      await expect(sidepanelPage.locator('html')).toHaveAttribute('data-zoom-state', 'out');

      // 4. Button Reset, + / - buttons, Keyboard shortcuts, and persistence across reload
      await zoomResetBtn.click();
      await expect(zoomResetBtn).toHaveText('100%');

      await zoomInBtn.click();
      await zoomInBtn.click();
      await expect(zoomResetBtn).toHaveText('120%');

      await zoomOutBtn.click();
      await expect(zoomResetBtn).toHaveText('110%');

      // Keyboard Ctrl+= and Ctrl+0
      await sidepanelPage.keyboard.press('Control+Equal');
      await expect(zoomResetBtn).toHaveText('120%');

      // Wait briefly for debounced storage save, then reload and verify persisted zoom
      await sidepanelPage.waitForTimeout(250);
      await sidepanelPage.reload();
      await expect(sidepanelPage.locator('#zoom-reset-btn')).toHaveText('120%');

      await sidepanelPage.keyboard.press('Control+0');
      await expect(sidepanelPage.locator('#zoom-reset-btn')).toHaveText('100%');
    } finally {
      if (context) await context.close();
    }
  });
});
