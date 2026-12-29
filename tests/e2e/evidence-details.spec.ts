/**
 * @file evidence-details.spec.ts
 * Playwright E2E regression tests for per-card "View evidence details" disclosure.
 *
 * Verifies:
 * 1. Non-F1 leads without additional retained details omit the disclosure button.
 * 2. Expanding one finding card reveals context, sanitized excerpt, extracted names,
 *    truncation notice, and provenance while keeping sibling cards collapsed.
 * 3. F1 credential leads support keyboard activation (Enter / Space), display the
 *    non-retention secret notice, and never expose secret canary values or execute HTML.
 * 4. Narrow 320px sidepanel layout wraps cleanly without horizontal page overflow.
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import { test, expect, chromium } from '@playwright/test';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const extensionPath = path.resolve(__dirname, '../../dist');

test.describe('Sidepanel Evidence Details Disclosure E2E', () => {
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

  test('discloses retained evidence safely with keyboard accessibility, isolation, and narrow-width wrapping', async () => {
    const testExtDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-evidence-'));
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
      await sidepanelPage.setViewportSize({ width: 320, height: 720 });
      await sidepanelPage.emulateMedia({ reducedMotion: 'reduce' });

      let dialogTriggered = false;
      sidepanelPage.on('dialog', async (d) => {
        dialogTriggered = true;
        await d.dismiss();
      });

      await sidepanelPage.goto(`chrome-extension://${extensionId}/src/sidepanel/sidepanel.html`);
      await sidepanelPage.click('#tab-findings');
      await expect(sidepanelPage.locator('#view-findings')).toBeVisible();

      const rawCanary = 'CANARY_UI_SECRET_NEVER_LEAK_98765';

      await background.evaluate(async (canary) => {
        const bareLead = {
          id: 'LD-EVID-BARE',
          ruleId: 'END-001',
          family: 'F2',
          tier: 'observed',
          potential: 'info',
          confidence: 0.9,
          title: 'Bare Endpoint Lead',
          needs: [],
          doesNotProve: [],
          evidence: {
            preview: '/api/health',
            location: 'https://app.example.com/bundle.js',
          },
          tags: [],
          scopeStatus: 'in-scope',
          timestamp: Date.now(),
          origin: 'https://app.example.com',
          url: 'https://app.example.com/bundle.js',
          sourceSensor: 'S2',
        };

        const bodyLead = {
          id: 'LD-EVID-BODY',
          ruleId: 'ERR-001',
          family: 'F7',
          tier: 'observed',
          potential: 'high',
          confidence: 0.95,
          title: 'Python Traceback Disclosed',
          needs: [],
          doesNotProve: [],
          evidence: {
            preview: 'Disc...back (len 26) [0123456789abcdef]',
            location: 'https://app.example.com/error',
            context: 'Detected Python Traceback in response body with <img src=x onerror=alert(1)>',
            extractedNames: ['views.py', 'render_profile'],
            sanitizedExcerpt:
              `Traceback (most recent call last):\n  File "/srv/very_long_segment_${'a'.repeat(120)}/views.py", line 42\n<script>alert('xss')</script>`,
            excerptTruncated: true,
          },
          tags: ['stack-trace'],
          scopeStatus: 'in-scope',
          timestamp: Date.now(),
          origin: 'https://app.example.com',
          url: 'https://app.example.com/error',
          sourceSensor: 'S1',
          verdict: {
            status: 'likely',
            evidenceStatus: 'observed',
            scopeStatus: 'in-scope',
            securityAssessment: 'likely',
            method: 'passive',
            summary: 'Stack trace observed in response body.',
            checks: [],
            missing: ['Confirm source disclosure severity'],
            verifiedAt: Date.now(),
          },
        };

        const f1Lead = {
          id: 'LD-EVID-F1',
          ruleId: 'SEC-001',
          family: 'F1',
          tier: 'observed',
          potential: 'critical',
          confidence: 0.99,
          title: 'Exposed GitHub Token',
          credentialCheck: { provider: 'github', tokenFamily: 'piakim@example.test', status: 'unknown',
            checkedAt: 0, details: 'Unsupported piakim@example.test', extra: 'UNKNOWN_PROPERTY' },
          needs: [],
          doesNotProve: [],
          evidence: {
            preview: 'ghp_...89 (len 40) [abcdef0123456789]',
            location: 'https://app.example.com/config.js',
            context: `Detected token near ${canary}`,
          },
          tags: ['secret'],
          scopeStatus: 'in-scope',
          timestamp: Date.now(),
          origin: 'https://app.example.com',
          url: 'https://app.example.com/config.js',
          sourceSensor: 'S2',
        };

        await chrome.runtime.sendMessage({
          type: 'LEAD_STATE_UPDATE',
          origin: 'https://app.example.com',
          leads: [bareLead, bodyLead, f1Lead],
          activeChains: [],
          stats: { total: 3, critical: 1, high: 1, medium: 0, low: 0, info: 1 },
        }).catch(() => {});
      }, rawCanary);

      const bareCard = sidepanelPage.locator('#sp-lead-card-LD-EVID-BARE');
      const bodyCard = sidepanelPage.locator('#sp-lead-card-LD-EVID-BODY');
      const f1Card = sidepanelPage.locator('#sp-lead-card-LD-EVID-F1');

      await expect(bareCard).toBeVisible({ timeout: 5000 });
      await expect(bodyCard).toBeVisible();
      await expect(f1Card).toBeVisible();

      await f1Card.getByRole('button', { name: 'Preview report' }).click();
      const preview = sidepanelPage.locator('#finding-preview-text');
      await expect(preview).toBeVisible();
      await expect(sidepanelPage.locator('#finding-preview-mode')).toHaveValue('envelope-md');
      await expect(preview).not.toContainText('app.example.com');
      await sidepanelPage.locator('#finding-preview-mode').selectOption('detailed-md');
      await expect(sidepanelPage.locator('#finding-privacy')).toContainText('Contains site and evidence data');
      await expect(preview).toContainText('Credential Liveness Check');
      await sidepanelPage.evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', { value: {
          writeText: (text: string) => { sessionStorage.setItem('mock-copy', text); return Promise.resolve(); },
        } });
      });
      await sidepanelPage.locator('#finding-copy').click();
      const copied = await sidepanelPage.evaluate(() => sessionStorage.getItem('mock-copy'));
      expect(copied).toBe(await preview.textContent());
      expect(copied).not.toMatch(/piakim|UNKNOWN_PROPERTY/);
      await expect(preview).not.toContainText(rawCanary);
      await sidepanelPage.keyboard.press('Escape');
      await expect(preview).toHaveText('');

      const files: string[] = [];
      sidepanelPage.on('download', file => files.push(file.suggestedFilename()));
      for (const format of ['md', 'json', 'sarif', 'csv']) {
        await sidepanelPage.locator('#export-leads-' + format + '-btn').click();
        const output = sidepanelPage.locator('#output-content');
        await expect(output).toBeVisible();
        await expect(output).not.toHaveText('');
        await expect(output).not.toContainText(/piakim|UNKNOWN_PROPERTY/);
        expect(files).toEqual([]);
        if (format !== 'csv') {
          await sidepanelPage.keyboard.press('Escape');
          await expect(output).toHaveText('');
        } else {
          const text = await output.textContent();
          const download = sidepanelPage.waitForEvent('download');
          await sidepanelPage.locator('#output-confirm').click();
          expect(fs.readFileSync(await (await download).path(), 'utf8')).toBe(text);
        }
      }
      const review = f1Card.locator('.review-label-select');
      await review.selectOption('not-a-finding');
      const reason = sidepanelPage.locator('#triage-reason');
      await expect(reason).toBeVisible();
      await reason.getByRole('button', { name: 'Save reason' }).click();
      await expect(reason).toBeVisible();
      await sidepanelPage.keyboard.press('Escape');
      await expect(review).toHaveValue('unreviewed');
      await review.selectOption('not-a-finding');
      await reason.locator('select').selectOption('wrong-context');
      await reason.getByRole('button', { name: 'Save reason' }).click();
      await expect(reason).toBeHidden();
      await expect(review).toHaveValue('not-a-finding');

      // 1. Bare lead suppresses the button
      await expect(bareCard.locator('.lead-evidence-toggle')).toHaveCount(0);

      // 2. Non-F1 detailed lead toggles independently
      const bodyToggle = bodyCard.locator('.lead-evidence-toggle');
      const f1Toggle = f1Card.locator('.lead-evidence-toggle');
      await expect(bodyToggle).toHaveText('View evidence details');
      await expect(bodyToggle).toHaveAttribute('aria-expanded', 'false');
      const bodyControlsId = await bodyToggle.getAttribute('aria-controls');
      expect(bodyControlsId).toBeTruthy();

      const bodyRegion = sidepanelPage.locator(`#${bodyControlsId}`);
      await expect(bodyRegion).toBeHidden();

      await bodyToggle.click();
      await expect(bodyToggle).toHaveText('Hide evidence details');
      await expect(bodyToggle).toHaveAttribute('aria-expanded', 'true');
      await expect(bodyRegion).toBeVisible();
      await expect(bodyRegion).toContainText('views.py, render_profile');
      await expect(bodyRegion).toContainText('Traceback (most recent call last):');
      await expect(bodyRegion).toContainText('Excerpt truncated to safe display limit (2,000 characters).');
      await expect(bodyRegion).toContainText('Rule: ERR-001');
      await expect(bodyRegion).toContainText('<script>alert(\'xss\')</script>');
      expect(dialogTriggered).toBe(false);

      // Sibling F1 card remains collapsed
      await expect(f1Toggle).toHaveAttribute('aria-expanded', 'false');

      // 3. F1 card keyboard activation (Enter to open, Space to close) & secret notice
      const f1ControlsId = await f1Toggle.getAttribute('aria-controls');
      const f1Region = sidepanelPage.locator(`#${f1ControlsId}`);
      await f1Toggle.focus();
      await sidepanelPage.keyboard.press('Enter');
      await expect(f1Toggle).toHaveAttribute('aria-expanded', 'true');
      await expect(f1Toggle).toHaveText('Hide evidence details');
      await expect(f1Region).toBeVisible();
      await expect(f1Region).toContainText('Secret value is intentionally hidden; the original was not retained.');

      // Never expose raw canary in DOM / attributes
      const htmlSnapshot = await sidepanelPage.evaluate(() => document.documentElement.outerHTML);
      expect(htmlSnapshot).not.toContain(rawCanary);

      // Space collapses it back
      await sidepanelPage.keyboard.press('Space');
      await expect(f1Toggle).toHaveAttribute('aria-expanded', 'false');
      await expect(f1Region).toBeHidden();

      // 4. Narrow 320px viewport layout check (no horizontal document overflow)
      const overflowCheck = await sidepanelPage.evaluate(() => ({
        docScrollWidth: document.documentElement.scrollWidth,
        docClientWidth: document.documentElement.clientWidth,
      }));
      expect(overflowCheck.docScrollWidth).toBeLessThanOrEqual(overflowCheck.docClientWidth + 2);
    } finally {
      if (context) await context.close();
    }
  });
});
