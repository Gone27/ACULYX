import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test, expect, chromium } from '@playwright/test';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const extensionPath = path.resolve(__dirname, '../../dist');

test.describe('V1 Media & Document Passive Inventory E2E', () => {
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

  test('renders Media & Documents inventory, hides bare images by default, redacts tokens, and issues zero active fetches', async () => {
    const requestsLog: string[] = [];
    const server = http.createServer((req, res) => {
      const reqUrl = req.url ?? '/';
      requestsLog.push(reqUrl);
      if (reqUrl.startsWith('/media-page')) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
          <html><body>
            <video preload="none" poster="/thumbs/intro-poster.jpg">
              <source src="/vod/master.m3u8" type="application/vnd.apple.mpegurl">
              <track src="/subs/captions.vtt" kind="captions">
            </video>
            <a href="/docs/Q4-Payroll.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=CANARY_PLAYWRIGHT_999#frag">Payroll PDF</a>
            <a href="/docs/never-fetched-board.xlsx">Board Deck</a>
            <img src="/img/bare-banner.png" alt="banner">
          </body></html>`);
        return;
      }
      res.writeHead(200, { 'Content-Type': 'image/png' });
      res.end(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    const port = typeof address === 'object' && address !== null ? address.port : 0;
    const baseOrigin = `http://127.0.0.1:${port}`;

    const testExtDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-media-'));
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
      const extensionId = background.url().split('/')[2];
      expect(extensionId).toBeDefined();

      // Verify Options UI renders Media & Documents toggle & clear-dismissals button cleanly
      const optionsPage = await context.newPage();
      await optionsPage.goto(`chrome-extension://${extensionId}/src/options/options.html`);
      await optionsPage.click('button[data-section="leads"]');
      const mediaToggle = optionsPage.locator('#media-detection-enabled-toggle');
      await expect(mediaToggle).toBeChecked();
      await expect(optionsPage.locator('#btn-clear-media-dismissals')).toBeVisible();
      await optionsPage.close();

      // Open sidepanel and verify Media & Documents subsection renders sanitized data with action/filter controls
      const sidepanelPage = await context.newPage();
      await sidepanelPage.goto(`chrome-extension://${extensionId}/src/sidepanel/sidepanel.html`);
      await sidepanelPage.click('#tab-findings');
      await expect(sidepanelPage.locator('#sp-media-section')).toBeVisible();

      // Broadcast passive inventory state built from realistic F8 media observations (PDF signed URL, third-party out-of-scope XLSX, bare image)
      await background.evaluate(async (originArg: string) => {
        const now = Date.now();
        await chrome.runtime.sendMessage({
          type: 'LEAD_STATE_UPDATE',
          origin: originArg,
          leads: [],
          mediaLeads: [
            {
              id: 'LD-MEDIA-PDF-1',
              ruleId: 'MEDIA-TOKEN-001',
              family: 'F8',
              subtype: 'media-resource',
              resourceClass: 'pdf',
              tier: 'observed',
              potential: 'low',
              confidence: 0.85,
              title: 'PDF Resource Reference Observed: Q4-Payroll.pdf',
              needs: ['confirm intended audience and access control policy'],
              doesNotProve: ['confidentiality or restricted business intent'],
              evidence: {
                preview: `${originArg}/docs/Q4-Payroll.pdf`,
                location: `${originArg}/docs/Q4-Payroll.pdf`,
              },
              tags: ['media-resource', 'class:pdf', 'via:dom-attribute'],
              scopeStatus: 'in-scope',
              timestamp: now,
              origin: originArg,
              url: `${originArg}/docs/Q4-Payroll.pdf`,
              sourceSensor: 'S2',
              verdict: {
                status: 'uncertain',
                evidenceStatus: 'observed',
                scopeStatus: 'in-scope',
                securityAssessment: 'unreviewed',
                method: 'passive',
                summary: 'Passive observation only: confirm whether access is intended to be restricted.',
                checks: [],
                missing: ['Confirm intended audience and access policy.'],
                verifiedAt: now,
              },
              mediaObservation: {
                mediaSpecVersion: '1.0',
                resourceClass: 'pdf',
                subtype: 'media-resource',
                observedVia: 'dom-attribute',
                observationKind: 'declared-reference',
                sanitizedUrl: `${originArg}/docs/Q4-Payroll.pdf`,
                identity: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                evidenceStage: 'classified',
                hadQuery: true,
                sensitiveQueryKeyPresent: true,
                queryRedacted: true,
                signedUrlFamily: 'aws-sigv4',
                evidenceStates: ['observed-in-page', 'declared-reference', 'access-not-checked'],
                scopeStatus: 'in-scope',
                documentGeneration: 1,
                routeGeneration: 1,
                observedAt: now,
                isBareImage: false,
                hasSensitiveContextClue: true,
              },
            },
            {
              id: 'LD-MEDIA-IMG-BARE',
              ruleId: 'MEDIA-CLASS-001',
              family: 'F8',
              subtype: 'media-resource',
              resourceClass: 'image',
              tier: 'observed',
              potential: 'info',
              confidence: 0.8,
              title: 'IMAGE Resource Reference Observed: bare-banner.png',
              needs: ['confirm intended audience'],
              doesNotProve: ['exposure'],
              evidence: {
                preview: `${originArg}/img/bare-banner.png`,
                location: `${originArg}/img/bare-banner.png`,
              },
              tags: ['media-resource', 'class:image'],
              scopeStatus: 'out-of-scope',
              timestamp: now - 10,
              origin: originArg,
              url: `${originArg}/img/bare-banner.png`,
              sourceSensor: 'S2',
              verdict: {
                status: 'informational',
                evidenceStatus: 'observed',
                scopeStatus: 'out-of-scope',
                securityAssessment: 'informational',
                method: 'passive',
                summary: 'Observation is real but informational only.',
                checks: [],
                missing: [],
                verifiedAt: now,
              },
              mediaObservation: {
                mediaSpecVersion: '1.0',
                resourceClass: 'image',
                subtype: 'media-resource',
                observedVia: 'dom-attribute',
                observationKind: 'declared-reference',
                sanitizedUrl: `${originArg}/img/bare-banner.png`,
                identity: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                evidenceStage: 'classified',
                hadQuery: false,
                sensitiveQueryKeyPresent: false,
                queryRedacted: false,
                signedUrlFamily: 'none',
                evidenceStates: ['observed-in-page', 'declared-reference', 'access-not-checked'],
                scopeStatus: 'out-of-scope',
                documentGeneration: 1,
                routeGeneration: 1,
                observedAt: now - 10,
                isBareImage: true,
                hasSensitiveContextClue: false,
              },
            },
          ],
          mediaCoverage: {
            mediaSpecVersion: '1.0',
            enabled: true,
            documentGeneration: 1,
            routeGeneration: 1,
            overflow: {
              rawObserved: 2,
              retainedTotal: 2,
              droppedTotal: 0,
              droppedByClass: { documents: 0, manifestsAndSidecars: 0, audioVideo: 0, images: 0, unknownOther: 0 },
              incomplete: false,
            },
            countsByClass: { documents: 1, manifestsAndSidecars: 0, audioVideo: 0, images: 1, unknownOther: 0 },
            bareImageCount: 1,
            actionableCount: 1,
            unsupportedSources: ['CSS url() styles omitted in V1'],
            blindSpots: ['CSS url() styles omitted in V1'],
          },
          mediaDismissals: [],
          activeChains: [],
          stats: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        }).catch(() => {});
      }, baseOrigin);

      const mediaList = sidepanelPage.locator('#sp-media-list');
      await expect(mediaList).toContainText('Q4-Payroll.pdf');
      // Bare image hidden in default actionable view, shown when "All observed resources" toggled
      await expect(mediaList).not.toContainText('bare-banner.png');
      await expect(sidepanelPage.locator('#sp-media-coverage-banner')).toContainText('CSS url() styles omitted in V1');
      await expect(mediaList).not.toContainText('CANARY_PLAYWRIGHT_999');
      await mediaList.getByRole('button', { name: 'Preview report' }).first().click();
      const preview = sidepanelPage.locator('#finding-preview-text');
      await expect(sidepanelPage.locator('#finding-preview-mode')).toHaveValue('envelope-md');
      await sidepanelPage.locator('#finding-preview-mode').selectOption('detailed-md');
      await expect(preview).toContainText('Access not checked');
      await expect(preview).not.toContainText('CANARY_PLAYWRIGHT_999');
      const expectedMarkdown = await preview.textContent();
      const markdownPromise = sidepanelPage.waitForEvent('download');
      await sidepanelPage.locator('#finding-save').click();
      const saved = await markdownPromise;
      expect(fs.readFileSync(await saved.path(), 'utf8')).toBe(expectedMarkdown);

      const downloadPromise = sidepanelPage.waitForEvent('download');
      await sidepanelPage.locator('#media-save-coverage').click();
      await expect(sidepanelPage.locator('#output-content')).toContainText('"retained": 2');
      await sidepanelPage.locator('#output-confirm').click();
      const download = await downloadPromise;
      expect(download.suggestedFilename()).toBe('aculyx-media-coverage.json');
      const coverageJson = fs.readFileSync(await download.path(), 'utf8');
      expect(coverageJson).toContain('CSS url() styles omitted in V1');
      expect(coverageJson).toContain('"retained": 2');
      expect(coverageJson).not.toMatch(/CANARY_|Payroll|bare-banner|https?:/);

      await expect(mediaList).toContainText('MIME: unknown');
      await expect(mediaList).toContainText('copying or sharing raw tokenized URLs is disabled in V1');

      await sidepanelPage.check('#media-show-all-toggle');
      await expect(mediaList).toContainText('bare-banner.png');

      await sidepanelPage.selectOption('#media-filter-class', 'pdf');
      await expect(mediaList).toContainText('Q4-Payroll.pdf');
      await expect(mediaList).not.toContainText('bare-banner.png');

      // Visit live fixture page too and confirm zero extension-initiated fetches to documents/manifests
      const targetPage = await context.newPage();
      await targetPage.goto(`${baseOrigin}/media-page`);
      await targetPage.waitForTimeout(300);
      expect(requestsLog.some((u) => u.includes('Q4-Payroll.pdf'))).toBe(false);
      expect(requestsLog.some((u) => u.includes('never-fetched-board.xlsx'))).toBe(false);
      expect(requestsLog.some((u) => u.includes('master.m3u8'))).toBe(false);

      await context.close();
    } finally {
      server.close();
      if (fs.existsSync(testExtDir)) {
        try {
          fs.rmSync(testExtDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
        } catch {
          // Ignore
        }
      }
    }
  });

  test('executes real page -> dom-collector -> background -> sidepanel pipeline without active media fetches or canary leaks', async () => {
    const requestsLog: string[] = [];
    const server = http.createServer((req, res) => {
      const reqUrl = req.url ?? '/';
      requestsLog.push(reqUrl);
      if (reqUrl.startsWith('/real-media-fixture')) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
          <html><head>
            <style>.hero-unrendered { background-image: url("/css-bg/should-stay-omitted.png"); }</style>
          </head><body>
            <video preload="none" poster="/thumbs/real-poster.jpg">
              <source src="/vod/real-master.m3u8" type="application/vnd.apple.mpegurl">
              <track src="/subs/real-captions.vtt" kind="captions">
            </video>
            <img srcset="/responsive/banner-2x.png 2x" alt="banner">
            <a href="/docs/Payroll-Real.pdf?token=CANARY_REAL_PIPE_999#frag">Payroll Real PDF</a>
            <div>Banner</div>
          </body></html>`);
        return;
      }
      if (reqUrl.startsWith('/other-origin-clean')) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<html><body><p>Clean page without media</p></body></html>');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'image/png' });
      res.end(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    const port = typeof address === 'object' && address !== null ? address.port : 0;
    const baseOrigin = `http://127.0.0.1:${port}`;

    const testExtDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-real-media-'));
    tempDirs.push(testExtDir);
    fs.cpSync(extensionPath, testExtDir, { recursive: true });
    const manifestPath = path.join(testExtDir, 'manifest.json');
    const manifestJson = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
      host_permissions?: string[];
      optional_host_permissions?: string[];
      [key: string]: unknown;
    };
    manifestJson.host_permissions = ['http://127.0.0.1/*'];
    delete manifestJson.optional_host_permissions;
    fs.writeFileSync(manifestPath, JSON.stringify(manifestJson, null, 2));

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
      const extensionId = background.url().split('/')[2];
      expect(extensionId).toBeDefined();

      // Enable per-site monitoring with leadsEnabled=false & mediaDetectionEnabled=true to prove independent media gate
      await background.evaluate(async () => {
        const bg = self as unknown as {
          __SettingsService?: {
            getSettings: () => Promise<Record<string, unknown>>;
            updateSettings: (s: Record<string, unknown>) => Promise<void>;
          };
        };
        const svc = bg.__SettingsService;
        if (svc !== undefined) {
          const s = await svc.getSettings();
          s.monitoringMode = 'per-site';
          s.leadsEnabled = false;
          s.mediaDetectionEnabled = true;
          await svc.updateSettings(s);
        }
      });

      const sidepanelPage = await context.newPage();
      await sidepanelPage.goto(`chrome-extension://${extensionId}/src/sidepanel/sidepanel.html`);
      await sidepanelPage.click('#tab-findings');
      await expect(sidepanelPage.locator('#sp-media-section')).toBeVisible();

      const reviewsPage = await context.newPage();
      await reviewsPage.goto(`chrome-extension://${extensionId}/src/options/options.html`);
      await reviewsPage.click('button[data-section="leads"]');
      await reviewsPage.locator('#review-data-enable').check();
      await expect(reviewsPage.locator('#review-data-progress')).toContainText('0/500');
      await reviewsPage.close();

      const targetPage = await context.newPage();
      await targetPage.bringToFront();
      await targetPage.goto(`${baseOrigin}/real-media-fixture`, { waitUntil: 'domcontentloaded' });

      const mediaList = sidepanelPage.locator('#sp-media-list');
      await expect(mediaList).toContainText('Payroll-Real.pdf', { timeout: 10_000 });
      await expect(mediaList).toContainText('real-master.m3u8');
      await expect(mediaList).toContainText('real-captions.vtt');
      await expect(sidepanelPage.locator('#sp-media-coverage-banner')).toContainText('CSS url() styles omitted in V1');

      // Click "View evidence details" on the real PDF media card and verify metadata-only summary + canary absence
      const pdfCard = mediaList.locator('.lead-card', { hasText: 'Payroll-Real.pdf' });
      const pdfDetailsBtn = pdfCard.locator('.lead-evidence-toggle');
      await expect(pdfDetailsBtn).toHaveText('View evidence details');
      await pdfDetailsBtn.click();
      await expect(pdfDetailsBtn).toHaveText('Hide evidence details');
      const pdfRegionId = await pdfDetailsBtn.getAttribute('aria-controls');
      expect(pdfRegionId).toBeTruthy();
      const pdfRegion = sidepanelPage.locator(`#${pdfRegionId}`);
      await expect(pdfRegion).toBeVisible();
      await expect(pdfRegion).toContainText('Sanitized resource metadata summary');
      await expect(pdfRegion).toContainText('Resource class: pdf');
      await expect(pdfRegion).toContainText('generic-token (query values redacted)');
      await expect(pdfRegion).not.toContainText('CANARY_REAL_PIPE_999');

      const dataset = pdfCard.getByRole('combobox', { name: 'Record a review for the optional local dataset' });
      const saveReviewBtn = pdfCard.getByRole('button', { name: 'Save review' });
      const reviewFormStatus = pdfCard.locator('.lead-review-status');
      await dataset.selectOption('insufficient-evidence');
      // Selecting a reason must NOT persist before clicking "Save review".
      const beforeSave = await background.evaluate(async () => JSON.stringify(await chrome.storage.local.get('aculyx_review_dispositions_v1')));
      expect(beforeSave).not.toContain('insufficient-evidence');
      await pdfCard.getByRole('radio', { name: 'Useful', exact: true }).check();
      await saveReviewBtn.click();
      await expect(reviewFormStatus).toHaveText('Local review saved');
      const reviewed = await background.evaluate(async () => JSON.stringify(await chrome.storage.local.get('aculyx_review_dispositions_v1')));
      expect(reviewed).toContain('insufficient-evidence');
      expect(reviewed).toContain('"usefulness":"useful"');
      expect(reviewed).not.toMatch(/Payroll|CANARY_|127\.0\.0\.1/);
      await dataset.selectOption('remove');
      await saveReviewBtn.click();
      await expect(reviewFormStatus).toHaveText('Review deleted');

      // Assert zero generic Lead Radar leads collected when leadsEnabled=false
      await expect(sidepanelPage.locator('#sp-leads-list .lead-card')).toHaveCount(0);

      // Assert canary query token NEVER appears anywhere in DOM/attributes or browser storage
      const spHtml = await sidepanelPage.evaluate(() => document.documentElement.outerHTML);
      expect(spHtml).not.toContain('CANARY_REAL_PIPE_999');

      // Assert extension made ZERO requests to the PDF, HLS manifest, subtitles, or CSS background image
      expect(requestsLog.some((u) => u.includes('Payroll-Real.pdf'))).toBe(false);
      expect(requestsLog.some((u) => u.includes('real-master.m3u8'))).toBe(false);
      expect(requestsLog.some((u) => u.includes('real-captions.vtt'))).toBe(false);
      expect(requestsLog.some((u) => u.includes('should-stay-omitted.png'))).toBe(false);

      // Navigate target tab to clean page and verify prior media inventory clears automatically in real sidepanel
      await targetPage.goto(`${baseOrigin}/other-origin-clean`, { waitUntil: 'domcontentloaded' });
      await expect(mediaList).not.toContainText('Payroll-Real.pdf', { timeout: 10_000 });

      await context.close();
    } finally {
      server.close();
    }
  });

  test('persists mediaDetectionEnabled and mlShadowEnabled via real Options UI save, reload, and discard flows', async () => {
    const testExtDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-media-opts-'));
    const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-e2e-media-opts-user-'));
    tempDirs.push(testExtDir, userDataDir);
    fs.cpSync(extensionPath, testExtDir, { recursive: true });

    let context;
    try {
      context = await chromium.launchPersistentContext(userDataDir, {
        headless: false,
        args: [
          '--headless=new',
          `--disable-extensions-except=${testExtDir}`,
          `--load-extension=${testExtDir}`,
          '--no-sandbox',
        ],
      });

      let [background] = context.serviceWorkers();
      if (!background) {
        background = await context.waitForEvent('serviceworker', { timeout: 10_000 });
      }
      const extensionId = background.url().split('/')[2];
      expect(extensionId).toBeDefined();

      const optionsPage = await context.newPage();
      await optionsPage.goto(`chrome-extension://${extensionId}/src/options/options.html`);
      await optionsPage.waitForFunction(() => document.getElementById('nav-dirty-badge') !== null, undefined, { timeout: 10_000 });
      await optionsPage.waitForTimeout(400);

      await optionsPage.click('button[data-section="leads"]');
      const mediaToggle = optionsPage.locator('#media-detection-enabled-toggle');
      const mlToggle = optionsPage.locator('#ml-shadow-enabled-toggle');
      const discardBtn = optionsPage.locator('#btn-discard');
      const saveBtn = optionsPage.locator('#save-btn');

      const reviews = optionsPage.locator('#review-data-enable');
      await expect(reviews).not.toBeChecked();
      await reviews.check();
      await expect(optionsPage.locator('#review-data-progress')).toContainText('0/500 eligible reviews');
      await optionsPage.locator('#review-data-export').click();
      await expect(optionsPage.locator('#review-export-text')).toContainText('"reviewThresholdMet": false');
      await optionsPage.locator('#review-data-preview button').first().click();
      optionsPage.once('dialog', dialog => { void dialog.accept(); });
      await reviews.uncheck();
      await expect(optionsPage.locator('#review-data-progress')).toBeHidden();

      // Default: Media checked, ML Shadow opt-in unchecked, Discard hidden
      await expect(mediaToggle).toBeChecked();
      await expect(mlToggle).not.toBeChecked();
      await expect(discardBtn).toBeHidden();

      // Uncheck Media & check ML -> dirty state active -> Discard reverts both without persisting
      await mediaToggle.uncheck();
      await mlToggle.check();
      await expect(discardBtn).toBeVisible();
      await expect(optionsPage.locator('#save-status')).toContainText('Unsaved changes');
      await discardBtn.click();
      await expect(mediaToggle).toBeChecked();
      await expect(mlToggle).not.toBeChecked();
      await expect(discardBtn).toBeHidden();

      // Opt-in ML & disable Media -> Save -> reload page -> persists cleanly in UI and background
      await mediaToggle.uncheck();
      await mlToggle.check();
      await saveBtn.click();
      await expect(optionsPage.locator('#save-status')).toContainText('Settings saved');

      await expect.poll(async () => background.evaluate(async () => {
        const bg = self as unknown as {
          __SettingsService?: { getSettings: () => Promise<{ mediaDetectionEnabled?: boolean; mlShadowEnabled?: boolean }> };
        };
        const s = await bg.__SettingsService?.getSettings();
        return { media: s?.mediaDetectionEnabled, ml: s?.mlShadowEnabled };
      })).toEqual({ media: false, ml: true });

      await optionsPage.reload();
      await optionsPage.waitForFunction(() => document.getElementById('nav-dirty-badge') !== null, undefined, { timeout: 10_000 });
      await optionsPage.click('button[data-section="leads"]');
      await expect(mediaToggle).not.toBeChecked();
      await expect(mlToggle).toBeChecked();

      // Disable ML again -> save -> verify independent persistence back to false
      await mlToggle.uncheck();
      await saveBtn.click();
      await expect(optionsPage.locator('#save-status')).toContainText('Settings saved');
      await expect.poll(async () => background.evaluate(async () => {
        const bg = self as unknown as {
          __SettingsService?: { getSettings: () => Promise<{ mediaDetectionEnabled?: boolean; mlShadowEnabled?: boolean }> };
        };
        const s = await bg.__SettingsService?.getSettings();
        return { media: s?.mediaDetectionEnabled, ml: s?.mlShadowEnabled };
      })).toEqual({ media: false, ml: false });

      await optionsPage.close();
      await context.close();
    } finally {
      // Cleanup handled by afterAll
    }
  });
});
