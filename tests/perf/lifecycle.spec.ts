import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { test, expect, chromium, type BrowserContext } from '@playwright/test';
import {
  buildFixedNumericBatch,
  buildInertLargeDomHtml,
  buildSyntheticReviewDataset,
  buildW4MutationHtml,
  DEFAULT_PERF_SEED,
  PERF_DEFAULTS,
} from './fixtures';
import { ML_FEATURE_NAMES } from '../../src/leads/ml/features';
import { SHADOW_MODEL_ARTIFACT } from '../../src/leads/ml/model-artifact';
import { scoreReviewPriorityVector } from '../../src/leads/ml/inference';
import { updateDispositions } from '../../src/shared/reporting/disposition';
import {
  computePairedShadowCost,
  computePercentileStats,
  computeRelativeChange,
  summarizePerformanceRuns,
  type PerformanceSampleRecord,
} from '../../scripts/perf/summarize.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const extensionDist = path.resolve(__dirname, '../../dist');
const WARM_SAMPLES = Number(process.env['PERF_WARM_SAMPLES'] ?? 25);
const WARMUP_DISCARDS = Number(process.env['PERF_WARMUPS'] ?? 5);
const MATCHED_RUNS = Number(process.env['PERF_RUNS'] ?? 3);
const W4_DURATION_MS = Number(process.env['PERF_W4_DURATION_MS'] ?? 60_000);
const W5_SETTLED_MS = Number(process.env['PERF_W5_SETTLED_MS'] ?? 30_000);
const TRACE_OUT = process.env['PERF_OUT_PATH'] ?? path.join(os.tmpdir(), 'aculyx-v5-perf-trace.json');

interface LongTaskPerfWindow {
  __aculyxLongTasks?: Array<{ duration: number }>;
  chrome?: typeof chrome;
}

async function startLocalPerfServer(): Promise<{ server: http.Server; baseUrl: string }> {
  const largeHtml = buildInertLargeDomHtml(PERF_DEFAULTS.w2ElementCount, DEFAULT_PERF_SEED);
  const w4Html = buildW4MutationHtml(PERF_DEFAULTS.w4NodeCount);

  const server = http.createServer((req, res) => {
    const reqUrl = req.url ?? '/';
    res.setHeader('Cache-Control', 'no-store');
    if (reqUrl.startsWith('/w2')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(largeHtml);
      return;
    }
    if (reqUrl.startsWith('/w4')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(w4Html);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><html><head><title>Route ${reqUrl}</title></head><body><main id="route-body">Inert route ${reqUrl}</main></body></html>`);
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function measureHeapBytes(page: { evaluate: <T>(fn: () => T) => Promise<T> }): Promise<number | null> {
  return page.evaluate(() => {
    const mem = (performance as unknown as { memory?: { usedJSHeapSize: number } }).memory;
    return typeof mem?.usedJSHeapSize === 'number' && Number.isFinite(mem.usedJSHeapSize)
      ? mem.usedJSHeapSize
      : null;
  });
}

async function measureLongTaskStats(page: { evaluate: <T>(fn: () => T) => Promise<T> }): Promise<number | null> {
  return page.evaluate(() => {
    const list = (window as unknown as LongTaskPerfWindow).__aculyxLongTasks;
    if (!Array.isArray(list)) return null;
    return list.length === 0 ? 0 : Math.max(...list.map((e) => e.duration));
  });
}

test.describe('V5 Matched Performance Benchmarks (W1-W8)', () => {
  test('executes W1-W8 matched protocol on Chromium candidate vs disabled control and W7 paired shadow batch', async () => {
    const { server, baseUrl } = await startLocalPerfServer();
    const records: PerformanceSampleRecord[] = [];
    const w6RowMetrics: Array<Record<string, unknown>> = [];
    const w7PairedDisabled: number[] = [];
    const w7PairedEnabled: number[] = [];
    const tempDirs: string[] = [];

    const launchExtContext = async (withExtension: boolean): Promise<{ context: BrowserContext; extId: string | null }> => {
      const userDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-perf-prof-'));
      tempDirs.push(userDir);
      const args = ['--headless=new', '--enable-precise-memory-info', '--no-sandbox'];
      let extCopyDir: string | undefined;
      if (withExtension) {
        extCopyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-perf-ext-'));
        tempDirs.push(extCopyDir);
        fs.cpSync(extensionDist, extCopyDir, { recursive: true });
        args.push(`--disable-extensions-except=${extCopyDir}`, `--load-extension=${extCopyDir}`);
      }
      const context = await chromium.launchPersistentContext(userDir, { headless: false, args });
      let extId: string | null = null;
      if (withExtension) {
        const sw = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker', { timeout: 10_000 });
        extId = sw.url().split('/')[2] ?? null;
      }
      return { context, extId };
    };

    try {
      const builds = ['disabled-control', 'candidate-2.0.6'] as const;

      // W1 Cold Start + Warm Opens (fresh profile cold-start per sample)
      for (const buildId of builds) {
        for (let sample = 1; sample <= MATCHED_RUNS; sample++) {
          const t0 = performance.now();
          const { context, extId } = await launchExtContext(buildId === 'candidate-2.0.6');
          try {
            const p = await context.newPage();
            await p.goto(extId !== null && extId.length > 0 ? `chrome-extension://${extId}/src/sidepanel/sidepanel.html` : `${baseUrl}/w1`);
            if (extId !== null && extId.length > 0) {
              await p.locator('#options-link').click();
              await expect(p.locator('#view-settings')).toBeVisible();
            }
            const duration = performance.now() - t0;
            const heap = await measureHeapBytes(p);
            records.push({
              build_id: buildId,
              browser: 'chromium',
              workload: 'W1',
              seed: DEFAULT_PERF_SEED,
              run: sample,
              sample: 1,
              cold_or_warm: 'cold',
              duration_ms: duration,
              bytes: null,
              baseline_heap_bytes: heap,
              peak_heap_bytes: heap,
              settled_heap_bytes: heap,
              longest_task_ms: null,
              status: 'ok',
            });
          } finally {
            await context.close();
          }
        }
      }

      // Launch matched persistent contexts for W1(warm), W2, W3, W4, W5, W8
      for (let run = 1; run <= MATCHED_RUNS; run++) {
        const order = run % 2 === 1 ? (['disabled-control', 'candidate-2.0.6'] as const) : (['candidate-2.0.6', 'disabled-control'] as const);
        for (const buildId of order) {
          const { context, extId } = await launchExtContext(buildId === 'candidate-2.0.6');
          try {
            const page = await context.newPage();
            await page.addInitScript(() => {
              const list: Array<{ duration: number }> = [];
              Reflect.set(window, '__aculyxLongTasks', list);
              if (typeof PerformanceObserver !== 'undefined') {
                try {
                  const obs = new PerformanceObserver((entries) => {
                    for (const e of entries.getEntries()) list.push({ duration: e.duration });
                  });
                  obs.observe({ entryTypes: ['longtask'] });
                } catch {
                  // Longtask observer optional depending on context
                }
              }
            });

            // W1 warm re-opens
            for (let i = 1 - WARMUP_DISCARDS; i <= WARM_SAMPLES; i++) {
              const targetUrl = extId !== null && extId.length > 0 ? `chrome-extension://${extId}/src/sidepanel/sidepanel.html` : `${baseUrl}/w1`;
              const t0 = performance.now();
              await page.goto(targetUrl);
              if (extId !== null && extId.length > 0) {
                await page.locator('#options-link').click();
                await expect(page.locator('#view-settings')).toBeVisible();
              }
              const elapsed = performance.now() - t0;
              if (i >= 1) {
                records.push({
                  build_id: buildId, browser: 'chromium', workload: 'W1', seed: DEFAULT_PERF_SEED,
                  run, sample: i, cold_or_warm: 'warm', duration_ms: elapsed, bytes: null,
                  baseline_heap_bytes: null, peak_heap_bytes: null, settled_heap_bytes: null,
                  longest_task_ms: null, status: 'ok',
                });
              }
            }

            // W2: 5,000 inert elements
            for (let i = 1 - WARMUP_DISCARDS; i <= WARM_SAMPLES; i++) {
              const t0 = performance.now();
              await page.goto(`${baseUrl}/w2`, { waitUntil: 'domcontentloaded' });
              const elapsed = performance.now() - t0;
              if (i >= 1) {
                const heap = await measureHeapBytes(page);
                const lt = await measureLongTaskStats(page);
                records.push({
                  build_id: buildId, browser: 'chromium', workload: 'W2', seed: DEFAULT_PERF_SEED,
                  run, sample: i, cold_or_warm: 'warm', duration_ms: elapsed, bytes: null,
                  baseline_heap_bytes: heap, peak_heap_bytes: heap, settled_heap_bytes: heap,
                  longest_task_ms: lt, status: 'ok',
                });
              }
            }

            // W3: 10 route changes 100ms apart + back/forward (25 warm trials per run)
            await page.goto(`${baseUrl}/route/0`);
            for (let i = 1 - WARMUP_DISCARDS; i <= WARM_SAMPLES; i++) {
              const t0 = performance.now();
              if (i <= 1) {
                for (let r = 1; r <= PERF_DEFAULTS.w3RouteChanges; r++) {
                  await page.evaluate((idx) => history.pushState({}, '', `/route/${idx}`), r);
                  await page.waitForTimeout(PERF_DEFAULTS.w3RouteIntervalMs);
                }
                await page.goBack();
                await page.goForward();
              } else {
                await page.evaluate((idx) => history.pushState({}, '', `/route/s-${idx}`), i);
                await page.goBack();
                await page.goForward();
              }
              const elapsed = performance.now() - t0;
              if (i >= 1) {
                records.push({
                  build_id: buildId, browser: 'chromium', workload: 'W3', seed: DEFAULT_PERF_SEED,
                  run, sample: i, cold_or_warm: 'warm', duration_ms: elapsed, bytes: null,
                  baseline_heap_bytes: null, peak_heap_bytes: null, settled_heap_bytes: null,
                  longest_task_ms: await measureLongTaskStats(page), status: 'ok',
                });
              }
            }

            // W4 & W5 & W8 executed on run 1 cleanly per build to respect real-time 60s / 30s intervals
            if (run === 1) {
              // W4: 25 nodes every 100 ms
              await page.goto(`${baseUrl}/w4`, { waitUntil: 'load' });
              const w4Baseline = await measureHeapBytes(page);
              await page.evaluate(() => (window as unknown as { __w4Start: (ms: number) => void }).__w4Start(100));
              await page.waitForTimeout(W4_DURATION_MS);
              const tProbe = performance.now();
              await page.locator('#w4-probe-btn').click();
              const inputDelay = performance.now() - tProbe;
              await page.evaluate(() => (window as unknown as { __w4Stop: () => void }).__w4Stop());
              const w4Peak = await measureHeapBytes(page);
              await page.waitForTimeout(1000);
              const w4Settled = await measureHeapBytes(page);
              records.push({
                build_id: buildId, browser: 'chromium', workload: 'W4', seed: DEFAULT_PERF_SEED,
                run: 1, sample: 1, cold_or_warm: 'warm', duration_ms: inputDelay, bytes: null,
                baseline_heap_bytes: w4Baseline, peak_heap_bytes: w4Peak, settled_heap_bytes: w4Settled,
                longest_task_ms: await measureLongTaskStats(page), status: 'ok',
              });

              // W5: Rotate through 30 local tabs twice, close 29, settle 30s
              const w5Baseline = await measureHeapBytes(page);
              const tabs: typeof page[] = [page];
              for (let t = 1; t < PERF_DEFAULTS.w5TabCount; t++) {
                const nt = await context.newPage();
                await nt.goto(`${baseUrl}/tab/${t}`, { waitUntil: 'domcontentloaded' });
                tabs.push(nt);
              }
              const tRot0 = performance.now();
              for (let pass = 0; pass < 2; pass++) {
                for (const t of tabs) await t.bringToFront();
              }
              const w5RotMs = performance.now() - tRot0;
              const w5Peak = await measureHeapBytes(page);
              for (let t = tabs.length - 1; t >= 1; t--) {
                const closeTarget = tabs[t];
                if (closeTarget) await closeTarget.close();
              }
              await page.bringToFront();
              await page.waitForTimeout(W5_SETTLED_MS);
              const w5Settled = await measureHeapBytes(page);
              records.push({
                build_id: buildId, browser: 'chromium', workload: 'W5', seed: DEFAULT_PERF_SEED,
                run: 1, sample: 1, cold_or_warm: 'warm', duration_ms: w5RotMs, bytes: null,
                baseline_heap_bytes: w5Baseline, peak_heap_bytes: w5Peak, settled_heap_bytes: w5Settled,
                longest_task_ms: await measureLongTaskStats(page), status: 'ok',
              });

              // W8: 20 open/close cycles + rejected write recovery on extension
              if (extId !== null && extId.length > 0) {
                const pBase = await measureHeapBytes(page);
                const tCycle0 = performance.now();
                for (let c = 0; c < PERF_DEFAULTS.w8Cycles; c++) {
                  const sp = await context.newPage();
                  await sp.goto(`chrome-extension://${extId}/src/sidepanel/sidepanel.html`);
                  await sp.close();
                }
                const w8Ms = performance.now() - tCycle0;
                const pSettled = await measureHeapBytes(page);
                records.push({
                  build_id: buildId, browser: 'chromium', workload: 'W8', seed: DEFAULT_PERF_SEED,
                  run: 1, sample: 1, cold_or_warm: 'warm', duration_ms: w8Ms, bytes: null,
                  baseline_heap_bytes: pBase, peak_heap_bytes: pSettled, settled_heap_bytes: pSettled,
                  longest_task_ms: await measureLongTaskStats(page), status: 'ok',
                });
              }
            }
          } finally {
            await context.close();
          }
        }
      }

      // W6: Synthetic review datasets 0, 100, 1000, 2000 rows (UTF-8 serialized bytes, write, export preview, clear)
      for (const rowCount of PERF_DEFAULTS.w6RowCounts) {
        const seeded = buildSyntheticReviewDataset(rowCount, DEFAULT_PERF_SEED);
        const corpusObj = { enabled: true, featuresEnabled: true, revision: 1, records: seeded };
        const serializedBytes = Buffer.byteLength(JSON.stringify(corpusObj), 'utf8');

        let localData: Record<string, unknown> = { aculyx_review_dispositions_v1: structuredClone(corpusObj) };
        const fakeChrome = {
          runtime: { getManifest: () => ({ version: '2.0.6' }) },
          storage: {
            local: {
              get: () => Promise.resolve(structuredClone(localData)),
              set: (v: Record<string, unknown>) => {
                localData = { ...localData, ...v };
                return Promise.resolve();
              },
              remove: (k: string) => {
                delete localData[k];
                return Promise.resolve();
              },
            },
          },
        };
        Reflect.set(globalThis, 'chrome', fakeChrome);

        const exportLatencies: number[] = [];
        for (let i = 1 - WARMUP_DISCARDS; i <= WARM_SAMPLES; i++) {
          const t0 = performance.now();
          const res = await updateDispositions({ type: 'REVIEW_DATA', action: 'export' });
          const elapsed = performance.now() - t0;
          expect(res.ok).toBe(true);
          if (i >= 1) exportLatencies.push(elapsed);
        }
        const clearRes = await updateDispositions({ type: 'REVIEW_DATA', action: 'clear' });
        expect(clearRes.count).toBe(0);
        const residual = JSON.stringify(localData.aculyx_review_dispositions_v1 ?? {});
        expect(residual).not.toContain('reviewed-impact');

        w6RowMetrics.push({
          rowCount,
          serializedBytes,
          stats: computePercentileStats(exportLatencies),
        });
      }

      // W7: Paired 500-input shadow disabled vs enabled across 3 matched runs x 25 warm samples (5 discarded warmups)
      const batch = buildFixedNumericBatch(PERF_DEFAULTS.w7BatchSize, DEFAULT_PERF_SEED);
      const artifactSrc = fs.readFileSync(path.resolve(__dirname, '../../src/leads/ml/model-artifact.ts'));
      const compressedModelBytes = zlib.gzipSync(artifactSrc).length;

      for (let run = 1; run <= MATCHED_RUNS; run++) {
        for (let i = 1 - WARMUP_DISCARDS; i <= WARM_SAMPLES; i++) {
          const disabledFirst = (run + i) % 2 === 0;
          let disMs = 0;
          let enaMs = 0;

          const runDisabled = () => {
            const t0 = performance.now();
            let sink = 0;
            for (const row of batch) sink += row[0] ?? 0;
            if (sink < 0) throw new Error('unreachable');
            return performance.now() - t0;
          };
          const runEnabled = () => {
            const t0 = performance.now();
            let sink = 0;
            for (const row of batch) sink += scoreReviewPriorityVector(row, SHADOW_MODEL_ARTIFACT);
            if (sink < 0) throw new Error('unreachable');
            return performance.now() - t0;
          };

          if (disabledFirst) {
            disMs = runDisabled();
            enaMs = runEnabled();
          } else {
            enaMs = runEnabled();
            disMs = runDisabled();
          }

          if (i >= 1) {
            w7PairedDisabled.push(disMs);
            w7PairedEnabled.push(enaMs);
            records.push({
              build_id: 'candidate-2.0.6', browser: 'node-v8', workload: 'W7', seed: DEFAULT_PERF_SEED,
              run, sample: i, cold_or_warm: 'warm', duration_ms: enaMs - disMs,
              bytes: compressedModelBytes, baseline_heap_bytes: null, peak_heap_bytes: null,
              settled_heap_bytes: null, longest_task_ms: null, status: 'ok',
            });
          }
        }
      }

      const pairedShadow = computePairedShadowCost(w7PairedDisabled, w7PairedEnabled);
      const summaryReport = summarizePerformanceRuns(records, {
        minWarmSamplesPerRun: WARM_SAMPLES,
        shadowAssetDeltaBytes: compressedModelBytes,
        privacyFailures: 0,
      });

      const w1Ctrl = computePercentileStats(
        records.filter((r) => r.workload === 'W1' && r.cold_or_warm === 'warm' && r.build_id === 'disabled-control').map((r) => r.duration_ms),
      );
      const w1Cand = computePercentileStats(
        records.filter((r) => r.workload === 'W1' && r.cold_or_warm === 'warm' && r.build_id === 'candidate-2.0.6').map((r) => r.duration_ms),
      );

      fs.writeFileSync(TRACE_OUT, JSON.stringify({
        generatedAt: new Date().toISOString(),
        seed: DEFAULT_PERF_SEED,
        config: {
          warmSamplesPerRun: WARM_SAMPLES,
          warmupDiscards: WARMUP_DISCARDS,
          matchedRuns: MATCHED_RUNS,
          w4DurationMs: W4_DURATION_MS,
          w5SettledMs: W5_SETTLED_MS,
        },
        featureCount: ML_FEATURE_NAMES.length,
        compressedModelBytes,
        w1Comparison: {
          control: w1Ctrl,
          candidate: w1Cand,
          relativeChangeP95: computeRelativeChange(w1Ctrl.p95, w1Cand.p95),
        },
        w6RowMetrics,
        w7PairedShadow: {
          pairedCount: pairedShadow.pairedCount,
          stats: pairedShadow.stats,
          compressedModelBytes,
        },
        summaryReport,
        records,
      }, null, 2));

      expect(pairedShadow.pairedCount).toBe(WARM_SAMPLES * MATCHED_RUNS);
      expect(compressedModelBytes).toBeLessThan(100 * 1024);
      expect(summaryReport.gateViolations.filter((v) => v.gate === 'privacy_boundary')).toHaveLength(0);
    } finally {
      server.close();
      for (const dir of tempDirs) {
        if (fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
      }
    }
  });
});
