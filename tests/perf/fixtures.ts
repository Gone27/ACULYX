import { sha256Hex } from '../../src/leads/sieve/mask';
import { ML_FEATURE_NAMES, ML_FEATURE_SCHEMA_VERSION } from '../../src/leads/ml/features';
import type { DispositionRow } from '../../src/shared/reporting/disposition';

export const DEFAULT_PERF_SEED = 20261216;
export const PERF_DEFAULTS = {
  w2ElementCount: 5000,
  w3RouteChanges: 10,
  w3RouteIntervalMs: 100,
  w4NodeCount: 25,
  w4TickIntervalMs: 100,
  w4DurationMs: 60_000,
  w5TabCount: 30,
  w5SettledWaitMs: 30_000,
  w6RowCounts: [0, 100, 1000, 2000] as const,
  w7BatchSize: 500,
  w8Cycles: 20,
} as const;

export function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (1664525 * state + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

/** W2: Builds an inert local HTML document containing N ordinary non-secret text nodes. */
export function buildInertLargeDomHtml(elementCount: number = PERF_DEFAULTS.w2ElementCount, seed = DEFAULT_PERF_SEED): string {
  const rng = createSeededRng(seed);
  const parts: string[] = ['<!doctype html><html><head><title>W2 Fixture</title></head><body><main id="w2-root">'];
  for (let i = 0; i < elementCount; i++) {
    const num = Math.floor(rng() * 10000);
    parts.push(`<p class="inert-item" data-idx="${i}">Document paragraph item ${i} value ${num}</p>`);
  }
  parts.push('</main></body></html>');
  return parts.join('');
}

/** W4: Builds an inert local page that updates M ordinary text nodes on an interval cleanly. */
export function buildW4MutationHtml(nodeCount: number = PERF_DEFAULTS.w4NodeCount): string {
  const items = Array.from({ length: nodeCount }, (_, i) => `<li id="w4-node-${i}">Idle ${i}</li>`).join('');
  return `<!doctype html><html><head><title>W4 Fixture</title></head><body>
    <ul id="w4-list">${items}</ul>
    <button id="w4-probe-btn" type="button">Ping</button>
    <script>
      window.__w4Ticks = 0;
      window.__w4Start = (intervalMs) => {
        if (window.__w4Timer) clearInterval(window.__w4Timer);
        window.__w4Timer = setInterval(() => {
          window.__w4Ticks++;
          for (let i = 0; i < ${nodeCount}; i++) {
            const el = document.getElementById('w4-node-' + i);
            if (el) el.textContent = 'Tick ' + window.__w4Ticks + ' item ' + i;
          }
        }, intervalMs);
      };
      window.__w4Stop = () => { if (window.__w4Timer) clearInterval(window.__w4Timer); };
    </script>
  </body></html>`;
}

/** W6: Generates deterministic synthetic review datasets of exact row count without secrets or live origins. */
export function buildSyntheticReviewDataset(rowCount: number, seed = DEFAULT_PERF_SEED, nowMs = Date.UTC(2026, 11, 16)): Record<string, DispositionRow> {
  const rng = createSeededRng(seed + rowCount);
  const reasons = ['reviewed-impact', 'expected-behavior', 'wrong-context', 'insufficient-evidence'] as const;
  const families = ['F1', 'F2', 'F3', 'F6', 'F8'] as const;
  const rules = ['SEC-003', 'END-001', 'HDR-001', 'MEDIA-OBS-001'] as const;
  const ratings = ['useful', 'not-useful', 'unrated'] as const;

  const records: Record<string, DispositionRow> = {};
  for (let i = 0; i < rowCount; i++) {
    const key = sha256Hex(`perf-dataset|${seed}|${i}`);
    const reason = reasons[Math.floor(rng() * reasons.length)] ?? 'reviewed-impact';
    const family = families[Math.floor(rng() * families.length)] ?? 'F1';
    const rule = rules[Math.floor(rng() * rules.length)] ?? 'SEC-003';
    const rating = ratings[Math.floor(rng() * ratings.length)] ?? 'unrated';
    const featureEntries = ML_FEATURE_NAMES.map((name, idx) => [name, ((i + idx) % 10) / 10]);

    records[key] = {
      reason,
      family,
      rule,
      ruleset: '2.0.0',
      version: '2.0.6',
      reviewedAt: nowMs - (i % 90) * 86400000,
      ...(rating !== 'unrated' ? { usefulness: rating } : {}),
      featureSnapshot: {
        schemaVersion: 3,
        featureSchemaVersion: ML_FEATURE_SCHEMA_VERSION,
        features: Object.fromEntries(featureEntries) as Record<(typeof ML_FEATURE_NAMES)[number], number>,
        missingFeatures: [],
      },
    };
  }
  return records;
}

/** W7: Generates fixed synthetic 500-input 14-feature numeric batch from recorded seed. */
export function buildFixedNumericBatch(count: number = PERF_DEFAULTS.w7BatchSize, seed = DEFAULT_PERF_SEED): number[][] {
  const rng = createSeededRng(seed);
  const out: number[][] = [];
  for (let i = 0; i < count; i++) {
    out.push(ML_FEATURE_NAMES.map(() => Math.round(rng() * 1000) / 1000));
  }
  return out;
}
