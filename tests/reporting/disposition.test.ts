import { afterEach, expect, it, vi } from 'vitest';
import { summarizeReviews, updateDispositions } from '../../src/shared/reporting/disposition';
import { createFeatureSnapshot, isFeatureSnapshotV3 } from '../../src/shared/reporting/feature-snapshot';
import { ML_FEATURE_NAMES } from '../../src/leads/ml/features';
import type { Lead } from '../../src/leads/types';

afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); });

it('requires opt-in, deduplicates corrections, omits evidence, expires rows and clears on disable', async () => {
  const local: Record<string, unknown> = {};
  vi.stubGlobal('chrome', { runtime: { getManifest: () => ({ version: '2.0.6' }) },
    storage: { local: { get: () => Promise.resolve(local), set: (values: object) => Promise.resolve(Object.assign(local, values)),
      remove: (key: string) => { delete local[key]; return Promise.resolve(); } } } });
  const record = { type: 'REVIEW_DATA', action: 'record', tabId: 1, leadId: '1', reason: 'reviewed-impact' } as const;
  const lead = () => Promise.resolve({ ruleId: 'SEC-003', family: 'F1', origin: 'https://private.example',
    evidence: { location: '/test', preview: 'secret-example' } } as Lead);
  expect((await updateDispositions(record, lead)).ok).toBe(false);
  await updateDispositions({ type: 'REVIEW_DATA', action: 'enable' });
  expect((await updateDispositions(record, lead)).count).toBe(1);
  expect((await updateDispositions({ ...record, reason: 'wrong-context' }, lead)).count).toBe(1);
  const exported = await updateDispositions({ type: 'REVIEW_DATA', action: 'export' });
  expect(exported.json).toContain('false_positive');
  expect(exported.json).not.toMatch(/private.example|secret-example|https:|reviewed-impact/);
  expect(JSON.stringify(local)).not.toMatch(/private.example|secret-example/);
  expect(exported.summary).toMatchObject({ eligible: 1, confirmed: 0, false_positive: 1 });
  await updateDispositions({ ...record, reason: 'test-fixture' }, lead);
  const sample = await updateDispositions({ type: 'REVIEW_DATA', action: 'export' });
  expect(sample.summary).toMatchObject({ eligible: 0, excluded: 1, families: 0 });
  expect(sample.json).toContain('"label": "excluded"');
  expect((await updateDispositions({ type: 'REVIEW_DATA', action: 'remove', tabId: 1, leadId: '1' }, lead)).count).toBe(0);
  const media = { ...await lead(), family: 'F8', ruleId: 'MEDIA-OBS-001' } as Lead;
  expect((await updateDispositions(record, () => Promise.resolve(media))).count).toBe(1);
  expect((await updateDispositions(record, () => Promise.resolve({ ...media, ruleId: 'MEDIA-PRIVATE-001' }))).ok).toBe(false);
  await updateDispositions(record, lead);
  vi.useFakeTimers();
  vi.setSystemTime(Date.now() + 181 * 86400000);
  expect((await updateDispositions({ type: 'REVIEW_DATA', action: 'summary' })).count).toBe(0);
  await updateDispositions({ type: 'REVIEW_DATA', action: 'disable' });
  expect(local).toEqual({});
});

it('creates only explicitly opted-in v3 snapshots containing allowlisted numeric features', () => {
  const features = Object.fromEntries(ML_FEATURE_NAMES.map(name => [name, 0.25]));
  expect(createFeatureSnapshot(features, [], false)).toBeUndefined();
  const snapshot = createFeatureSnapshot(features, ['confidenceScore'], true);
  expect(snapshot).toBeDefined();
  expect(snapshot?.schemaVersion).toBe(3);
  expect(isFeatureSnapshotV3(snapshot)).toBe(true);
  expect(createFeatureSnapshot({ ...features, origin: 'https://private.example' }, [], true)).toBeUndefined();
  expect(createFeatureSnapshot({ ...features, path: '/private' }, [], true)).toBeUndefined();
  expect(createFeatureSnapshot({ ...features, note: 'free text' }, [], true)).toBeUndefined();
  expect(createFeatureSnapshot({ ...features, confidenceScore: Number.NaN }, [], true)).toBeUndefined();
  expect(createFeatureSnapshot(features, ['notAFeature'], true)).toBeUndefined();
  expect(isFeatureSnapshotV3({ ...snapshot, origin: 'https://private.example' })).toBe(false);
});

it('keeps historical schema v2 rows label-only and never invents feature vectors', async () => {
  const midnight = Math.floor(Date.now() / 86400000) * 86400000 - 86400000;
  const reviewedAt = midnight + 456789;
  const legacy = { enabled: true, records: { ['a'.repeat(64)]: {
    reason: 'reviewed-impact', family: 'F1', rule: 'SEC-003', ruleset: '1.0.0', version: '2.0.6', reviewedAt,
  } } };
  const local: Record<string, unknown> = { aculyx_review_dispositions_v1: legacy };
  vi.stubGlobal('chrome', { runtime: { getManifest: () => ({ version: '2.0.6' }) },
    storage: { local: { get: () => Promise.resolve(local), set: (values: object) => Promise.resolve(Object.assign(local, values)),
      remove: (key: string) => { delete local[key]; return Promise.resolve(); } } } });
  const exported = await updateDispositions({ type: 'REVIEW_DATA', action: 'export' });
  expect(exported.json).toContain('"schemaVersion": 2');
  expect(exported.json).toContain('"rows": [');
  expect(exported.json).not.toContain('"features"');
  expect(exported.json).not.toContain('"missingFeatures"');
  expect(JSON.parse(exported.json ?? '{}')).toMatchObject({ rows: [{ reviewedAt: midnight }] });
  expect(exported.json).not.toContain(String(reviewedAt));
  expect(local.aculyx_review_dispositions_v1).toEqual(legacy);
  expect(Object.values(legacy.records)[0]?.reviewedAt).toBe(reviewedAt);
});

it('requires two eligible families, 500 adjudications and at least 100 of each outcome', () => {
  const positive = { family: 'F1', reason: 'reviewed-impact' } as const;
  const negative = { family: 'F2', reason: 'wrong-context' } as const;
  const rows = Array.from({ length: 499 }, (_, i) => i < 100 ? positive : negative);
  expect(summarizeReviews([...rows, { family: 'F3', reason: 'insufficient-evidence' }]).reviewThresholdMet).toBe(false);
  expect(summarizeReviews([...rows, negative]).reviewThresholdMet).toBe(true);
  expect(summarizeReviews([...rows.slice(1), negative, negative]).reviewThresholdMet).toBe(false);
  expect(summarizeReviews([...rows, negative].map(row => ({ ...row, family: 'F1' }))).reviewThresholdMet).toBe(false);
});
