import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { ML_FEATURE_NAMES } from '../../src/leads/ml/features';
import { auditFixtures, prepareReviews, runPreparation } from '../../scripts/ml/prepare-reviews';
import { serializeDatasetCsv } from '../../scripts/ml/export-anonymized-dataset.mjs';

function sample(id: number, positive = true) {
  const features = { ...Object.fromEntries(ML_FEATURE_NAMES.map(name => [name, 0])), confidenceScore: id / 10000 };
  return {
    reason: positive ? 'reviewed-impact' : 'expected-behavior',
    label: positive ? 'confirmed' : 'false_positive',
    family: 'F2', projectGroupAlias: 'proj-aaaaaaaaaaaa',
    featureSnapshot: { schemaVersion: 3, featureSchemaVersion: '1.0.0', features, missingFeatures: [] },
    snapshotContext: {
      ephemeralSessionAlias: 'sess-aaaaaaaaaaaa', ephemeralCaseAlias: 'case-' + id.toString().padStart(12, '0'),
      projectGroupAlias: 'proj-aaaaaaaaaaaa', coarseDayBucket: '2026-12-22',
    },
  };
}

function batch(group: number, ...rows: unknown[]) {
  return { group: 'group-' + group.toString().padStart(16, '0'), data: { schemaVersion: 3, rows } };
}

describe('offline review preparation', () => {
  it('keeps historical fixture overlap visible without writing training data', () => {
    expect(auditFixtures()).toMatchObject({ source: 'synthetic-only', inputRows: 74, distinctVectors: 53,
      kept: 37, excluded: { crossSplit: 27, uncertain: 8, repeated: 2 } });
  });

  it('deduplicates 6,000 rows across repeated snapshots, retaining one per distinct input', () => {
    const rows = Array.from({ length: 2000 }, (_, i) => sample(i, i % 2 === 0));
    const prepared = prepareReviews([batch(0, ...rows), batch(0, ...rows.reverse()), batch(0, ...rows)]);
    expect(prepared.report).toMatchObject({ kept: 2000, inputRows: 6000, uniqueGroups: 1,
      excluded: { repeated: 4000 }, bothLabelsInEverySplit: false });
    expect(new Set(prepared.rows.map(row => row.caseKey)).size).toBe(2000);
  });

  it('preserves project splits, withholds collisions, and is independent of export order', () => {
    const batches = [batch(0, sample(1), sample(2, false), sample(7)), batch(1, sample(3), sample(4, false)),
      batch(19, sample(5), sample(6, false), sample(7))];
    const result = prepareReviews(batches);
    expect(result.report).toMatchObject({ kept: 6, uniqueGroups: 3, bothLabelsInEverySplit: true,
      excluded: { crossSplit: 2 } });
    expect(prepareReviews(batches.reverse())).toEqual(result);
    expect(serializeDatasetCsv(result.rows)).not.toMatch(/group-|sess-|proj-|2026-12-22/);
  });

  it('never outvotes a correction or infers a decision from missing evidence', () => {
    const data = [batch(0, sample(1), sample(1), sample(1, false),
      { ...sample(2), consistencyAgreement: false }, sample(2),
      { ...sample(3), reason: 'insufficient-evidence', label: 'uncertain' },
      { ...sample(4), reason: 'test-fixture', label: 'excluded' },
      { reason: 'expected-behavior', label: 'false_positive' })];
    expect(prepareReviews(data).report).toMatchObject({ kept: 0, fixtures: 1, noSnapshot: 1,
      excluded: { conflict: 5, uncertain: 1 } });
  });

  it('rejects inconsistent case identity, invalid snapshots, and mixed provenance', () => {
    const row = sample(1);
    const snap = row.featureSnapshot;
    const ctx = row.snapshotContext;
    for (const invalid of [
      { ...row, label: 'false_positive' }, { ...row, reason: 'other' }, { ...row, humanReviewed: false },
      { ...row, projectGroupAlias: 'proj-bbbbbbbbbbbb' }, { ...row, snapshotContext: { ...ctx, coarseDayBucket: '2026-02-30' } },
      { ...row, featureSnapshot: { ...snap, missingFeatures: ['confidenceScore'] } },
      { ...row, featureSnapshot: { ...snap, featureSchemaVersion: '2' } },
      { ...row, featureSnapshot: { ...snap, features: {} } },
      ...[{ isObservedTier: 0.2 }, { isScopeInScope: 1, isScopeOutOfScope: 1 }, { confidenceScore: 2 },
        { confidenceScore: NaN }, { privateValue: 'sensitive' }].map(fields =>
        ({ ...row, featureSnapshot: { ...snap, features: { ...snap.features, ...fields } } })),
    ]) expect(() => prepareReviews([batch(0, invalid)])).toThrow();
    expect(() => prepareReviews([batch(0, row, { ...sample(2), snapshotContext: ctx })])).toThrow();
  });

  it('creates private folders and idempotent output, refusing malformed files and overwrite', () => {
    const root = mkdtempSync(path.join(tmpdir(), 'aculyx-prepare-'));
    try {
      const inbox = path.join(root, 'inbox');
      runPreparation(['--new-group', inbox]);
      const group = readdirSync(inbox)[0];
      if (group === undefined) throw new Error('Expected folder');
      const input = path.join(inbox, group, 'reviews.json');
      writeFileSync(input, JSON.stringify(batch(0, sample(5)).data));
      const result = runPreparation([inbox]);
      if (!('output' in result) || result.output === null) throw new Error('Expected CSV');
      const csv = path.join(root, result.output);
      expect(readFileSync(csv, 'utf8')).toContain('human-reviewed-aculyx');
      expect(runPreparation([inbox])).toEqual(result);
      writeFileSync(csv, 'preserve');
      expect(() => runPreparation([inbox])).toThrow();
      expect(readFileSync(csv, 'utf8')).toBe('preserve');
      writeFileSync(input, 'invalid');
      expect(() => runPreparation([inbox])).toThrow();
      expect(() => runPreparation(['--new-group', path.join(process.cwd(), 'scripts', 'inbox')])).toThrow();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
