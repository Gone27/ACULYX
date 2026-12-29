import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { ML_FEATURE_NAMES } from '../../src/leads/ml/features';
import { SHADOW_MODEL_ARTIFACT } from '../../src/leads/ml/model-artifact';
import { prepareReviews } from '../../scripts/ml/prepare-reviews';
import { fit } from '../../scripts/ml/review-agreement';
import { runReviewWorkflow } from '../../scripts/ml/review-workflow';

// Simulated operator decisions in disposable folders. No retained artifacts.
const temporary: string[] = [];
afterEach(() => {
  for (const root of temporary.splice(0)) rmSync(root, { recursive: true, force: true });
});

function batch(group: number, count: number, invert = false) {
  return {
    group: 'group-' + String(group).padStart(16, '0'),
    data: { schemaVersion: 3, rows: Array.from({ length: count }, (_, i) => {
      const positive = (i % 2 === 0) !== invert;
      const features = Object.fromEntries(ML_FEATURE_NAMES.map(name => [name, 0]));
      features.confidenceScore = (group * 1000 + i) / 100000;
      features.isObservedTier = i % 2 === 0 ? 1 : 0;
      features.hasRichSanitizedContext = features.isObservedTier;
      features.hasCorrelatedRelationOrChain = i % 4 === 0 ? 1 : 0;
      features.isHighOrCriticalPotential = features.hasCorrelatedRelationOrChain;
      return {
        reason: positive ? 'reviewed-impact' : 'expected-behavior', label: positive ? 'confirmed' : 'false_positive',
        family: 'F2', projectGroupAlias: 'proj-111111111111',
        featureSnapshot: { schemaVersion: 3, featureSchemaVersion: '1.0.0', features, missingFeatures: [] },
        snapshotContext: { ephemeralSessionAlias: 'sess-111111111111', projectGroupAlias: 'proj-111111111111',
          ephemeralCaseAlias: 'case-' + String(i).padStart(12, '0'), coarseDayBucket: '2026-12-22' },
      };
    }) },
  };
}

function simulate(large = false) {
  const root = mkdtempSync(path.join(tmpdir(), 'aculyx-review-test-'));
  temporary.push(root);
  const inbox = path.join(root, 'inbox');
  const registry = path.join(root, '.aculyx-review-registry');
  function put(group: number, count: number, invert = false) {
    const fixture = batch(group, count, invert);
    const dir = path.join(inbox, fixture.group);
    mkdirSync(dir, { recursive: true });
    writeFileSync(path.join(dir, 'sample.json'), JSON.stringify(fixture.data));
  }
  for (const group of [0, 2, 3]) put(group, large ? 400 : 4);
  for (const group of [1, 10, 12, 19, 25, 30]) put(group, large ? 140 : 4);
  function train() {
    const result = runReviewWorkflow(['train', inbox, '--attest-human']);
    if (!('candidateId' in result)) throw new Error('No candidate');
    return result.candidateId;
  }
  function evaluate(id: string) {
    const result = runReviewWorkflow(['evaluate', inbox, id, '--confirm']);
    if (result.reportId === undefined || result.report === undefined) throw new Error('No report');
    return { ...result, reportId: result.reportId, report: result.report };
  }
  return { inbox, registry, put, train, evaluate };
}

describe('offline training and reference replacement', () => {
  it('uses only training features and labels, keeping validation and holdout out of the fit', () => {
    const run = (v: boolean, h: boolean) => fit(prepareReviews([batch(0, 10), batch(1, 10, v), batch(19, 10, h)]),
      SHADOW_MODEL_ARTIFACT, SHADOW_MODEL_ARTIFACT.artifactSha256);
    const first = run(false, false);
    expect(run(true, true).model).toEqual(first.model);
    expect(run(false, true).validation).toEqual(first.validation);
    expect(run(false, true).datasetSha256).not.toBe(first.datasetSha256);
    expect(JSON.stringify(first)).not.toMatch(/proj-|case-|group-|sess-|ephemeral|holdout/);
  });

  it('requires confirmation, freezes the candidate, rejects altered inputs and protects private data', () => {
    const { inbox, registry, train, put, evaluate } = simulate();
    expect(() => runReviewWorkflow(['train', inbox])).toThrow();
    const id = train();
    expect(train()).toBe(id);
    expect(() => runReviewWorkflow(['evaluate', inbox, id])).toThrow();
    put(19, 4, true);
    expect(() => evaluate(id)).toThrow(/changed/);
    put(19, 4);
    writeFileSync(path.join(registry, 'review-candidate-' + id + '.json'), '{}');
    expect(() => evaluate(id)).toThrow(/integrity/);
  });

  it('rejects small samples, never treats replay as fresh, and blocks altered reports', () => {
    const { inbox, registry, train, put, evaluate } = simulate();
    const id = train();
    const { reportId, report } = evaluate(id);
    expect(report.holdout.sample.rows).toBe(12);
    expect(report.eligibleForOfflineApproval).toBe(false);
    expect(report.productionAccuracy).toBeNull();
    expect(JSON.stringify(report)).not.toMatch(/proj-|case-|group-|sess-|ephemeral/);
    expect(evaluate(id)).toMatchObject({ reportId, replay: true });
    const approve = () => runReviewWorkflow(['approve', inbox, reportId, '--confirm']);
    expect(approve).toThrow(/blocked/);
    writeFileSync(path.join(registry, 'review-report-' + reportId + '.json'), '{}');
    expect(approve).toThrow(/integrity/);
    put(0, 6);
    expect(train).toThrow(/overlaps/);
  });

  it('compares against the approved offline model, verifies rollback and never touches the browser', () => {
    const { inbox, registry, train, evaluate } = simulate(true);
    const { report, reportId } = evaluate(train());
    expect(report.failures).toEqual([]);
    expect(() => runReviewWorkflow(['approve', inbox, reportId])).toThrow();
    const approved = runReviewWorkflow(['approve', inbox, reportId, '--confirm']);
    expect(approved).toEqual({ offlineReference: reportId, extensionChanged: false });
    expect(runReviewWorkflow(['status', inbox])).toMatchObject({ offlineReference: reportId, canRollback: true });
    expect(() => runReviewWorkflow(['rollback', inbox, '0'.repeat(64), '--confirm'])).toThrow();
    const pathToReport = path.join(registry, 'review-report-' + reportId + '.json');
    const saved = readFileSync(pathToReport);
    writeFileSync(pathToReport, '{}');
    expect(() => runReviewWorkflow(['rollback', inbox, reportId, '--confirm'])).toThrow(/integrity/);
    writeFileSync(pathToReport, saved);
    expect(runReviewWorkflow(['rollback', inbox, reportId, '--confirm'])).toEqual({
      offlineReference: SHADOW_MODEL_ARTIFACT.artifactSha256, extensionChanged: false,
    });
    expect(() => runReviewWorkflow(['approve', inbox, reportId, '--confirm'])).toThrow(/unused/);
  }, 20000);
});
