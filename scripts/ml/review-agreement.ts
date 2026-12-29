/** Offline review agreement only. These artifacts have no browser loading path. */
import { createHash } from 'node:crypto';
import { ML_FEATURE_NAMES, ML_FEATURE_SCHEMA_VERSION } from '../../src/leads/ml/features';
import { scoreReviewPriorityVector, validateModelArtifact } from '../../src/leads/ml/inference';
import { SHADOW_MODEL_ARTIFACT as bundled } from '../../src/leads/ml/model-artifact';
import { trainLogisticRegression } from './train-review-priority.mjs';
import { summarizeDecisions } from './audit-review-model';
import { serializeDatasetCsv, type AnonymizedMlRow as Row } from './export-anonymized-dataset.mjs';
import type { prepareReviews } from './prepare-reviews';

export class ReviewError extends Error {}
export function check(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new ReviewError(reason);
}
export function digest(value: string) {
  return createHash('sha256').update(value).digest('hex');
}
type Model = Pick<typeof bundled, 'weights' | 'bias' | 'lowThreshold' | 'highThreshold'>;
type Prepared = ReturnType<typeof prepareReviews>;
const vector = (row: Row) => ML_FEATURE_NAMES.map(name => row[name]);

export function membership(rows: Row[]) {
  return [...new Set(rows.flatMap(row => [
    digest('group:' + row.programGroupKey), digest('vector:' + JSON.stringify(vector(row))),
  ]))].sort();
}

function describe(rows: Row[]) {
  const high = rows.filter(row => row.reviewLabel === 'high-review').length;
  return { rows: rows.length, groups: new Set(rows.map(row => row.programGroupKey)).size,
    high, low: rows.length - high };
}

function measure(rows: Row[], model: Model) {
  return summarizeDecisions(rows.map(row => {
    const score = scoreReviewPriorityVector(vector(row), model);
    check(Number.isFinite(score), 'Invalid parameters or feature vector.');
    return { label: row.reviewLabel,
      decision: score >= model.highThreshold ? 'elevated' :
        score <= model.lowThreshold ? 'standard' : 'uncertain' };
  }));
}

function compare(rows: Row[], candidate: Model, reference: Model) {
  return { sample: describe(rows), candidate: measure(rows, candidate), reference: measure(rows, reference) };
}

export function fit(prepared: Prepared, reference: Model, parent: string) {
  check(validateModelArtifact(bundled).valid, 'Bundled reference failed integrity checks.');
  const { rows, report } = prepared;
  check(report.bothLabelsInEverySplit, 'Collect both decisions in all three splits before fitting.');
  check(rows.every(row => row.humanReviewed && row.corpusOrigin === 'human-reviewed-aculyx' &&
    row.featureSchemaVersion === ML_FEATURE_SCHEMA_VERSION && row.reviewerCount === 1 &&
    row.reviewLabel !== 'uncertain'), 'Ineligible review data.');
  const train = rows.filter(r => r.split === 'train');
  const validation = rows.filter(r => r.split === 'val');
  const parameters = trainLogisticRegression(train.map(row => ({
    features: Object.fromEntries(ML_FEATURE_NAMES.map(name => [name, row[name]])),
    label: row.reviewLabel === 'high-review' ? 'high-review' : 'low-review',
  })));
  const model = { ...parameters, lowThreshold: bundled.lowThreshold, highThreshold: bundled.highThreshold };
  return {
    scope: 'offline-review-agreement-v1', provenance: 'operator-attested-local-v3',
    featureSchemaVersion: ML_FEATURE_SCHEMA_VERSION, featureNames: ML_FEATURE_NAMES,
    datasetSha256: digest(serializeDatasetCsv(rows)), parent, bundledSha256: bundled.artifactSha256,
    training: describe(train), model, validation: compare(validation, model, reference),
  };
}

export type Candidate = ReturnType<typeof fit>;
type Comparison = Candidate['validation'];
export const minimums = { train: 1000, val: 200, holdout: 400, perClass: 50, groupsPerSplit: 3 };

export function approvalFailures(training: Candidate['training'], validation: Comparison, holdout: Comparison) {
  const reasons: string[] = [];
  for (const [split, sample] of [['train', training], ['val', validation.sample], ['holdout', holdout.sample]] as const) {
    if (sample.rows < minimums[split] || sample.groups < minimums.groupsPerSplit ||
        Math.min(sample.high, sample.low) < minimums.perClass) reasons.push(split + ': insufficient independent data');
  }
  for (const [split, comparison] of [['validation', validation], ['holdout', holdout]] as const) {
    const { candidate, reference } = comparison;
    const rates = (m: typeof candidate) => ({
      coverage: m.coverage?.rate, precision: m.elevatedVsRest.precision?.rate,
      recall: m.elevatedVsRest.recall?.rate, agreement: m.correctDecisionsPerLabeledRow?.rate,
    });
    const a = rates(candidate), b = rates(reference);
    for (const name of Object.keys(a) as (keyof typeof a)[]) {
      const x = a[name], y = b[name];
      if (x === undefined || y === undefined || !Number.isFinite(x) || !Number.isFinite(y) ||
          x < y || (split === 'holdout' && name === 'agreement' && x === y)) {
        reasons.push(split + ': insufficient or undefined ' + name);
      }
    }
  }
  return reasons;
}

export function evaluate(prepared: Prepared, candidate: Candidate, reference: Model, candidateId: string) {
  const held = prepared.rows.filter(r => r.split === 'holdout');
  const holdout = compare(held, candidate.model, reference);
  const failures = approvalFailures(candidate.training, candidate.validation, holdout);
  return {
    scope: candidate.scope, candidateId, parent: candidate.parent,
    datasetSha256: candidate.datasetSha256, preparation: prepared.report,
    training: candidate.training, validation: candidate.validation, holdout, minimums, failures,
    eligibleForOfflineApproval: failures.length === 0, productionAccuracy: null,
    limitations: 'Agreement on deduplicated explicit decisions only. Wilson intervals assume independent rows. ' +
      'Project correlation and filtering limit generalization. No reviewer authentication or queue evaluation.',
  };
}

export type Report = ReturnType<typeof evaluate>;
