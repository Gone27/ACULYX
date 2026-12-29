/** Offline audit of the shipped artifact. No training, browser access, or raw rows in output. */
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { CORPUS_NATURE, CORPUS_VERSION, FEATURE_NAMES, FEATURE_SCHEMA_VERSION, LABELED_CORPUS, type CorpusRow } from './corpus.mjs';
import { wilson95CI } from './train-review-priority.mjs';
import { scoreReviewPriorityVector, validateModelArtifact } from '../../src/leads/ml/inference';
import { SHADOW_MODEL_ARTIFACT as model } from '../../src/leads/ml/model-artifact';

type Decision = 'elevated' | 'standard' | 'uncertain';
type Result = { label: CorpusRow['label']; decision: Decision };

function proportion(part: number, total: number) {
  return total === 0 ? null : { numerator: part, denominator: total, rate: part / total, wilson95: wilson95CI(part, total) };
}

export function summarizeDecisions(results: readonly Result[]) {
  let tp = 0, tn = 0, fp = 0, fn = 0, abstainHigh = 0, abstainLow = 0, unknown = 0, abstainUnknown = 0;
  for (const { label, decision } of results) {
    if (!['high-review', 'low-review', 'uncertain'].includes(label) ||
        !['elevated', 'standard', 'uncertain'].includes(decision)) throw new Error('Invalid audit category');
    if (label === 'uncertain') {
      unknown++;
      if (decision === 'uncertain') abstainUnknown++;
    } else if (decision === 'uncertain') {
      if (label === 'high-review') abstainHigh++;
      else abstainLow++;
    } else if (label === 'high-review') {
      if (decision === 'elevated') tp++;
      else fn++;
    } else if (decision === 'elevated') fp++;
    else tn++;
  }
  const decided = tp + tn + fp + fn;
  const labeled = decided + abstainHigh + abstainLow;
  return {
    rows: results.length, labeled, unknown, abstainHigh, abstainLow, abstainUnknown,
    decidedOnly: { tp, tn, fp, fn, accuracy: proportion(tp + tn, decided), falsePositiveRate: proportion(fp, fp + tn) },
    coverage: proportion(decided, labeled),
    correctDecisionsPerLabeledRow: proportion(tp + tn, labeled),
    // Legacy metrics answer only whether a row was elevated. Abstention is not a standard decision.
    elevatedVsRest: {
      tp, fp, tn: tn + abstainLow, fn: fn + abstainHigh,
      precision: proportion(tp, tp + fp), recall: proportion(tp, tp + fn + abstainHigh),
      falsePositiveRate: proportion(fp, fp + tn + abstainLow),
    },
  };
}

export function auditBundledModel() {
  assert.equal(validateModelArtifact(model).valid, true, 'Invalid artifact');
  assert.equal(CORPUS_NATURE, 'synthetic-authored-fixture');
  assert.equal(CORPUS_VERSION, model.corpusVersion);
  assert.equal(FEATURE_SCHEMA_VERSION, model.featureSchemaVersion);
  assert.deepEqual(FEATURE_NAMES, model.featureNames);
  const groups = new Map<string, CorpusRow['split']>();
  const ids = new Set<string>();
  const rows = LABELED_CORPUS.map(row => {
    assert(!ids.has(row.id), 'Duplicate case ID');
    ids.add(row.id);
    assert(['train', 'val', 'holdout'].includes(row.split), 'Unknown split');
    assert(!groups.has(row.siteTemplateId) || groups.get(row.siteTemplateId) === row.split, 'Group crosses splits');
    groups.set(row.siteTemplateId, row.split);
    assert.deepEqual(Object.keys(row.features), model.featureNames);
    const vector = model.featureNames.map(name => row.features[name] ?? Number.NaN);
    const score = scoreReviewPriorityVector(vector, model);
    assert(Number.isFinite(score), 'Invalid row or model parameters');
    const decision: Decision = score >= model.highThreshold ? 'elevated' : score <= model.lowThreshold ? 'standard' : 'uncertain';
    return { split: row.split, key: JSON.stringify(vector), label: row.label, decision };
  });
  const training = rows.filter(row => row.split === 'train');
  const trained = training.filter(row => row.label !== 'uncertain');
  const seen = new Set(training.map(row => row.key));
  const fitted = new Set(trained.map(row => row.key));
  function summarizeSplit(split: 'val' | 'holdout') {
    const selected = rows.filter(row => row.split === split);
    const unseen = selected.filter(row => !seen.has(row.key));
    return {
      distinctVectors: new Set(selected.map(row => row.key)).size,
      matchesAnyTrainRow: selected.length - unseen.length,
      matchesSupervisedTrainRow: selected.filter(row => fitted.has(row.key)).length,
      all: summarizeDecisions(selected),
      absentFromTrain: summarizeDecisions(unseen),
    };
  }
  const holdout = summarizeSplit('holdout');
  const legacy = model.syntheticFixtureMetrics;
  const result = holdout.all;
  for (const key of ['tp', 'tn', 'fp', 'fn'] as const) {
    assert.equal(result.elevatedVsRest[key], legacy[key], 'Published count mismatch');
  }
  assert.equal(result.rows, legacy.totalRows);
  assert.equal(result.labeled, legacy.labeledRows);
  assert.equal(result.abstainHigh + result.abstainLow, legacy.abstainedOnLabeled);
  assert.equal(result.abstainUnknown, legacy.abstainedOnUncertain);
  return {
    scope: model.evaluationScope, task: 'review priority', productionAccuracy: null,
    modelVersion: model.modelVersion, schema: model.featureSchemaVersion, scoreCalibration: model.scoreCalibration,
    parameters: { features: model.featureNames.length, weights: model.weights.length, bias: model.bias,
      low: model.lowThreshold, high: model.highThreshold, zeroWeights: model.weights.filter(v => v === 0).length },
    training: { rows: training.length, supervised: trained.length, distinctVectors: seen.size },
    validation: summarizeSplit('val'), holdout,
    limitations: 'Authored fixtures include repeated feature vectors. Intervals describe row counts only. No population inference.',
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify(auditBundledModel(), null, 2));
}
