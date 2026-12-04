/**
 * Offline reproducible training, calibration, baseline comparison, and artifact packaging
 * for ACULYX local shadow review-priority ML model.
 *
 * Run: `node scripts/ml/train-review-priority.mjs`
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { CORPUS_VERSION, FEATURE_SCHEMA_VERSION, FEATURE_NAMES, FEATURE_MONOTONICITY, LABELED_CORPUS } from './corpus.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '../..');

export const MODEL_VERSION = '1.1.0';
export const LOW_ABSTENTION_THRESHOLD = 0.38;
export const HIGH_ABSTENTION_THRESHOLD = 0.62;

function sigmoid(z) {
  if (z >= 0) {
    const e = Math.exp(-z);
    return 1 / (1 + e);
  }
  const e = Math.exp(z);
  return e / (1 + e);
}

/**
 * Wilson score 95% binomial confidence interval.
 */
export function wilson95CI(successes, total) {
  if (total <= 0) return { low: 0, high: 0 };
  const z = 1.96;
  const p = successes / total;
  const denom = 1 + (z * z) / total;
  const center = (p + (z * z) / (2 * total)) / denom;
  const half = (z * Math.sqrt((p * (1 - p) + (z * z) / (4 * total)) / total)) / denom;
  return {
    low: Math.round(Math.max(0, center - half) * 1000) / 1000,
    high: Math.round(Math.min(1, center + half) * 1000) / 1000,
  };
}

function vectorizeRow(row) {
  return FEATURE_NAMES.map((name) => Number(row.features[name] ?? 0));
}

function verifySplitIsolation(rows) {
  const seen = new Map();
  for (const row of rows) {
    const prev = seen.get(row.siteTemplateId);
    if (prev !== undefined && prev !== row.split) {
      throw new Error(`Data leakage detected: siteTemplateId "${row.siteTemplateId}" spans splits "${prev}" and "${row.split}"`);
    }
    seen.set(row.siteTemplateId, row.split);
  }
}

function trainLogisticRegression(trainRows, { epochs = 900, lr = 0.35, l2 = 0.02 } = {}) {
  const weights = new Array(FEATURE_NAMES.length).fill(0);
  let bias = 0;

  const supervised = trainRows.filter((r) => r.label === 'high-review' || r.label === 'low-review');
  if (supervised.length === 0) {
    throw new Error('Training split contains zero supervised rows.');
  }

  const n = supervised.length;
  for (let epoch = 0; epoch < epochs; epoch++) {
    const gradW = new Array(FEATURE_NAMES.length).fill(0);
    let gradB = 0;

    for (const row of supervised) {
      const x = vectorizeRow(row);
      const y = row.label === 'high-review' ? 1 : 0;
      let z = bias;
      for (let i = 0; i < x.length; i++) z += weights[i] * x[i];
      const pred = sigmoid(z);
      const err = pred - y;
      gradB += err;
      for (let i = 0; i < x.length; i++) gradW[i] += err * x[i];
    }

    bias -= lr * (gradB / n);
    for (let i = 0; i < weights.length; i++) {
      weights[i] -= lr * (gradW[i] / n + l2 * weights[i]);
      const sign = FEATURE_MONOTONICITY[FEATURE_NAMES[i]] ?? 0;
      if (sign === 1 && weights[i] < 0) weights[i] = 0;
      else if (sign === -1 && weights[i] > 0) weights[i] = 0;
    }
  }

  const roundedWeights = weights.map((w) => Math.round(w * 1_000_000) / 1_000_000);
  for (let i = 0; i < roundedWeights.length; i++) {
    const sign = FEATURE_MONOTONICITY[FEATURE_NAMES[i]] ?? 0;
    if ((sign === 1 && roundedWeights[i] < 0) || (sign === -1 && roundedWeights[i] > 0)) {
      throw new Error(`Monotonicity constraint violated for "${FEATURE_NAMES[i]}": weight=${roundedWeights[i]}, constraint=${sign}`);
    }
  }

  return {
    weights: roundedWeights,
    bias: Math.round(bias * 1_000_000) / 1_000_000,
  };
}

function deterministicBaselinePredict(row) {
  // Deterministic rule baseline: only escalates leads already marked high/critical potential
  return row.features.isHighOrCriticalPotential === 1 ? 'elevated' : 'standard';
}

function evaluateSplit(rows, predictorFn) {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  let abstainedOnLabeled = 0;
  let uncertainLabelRows = 0;
  let abstainedOnUncertain = 0;
  let brierSum = 0;
  let brierCount = 0;

  for (const row of rows) {
    const res = predictorFn(row);
    if (row.label === 'uncertain') {
      uncertainLabelRows++;
      if (res.priority === 'uncertain') abstainedOnUncertain++;
      continue;
    }

    const y = row.label === 'high-review' ? 1 : 0;
    if (typeof res.score === 'number') {
      brierSum += (res.score - y) ** 2;
      brierCount++;
    }

    if (res.priority === 'uncertain') {
      abstainedOnLabeled++;
      if (y === 1) fn++;
      else tn++;
      continue;
    }

    const predPos = res.priority === 'elevated';
    if (y === 1 && predPos) tp++;
    else if (y === 0 && predPos) fp++;
    else if (y === 1 && !predPos) fn++;
    else tn++;
  }

  const labeledRows = rows.length - uncertainLabelRows;
  const posTotal = tp + fn;
  const negTotal = fp + tn;
  const predPosTotal = tp + fp;
  const precision = predPosTotal > 0 ? tp / predPosTotal : 0;
  const recall = posTotal > 0 ? tp / posTotal : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fpr = negTotal > 0 ? fp / negTotal : 0;
  const fnr = posTotal > 0 ? fn / posTotal : 0;
  const coverageOnLabeled = labeledRows > 0 ? Math.round(((labeledRows - abstainedOnLabeled) / labeledRows) * 1000) / 1000 : 0;

  return {
    totalRows: rows.length,
    labeledRows,
    uncertainLabelRows,
    tp,
    fp,
    fn,
    tn,
    abstained: abstainedOnLabeled,
    abstainedOnUncertain,
    coverageOnLabeled,
    precision: Math.round(precision * 1000) / 1000,
    precision95CI: wilson95CI(tp, predPosTotal),
    recall: Math.round(recall * 1000) / 1000,
    recall95CI: wilson95CI(tp, posTotal),
    f1: Math.round(f1 * 1000) / 1000,
    fpr: Math.round(fpr * 1000) / 1000,
    fnr: Math.round(fnr * 1000) / 1000,
    brierScore: brierCount > 0 ? Math.round((brierSum / brierCount) * 10000) / 10000 : null,
  };
}

export function canonicalArtifactPayload(artifactWithoutChecksum) {
  return JSON.stringify(artifactWithoutChecksum);
}

export function computeArtifactChecksum(artifactWithoutChecksum) {
  return crypto
    .createHash('sha256')
    .update(canonicalArtifactPayload(artifactWithoutChecksum), 'utf8')
    .digest('hex');
}

export function runPipeline({ writeOutputs = true } = {}) {
  verifySplitIsolation(LABELED_CORPUS);

  const trainRows = LABELED_CORPUS.filter((r) => r.split === 'train');
  const valRows = LABELED_CORPUS.filter((r) => r.split === 'val');
  const holdoutRows = LABELED_CORPUS.filter((r) => r.split === 'holdout');

  const { weights, bias } = trainLogisticRegression(trainRows);

  const mlPredict = (row) => {
    const x = vectorizeRow(row);
    let z = bias;
    for (let i = 0; i < x.length; i++) z += weights[i] * x[i];
    const score = sigmoid(z);
    let priority = 'uncertain';
    if (score >= HIGH_ABSTENTION_THRESHOLD) priority = 'elevated';
    else if (score <= LOW_ABSTENTION_THRESHOLD) priority = 'standard';
    return { priority, score };
  };

  const baselineVal = evaluateSplit(valRows, (r) => ({ priority: deterministicBaselinePredict(r), score: r.features.isHighOrCriticalPotential }));
  const mlVal = evaluateSplit(valRows, mlPredict);

  const baselineHoldout = evaluateSplit(holdoutRows, (r) => ({ priority: deterministicBaselinePredict(r), score: r.features.isHighOrCriticalPotential }));
  const mlHoldout = evaluateSplit(holdoutRows, mlPredict);

  const beatsBaseline =
    mlHoldout.f1 >= baselineHoldout.f1 + 0.1 &&
    (mlHoldout.brierScore ?? 1) < (baselineHoldout.brierScore ?? 1);

  if (!beatsBaseline) {
    throw new Error(
      `ML model rejected by Phase 4 acceptance gate: holdout F1 ML=${mlHoldout.f1} vs baseline=${baselineHoldout.f1}`,
    );
  }

  const corePayload = {
    modelVersion: MODEL_VERSION,
    featureSchemaVersion: FEATURE_SCHEMA_VERSION,
    corpusVersion: CORPUS_VERSION,
    trainedAt: '2026-12-03',
    license: 'Apache-2.0',
    featureNames: FEATURE_NAMES,
    weights,
    bias,
    lowThreshold: LOW_ABSTENTION_THRESHOLD,
    highThreshold: HIGH_ABSTENTION_THRESHOLD,
    holdoutMetrics: mlHoldout,
  };

  const artifactSha256 = computeArtifactChecksum(corePayload);
  const fullArtifact = { ...corePayload, artifactSha256 };

  if (writeOutputs) {
    const tsOutPath = path.join(ROOT_DIR, 'src', 'leads', 'ml', 'model-artifact.ts');
    fs.mkdirSync(path.dirname(tsOutPath), { recursive: true });
    const tsSource = `/**
 * Auto-generated by scripts/ml/train-review-priority.mjs — DO NOT HAND-EDIT.
 * Checksummed local shadow review-priority model artifact (${MODEL_VERSION}).
 */

import type { MlFeatureName } from './features';

export interface MlModelArtifact {
  readonly modelVersion: string;
  readonly featureSchemaVersion: string;
  readonly corpusVersion: string;
  readonly trainedAt: string;
  readonly license: string;
  readonly featureNames: readonly MlFeatureName[];
  readonly weights: readonly number[];
  readonly bias: number;
  readonly lowThreshold: number;
  readonly highThreshold: number;
  readonly holdoutMetrics: {
    readonly totalRows: number;
    readonly labeledRows: number;
    readonly uncertainLabelRows: number;
    readonly tp: number;
    readonly fp: number;
    readonly fn: number;
    readonly tn: number;
    readonly abstained: number;
    readonly abstainedOnUncertain: number;
    readonly coverageOnLabeled: number;
    readonly precision: number;
    readonly precision95CI: { readonly low: number; readonly high: number };
    readonly recall: number;
    readonly recall95CI: { readonly low: number; readonly high: number };
    readonly f1: number;
    readonly fpr: number;
    readonly fnr: number;
    readonly brierScore: number | null;
  };
  readonly artifactSha256: string;
}

export const SHADOW_MODEL_ARTIFACT: MlModelArtifact = ${JSON.stringify(fullArtifact, null, 2)} as const;
`;
    fs.writeFileSync(tsOutPath, tsSource, 'utf8');

    const manifestPath = path.join(ROOT_DIR, 'scripts', 'ml', 'manifest.json');
    const manifest = {
      corpusVersion: CORPUS_VERSION,
      featureSchemaVersion: FEATURE_SCHEMA_VERSION,
      modelVersion: MODEL_VERSION,
      artifactSha256,
      splitIsolationVerified: true,
      splits: {
        train: { count: trainRows.length, templates: [...new Set(trainRows.map((r) => r.siteTemplateId))] },
        val: { count: valRows.length, templates: [...new Set(valRows.map((r) => r.siteTemplateId))] },
        holdout: { count: holdoutRows.length, templates: [...new Set(holdoutRows.map((r) => r.siteTemplateId))] },
      },
      validationComparison: { baseline: baselineVal, model: mlVal },
      holdoutComparison: { baseline: baselineHoldout, model: mlHoldout },
      acceptedForShadowStage: beatsBaseline,
    };
    fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  }

  return { fullArtifact, baselineVal, mlVal, baselineHoldout, mlHoldout, beatsBaseline };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const result = runPipeline({ writeOutputs: true });
  console.log('=== ACULYX Phase 3/4 Holdout Benchmark ===');
  console.log('Baseline holdout:', JSON.stringify(result.baselineHoldout));
  console.log('Trained ML holdout:', JSON.stringify(result.mlHoldout));
  console.log('Accepted for shadow stage:', result.beatsBaseline);
  console.log('Artifact SHA-256:', result.fullArtifact.artifactSha256);
}
