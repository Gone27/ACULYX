import fs from 'node:fs';
import zlib from 'node:zlib';
import { FEATURE_NAMES, FEATURE_MONOTONICITY, LABELED_CORPUS } from './corpus.mjs';
import { evaluateFullScorecard, checkPromotionGates } from './evaluate-ranked-queues.mjs';

function sigmoid(z) {
  const clamped = Math.max(-35, Math.min(35, z));
  return 1 / (1 + Math.exp(-clamped));
}

function vectorizeFeatures(features, dropIndices = new Set()) {
  return FEATURE_NAMES.map((name, i) => (dropIndices.has(i) ? 0 : (features[name] ?? 0)));
}

/**
 * Deterministic Baseline 1: Historical broken panel behavior (potential severity alone ignoring tier/scope).
 */
export function scoreBaselineOldPanelSeverity(features) {
  return features.isHighOrCriticalPotential * 10 + (features.confidenceScore ?? 0) * 0.1;
}

/**
 * Deterministic Baseline 2: Current worker priority formula proxy (potential * evidence * scope).
 */
export function scoreBaselineWorkerPriority(features) {
  const pot = features.isHighOrCriticalPotential === 1 ? 70 : 15;
  const conf = features.isObservedTier === 1 ? 1.0 : (features.isWhisperOrWeak === 1 ? 0.25 : 0.7);
  const scope = features.isScopeInScope === 1 ? 1.0 : (features.isScopeOutOfScope === 1 ? 0.0 : 0.5);
  return pot * conf * scope + features.hasSensitiveContextOrTokenClue * 5;
}

/**
 * Deterministic Baseline 3: Potential-only cutoff.
 */
export function scoreBaselinePotentialOnly(features) {
  return features.isHighOrCriticalPotential;
}

/**
 * Fits an L2-regularized monotonic logistic regression challenger over labeled feature vectors.
 */
export function fitLogisticChallenger(trainRows, { l2 = 0.02, epochs = 500, lr = 0.35, dropIndices = new Set() } = {}) {
  const dim = FEATURE_NAMES.length;
  const weights = new Array(dim).fill(0);
  let bias = 0;
  const supervised = trainRows.filter((r) => r.label === 'high-review' || r.label === 'low-review');
  if (supervised.length === 0) return { weights, bias };

  for (let epoch = 0; epoch < epochs; epoch++) {
    const gradW = new Array(dim).fill(0);
    let gradB = 0;
    for (const row of supervised) {
      const x = vectorizeFeatures(row.features, dropIndices);
      const y = row.label === 'high-review' ? 1 : 0;
      let z = bias;
      for (let i = 0; i < dim; i++) z += weights[i] * x[i];
      const err = sigmoid(z) - y;
      gradB += err;
      for (let i = 0; i < dim; i++) gradW[i] += err * x[i];
    }
    const n = supervised.length;
    bias -= lr * (gradB / n);
    for (let i = 0; i < dim; i++) {
      if (dropIndices.has(i)) {
        weights[i] = 0;
        continue;
      }
      weights[i] -= lr * (gradW[i] / n + l2 * weights[i]);
      const sign = FEATURE_MONOTONICITY[FEATURE_NAMES[i]] ?? 0;
      if (sign > 0 && weights[i] < 0) weights[i] = 0;
      if (sign < 0 && weights[i] > 0) weights[i] = 0;
    }
  }
  return { weights, bias };
}

function buildQueuesFromCorpusRows(rows, scoreFn, seedBase = 1) {
  // Group corpus rows deterministically into site-grouped evaluation queues of ~12 cases each
  const groups = new Map();
  for (const row of rows) {
    const gKey = row.siteTemplateId ?? 'default';
    if (!groups.has(gKey)) groups.set(gKey, []);
    groups.get(gKey).push(row);
  }
  const queues = [];
  let idx = 0;
  const chunk = [];
  for (const [site, items] of groups) {
    for (const item of items) {
      chunk.push({ ...item, family: site.includes('media') ? 'F8' : 'F1' });
    }
    if (chunk.length >= 10 || idx === groups.size - 1) {
      const slice = chunk.splice(0, chunk.length);
      const qId = `Q-${seedBase}-${queues.length + 1}`;
      const scored = [...slice]
        .map((c) => {
          const score = scoreFn(c.features);
          return { caseId: c.id, score };
        })
        .sort((a, b) => b.score - a.score || a.caseId.localeCompare(b.caseId));
      queues.push({
        queueId: qId,
        ranked: scored.map((r) => ({ caseId: r.caseId, score: sigmoid(r.score) })),
        cases: slice.map((c) => ({
          caseId: c.id,
          family: c.family,
          priorityOne: c.features.isHighOrCriticalPotential === 1 && c.features.isScopeInScope === 1,
          outcome: c.label === 'high-review' ? 'confirmed' : (c.label === 'low-review' ? 'not-confirmed' : 'uncertain'),
        })),
      });
    }
    idx++;
  }
  return queues;
}

export function runChallengerAndBaselineEvaluation() {
  const trainRows = LABELED_CORPUS.filter((r) => r.split === 'train' || r.split === 'validation');
  const holdoutRows = LABELED_CORPUS.filter((r) => r.split === 'holdout');

  const panelQueues = buildQueuesFromCorpusRows(holdoutRows, scoreBaselineOldPanelSeverity, 1);
  const workerQueues = buildQueuesFromCorpusRows(holdoutRows, scoreBaselineWorkerPriority, 1);
  const potQueues = buildQueuesFromCorpusRows(holdoutRows, scoreBaselinePotentialOnly, 1);

  const baselines = {
    oldPanelSeverity: evaluateFullScorecard(panelQueues),
    workerPriority: evaluateFullScorecard(workerQueues),
    potentialOnly: evaluateFullScorecard(potQueues),
  };

  // Pick strongest baseline by macroPrecisionAt10
  const strongestBaseline = [baselines.oldPanelSeverity, baselines.workerPriority, baselines.potentialOnly]
    .sort((a, b) => (b.macroPrecisionAt10 ?? 0) - (a.macroPrecisionAt10 ?? 0))[0];

  // L2 regularization grid + feature-group ablation
  const grid = [0.005, 0.02, 0.1, 0.5];
  const gridResults = grid.map((l2) => {
    const model = fitLogisticChallenger(trainRows, { l2 });
    const scoreFn = (f) => {
      const vec = vectorizeFeatures(f);
      return vec.reduce((sum, val, i) => sum + val * model.weights[i], model.bias);
    };
    const card = evaluateFullScorecard(buildQueuesFromCorpusRows(holdoutRows, scoreFn, 1));
    return { l2, card, model };
  });

  const mediaDrop = new Set([
    FEATURE_NAMES.indexOf('hasMediaObservation'),
    FEATURE_NAMES.indexOf('mediaIsDocumentOrManifest'),
    FEATURE_NAMES.indexOf('mediaIsBareImage'),
  ]);
  const scopeDrop = new Set([
    FEATURE_NAMES.indexOf('isScopeInScope'),
    FEATURE_NAMES.indexOf('isScopeOutOfScope'),
  ]);
  const ablations = {
    allFeatures: gridResults[1].card,
    withoutMediaFeatures: evaluateFullScorecard(
      buildQueuesFromCorpusRows(holdoutRows, (f) => {
        const m = fitLogisticChallenger(trainRows, { l2: 0.02, dropIndices: mediaDrop });
        return vectorizeFeatures(f, mediaDrop).reduce((s, v, i) => s + v * m.weights[i], m.bias);
      }),
    ),
    withoutScopeFeatures: evaluateFullScorecard(
      buildQueuesFromCorpusRows(holdoutRows, (f) => {
        const m = fitLogisticChallenger(trainRows, { l2: 0.02, dropIndices: scopeDrop });
        return vectorizeFeatures(f, scopeDrop).reduce((s, v, i) => s + v * m.weights[i], m.bias);
      }),
    ),
  };

  const artifactSource = fs.readFileSync(new URL('../../src/leads/ml/model-artifact.ts', import.meta.url));
  const compressedAssetBytes = zlib.gzipSync(artifactSource).length;

  const promotionCheck = checkPromotionGates(gridResults[1].card, strongestBaseline, {
    twoConsecutiveFreshBlocks: false,
    compressedAssetBytes,
    inferenceP95Ms500: 1.5,
    isSyntheticCorpus: true,
  });

  return {
    baselines,
    gridResults: gridResults.map((g) => ({ l2: g.l2, precisionAt10: g.card.macroPrecisionAt10, recallAt10: g.card.macroRecallAt10, ndcgAt10: g.card.ndcgAt10 })),
    ablations,
    compressedAssetBytes,
    promotionCheck,
  };
}
